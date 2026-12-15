using Npgsql;

namespace C2H6O.Cloud;

/// <summary>
/// 协作修改的状态通知器。沙箱 worker 只写数据库，不碰 SMTP；
/// 这里负责把“自动校验通过”和“超级管理员复核结果”落成站内通知 + 邮件，
/// 并且用 notified_* 时间戳保证同一状态只发一次。
/// </summary>
public sealed class WorkshopNotifier : BackgroundService
{
    private readonly Storage _storage;
    private readonly IMailer _mail;
    private readonly CloudConfig _cfg;
    private readonly ILogger<WorkshopNotifier> _log;

    public WorkshopNotifier(Storage storage, IMailer mail, CloudConfig cfg, ILogger<WorkshopNotifier> log)
    {
        _storage = storage;
        _mail = mail;
        _cfg = cfg;
        _log = log;
    }

    private NpgsqlDataSource Ds => _storage.Ds;

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(5), stoppingToken);
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await TickAsync(stoppingToken); }
            catch (Exception ex) { _log.LogWarning(ex, "协作通知器本轮失败"); }
            try { await Task.Delay(TimeSpan.FromSeconds(8), stoppingToken); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task TickAsync(CancellationToken ct)
    {
        var rows = new List<Row>();
        await using (var cmd = Ds.CreateCommand("""
            select id, change_no, file_path, author_kind, author_id, author_name, author_email, status, review_note
              from workshop_changes
             where (status = 'validated' and notified_validation_at is null)
                or (status in ('approved','deployed','rejected','needs_fix') and notified_review_at is null)
             order by updated_at limit 20
            """))
        await using (var rd = await cmd.ExecuteReaderAsync(ct))
        {
            while (await rd.ReadAsync(ct))
                rows.Add(new Row(rd.GetGuid(0), rd.GetString(1), rd.GetString(2), rd.GetString(3),
                    rd.GetString(4), rd.GetString(5), rd.IsDBNull(6) ? null : rd.GetString(6),
                    rd.GetString(7), rd.IsDBNull(8) ? null : rd.GetString(8)));
        }

        foreach (var row in rows)
        {
            var isValidation = row.Status == "validated";
            // 先抢占通知时间戳，避免多实例/下一轮重复发。
            var claimSql = isValidation
                ? "update workshop_changes set notified_validation_at = now() where id=$1 and notified_validation_at is null"
                : "update workshop_changes set notified_review_at = now() where id=$1 and notified_review_at is null";
            await using (var claim = Ds.CreateCommand(claimSql))
            {
                claim.Parameters.AddWithValue(row.Id);
                if (await claim.ExecuteNonQueryAsync(ct) == 0) continue;
            }

            var (title, body) = isValidation
                ? ("修改已通过自动校验", $"{row.ChangeNo} 已经通过沙箱自动校验，等待超级管理员试用与复核。")
                : ("修改复核结果", $"{row.ChangeNo} 的复核结果：{StatusText(row.Status)}" +
                                  (string.IsNullOrWhiteSpace(row.Note) ? "" : "。" + row.Note));

            await InsertNotificationAsync(row, title, body, ct);

            if (!string.IsNullOrWhiteSpace(row.Email) && _mail.Configured)
            {
                try
                {
                    var href = _cfg.PublicUrl.TrimEnd('/') + "/workshop?change=" + row.Id;
                    var facts = new List<(string, string)>
                    {
                        ("修改号", row.ChangeNo), ("文件", row.FilePath), ("状态", StatusText(row.Status)),
                    };
                    if (!string.IsNullOrWhiteSpace(row.Note)) facts.Add(("说明", row.Note!));
                    var (html, text) = MailTemplates.Notice(title, body, facts.ToArray(), href, "查看修改");
                    await _mail.SendAsync(row.Email!, $"[C2H6O] {title}：{row.ChangeNo}", html, text);
                }
                catch (Exception ex)
                {
                    _log.LogWarning(ex, "协作通知邮件失败 {Change}", row.ChangeNo);
                }
            }
        }
    }

    private async Task InsertNotificationAsync(Row row, string title, string body, CancellationToken ct)
    {
        await using var cmd = Ds.CreateCommand("""
            insert into workshop_notifications (change_id, recipient_kind, recipient_id, title, body)
            values ($1,$2,$3,$4,$5)
            """);
        cmd.Parameters.AddWithValue(row.Id);
        cmd.Parameters.AddWithValue(row.AuthorKind);
        cmd.Parameters.AddWithValue(row.AuthorId);
        cmd.Parameters.AddWithValue(title);
        cmd.Parameters.AddWithValue(body);
        await cmd.ExecuteNonQueryAsync(ct);
    }

    private static string StatusText(string status) => status switch
    {
        "validated" => "自动校验通过",
        "approved" => "已通过，待发布",
        "deployed" => "已发布",
        "rejected" => "未通过",
        "needs_fix" => "需要继续修改",
        _ => status,
    };

    private sealed record Row(Guid Id, string ChangeNo, string FilePath, string AuthorKind,
        string AuthorId, string AuthorName, string? Email, string Status, string? Note);
}
