using System.Security.Cryptography;
using System.Text.Json;
using Npgsql;

namespace C2H6O.Cloud;

public sealed record FpSubmitReq(string? FileName, string? Sha256, string? Reason, string? Detail, string? Email);

/// <summary>
/// 公开的误报反馈：访客提交文件信息后生成一份带随机凭证的报告，
/// 后台 Worker 自动查云端样本库完成「云端分析」，再转人工审批。
/// 人工确认误报后会把哈希写入良好缓存（allowlist）。
/// </summary>
public sealed class FalsePositiveApi
{
    private readonly Storage _storage;
    private readonly NpgsqlDataSource _ds;

    public FalsePositiveApi(Storage storage)
    {
        _storage = storage;
        _ds = storage.Ds;
    }

    public async Task EnsureSchemaAsync()
    {
        const string sql = """
            create table if not exists fp_reports (
                id            bigserial   primary key,
                token         char(32)    not null unique,
                sha256        char(64)    not null,
                file_name     text        not null default '',
                reason        text        not null default 'other',
                detail        text        not null default '',
                email         text,
                ip            text,
                status        text        not null default 'submitted', -- submitted | analyzing | pending_review | done
                conclusion    text,                                   -- confirmed_fp | not_fp | needs_info
                block_reason  text,
                threat_level  text,
                score         int,
                sample_status text,
                analysis_note text,
                admin_note    text,
                handled_by    text,
                handled_at    timestamptz,
                analyzed_at   timestamptz,
                completed_at  timestamptz,
                created_at    timestamptz not null default now(),
                updated_at    timestamptz not null default now()
            );
            create index if not exists fp_reports_token_idx on fp_reports (token);
            create index if not exists fp_reports_status_idx on fp_reports (status, created_at desc);
            create index if not exists fp_reports_created_idx on fp_reports (created_at desc);
            create index if not exists fp_reports_ip_idx on fp_reports (ip, created_at desc);
            create index if not exists fp_reports_sha_idx on fp_reports (sha256);
            alter table fp_reports add column if not exists analysis_note text;
            alter table fp_reports add column if not exists block_reason text;
            alter table fp_reports add column if not exists threat_level text;
            alter table fp_reports add column if not exists score int;
            alter table fp_reports add column if not exists sample_status text;
            alter table fp_reports add column if not exists completed_at timestamptz;
            alter table fp_reports add column if not exists analyzed_at timestamptz;
            """;
        await using var cmd = _ds.CreateCommand(sql);
        await cmd.ExecuteNonQueryAsync();

        // 服务重启时把卡在「分析中」的旧工单放回队列
        await using var reset = _ds.CreateCommand(
            "update fp_reports set status = 'submitted', updated_at = now() where status = 'analyzing' and updated_at < now() - interval '60 seconds'");
        await reset.ExecuteNonQueryAsync();
    }

    public static string ReasonText(string? code) => (code ?? "").Trim().ToLowerInvariant() switch
    {
        "static" => "静态特征拦截",
        "behavior" => "行为拦截",
        "cloud" => "云端判定拦截",
        "quarantine" => "文件被隔离",
        "other" => "其它拦截",
        _ => "其它拦截",
    };

    public static bool ValidSha(string? sha) =>
        sha is { Length: 64 } && sha.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));

    public static bool ValidToken(string? token) =>
        token is { Length: 32 } && token.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));

    private static string Clean(string? s, int max)
    {
        s = (s ?? "").Trim();
        return s.Length > max ? s[..max] : s;
    }

    private static string ShortId(string token) => token[..8] + "..." + token[^4..];

    public void MapFalsePositiveApi(WebApplication app)
    {
        app.MapPost("/fp/api/submit", async (FpSubmitReq req, HttpContext ctx) =>
        {
            var ip = Net.ClientIp(ctx) ?? "?";
            var sha = (req.Sha256 ?? "").Trim().ToLowerInvariant();
            if (!ValidSha(sha))
                return Results.Json(new { error = "SHA-256 应为 64 位十六进制字符串" }, statusCode: 400);

            var fileName = Clean(req.FileName, 200);
            if (fileName.Length == 0)
                return Results.Json(new { error = "请填写被拦截的文件名称" }, statusCode: 400);

            var reason = (req.Reason ?? "other").Trim().ToLowerInvariant();
            if (reason is not ("static" or "behavior" or "cloud" or "quarantine" or "other")) reason = "other";

            var detail = Clean(req.Detail, 2000);
            var email = Clean(req.Email, 200);
            if (email.Length > 0 && (email.Length < 5 || !email.Contains('@') || email.Contains(' ')))
                return Results.Json(new { error = "邮箱格式不对" }, statusCode: 400);

            // 限流：同一来源 10 分钟最多 8 条，24 小时最多 40 条
            await using (var chk = _ds.CreateCommand(
                """
                select count(*) filter (where created_at > now() - interval '10 minutes'),
                       count(*) filter (where created_at > now() - interval '24 hours')
                  from fp_reports where ip = $1
                """))
            {
                chk.Parameters.AddWithValue(ip);
                await using var rd = await chk.ExecuteReaderAsync();
                if (await rd.ReadAsync())
                {
                    var shortN = rd.GetInt64(0);
                    var dayN = rd.GetInt64(1);
                    if (shortN >= 8)
                        return Results.Json(new { error = "提交过于频繁，请十分钟后再试" }, statusCode: 429);
                    if (dayN >= 40)
                        return Results.Json(new { error = "今天提交的次数太多了，明天再来吧" }, statusCode: 429);
                }
            }

            // 同一来源重复提交同一个哈希：直接返回最近那份报告，避免重复排队
            await using (var dup = _ds.CreateCommand(
                """
                select token from fp_reports
                 where ip = $1 and sha256 = $2 and created_at > now() - interval '10 minutes'
                 order by created_at desc limit 1
                """))
            {
                dup.Parameters.AddWithValue(ip);
                dup.Parameters.AddWithValue(sha);
                var existing = await dup.ExecuteScalarAsync() as string;
                if (!string.IsNullOrWhiteSpace(existing))
                    return Results.Json(new { ok = true, t = existing.Trim(), existing = true });
            }

            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            long id;
            await using (var ins = _ds.CreateCommand(
                """
                insert into fp_reports (token, sha256, file_name, reason, detail, email, ip)
                values ($1,$2,$3,$4,$5,$6,$7)
                returning id
                """))
            {
                ins.Parameters.AddWithValue(token);
                ins.Parameters.AddWithValue(sha);
                ins.Parameters.AddWithValue(fileName);
                ins.Parameters.AddWithValue(reason);
                ins.Parameters.AddWithValue(detail);
                ins.Parameters.AddWithValue(email);
                ins.Parameters.AddWithValue(ip);
                id = Convert.ToInt64(await ins.ExecuteScalarAsync());
            }

            return Results.Json(new { ok = true, t = token, id });
        });

        app.MapGet("/fp/api/report/{token}", async (string token) =>
        {
            token = (token ?? "").Trim().ToLowerInvariant();
            if (!ValidToken(token))
                return Results.Json(new { error = "报告编号无效" }, statusCode: 400);

            await using var cmd = _ds.CreateCommand(
                """
                select token, sha256, file_name, reason, detail, status, conclusion,
                       block_reason, threat_level, score, sample_status, analysis_note,
                       admin_note, handled_by, handled_at, analyzed_at, completed_at,
                       created_at, updated_at
                  from fp_reports where token = $1
                """);
            cmd.Parameters.AddWithValue(token);
            await using var rd = await cmd.ExecuteReaderAsync();
            if (!await rd.ReadAsync())
                return Results.Json(new { error = "找不到这份报告，请核对链接是否完整" }, statusCode: 404);

            var tk = rd.GetString(0).Trim();
            var reason = rd.GetString(3);
            return Results.Json(new
            {
                ok = true,
                report = new
                {
                    t = tk,
                    id = ShortId(tk),
                    sha256 = rd.GetString(1).Trim(),
                    fileName = rd.GetString(2),
                    reason,
                    reasonLabel = ReasonText(reason),
                    detail = rd.GetString(4),
                    status = rd.GetString(5),
                    conclusion = rd.IsDBNull(6) ? null : rd.GetString(6),
                    blockReason = rd.IsDBNull(7) ? null : rd.GetString(7),
                    threatLevel = rd.IsDBNull(8) ? null : rd.GetString(8),
                    score = rd.IsDBNull(9) ? (int?)null : rd.GetInt32(9),
                    sampleStatus = rd.IsDBNull(10) ? null : rd.GetString(10),
                    analysisNote = rd.IsDBNull(11) ? null : rd.GetString(11),
                    adminNote = rd.IsDBNull(12) ? null : rd.GetString(12),
                    handledBy = rd.IsDBNull(13) ? null : rd.GetString(13),
                    handledAt = rd.IsDBNull(14) ? (DateTime?)null : rd.GetDateTime(14),
                    analyzedAt = rd.IsDBNull(15) ? (DateTime?)null : rd.GetDateTime(15),
                    completedAt = rd.IsDBNull(16) ? (DateTime?)null : rd.GetDateTime(16),
                    createdAt = rd.GetDateTime(17),
                    updatedAt = rd.GetDateTime(18),
                }
            });
        });
    }

    // ---------------------------------------------------------------- 后台分析

    public async Task ProcessPendingAsync(CancellationToken ct)
    {
        await using (var stale = _ds.CreateCommand(
            "update fp_reports set status = 'submitted', updated_at = now() where status = 'analyzing' and updated_at < now() - interval '60 seconds'"))
            await stale.ExecuteNonQueryAsync(ct);

        var ids = new List<long>();
        await using (var list = _ds.CreateCommand(
            "select id from fp_reports where status = 'submitted' order by created_at limit 5"))
        await using (var rd = await list.ExecuteReaderAsync(ct))
            while (await rd.ReadAsync(ct)) ids.Add(rd.GetInt64(0));

        foreach (var id in ids)
        {
            ct.ThrowIfCancellationRequested();
            int claimed;
            await using (var claim = _ds.CreateCommand(
                "update fp_reports set status = 'analyzing', updated_at = now() where id = $1 and status = 'submitted'"))
            {
                claim.Parameters.AddWithValue(id);
                claimed = await claim.ExecuteNonQueryAsync(ct);
            }
            if (claimed == 0) continue;

            // 让前台有机会看到「正在分析」这一步，而不是提交完瞬间跳到人工审批
            await Task.Delay(1500, ct);

            try
            {
                await AnalyzeAsync(id, ct);
            }
            catch (Exception ex)
            {
                await using var fail = _ds.CreateCommand(
                    """
                    update fp_reports
                       set status = 'pending_review', conclusion = null, threat_level = coalesce(threat_level, '未知'),
                           analysis_note = $2, analyzed_at = now(), updated_at = now()
                     where id = $1
                    """);
                fail.Parameters.AddWithValue(id);
                fail.Parameters.AddWithValue("云端分析暂时不可用，已转人工复核：" + ShortError(ex));
                await fail.ExecuteNonQueryAsync(ct);
            }
        }
    }

    private static string ShortError(Exception ex)
    {
        var s = ex.Message ?? "unknown";
        return s.Length > 120 ? s[..120] : s;
    }

    private async Task AnalyzeAsync(long id, CancellationToken ct)
    {
        string sha, reason;
        await using (var cmd = _ds.CreateCommand("select sha256, reason from fp_reports where id = $1"))
        {
            cmd.Parameters.AddWithValue(id);
            await using var rd = await cmd.ExecuteReaderAsync(ct);
            if (!await rd.ReadAsync(ct)) return;
            sha = rd.GetString(0).Trim();
            reason = rd.GetString(1);
        }

        var allowed = await _storage.IsAllowedAsync(sha);
        var row = await _storage.LookupAsync(sha);
        var sampleStatus = row?.Status ?? "missing";
        var verdict = EffectiveVerdict(row);
        var score = row?.Score;

        string threat;
        if (allowed || verdict == "clean") threat = "低风险";
        else if (verdict == "suspicious") threat = "可疑";
        else if (verdict == "malicious") threat = "高风险";
        else threat = "未知";

        var fallback = ReasonText(reason);
        var blockReason = allowed ? "良好缓存（白名单）" : ExtractBlockReason(row?.Report, fallback);
        if (blockReason.Length > 160) blockReason = blockReason[..160];

        var autoConfirm = allowed || (row is not null && row.Status == "done" && verdict == "clean");
        string status;
        string? conclusion;
        string note;
        if (autoConfirm)
        {
            status = "done";
            conclusion = "confirmed_fp";
            note = allowed
                ? "云端复核：该样本已在良好缓存中，自动确认误报。"
                : "云端复核：样本判定为干净，自动确认误报。";
        }
        else
        {
            status = "pending_review";
            conclusion = null;
            note = row is null
                ? "云端样本库暂未找到该文件，已转人工复核。"
                : row.Status != "done"
                    ? "样本仍在云端排队或分析中，已先转人工复核。"
                    : verdict == "malicious"
                        ? "云端判定为高风险，与反馈不符，等待人工复核。"
                        : verdict == "suspicious"
                            ? "云端判定为可疑，等待人工复核。"
                            : "云端分析已完成，等待人工复核。";
        }

        await using var up = _ds.CreateCommand(
            """
            update fp_reports
               set status = $2, conclusion = $3, block_reason = $4, threat_level = $5,
                   score = $6, sample_status = $7, analysis_note = $8,
                   analyzed_at = now(), updated_at = now(),
                   completed_at = case when $2 = 'done' then now() else completed_at end
             where id = $1 and status = 'analyzing'
            """);
        up.Parameters.AddWithValue(id);
        up.Parameters.AddWithValue(status);
        up.Parameters.AddWithValue((object?)conclusion ?? DBNull.Value);
        up.Parameters.AddWithValue(blockReason);
        up.Parameters.AddWithValue(threat);
        up.Parameters.AddWithValue((object?)score ?? DBNull.Value);
        up.Parameters.AddWithValue(sampleStatus);
        up.Parameters.AddWithValue(note);
        await up.ExecuteNonQueryAsync(ct);
    }

    private static string? EffectiveVerdict(Storage.SampleRow? row)
    {
        if (row is null) return null;
        var v = row.Verdict?.Trim().ToLowerInvariant();
        var sv = SandboxVerdict(row.SandboxReport);
        static int Rank(string? x) => x switch { "malicious" => 3, "suspicious" => 2, "clean" => 1, _ => 0 };
        return Rank(sv) > Rank(v) ? sv : v;
    }

    private static string? SandboxVerdict(string? report)
    {
        if (string.IsNullOrWhiteSpace(report)) return null;
        try
        {
            using var doc = JsonDocument.Parse(report);
            if (doc.RootElement.TryGetProperty("verdict", out var v) && v.ValueKind == JsonValueKind.String)
                return v.GetString()?.Trim().ToLowerInvariant();
        }
        catch { }
        return null;
    }

    private static string ExtractBlockReason(string? reportJson, string fallback)
    {
        if (!string.IsNullOrWhiteSpace(reportJson))
        {
            try
            {
                using var doc = JsonDocument.Parse(reportJson);
                var r = doc.RootElement;
                if (r.ValueKind == JsonValueKind.Object)
                {
                    if (r.TryGetProperty("reasons", out var rs) && rs.ValueKind == JsonValueKind.Array)
                        foreach (var x in rs.EnumerateArray())
                        {
                            var s = x.ValueKind == JsonValueKind.String ? x.GetString() : null;
                            if (!string.IsNullOrWhiteSpace(s)) return s.Trim();
                        }
                    if (r.TryGetProperty("summary", out var sm) && sm.ValueKind == JsonValueKind.String)
                    {
                        var s = sm.GetString();
                        if (!string.IsNullOrWhiteSpace(s)) return s.Trim();
                    }
                }
            }
            catch { }
        }
        return fallback;
    }
}

public sealed class FalsePositiveWorker : BackgroundService
{
    private readonly FalsePositiveApi _fp;
    private readonly ILogger<FalsePositiveWorker> _log;

    public FalsePositiveWorker(FalsePositiveApi fp, ILogger<FalsePositiveWorker> log)
    {
        _fp = fp;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _fp.ProcessPendingAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "误报反馈分析队列处理失败");
            }

            try { await Task.Delay(1200, stoppingToken); }
            catch (OperationCanceledException) { break; }
        }
    }
}
