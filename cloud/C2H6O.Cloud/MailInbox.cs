using System.Net;
using System.Text.RegularExpressions;
using MailKit;
using MailKit.Net.Imap;
using MailKit.Search;
using MailKit.Security;
using MimeKit;
using Npgsql;

namespace C2H6O.Cloud;

/// <summary>
/// 把 feedback 邮箱的来信接进后台反馈列表。
/// 只读取，不自动回复；邮件正文落成 feedback(kind=mail)，后台统一处理。
/// </summary>
public sealed class MailInbox : BackgroundService
{
    private readonly Storage _storage;
    private readonly CloudConfig _cfg;
    private readonly ILogger<MailInbox> _log;

    public MailInbox(Storage storage, CloudConfig cfg, ILogger<MailInbox> log)
    {
        _storage = storage;
        _cfg = cfg;
        _log = log;
    }

    private NpgsqlDataSource Ds => _storage.Ds;

    public bool Configured =>
        !string.IsNullOrWhiteSpace(_cfg.ImapHost) &&
        !string.IsNullOrWhiteSpace(_cfg.ImapUser) &&
        !string.IsNullOrWhiteSpace(_cfg.ImapPass);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!Configured)
        {
            _log.LogInformation("IMAP 未配置，反馈邮箱接入未启用");
            return;
        }

        _log.LogInformation("反馈邮箱接入启动：{Host}:{Port}/{Mailbox}", _cfg.ImapHost, _cfg.ImapPort, _cfg.ImapMailbox);
        await Task.Delay(TimeSpan.FromSeconds(8), stoppingToken);
        while (!stoppingToken.IsCancellationRequested)
        {
            try { await PollAsync(stoppingToken); }
            catch (OperationCanceledException) { break; }
            catch (Exception ex) { _log.LogWarning(ex, "反馈邮箱拉取失败"); }

            try { await Task.Delay(TimeSpan.FromSeconds(_cfg.ImapPollSeconds), stoppingToken); }
            catch (OperationCanceledException) { break; }
        }
    }

    private async Task PollAsync(CancellationToken ct)
    {
        using var client = new ImapClient { Timeout = 20_000 };
        try
        {
            var secure = _cfg.ImapPort == 143 ? SecureSocketOptions.StartTls : SecureSocketOptions.SslOnConnect;
            await client.ConnectAsync(_cfg.ImapHost, _cfg.ImapPort, secure, ct);
            await client.AuthenticateAsync(_cfg.ImapUser, _cfg.ImapPass, ct);

            var folder = string.Equals(_cfg.ImapMailbox, "INBOX", StringComparison.OrdinalIgnoreCase)
                ? client.Inbox
                : client.GetFolder(_cfg.ImapMailbox);
            await folder.OpenAsync(FolderAccess.ReadWrite, ct);

            // 不依赖 \Seen：用户可能在网页邮箱里先点开过。用 message_id 去重，
            // 每轮只看最近 100 封，避免邮箱变大后全量抓取。
            var all = await folder.SearchAsync(SearchQuery.All, ct);
            var recent = all.Skip(Math.Max(0, all.Count - 100)).ToList();
            int added = 0;

            foreach (var uid in recent)
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    var msg = await folder.GetMessageAsync(uid, ct);
                    if (await SaveAsync(msg, ct)) added++;
                    await folder.AddFlagsAsync(uid, MessageFlags.Seen, true, ct);
                }
                catch (Exception ex)
                {
                    _log.LogWarning(ex, "反馈邮件 {Uid} 解析失败，保留未读", uid);
                }
            }

            await folder.CloseAsync(false, ct);
            if (added > 0)
                _log.LogInformation("反馈邮箱扫描 {Total} 封，新增 {Added} 条", recent.Count, added);
        }
        finally
        {
            if (client.IsConnected)
            {
                try { await client.DisconnectAsync(true, ct); } catch { }
            }
        }
    }

    private async Task<bool> SaveAsync(MimeMessage msg, CancellationToken ct)
    {
        var from = msg.From.Mailboxes.FirstOrDefault()?.Address
                   ?? msg.Sender?.Address
                   ?? "";
        if (from.Length > 200) from = from[..200];

        var subject = (msg.Subject ?? "").Trim();
        if (subject.Length == 0) subject = "(无主题)";
        if (subject.Length > 200) subject = subject[..200];

        var body = BuildBody(msg);
        var messageId = string.IsNullOrWhiteSpace(msg.MessageId)
            ? $"imap:{_cfg.ImapMailbox}:{msg.Date.UtcDateTime.Ticks}:{from}"
            : msg.MessageId.Trim();
        if (messageId.Length > 500) messageId = messageId[..500];

        await using var cmd = Ds.CreateCommand("""
            insert into feedback (ip, email, kind, subject, body, message_id)
            values ('', $1, 'mail', $2, $3, $4)
            on conflict (message_id) do nothing
            returning id
            """);
        cmd.Parameters.AddWithValue(from);
        cmd.Parameters.AddWithValue(subject);
        cmd.Parameters.AddWithValue(body);
        cmd.Parameters.AddWithValue(messageId);
        var id = await cmd.ExecuteScalarAsync(ct);
        return id is not null;
    }

    private static string BuildBody(MimeMessage msg)
    {
        var text = msg.TextBody;
        if (string.IsNullOrWhiteSpace(text) && !string.IsNullOrWhiteSpace(msg.HtmlBody))
            text = StripHtml(msg.HtmlBody);

        text = (text ?? "").Replace("\r\n", "\n").Replace('\r', '\n').Trim();
        if (text.Length == 0) text = "(无正文)";
        if (text.Length > 8000) text = text[..8000] + "\n…";

        if (msg.Attachments.Any())
            text += "\n\n[邮件含附件，当前只导入正文]";
        return text;
    }

    private static string StripHtml(string html)
    {
        html = Regex.Replace(html, @"<script[\s\S]*?</script>", " ", RegexOptions.IgnoreCase);
        html = Regex.Replace(html, @"<style[\s\S]*?</style>", " ", RegexOptions.IgnoreCase);
        html = Regex.Replace(html, @"<br\s*/?>", "\n", RegexOptions.IgnoreCase);
        html = Regex.Replace(html, @"</p\s*>", "\n", RegexOptions.IgnoreCase);
        html = Regex.Replace(html, @"<[^>]+>", " ");
        html = WebUtility.HtmlDecode(html);
        html = Regex.Replace(html, @"[ \t]+", " ");
        html = Regex.Replace(html, @"\n\s*\n+", "\n\n");
        return html.Trim();
    }
}
