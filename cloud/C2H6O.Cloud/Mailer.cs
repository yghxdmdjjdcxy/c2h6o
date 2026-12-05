using System.Net;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;

namespace C2H6O.Cloud;

/// <summary>发验证邮件。没配 SMTP 时退化成打日志，开发环境照样能把流程跑通。</summary>
public interface IMailer
{
    bool Configured { get; }
    Task SendAsync(string to, string subject, string html, string text);
}

/// <summary>
/// 用 MailKit 而不是 System.Net.Mail：后者不支持 465 端口的隐式 TLS，
/// 而绝大多数国内/自建邮箱（包括 DNShe）只开 465。
/// </summary>
public sealed class SmtpMailer : IMailer
{
    private readonly CloudConfig _cfg;
    private readonly ILogger<SmtpMailer> _log;

    public SmtpMailer(CloudConfig cfg, ILogger<SmtpMailer> log)
    {
        _cfg = cfg;
        _log = log;
    }

    public bool Configured => !string.IsNullOrWhiteSpace(_cfg.SmtpHost) && !string.IsNullOrWhiteSpace(_cfg.SmtpFrom);

    public async Task SendAsync(string to, string subject, string html, string text)
    {
        if (!Configured)
        {
            _log.LogWarning("SMTP 未配置，邮件没发出去（收件人 {To}）：{Subject}", to, subject);
            return;
        }

        var from = MailboxAddress.Parse(_cfg.SmtpFrom);
        from.Name = "C2H6O";

        var msg = new MimeMessage();
        msg.From.Add(from);
        msg.To.Add(MailboxAddress.Parse(to));
        msg.Subject = subject;
        msg.Body = new BodyBuilder { HtmlBody = html, TextBody = text }.ToMessageBody();

        var opt = _cfg.SmtpPort switch
        {
            465 => SecureSocketOptions.SslOnConnect,
            587 => SecureSocketOptions.StartTls,
            _ => SecureSocketOptions.Auto,
        };

        using var client = new SmtpClient { Timeout = 20_000 };
        await client.ConnectAsync(_cfg.SmtpHost, _cfg.SmtpPort, opt);

        if (!string.IsNullOrWhiteSpace(_cfg.SmtpUser))
            await client.AuthenticateAsync(_cfg.SmtpUser, _cfg.SmtpPass);

        await client.SendAsync(new MailKit.SendRequest(msg));
        await client.DisconnectAsync(true);

        _log.LogInformation("邮件已发往 {To}：{Subject}", to, subject);
    }
}

public static class MailTemplates
{
    private const string Site = "https://c2h6o-antivirus.ccwu.cc";
    private const string AdminUrl = Site + "/admin";

    // 邮件客户端只认 table + 内联样式：Outlook 用 Word 渲染引擎，
    // 不认 flex/grid/外部样式表；Gmail 会剥掉 <style>。所以整封都是表格布局。
    private const string Shell = """
        <!doctype html>
        <html><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <meta name="color-scheme" content="light">
        <title>C2H6O</title></head>
        <body style="margin:0;padding:0;background:#eef1f6;">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#eef1f6;padding:28px 12px;">
          <tr><td align="center">
            <table role="presentation" width="600" cellpadding="0" cellspacing="0" border="0"
                   style="width:600px;max-width:600px;background:#ffffff;border:1px solid #e3e8f0;border-radius:14px;overflow:hidden;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif;">
              <tr><td style="background:#0f172a;padding:0;">
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                  <tr>
                    <td width="4" style="background:#2563eb;">&nbsp;</td>
                    <td style="padding:20px 26px;">
                      <div style="font-size:18px;font-weight:700;color:#ffffff;letter-spacing:.06em;">C2H6O</div>
                      <div style="font-size:10.5px;letter-spacing:.22em;color:#8fa3bf;margin-top:3px;">{0}</div>
                    </td>
                  </tr>
                </table>
              </td></tr>
              <tr><td style="padding:30px 30px 8px;">
                {1}
              </td></tr>
              <tr><td style="padding:0 30px 30px;">
                {2}
              </td></tr>
              <tr><td style="background:#f8fafc;border-top:1px solid #e8edf4;padding:16px 30px;">
                <div style="font-size:12px;line-height:1.75;color:#8592a6;">
                  这封邮件由系统自动发送，直接回复不会有人处理。<br>
                  C2H6O Project · <a href="{3}" style="color:#2563eb;text-decoration:none;">{3}</a>
                </div>
              </td></tr>
            </table>
            <div style="height:22px;line-height:22px;font-size:0;">&nbsp;</div>
          </td></tr>
        </table>
        </body></html>
        """;

    private static string Button(string href, string label, string color = "#2563eb")
        => $"""
            <table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:6px 0 0;">
              <tr><td align="center" bgcolor="{color}" style="border-radius:9px;">
                <a href="{href}" target="_blank"
                   style="display:inline-block;padding:13px 30px;font-size:14px;font-weight:600;color:#ffffff;text-decoration:none;border-radius:9px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC',sans-serif;">{label}</a>
              </td></tr>
            </table>
            """;

    private static string Badge(string text, string fg, string bg)
        => $"""<span style="display:inline-block;padding:4px 11px;border-radius:999px;background:{bg};color:{fg};font-size:12px;font-weight:600;">{text}</span>""";

    private static string Title(string text)
        => $"""<div style="font-size:22px;font-weight:700;color:#0f1729;letter-spacing:-.01em;margin:0 0 10px;">{text}</div>""";

    private static string Para(string inner)
        => $"""<div style="font-size:14.5px;line-height:1.8;color:#4d5a70;margin:0 0 18px;">{inner}</div>""";

    /// <summary>键值信息表：左列浅底标签，右列值。用表格是因为 Outlook 不认 flex。</summary>
    private static string Facts(params (string Key, string Value)[] rows)
    {
        var sb = new System.Text.StringBuilder();
        sb.Append("""<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 22px;border:1px solid #e8edf4;border-radius:10px;overflow:hidden;font-size:13.5px;">""");
        for (int i = 0; i < rows.Length; i++)
        {
            var (k, v) = rows[i];
            var border = i == rows.Length - 1 ? "" : "border-bottom:1px solid #eef2f7;";
            sb.Append($"""
                <tr>
                  <td width="118" style="padding:11px 14px;background:#f8fafc;color:#718096;{border}">{WebUtility.HtmlEncode(k)}</td>
                  <td style="padding:11px 14px;color:#1c2536;{border}">{v}</td>
                </tr>
                """);
        }
        sb.Append("</table>");
        return sb.ToString();
    }

    private static string FallbackLink(string href)
        => $"""
            <div style="margin:20px 0 0;padding:12px 14px;background:#f8fafc;border:1px dashed #dbe3ee;border-radius:9px;font-size:12px;line-height:1.7;color:#8592a6;">
              按钮点不动就把这个地址复制到浏览器：<br>
              <a href="{href}" style="color:#1d4ed8;word-break:break-all;text-decoration:none;">{href}</a>
            </div>
            """;

    // ---------------- 普通用户：注册验证 / 重置密码 ----------------

    public static (string Html, string Text) Verify(string link, string email, int hours)
    {
        var body = Title("验证你的邮箱")
            + Para($"你正在用 <b style=\"color:#0f1729\">{WebUtility.HtmlEncode(email)}</b> 注册 C2H6O 开放平台。")
            + Facts(("账号", WebUtility.HtmlEncode(email)), ("验证码有效期", $"{hours} 小时"), ("用途", "创建 API Key · 调用云端检测接口"))
            + Button(link, "验证并激活账号")
            + FallbackLink(link);
        var html = string.Format(Shell, "ENDPOINT SECURITY CLOUD", body, "",
            Site);
        var text = $"验证你的邮箱\n\n{email} 正在注册 C2H6O 开放平台。\n{hours} 小时内点开下面的链接完成验证：\n{link}\n";
        return (html, text);
    }

    public static (string Html, string Text) Reset(string link, string email, int minutes)
    {
        var body = Title("重置密码")
            + Para($"有人（希望是你）申请重置 <b style=\"color:#0f1729\">{WebUtility.HtmlEncode(email)}</b> 的密码。设好之后，所有已登录的设备会被登出。")
            + Facts(("账号", WebUtility.HtmlEncode(email)), ("链接有效期", $"{minutes} 分钟"), ("使用次数", "仅一次"))
            + Button(link, "设置新密码")
            + Para("<span style=\"font-size:13px;color:#8592a6\">不是你操作的就不用管，密码不会变。</span>")
            + FallbackLink(link);
        var html = string.Format(Shell, "ENDPOINT SECURITY CLOUD", body, "", Site);
        var text = $"重置 C2H6O 开放平台密码\n\n{email} 申请了重置密码。\n{minutes} 分钟内有效，只能用一次：\n{link}\n\n不是你操作的就忽略。\n";
        return (html, text);
    }

    // ---------------- 管理员：申请通知 / 通过 / 拒绝 ----------------

    public static (string Html, string Text) AdminApply(string email, string username, string when, string ip)
    {
        var body = Title("新的管理员申请")
            + Para("有人提交了 C2H6O 管理后台的访问申请，需要你决定是否放行。")
            + Facts(
                ("邮箱", WebUtility.HtmlEncode(email)),
                ("用户名", WebUtility.HtmlEncode(username)),
                ("提交时间", WebUtility.HtmlEncode(when)),
                ("来源 IP", WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(ip) ? "未知" : ip)),
                ("当前状态", Badge("待审核", "#b54708", "#fff4e5")))
            + Button(AdminUrl, "打开后台审核")
            + Para("<span style=\"font-size:13px;color:#8592a6\">不处理就会一直挂在待审列表里，不会有任何权限生效。</span>");
        var html = string.Format(Shell, "ADMIN CONSOLE · 需要审核", body, "", Site);
        var text = $"新的管理员申请\n\n邮箱：{email}\n用户名：{username}\n时间：{when}\nIP：{ip}\n\n审核地址：{AdminUrl}\n";
        return (html, text);
    }

    public static (string Html, string Text) AdminApproved(string email, string username)
    {
        var body = Title("管理员申请已通过")
            + Para($"你的申请通过了。<b style=\"color:#0f1729\">{WebUtility.HtmlEncode(username)}</b> 现在可以登录管理后台。")
            + Facts(
                ("登录邮箱", WebUtility.HtmlEncode(email)),
                ("权限", Badge("管理员", "#067647", "#e8f5ec")),
                ("会话时长", "3 天，过期后重新登录"))
            + Button(AdminUrl, "进入管理后台")
            + Para("<span style=\"font-size:13px;color:#8592a6\">后台能看到全站样本、账号与订单数据。账号只给你本人用，别转发登录链接。</span>");
        var html = string.Format(Shell, "ADMIN CONSOLE · 已开通", body, "", Site);
        var text = $"你的 C2H6O 管理员申请已通过。\n\n登录邮箱：{email}\n后台地址：{AdminUrl}\n";
        return (html, text);
    }

    public static (string Html, string Text) AdminRejected(string email, string username, string reason)
    {
        var body = Title("管理员申请未通过")
            + Para($"这次没有放行。<b style=\"color:#0f1729\">{WebUtility.HtmlEncode(username)}</b> 的申请已被拒绝。")
            + Facts(
                ("登录邮箱", WebUtility.HtmlEncode(email)),
                ("当前状态", Badge("已拒绝", "#b42318", "#fdecea")),
                ("说明", WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(reason) ? "未填写原因" : reason)))
            + Para("<span style=\"font-size:13px;color:#8592a6\">如果是误判，可以换个邮箱重新申请，或者直接回复站长。</span>");
        var html = string.Format(Shell, "ADMIN CONSOLE · 未通过", body, "", Site);
        var text = $"你的 C2H6O 管理员申请未通过。\n\n邮箱：{email}\n原因：{(string.IsNullOrWhiteSpace(reason) ? "未填写" : reason)}\n";
        return (html, text);
    }
}
