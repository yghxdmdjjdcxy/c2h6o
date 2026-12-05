using System.Net;
using MailKit.Net.Smtp;
using MailKit.Security;
using MimeKit;
using MimeKit.Utils;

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

        // 缺这三样是很多收件方直接投垃圾箱的理由：没有 Message-ID 会被当成批量群发，
        // 没有 Date 会被判时间戳异常，没有 Reply-To 会被判单向推送。
        var domain = from.Domain is { Length: > 0 } d ? d : "v.cd";
        msg.MessageId = MimeUtils.GenerateMessageId(domain);
        msg.Date = DateTimeOffset.Now;
        msg.ReplyTo.Add(from);
        msg.Headers.Add("X-Mailer", "C2H6O-Cloud");
        msg.Headers.Add("Auto-Submitted", "auto-generated");
        msg.Headers.Add("List-Unsubscribe", $"<mailto:{_cfg.SmtpFrom}?subject=unsubscribe>");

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

    // 之前那版是深色头部 + 大圆角按钮 + 彩色徽章，长得和营销邮件一模一样，
    // 收件方风控直接给判了垃圾。这版反过来：白底、黑字、单栏、只有一个文字链接，
    // 尽量接近一封普通工作邮件。所有块仍然是 table —— Outlook 用 Word 渲染，不认 flex。
    private const string Shell = """
        <!doctype html>
        <html><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <title>C2H6O</title></head>
        <body style="margin:0;padding:0;background:#ffffff;">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
          <tr><td align="left" style="padding:24px 20px;">
            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"
                   style="max-width:560px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',Arial,sans-serif;font-size:14px;color:#333333;">
              <tr><td style="padding:0 0 14px;border-bottom:1px solid #e6e6e6;">
                <div style="font-size:13px;color:#666666;letter-spacing:.02em;">C2H6O&nbsp;&middot;&nbsp;端点安全云</div>
              </td></tr>
              <tr><td style="padding:22px 0 0;">{0}</td></tr>
              <tr><td style="padding:0 0 8px;">{1}</td></tr>
              <tr><td style="padding:20px 0 0;border-top:1px solid #e6e6e6;">
                <div style="font-size:12px;line-height:1.8;color:#888888;">
                  本邮件由系统自动发出，请勿直接回复。<br>
                  <a href="{2}" style="color:#555555;text-decoration:none;">{2}</a>
                </div>
              </td></tr>
            </table>
          </td></tr>
        </table>
        </body></html>
        """;

    private static string H(string text)
        => $"""<div style="font-size:17px;font-weight:600;color:#111111;line-height:1.5;padding:0 0 12px;">{WebUtility.HtmlEncode(text)}</div>""";

    private static string P(string inner)
        => $"""<div style="font-size:14px;line-height:1.75;color:#333333;padding:0 0 14px;">{inner}</div>""";

    private static string Small(string inner)
        => $"""<div style="font-size:12.5px;line-height:1.7;color:#777777;padding:0 0 14px;">{inner}</div>""";

    /// <summary>文字链，不用按钮：彩色大按钮是垃圾邮件过滤器最敏感的形状之一。</summary>
    private static string Link(string href, string label)
        => $"""<div style="padding:0 0 16px;font-size:14px;line-height:1.7;"><a href="{href}" style="color:#1a5fb4;text-decoration:underline;">{WebUtility.HtmlEncode(label)}</a></div>""";

    /// <summary>键值表：无底色、无圆角，只有一条细分隔线。</summary>
    private static string Facts(params (string Key, string Value)[] rows)
    {
        var sb = new System.Text.StringBuilder();
        sb.Append("""<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 16px;font-size:13.5px;color:#333333;">""");
        foreach (var (k, v) in rows)
            sb.Append($"""
                <tr>
                  <td width="112" valign="top" style="padding:6px 0;color:#777777;">{WebUtility.HtmlEncode(k)}</td>
                  <td valign="top" style="padding:6px 0;color:#222222;line-height:1.6;">{v}</td>
                </tr>
                """);
        sb.Append("</table>");
        return sb.ToString();
    }

    private static string FallbackLink(string href)
        => $"""
            <div style="padding:0 0 16px;font-size:12.5px;line-height:1.7;color:#888888;">
              链接打不开就把下面这行完整复制到浏览器：<br>
              <span style="color:#555555;word-break:break-all;">{href}</span>
            </div>
            """;

    // ---------------- 普通用户：注册验证 / 重置密码 ----------------

    public static (string Html, string Text) Verify(string link, string email, int hours)
    {
        var body = H("确认你的邮箱地址")
            + P($"{WebUtility.HtmlEncode(email)} 正在注册 C2H6O 开放平台账号，点下面的链接完成确认。")
            + Facts(("账号", WebUtility.HtmlEncode(email)),
                    ("有效期", $"{hours} 小时"),
                    ("用途", "创建 API Key、调用云端检测接口"))
            + Link(link, "确认邮箱并激活账号")
            + Small("如果这不是你本人操作，忽略这封邮件即可，不会创建任何账号。")
            + FallbackLink(link);
        var html = string.Format(Shell, body, "", Site);
        var text = $"确认你的邮箱地址\n\n{email} 正在注册 C2H6O 开放平台账号。\n{hours} 小时内打开下面的链接完成确认：\n{link}\n\n如果这不是你本人操作，忽略即可。\n";
        return (html, text);
    }

    public static (string Html, string Text) Reset(string link, string email, int minutes)
    {
        var body = H("重置密码")
            + P($"收到重置 {WebUtility.HtmlEncode(email)} 密码的请求。设置新密码后，已经登录的设备都会退出。")
            + Facts(("账号", WebUtility.HtmlEncode(email)),
                    ("有效期", $"{minutes} 分钟"),
                    ("使用次数", "一次"))
            + Link(link, "设置新密码")
            + Small("不是你的操作就不用管，密码不会变。")
            + FallbackLink(link);
        var html = string.Format(Shell, body, "", Site);
        var text = $"重置 C2H6O 开放平台密码\n\n{email} 申请了重置密码。\n{minutes} 分钟内有效，只能用一次：\n{link}\n\n不是你操作的就忽略。\n";
        return (html, text);
    }

    // ---------------- 通用：管理员/root 的处理结果 ----------------

    /// <summary>
    /// 后台操作结果的统一邮件。所有对外通知（封禁、解封、审核、白名单）都走这里，
    /// 保证版式一致、内容可控，也避免各处自己拼 HTML 拼出新的垃圾邮件特征。
    /// </summary>
    public static (string Html, string Text) Notice(
        string title, string lead,
        (string Key, string Value)[] facts,
        string? href = null, string? linkText = null, string? tail = null)
    {
        var body = H(title) + P(lead);
        if (facts is { Length: > 0 }) body += Facts(facts);
        if (!string.IsNullOrWhiteSpace(href) && !string.IsNullOrWhiteSpace(linkText))
            body += Link(href, linkText!);
        if (!string.IsNullOrWhiteSpace(tail)) body += Small(WebUtility.HtmlEncode(tail!));

        var html = string.Format(Shell, body, "", Site);
        var sb = new System.Text.StringBuilder();
        sb.AppendLine(title).AppendLine().AppendLine(lead);
        if (facts is { Length: > 0 })
        {
            sb.AppendLine();
            foreach (var (k, v) in facts) sb.AppendLine($"{k}：{System.Text.RegularExpressions.Regex.Replace(v, "<[^>]+>", "")}");
        }
        if (!string.IsNullOrWhiteSpace(href)) sb.AppendLine().AppendLine($"{linkText ?? "详情"}：{href}");
        if (!string.IsNullOrWhiteSpace(tail)) sb.AppendLine().AppendLine(tail);
        return (html, sb.ToString());
    }

    // ---------------- 管理员：申请通知 / 通过 / 拒绝 ----------------

    public static (string Html, string Text) AdminApply(string email, string username, string when, string ip)
    {
        var body = H("新的管理员申请")
            + P("有人申请进入 C2H6O 管理后台，需要你确认。")
            + Facts(
                ("邮箱", WebUtility.HtmlEncode(email)),
                ("用户名", WebUtility.HtmlEncode(username)),
                ("提交时间", WebUtility.HtmlEncode(when)),
                ("来源 IP", WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(ip) ? "未知" : ip)),
                ("状态", "待审核"))
            + Link(AdminUrl, "打开后台处理")
            + Small("不处理就一直挂在待审列表里，不会有任何权限生效。");
        var html = string.Format(Shell, body, "", Site);
        var text = $"新的管理员申请\n\n邮箱：{email}\n用户名：{username}\n时间：{when}\nIP：{ip}\n\n处理地址：{AdminUrl}\n";
        return (html, text);
    }

    public static (string Html, string Text) AdminApproved(string email, string username)
    {
        var body = H("管理员申请已通过")
            + P($"你的申请已经通过，{WebUtility.HtmlEncode(username)} 现在可以登录管理后台。")
            + Facts(("登录邮箱", WebUtility.HtmlEncode(email)),
                    ("权限", "管理员"),
                    ("会话时长", "3 天，过期后重新登录"))
            + Link(AdminUrl, "进入管理后台")
            + Small("后台可以查看全站样本、账号和订单数据，账号请只给本人使用。");
        var html = string.Format(Shell, body, "", Site);
        var text = $"你的 C2H6O 管理员申请已通过。\n\n登录邮箱：{email}\n后台地址：{AdminUrl}\n";
        return (html, text);
    }

    public static (string Html, string Text) AdminRejected(string email, string username, string reason)
    {
        var body = H("管理员申请未通过")
            + P($"这次没有放行，{WebUtility.HtmlEncode(username)} 的申请已被拒绝。")
            + Facts(("登录邮箱", WebUtility.HtmlEncode(email)),
                    ("当前状态", "已拒绝"),
                    ("说明", WebUtility.HtmlEncode(string.IsNullOrWhiteSpace(reason) ? "未填写原因" : reason)))
            + Small("如果认为是误判，可以换个邮箱重新申请。");
        var html = string.Format(Shell, body, "", Site);
        var text = $"你的 C2H6O 管理员申请未通过。\n\n邮箱：{email}\n原因：{(string.IsNullOrWhiteSpace(reason) ? "未填写" : reason)}\n";
        return (html, text);
    }
}
