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
        // 回复统一进反馈邮箱；发件身份仍是验证码邮箱，避免收件方 SPF/发件人不一致。
        var replyTo = !string.IsNullOrWhiteSpace(_cfg.ImapUser)
            ? MailboxAddress.Parse(_cfg.ImapUser)
            : from;
        msg.ReplyTo.Add(replyTo);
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
    // 与 SmtpMailer 的 Reply-To 一致：回复进反馈邮箱，由 MailInbox 收进后台反馈列表。
    private const string Support = "feedback-c2h6o@v.cd";

    // 只用 table + inline CSS：不依赖外部图片、网页字体、SVG 或脚本。
    // 视觉来自产品的“身份接入 / 安全通道”语言，而不是通用 SaaS 通知卡片。
    private const string Shell = """
        <!doctype html>
        <html lang="zh-CN"><head><meta charset="utf-8">
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <meta name="x-apple-disable-message-reformatting">
        <meta name="color-scheme" content="light"><meta name="supported-color-schemes" content="light">
        <title>C2H6O 账号安全通知</title></head>
        <body style="margin:0;padding:0;background:#edf2f8;">
        <div style="display:none;font-size:1px;line-height:1px;max-height:0;max-width:0;opacity:0;overflow:hidden;mso-hide:all;">C2H6O 账号安全通知，请按邮件内容完成操作。</div>
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background:#edf2f8;">
          <tr><td align="center" style="padding:32px 12px;">
            <table role="presentation" width="620" cellpadding="0" cellspacing="0" border="0"
                   style="width:100%;max-width:620px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',Arial,sans-serif;">
              <tr><td style="border:1px solid #d7e0ec;border-radius:18px;overflow:hidden;background:#ffffff;">
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                  <tr><td style="padding:24px 30px;background:#0b1930;border-bottom:1px solid #263a57;">
                    <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
                      <td valign="middle">
                        <table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
                          <td width="34" height="34" align="center" valign="middle" style="width:34px;height:34px;border-radius:9px;background:#1f6feb;color:#ffffff;font-size:17px;font-weight:800;line-height:34px;">C</td>
                          <td style="padding-left:10px;">
                            <div style="font-size:16px;font-weight:750;letter-spacing:.04em;line-height:1.2;color:#ffffff;">C2H6O</div>
                            <div style="font-size:9px;letter-spacing:.17em;line-height:1.5;color:#8195b2;">ENDPOINT SECURITY</div>
                          </td>
                        </tr></table>
                      </td>
                      <td align="right" valign="middle" style="font-family:Consolas,'Courier New',monospace;font-size:10px;letter-spacing:.06em;color:#91a6c2;">
                        <span style="color:#5eead4;font-size:12px;">&#9679;</span>&nbsp; CH&#8323;CH&#8322;OH
                      </td>
                    </tr></table>
                  </td></tr>
                  {1}
                  <tr><td style="padding:30px;background:#ffffff;">{0}</td></tr>
                </table>
              </td></tr>
              <tr><td align="center" style="padding:20px 12px 0;">
                <div style="font-family:Consolas,'Courier New',monospace;font-size:12px;letter-spacing:.22em;color:#8ea2bd;">H&#8323;C&#8212;CH&#8322;&#8212;OH</div>
                <div style="font-size:11px;letter-spacing:.06em;color:#9aa9bc;padding:5px 0 12px;">&#20057;&#37255;&#65292;&#20026;&#32456;&#31471;&#28040;&#27602; &middot; C2H6O Project</div>
                <div style="font-size:12px;line-height:1.9;color:#718096;">
                  如非本人操作，请忽略本邮件。需要帮助？直接回复本邮件，或写信至<br>
                  <a href="mailto:{3}" style="color:#1f6feb;text-decoration:none;">{3}</a>，我们会收到你的留言。
                  <a href="{2}" style="color:#8492a6;text-decoration:underline;">C2H6O 官网</a>
                </div>
              </td></tr>
            </table>
          </td></tr>
        </table>
        </body></html>
        """;

    /// <summary>身份验证与密码重置使用的专属安全通道头；普通通知保持紧凑。</summary>
    private static string Hero(string title, string subtitle, string code)
        => $"""
            <tr><td style="padding:28px 30px 30px;background:#0b1930;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
                <td valign="middle" style="padding-right:14px;">
                  <div style="font-family:Consolas,'Courier New',monospace;font-size:10px;letter-spacing:.13em;color:#72a5ff;padding:0 0 14px;">{WebUtility.HtmlEncode(code)}</div>
                  <div style="font-size:30px;font-weight:750;line-height:1.28;letter-spacing:-.035em;color:#ffffff;">{title}</div>
                  <div style="font-size:13px;line-height:1.8;color:#a9bad2;padding-top:12px;max-width:390px;">{WebUtility.HtmlEncode(subtitle)}</div>
                </td>
                <td width="82" align="right" valign="middle">
                  <table role="presentation" cellpadding="0" cellspacing="0" border="0"><tr>
                    <td width="72" align="center" valign="middle" style="width:72px;border:1px solid #31527e;border-radius:16px;background:#122747;padding:10px 0;font-family:Consolas,'Courier New',monospace;line-height:1.35;">
                      <div style="font-size:14px;color:#8db8ff;">CH&#8323;</div>
                      <div style="font-size:10px;color:#31527e;line-height:1;">&#9474;</div>
                      <div style="font-size:14px;color:#8db8ff;">CH&#8322;</div>
                      <div style="font-size:10px;color:#31527e;line-height:1;">&#9474;</div>
                      <div style="font-size:14px;font-weight:700;color:#5eead4;">OH</div>
                    </td>
                  </tr></table>
                  <div style="font-family:Consolas,'Courier New',monospace;font-size:9px;letter-spacing:.14em;color:#6f89aa;padding-top:9px;text-align:center;">C&#8322;H&#8326;O</div>
                </td>
              </tr></table>
            </td></tr>
            """;

    private static string H(string text)
        => $"""<div style="font-size:23px;font-weight:700;color:#0f172a;line-height:1.35;padding:0 0 12px;letter-spacing:-.02em;">{WebUtility.HtmlEncode(text)}</div>""";

    private static string P(string inner)
        => $"""<div style="font-size:14px;line-height:1.85;color:#526177;padding:0 0 20px;">{inner}</div>""";

    private static string Small(string inner)
        => $"""<div style="font-size:12.5px;line-height:1.8;color:#64748b;background:#f7f9fc;border-left:3px solid #a9c8f7;padding:11px 13px;margin:0 0 20px;">{inner}</div>""";

    private static string Link(string href, string label)
    {
        var safeHref = WebUtility.HtmlEncode(href);
        return $"""
            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 20px;">
              <tr><td align="center" bgcolor="#1f6feb" style="border-radius:10px;">
                <a href="{safeHref}" style="display:block;padding:15px 20px;border:1px solid #1f6feb;border-radius:10px;color:#ffffff;font-size:14px;font-weight:650;line-height:1.4;text-align:center;text-decoration:none;letter-spacing:.01em;">{WebUtility.HtmlEncode(label)}&nbsp;&nbsp;&nbsp;↗</a>
              </td></tr>
            </table>
            """;
    }

    /// <summary>验证邮件的账号凭证区，信息层级比常规键值表更明确。</summary>
    private static string AccessPass(string email, string lifetime, string uses)
        => $"""
            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 22px;border:1px solid #dce5f0;border-radius:12px;background:#fbfdff;">
              <tr><td style="padding:16px 18px;border-bottom:1px solid #e4ebf3;">
                <div style="font-family:Consolas,'Courier New',monospace;font-size:10px;letter-spacing:.12em;color:#7b8da5;padding-bottom:5px;">ACCOUNT / 待验证账号</div>
                <div style="font-size:15px;font-weight:650;line-height:1.6;color:#13233b;word-break:break-all;">{WebUtility.HtmlEncode(email)}</div>
              </td></tr>
              <tr><td>
                <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0"><tr>
                  <td width="50%" style="padding:13px 18px;border-right:1px solid #e4ebf3;">
                    <div style="font-size:11px;color:#8492a6;padding-bottom:2px;">有效时间</div>
                    <div style="font-size:14px;font-weight:650;color:#253b5a;">{WebUtility.HtmlEncode(lifetime)}</div>
                  </td>
                  <td width="50%" style="padding:13px 18px;">
                    <div style="font-size:11px;color:#8492a6;padding-bottom:2px;">使用限制</div>
                    <div style="font-size:14px;font-weight:650;color:#253b5a;">{WebUtility.HtmlEncode(uses)}</div>
                  </td>
                </tr></table>
              </td></tr>
            </table>
            """;


    /// <summary>净化协议三步曲：告诉用户验证之后会发生什么。</summary>
    private static string Steps()
        => """
            <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 22px;border-top:1px solid #e8edf3;padding-top:0;">
              <tr><td colspan="3" style="padding:16px 0 10px;font-family:Consolas,'Courier New',monospace;font-size:10px;letter-spacing:.13em;color:#8492a6;">PURIFICATION PROTOCOL / 接下来的三步</td></tr>
              <tr>
                <td width="33%" valign="top" style="padding:0 10px 0 0;">
                  <div style="font-family:Consolas,'Courier New',monospace;font-size:16px;font-weight:700;color:#1f6feb;">01</div>
                  <div style="font-size:12px;font-weight:650;color:#253b5a;padding:3px 0 2px;">验证邮箱</div>
                  <div style="font-size:11px;line-height:1.6;color:#8492a6;">确认账号归属</div>
                </td>
                <td width="33%" valign="top" style="padding:0 10px;border-left:1px solid #e8edf3;">
                  <div style="font-family:Consolas,'Courier New',monospace;font-size:16px;font-weight:700;color:#5b7ca6;">02</div>
                  <div style="font-size:12px;font-weight:650;color:#253b5a;padding:3px 0 2px;">创建密钥</div>
                  <div style="font-size:11px;line-height:1.6;color:#8492a6;">获得专属 API Key</div>
                </td>
                <td width="33%" valign="top" style="padding:0 0 0 10px;border-left:1px solid #e8edf3;">
                  <div style="font-family:Consolas,'Courier New',monospace;font-size:16px;font-weight:700;color:#5b7ca6;">03</div>
                  <div style="font-size:12px;font-weight:650;color:#253b5a;padding:3px 0 2px;">接入防护</div>
                  <div style="font-size:11px;line-height:1.6;color:#8492a6;">调用云端检测接口</div>
                </td>
              </tr>
            </table>
            """;

    private static string Facts(params (string Key, string Value)[] rows)
    {
        var sb = new System.Text.StringBuilder();
        sb.Append("""<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:0 0 22px;border-top:1px solid #e2e8f0;">""");
        foreach (var (k, v) in rows)
            sb.Append($"""
                <tr>
                  <td width="108" valign="top" style="padding:10px 0;border-bottom:1px solid #e8edf3;color:#8492a6;font-size:12.5px;line-height:1.6;">{WebUtility.HtmlEncode(k)}</td>
                  <td valign="top" style="padding:10px 0;border-bottom:1px solid #e8edf3;color:#253b5a;font-size:13px;line-height:1.65;word-break:break-word;">{v}</td>
                </tr>
                """);
        sb.Append("</table>");
        return sb.ToString();
    }

    private static string FallbackLink(string href)
    {
        var safe = WebUtility.HtmlEncode(href);
        return $"""
            <div style="padding-top:2px;font-size:11.5px;line-height:1.8;color:#8492a6;">
              按钮无法打开？复制完整链接到浏览器：
              <div style="margin-top:6px;padding:9px 11px;background:#f6f8fb;border:1px solid #e3eaf2;border-radius:7px;font-family:Consolas,'Courier New',monospace;font-size:10.5px;line-height:1.65;word-break:break-all;"><a href="{safe}" style="color:#52677f;text-decoration:none;">{safe}</a></div>
            </div>
            """;
    }

    // ---------------- 普通用户：注册验证 / 重置密码 ----------------

    public static (string Html, string Text) Verify(string link, string email, int hours)
    {
        var body = AccessPass(email, $"{hours} 小时", "仅可使用一次")
            + Link(link, "确认验证，接入开放平台")
            + Steps()
            + Small("此链接用于确认账号归属。完成验证后，即可创建 API Key 并调用云端检测接口；若非本人申请，无需进行任何操作。")
            + FallbackLink(link);
        var hero = Hero("确认邮箱，<br>接入云端。", "乙醇消毒，C2H6O 净化终端。而这一切，从确认你的身份开始。", "PURIFICATION PROTOCOL / EMAIL VERIFICATION");
        var html = string.Format(Shell, body, hero, Site, Support);
        var text = $"验证你的 C2H6O 开放平台邮箱\n\n{email} 正在注册 C2H6O 开放平台账号。\n{hours} 小时内打开下面的链接完成确认，链接只能使用一次：\n{link}\n\n如果这不是你本人操作，忽略即可。\n";
        return (html, text);
    }

    public static (string Html, string Text) Reset(string link, string email, int minutes)
    {
        var body = AccessPass(email, $"{minutes} 分钟", "仅可使用一次")
            + Link(link, "设置新密码，恢复访问")
            + Small("设置新密码后，该账号已经登录的设备都会退出。若非本人申请，请忽略本邮件，当前密码不会改变。")
            + FallbackLink(link);
        var hero = Hero("重置密码，<br>恢复访问。", "我们收到了账号密码重置请求。通过这条安全链接设置新密码，重新接入净化通道。", "PURIFICATION PROTOCOL / PASSWORD RECOVERY");
        var html = string.Format(Shell, body, hero, Site, Support);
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

        var html = string.Format(Shell, body, "", Site, Support);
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
        var html = string.Format(Shell, body, "", Site, Support);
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
        var html = string.Format(Shell, body, "", Site, Support);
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
        var html = string.Format(Shell, body, "", Site, Support);
        var text = $"你的 C2H6O 管理员申请未通过。\n\n邮箱：{email}\n原因：{(string.IsNullOrWhiteSpace(reason) ? "未填写" : reason)}\n";
        return (html, text);
    }
}
