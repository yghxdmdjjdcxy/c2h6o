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
    private const string Shell = """
        <div style="margin:0;padding:24px;background:#f4f7fb;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC','Microsoft YaHei',sans-serif">
          <div style="max-width:560px;margin:0 auto;background:#fff;border:1px solid #e4e9f2;border-radius:16px;overflow:hidden">
            <div style="background:linear-gradient(135deg,#2f7cf0,#1758c4);padding:22px 26px;color:#fff">
              <div style="font-size:19px;font-weight:700;letter-spacing:.02em">C2H6O</div>
              <div style="font-size:11px;letter-spacing:.18em;opacity:.82;margin-top:2px">ENDPOINT SECURITY CLOUD</div>
            </div>
            <div style="padding:30px 26px 26px">
              {0}
            </div>
            <div style="padding:14px 26px 22px;color:#8a97ac;font-size:12px;line-height:1.7">
              这封邮件由系统自动发送，直接回复不会有人处理。<br>
              如果不是你本人操作，忽略即可，不会有任何影响。
            </div>
          </div>
        </div>
        """;

    public static (string Html, string Text) Verify(string link, string email, int hours)
    {
        var html = string.Format(Shell, $"""
            <h2 style="margin:0 0 12px;font-size:20px;color:#0f1729;letter-spacing:-.01em">验证你的邮箱</h2>
            <p style="margin:0 0 22px;color:#56637a;font-size:14.5px;line-height:1.75">
              你正在用 <b style="color:#0f1729">{WebUtility.HtmlEncode(email)}</b> 注册 C2H6O 开放平台。
              点下面的按钮完成验证，之后就能创建 API Key 调用云端接口了。
            </p>
            <a href="{link}" style="display:inline-block;background:#1f6feb;color:#fff;text-decoration:none;
               font-size:14px;font-weight:600;padding:12px 26px;border-radius:10px">{hours} 小时内验证邮箱</a>
            <p style="margin:22px 0 0;color:#8a97ac;font-size:12.5px;line-height:1.7">
              按钮点不动就把这个地址复制到浏览器：<br>
              <span style="color:#175cd3;word-break:break-all">{link}</span>
            </p>
            """);
        var text = $"验证你的邮箱\n\n{email} 正在注册 C2H6O 开放平台。\n点开链接完成验证（{hours} 小时内有效）：\n{link}\n";
        return (html, text);
    }

    public static (string Html, string Text) Reset(string link, string email, int minutes)
    {
        var html = string.Format(Shell, $"""
            <h2 style="margin:0 0 12px;font-size:20px;color:#0f1729;letter-spacing:-.01em">重置密码</h2>
            <p style="margin:0 0 22px;color:#56637a;font-size:14.5px;line-height:1.75">
              有人（希望是你）申请重置 <b style="color:#0f1729">{WebUtility.HtmlEncode(email)}</b> 的密码。
              点下面的按钮设置新密码，设完所有已登录的设备都会被登出。
            </p>
            <a href="{link}" style="display:inline-block;background:#1f6feb;color:#fff;text-decoration:none;
               font-size:14px;font-weight:600;padding:12px 26px;border-radius:10px">设置新密码</a>
            <p style="margin:22px 0 0;color:#8a97ac;font-size:12.5px;line-height:1.7">
              链接 {minutes} 分钟内有效，只能用一次。<br>
              不是你操作的就别管它，密码不会变。<br><br>
              按钮点不动就把这个地址复制到浏览器：<br>
              <span style="color:#175cd3;word-break:break-all">{link}</span>
            </p>
            """);
        var text = $"重置 C2H6O 开放平台密码\n\n{email} 申请了重置密码。\n点开链接设置新密码（{minutes} 分钟内有效，只能用一次）：\n{link}\n\n不是你操作的就忽略。\n";
        return (html, text);
    }
}
