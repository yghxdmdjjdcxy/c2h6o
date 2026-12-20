using System.Text.Json;

namespace C2H6O.Cloud;

/// <summary>All runtime knobs come from env vars so the systemd unit can own them.</summary>
public sealed record CloudConfig(
    string PgConn,
    string RedisConn,
    string DataDir,
    string RulesDir,
    string Token,
    string BaseUrl,
    int MaxSampleMb,
    string PublicUrl,
    string SmtpHost,
    int SmtpPort,
    string SmtpUser,
    string SmtpPass,
    string SmtpFrom,
    bool SmtpSsl,
    bool AllowSignup,
    long DefaultMonthlyQuota,
    string ImapHost,
    int ImapPort,
    string ImapUser,
    string ImapPass,
    string ImapMailbox,
    int ImapPollSeconds,
    string PayKey,
    string PayPlatformId,
    string PayBaseUrl,
    string AlertEmail,
    string NginxLog,
    string FriendSiteUrl)
{
    public static CloudConfig FromEnv()
    {
        static string E(string key, string fallback) =>
            Environment.GetEnvironmentVariable(key) is { Length: > 0 } v ? v : fallback;

        static bool B(string key, bool fallback) =>
            Environment.GetEnvironmentVariable(key) is { Length: > 0 } v
                ? v is "1" or "true" or "True" or "yes"
                : fallback;

        var cfg = new CloudConfig(
            E("C2H6O_PG", "Host=127.0.0.1;Port=5432;Database=c2h6o;Username=c2h6o;Password=c2h6o"),
            E("C2H6O_REDIS", "redis://127.0.0.1:6379/0"),
            E("C2H6O_DATA", "/data"),
            E("C2H6O_RULES", "/data/rules"),
            E("C2H6O_TOKEN", ""),
            E("C2H6O_BASE_URL", "http://127.0.0.1:8080"),
            int.TryParse(E("C2H6O_MAX_SAMPLE_MB", "24"), out var mb) ? mb : 24,
            // 邮件里的链接必须走公网域名，不能用 127.0.0.1
            E("C2H6O_PUBLIC_URL", "https://c2h6o-antivirus.ccwu.cc").TrimEnd('/'),
            E("C2H6O_SMTP_HOST", ""),
            int.TryParse(E("C2H6O_SMTP_PORT", "587"), out var sp) ? sp : 587,
            E("C2H6O_SMTP_USER", ""),
            E("C2H6O_SMTP_PASS", ""),
            E("C2H6O_SMTP_FROM", ""),
            B("C2H6O_SMTP_SSL", true),
            B("C2H6O_ALLOW_SIGNUP", true),
            long.TryParse(E("C2H6O_MONTHLY_QUOTA", "20000"), out var q) ? q : 20000,
            E("C2H6O_IMAP_HOST", ""),
            int.TryParse(E("C2H6O_IMAP_PORT", "993"), out var ip) ? ip : 993,
            E("C2H6O_IMAP_USER", ""),
            E("C2H6O_IMAP_PASS", ""),
            E("C2H6O_IMAP_MAILBOX", "INBOX"),
            int.TryParse(E("C2H6O_IMAP_POLL_SECONDS", "120"), out var ips) ? Math.Clamp(ips, 30, 3600) : 120,
            // 支付子平台（0qpay）凭证；只放 /etc/c2h6o/cloud.env，不进仓库
            E("C2H6O_PAY_KEY", ""),
            E("C2H6O_PAY_PLATFORM_ID", ""),
            E("C2H6O_PAY_BASE", "https://pay.0qpz.com"),
            // 异常请求告警收件人（逗号分隔）；留空时发给在任超级管理员
            E("C2H6O_ALERT_EMAIL", "").Trim(),
            E("C2H6O_NGINX_LOG", "/var/log/nginx/access.log"),
            E("C2H6O_FRIEND_SITE_URL", "https://game.justpassingby.us.ci").TrimEnd('/'));

        if (string.IsNullOrWhiteSpace(cfg.Token))
            throw new InvalidOperationException("C2H6O_TOKEN 未设置：拒绝以无鉴权模式启动");

        foreach (var dir in new[] { cfg.DataDir, cfg.RulesDir, Path.Combine(cfg.DataDir, "samples") })
            Directory.CreateDirectory(dir);

        return cfg;
    }
}

public static class Json
{
    public static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
}

/// <summary>Rows we surface to clients; keep the wire shape small and stable.</summary>
public sealed record LookupRequest(string Sha256);
