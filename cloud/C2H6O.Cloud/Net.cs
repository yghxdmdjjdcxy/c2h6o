namespace C2H6O.Cloud;

/// <summary>
/// 反向代理（nginx → Cloudflare）后面的请求元信息。
/// Kestrel 只监听 127.0.0.1:5080 的明文 HTTP，所以 ctx.Request.IsHttps 恒为 false、
/// ctx.Connection.RemoteIpAddress 恒为 127.0.0.1；一律走这里从 nginx 写入的头里取。
/// nginx 侧已用 realip 模块只信任 Cloudflare 回源地址写来的 X-Real-IP / X-Forwarded-Proto，
/// 直连源站的请求伪造不了这两个头。
/// </summary>
public static class Net
{
    public static bool IsHttps(HttpContext ctx) =>
        ctx.Request.IsHttps ||
        string.Equals(ctx.Request.Headers["X-Forwarded-Proto"].ToString(), "https", StringComparison.OrdinalIgnoreCase);

    public static string ClientIp(HttpContext ctx)
    {
        var real = ctx.Request.Headers["X-Real-IP"].ToString();
        if (!string.IsNullOrWhiteSpace(real)) return real;
        return ctx.Connection.RemoteIpAddress?.ToString() ?? "?";
    }
}