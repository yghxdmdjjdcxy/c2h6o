using System.Text;

namespace C2H6O.Cloud;

public sealed record CaptchaNewReq(bool? Play);
public sealed record CaptchaAnswerReq(string? Id, int[]? Picks, string? Proof, bool? Play);

/// <summary>
/// 验证码端点 + 受控下载。
/// 限流是 AccountApi 那套的精简复制——两个类各管各的计数器，互不干扰。
/// </summary>
public static class CaptchaApi
{
    /// <summary>
    /// 对外发布的安装包。换版本时改这里，和 /srv/c2h6o-dl/ 根目录下的文件名保持一致。
    /// 默认给在线安装器（小、优先引导）；要离线全量包（自带运行时与组件，装的时候不联网）
    /// 就带 ?kind=offline。
    /// </summary>
    public const string DownloadFileOffline = "C2H6O-Setup-0.6.0.exe";
    public const string DownloadFileOnline = "C2H6O-Online-0.6.0.exe";
    public const string DownloadFile = DownloadFileOffline;

    private static readonly Dictionary<string, (int Count, DateTime Reset)> Hits = new();
    private static readonly object Lock = new();

    private static string ClientIp(HttpContext ctx) =>
        ctx.Request.Headers["X-Real-IP"].ToString() is { Length: > 0 } ip
            ? ip
            : (ctx.Connection.RemoteIpAddress?.ToString() ?? "?");

    private static bool RateLimit(string key, int max, TimeSpan window)
    {
        lock (Lock)
        {
            var now = DateTime.UtcNow;
            if (Hits.TryGetValue(key, out var h) && now < h.Reset)
            {
                if (h.Count >= max) return false;
                Hits[key] = (h.Count + 1, h.Reset);
                return true;
            }

            Hits[key] = (1, now + window);
            if (Hits.Count > 5000)
                foreach (var kv in Hits.Where(kv => kv.Value.Reset < now).Take(1000).ToList())
                    Hits.Remove(kv.Key);
            return true;
        }
    }

    public static void MapCaptchaApi(this WebApplication app)
    {
        // ---- 领题 ----
        // play=true 是游乐场练习模式：独立限流、不计入反自动化风控、不发下载通行证
        app.MapPost("/captcha/new", (CaptchaNewReq? req, Captcha cap, HttpContext ctx) =>
        {
            var ip = ClientIp(ctx);
            var play = req?.Play == true;
            if (cap.IsBlocked(ip))
                return Results.Json(new { error = "这个网络环境暂时不能验证，换网络或过几小时再试" }, statusCode: 429);
            if (play)
            {
                if (!RateLimit("capplay:" + ip, 240, TimeSpan.FromMinutes(10)))
                    return Results.Json(new { error = "玩得太快了，歇一会儿再来" }, statusCode: 429);
            }
            else if (!RateLimit("cap:" + ip, 40, TimeSpan.FromMinutes(10)))
                return Results.Json(new { error = "验证码取太多次了，等一分钟再试" }, statusCode: 429);
            return Results.Ok(cap.New(ip, play));
        });

        // ---- 交卷：对了给一张通行证（练习模式只返回通过，不发通行证） ----
        app.MapPost("/captcha/answer", (CaptchaAnswerReq req, Captcha cap, HttpContext ctx) =>
        {
            var ip = ClientIp(ctx);
            var play = req.Play == true;
            if (play)
            {
                if (!RateLimit("capplayans:" + ip, 240, TimeSpan.FromMinutes(10)))
                    return Results.Json(new { error = "这局玩得太快，歇一会儿再来" }, statusCode: 429);
            }
            else if (!RateLimit("capans:" + ip, 30, TimeSpan.FromMinutes(10)))
                return Results.Json(new { error = "试太多次了，歇两分钟" }, statusCode: 429);

            var v = cap.Answer(req.Id, req.Picks, ip, req.Proof, play);
            return v.Ok
                ? Results.Ok(new { ok = true, ticket = v.Ticket, play })
                : Results.Json(new { error = v.Error }, statusCode: v.Blocked ? 429 : 400);
        });

        // ---- 下载：通行证换文件；字节由 nginx 发，这里只做校验和放行 ----
        app.MapGet("/download/file", (string? t, string? kind, Captcha cap, HttpContext ctx) =>
        {
            if (!cap.ConsumeTicket(t))
                return Results.Json(new { error = "验证没过或者过期了，重新验证一下" }, statusCode: 403);

            // 只认白名单里的两个文件名，避免 kind 被拿来拼路径；不写 kind 默认给在线安装器
            var file = string.Equals(kind, "offline", StringComparison.OrdinalIgnoreCase)
                ? DownloadFileOffline
                : DownloadFileOnline;

            ctx.Response.Headers["X-Accel-Redirect"] = "/dl/" + file;
            ctx.Response.Headers["Content-Disposition"] = $"attachment; filename=\"{file}\"";
            ctx.Response.Headers["Cache-Control"] = "no-store";
            return Results.Empty;
        });
    }
}
