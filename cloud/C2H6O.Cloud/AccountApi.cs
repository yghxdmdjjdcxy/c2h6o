using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace C2H6O.Cloud;

public sealed record RegisterReq(string? Email, string? Password, string? Name, string? Ticket);
public sealed record LoginReq(string? Email, string? Password, string? Ticket);
public sealed record CreateKeyReq(string? Name);
public sealed record RenameKeyReq(string? Name);
public sealed record ChangePasswordReq(string? OldPassword, string? NewPassword);

/// <summary>
/// 开放平台的账号端点。走 Cookie 会话，跟 /v1 的 Bearer 是两套东西：
/// 浏览器用 Cookie 管 Key，程序用 Key 调接口。
/// </summary>
public static class AccountApi
{
    private const string CookieName = "c2h6o_sid";
    private static readonly TimeSpan SessionTtl = TimeSpan.FromDays(7);

    // 内存限流：单机够用，重启清零无所谓（真正防刷靠 fail2ban 兜底）
    private static readonly Dictionary<string, (int Count, DateTime Reset)> Hits = new();
    private static readonly object HitLock = new();

    private static bool RateLimit(string key, int max, TimeSpan window)
    {
        lock (HitLock)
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

    private static string ClientIp(HttpContext ctx) =>
        ctx.Request.Headers["X-Real-IP"].ToString() is { Length: > 0 } ip ? ip : (ctx.Connection.RemoteIpAddress?.ToString() ?? "?");

    private static bool IsEmail(string s) =>
        s.Length is >= 5 and <= 254 && Regex.IsMatch(s, @"^[^@\s]+@[^@\s.]+(\.[^@\s.]+)+$");

    private static void SetSession(HttpContext ctx, string sid)
    {
        ctx.Response.Cookies.Append(CookieName, sid, new CookieOptions
        {
            HttpOnly = true,
            Secure = ctx.Request.IsHttps,
            SameSite = SameSiteMode.Lax,
            Path = "/",
            MaxAge = SessionTtl,
        });
    }

    public static void MapAccountApi(this WebApplication app)
    {
        // ---- 注册 ----
        app.MapPost("/account/register", async (RegisterReq req, Accounts acc, IMailer mail, CloudConfig cfg, Captcha captcha, HttpContext ctx) =>
        {
            if (!cfg.AllowSignup)
                return Results.Json(new { error = "注册暂时没开放，先等等" }, statusCode: 403);

            var ip = ClientIp(ctx);
            if (!RateLimit("reg:" + ip, 6, TimeSpan.FromMinutes(10)))
                return Results.Json(new { error = "注册太频繁了，歇十分钟再试" }, statusCode: 429);

            var email = (req.Email ?? "").Trim().ToLowerInvariant();
            var pw = req.Password ?? "";
            if (!IsEmail(email))
                return Results.Json(new { error = "邮箱格式看着不太对" }, statusCode: 400);
            if (pw.Length is < 10 or > 128)
                return Results.Json(new { error = "密码至少 10 位，别用生日和 123456" }, statusCode: 400);
            if (!RateLimit("reg:" + email, 3, TimeSpan.FromHours(1)))
                return Results.Json(new { error = "这个邮箱今天申请太多次了" }, statusCode: 429);

            if (!captcha.ConsumeTicket(req.Ticket))
                return Results.Json(new { error = "人机验证没过或者过期了，重新扫一遍", code = "captcha" }, statusCode: 400);

            if (await acc.GetByEmailAsync(email) is not null)
                return Results.Json(new { error = "这个邮箱已经注册过了，直接登录吧" }, statusCode: 409);

            var name = string.IsNullOrWhiteSpace(req.Name) ? null : req.Name.Trim()[..Math.Min(req.Name.Trim().Length, 40)];
            var row = await acc.CreateAsync(email, Accounts.HashPassword(pw), name);
            if (row is null)
                return Results.Json(new { error = "这个邮箱已经注册过了，直接登录吧" }, statusCode: 409);

            var token = await acc.IssueEmailTokenAsync(row.Id, "verify", TimeSpan.FromHours(24));
            var link = $"{cfg.PublicUrl}/account/verify?token={token}";
            var (html, text) = MailTemplates.Verify(link, email, 24);

            try
            {
                await mail.SendAsync(email, "验证你的 C2H6O 开放平台邮箱", html, text);
            }
            catch (Exception ex)
            {
                app.Logger.LogError(ex, "发验证邮件失败 {Email}", email);
                // 信没发出去就把账号撤回，否则这个邮箱会一直卡在"已注册但没验证"，
                // 用户再点注册只会收到 409，等于把邮箱占死了
                await acc.DeletePendingAsync(row.Id);
                return Results.Json(new
                {
                    error = "验证邮件没发出去（发信服务抽风了），账号没创建成功，稍后再试一次",
                }, statusCode: 502);
            }

            // SMTP 没配时把链接直接给出来，不然本地根本没法自测
            if (!mail.Configured)
                return Results.Ok(new { ok = true, mailConfigured = false, devVerifyUrl = link });

            return Results.Ok(new { ok = true, mailConfigured = true, message = "验证邮件已发出，去收件箱点一下" });
        });

        // ---- 邮箱验证 ----
        app.MapGet("/account/verify", async (string? token, Accounts acc) =>
        {
            var id = string.IsNullOrWhiteSpace(token) ? null : await acc.ConsumeEmailTokenAsync(token.Trim().ToLowerInvariant(), "verify");
            if (id is null)
                return Results.Content(Page("验证失败", "这个链接过期了，或者已经被用过一次。回开放平台重新发一封就行。", false),
                    "text/html; charset=utf-8", Encoding.UTF8, 400);

            await acc.MarkVerifiedAsync(id.Value);
            return Results.Redirect("/open.html?verified=1");
        });

        // ---- 重发验证 ----
        app.MapPost("/account/resend-verify", async (LoginReq req, Accounts acc, IMailer mail, CloudConfig cfg, HttpContext ctx) =>
        {
            if (!RateLimit("resend:" + ClientIp(ctx), 4, TimeSpan.FromMinutes(10)))
                return Results.Json(new { error = "发得太勤了，等一会儿" }, statusCode: 429);

            var email = (req.Email ?? "").Trim().ToLowerInvariant();
            var row = await acc.GetByEmailAsync(email);
            // 不在响应里区分"没这个号"，免得被拿来枚举用户
            if (row is null || row.Status == "active")
                return Results.Ok(new { ok = true, message = "如果这个邮箱在待验证列表里，邮件已经重新发出" });

            var token = await acc.IssueEmailTokenAsync(row.Id, "verify", TimeSpan.FromHours(24));
            var link = $"{cfg.PublicUrl}/account/verify?token={token}";
            var (html, text) = MailTemplates.Verify(link, email, 24);
            await mail.SendAsync(email, "验证你的 C2H6O 开放平台邮箱", html, text);

            if (!mail.Configured)
                return Results.Ok(new { ok = true, mailConfigured = false, devVerifyUrl = link });
            return Results.Ok(new { ok = true, mailConfigured = true });
        });

        // ---- 登录 ----
        app.MapPost("/account/login", async (LoginReq req, Accounts acc, Captcha captcha, HttpContext ctx) =>
        {
            var ip = ClientIp(ctx);
            if (!RateLimit("login:" + ip, 12, TimeSpan.FromMinutes(10)))
                return Results.Json(new { error = "登录尝试太频繁，缓十分钟" }, statusCode: 429);

            if (!captcha.ConsumeTicket(req.Ticket))
                return Results.Json(new { error = "人机验证没过或者过期了，重新扫一遍", code = "captcha" }, statusCode: 400);

            var email = (req.Email ?? "").Trim().ToLowerInvariant();
            var row = await acc.GetByEmailAsync(email);
            if (row is null || !Accounts.VerifyPassword(req.Password ?? "", row.PassHash))
                return Results.Json(new { error = "邮箱或密码不对" }, statusCode: 401);

            if (row.Status != "active")
                return Results.Json(new { error = "邮箱还没验证，先去收件箱点一下", needVerify = true }, statusCode: 403);

            var sid = await acc.CreateSessionAsync(row.Id, ClientIp(ctx), ctx.Request.Headers.UserAgent.ToString(), SessionTtl);
            await acc.TouchLoginAsync(row.Id);
            SetSession(ctx, sid);
            return Results.Ok(new { ok = true, email = row.Email, name = row.Name });
        });

        app.MapPost("/account/logout", async (Accounts acc, HttpContext ctx) =>
        {
            if (ctx.Request.Cookies[CookieName] is { Length: > 0 } sid)
                await acc.DeleteSessionAsync(sid);
            ctx.Response.Cookies.Delete(CookieName, new CookieOptions { Path = "/" });
            return Results.Ok(new { ok = true });
        });

        // ---- 当前账号 ----
        app.MapPost("/account/logout-all", async (Accounts acc, HttpContext ctx) =>
        {
            var row = await CurrentAccount(acc, ctx);
            if (row is null) return Results.Json(new { error = "没登录" }, statusCode: 401);
            var sid = ctx.Request.Cookies[CookieName] ?? "";
            var n = await acc.DeleteOtherSessionsAsync(row.Id, sid);
            return Results.Ok(new { ok = true, removed = n });
        });

        app.MapGet("/account/me", async (Accounts acc, CloudConfig cfg, HttpContext ctx) =>
        {
            var row = await CurrentAccount(acc, ctx);
            if (row is null) return Results.Json(new { error = "没登录" }, statusCode: 401);

            var keys = await acc.ListKeysAsync(row.Id);
            var used = await acc.MonthUsageAsync(row.Id);
            return Results.Ok(new
            {
                ok = true,
                email = row.Email,
                name = row.Name,
                createdAt = row.CreatedAt,
                verifiedAt = row.VerifiedAt,
                lastLoginAt = row.LastLoginAt,
                keys = keys.Count(k => k.RevokedAt is null),
                monthUsage = used,
                monthlyQuota = cfg.DefaultMonthlyQuota,
            });
        });

        // ---- API Key ----
        app.MapGet("/account/keys", async (Accounts acc, HttpContext ctx) =>
        {
            var row = await CurrentAccount(acc, ctx);
            if (row is null) return Results.Json(new { error = "没登录" }, statusCode: 401);

            var keys = await acc.ListKeysAsync(row.Id);
            return Results.Ok(new
            {
                ok = true,
                keys = keys.Select(k => new
                {
                    id = k.Id,
                    name = k.Name,
                    prefix = k.Prefix,
                    quota = k.Quota,
                    createdAt = k.CreatedAt,
                    lastUsedAt = k.LastUsedAt,
                    revokedAt = k.RevokedAt,
                }),
            });
        });

        app.MapPost("/account/keys", async (CreateKeyReq req, Accounts acc, CloudConfig cfg, HttpContext ctx) =>
        {
            var row = await CurrentAccount(acc, ctx);
            if (row is null) return Results.Json(new { error = "没登录" }, statusCode: 401);

            var keys = await acc.ListKeysAsync(row.Id);
            if (keys.Count(k => k.RevokedAt is null) >= 10)
                return Results.Json(new { error = "最多同时保留 10 个 Key，先撤掉不用的" }, statusCode: 400);

            var name = string.IsNullOrWhiteSpace(req.Name) ? "default" : req.Name.Trim();
            if (name.Length > 40) name = name[..40];

            var (key, plain) = await acc.CreateKeyAsync(row.Id, name, cfg.DefaultMonthlyQuota);
            return Results.Ok(new
            {
                ok = true,
                // 明文只出现这一次，前端得提醒用户存下来
                key = plain,
                id = key.Id,
                name = key.Name,
                prefix = key.Prefix,
                quota = key.Quota,
                createdAt = key.CreatedAt,
            });
        });

        app.MapPost("/account/keys/{id}/rename", async (string id, RenameKeyReq req, Accounts acc, HttpContext ctx) =>
        {
            var row = await CurrentAccount(acc, ctx);
            if (row is null) return Results.Json(new { error = "没登录" }, statusCode: 401);
            if (!Guid.TryParse(id, out var kid))
                return Results.Json(new { error = "key id 不对" }, statusCode: 400);
            var name = (req.Name ?? "").Trim();
            if (name.Length == 0) return Results.Json(new { error = "名称不能空着" }, statusCode: 400);
            if (name.Length > 40) name = name[..40];

            var ok = await acc.RenameKeyAsync(row.Id, kid, name);
            return ok ? Results.Ok(new { ok = true, name })
                      : Results.Json(new { error = "没找到这个 Key" }, statusCode: 404);
        });

        app.MapPost("/account/keys/{id}/revoke", async (string id, Accounts acc, HttpContext ctx) =>
        {
            var row = await CurrentAccount(acc, ctx);
            if (row is null) return Results.Json(new { error = "没登录" }, statusCode: 401);
            if (!Guid.TryParse(id, out var kid))
                return Results.Json(new { error = "key id 不对" }, statusCode: 400);

            var ok = await acc.RevokeKeyAsync(row.Id, kid);
            return ok
                ? Results.Ok(new { ok = true })
                : Results.Json(new { error = "没找到这个 Key，可能已经撤过了" }, statusCode: 404);
        });

        // ---- 用量 ----
        app.MapGet("/account/usage", async (int? days, Accounts acc, CloudConfig cfg, HttpContext ctx) =>
        {
            var row = await CurrentAccount(acc, ctx);
            if (row is null) return Results.Json(new { error = "没登录" }, statusCode: 401);

            var daily = await acc.DailyUsageAsync(row.Id, days ?? 14);
            return Results.Ok(new
            {
                ok = true,
                monthUsage = await acc.MonthUsageAsync(row.Id),
                monthlyQuota = cfg.DefaultMonthlyQuota,
                daily = daily.Select(d => new { day = d.Day.ToString("MM-dd"), count = d.Count }),
            });
        });

        // ---- 控制台聚合：概览页那排数字 ----
        app.MapGet("/account/stats", async (int? days, Accounts acc, CloudConfig cfg, Billing bill, HttpContext ctx) =>
        {
            var row = await CurrentAccount(acc, ctx);
            if (row is null) return Results.Json(new { error = "没登录" }, statusCode: 401);

            var d = days ?? 14;
            var st = await acc.StatsAsync(row.Id, d);
            var daily = await acc.DailyUsageAsync(row.Id, d);
            var byEp = await acc.ByEndpointAsync(row.Id, d);
            var credits = await bill.CreditsAsync(row.Id);

            return Results.Ok(new
            {
                ok = true,
                today = st.Today,
                month = st.Month,
                monthQuota = cfg.DefaultMonthlyQuota,
                credits,
                ok_ = st.Ok,
                total = st.Total,
                daily = daily.Select(x => new { day = x.Day.ToString("MM-dd"), count = x.Count }),
                endpoints = byEp.Select(x => new { endpoint = x.Endpoint, count = x.Count }),
            });
        });

        // ---- 调用日志 ----
        app.MapGet("/account/logs", async (int? limit, int? offset, int? status, string? key, int? days,
            Accounts acc, HttpContext ctx) =>
        {
            var row = await CurrentAccount(acc, ctx);
            if (row is null) return Results.Json(new { error = "没登录" }, statusCode: 401);

            var filterStatus = status;
            var filterKey = string.IsNullOrWhiteSpace(key) ? null : key.Trim();
            var logs = await acc.LogsAsync(row.Id, limit ?? 50, offset ?? 0, filterStatus, filterKey, days);
            return Results.Ok(new
            {
                ok = true,
                total = await acc.LogCountAsync(row.Id, filterStatus, filterKey, days),
                logs = logs.Select(l => new
                {
                    ts = l.Ts,
                    endpoint = l.Endpoint,
                    status = l.Status,
                    key = l.KeyPrefix,
                    durationMs = l.DurationMs,
                    cost = l.Cost,
                    requestId = l.RequestId,
                }),
            });
        });

        // ---- 只查哈希（控制台用会话登录，不用暴露 API Key）----
        app.MapPost("/account/lookup", async (LookupRequest req, Storage db, Accounts acc, HttpContext ctx) =>
        {
            var row = await CurrentAccount(acc, ctx);
            if (row is null) return Results.Json(new { error = "没登录" }, statusCode: 401);

            var sha = (req.Sha256 ?? "").Trim().ToLowerInvariant();
            if (sha.Length != 64 || !sha.All(Uri.IsHexDigit))
                return Results.Json(new { error = "SHA-256 要是 64 位十六进制" }, statusCode: 400);

            var hit = await db.LookupAsync(sha);
            if (hit is null) return Results.Ok(new { ok = true, known = false, sha256 = sha });
            await db.TouchAsync(sha);
            return Results.Ok(new
            {
                ok = true,
                known = true,
                sha256 = hit.Sha256,
                verdict = hit.Verdict ?? "pending",
                tier = hit.Tier,
                score = hit.Score,
                source = hit.Source,
                firstSeen = hit.FirstSeen,
                lastSeen = hit.LastSeen,
                reportUrl = hit.Report is null ? null : "/v1/analysis/" + sha,
            });
        });

        // ---- 改密码 ----
        app.MapPost("/account/password", async (ChangePasswordReq req, Accounts acc, HttpContext ctx) =>
        {
            var row = await CurrentAccount(acc, ctx);
            if (row is null) return Results.Json(new { error = "没登录" }, statusCode: 401);

            var oldPw = req.OldPassword ?? "";
            var newPw = req.NewPassword ?? "";
            if (!Accounts.VerifyPassword(oldPw, row.PassHash))
                return Results.Json(new { error = "当前密码不对" }, statusCode: 403);
            if (newPw.Length is < 10 or > 128)
                return Results.Json(new { error = "新密码至少 10 位" }, statusCode: 400);
            if (newPw == oldPw)
                return Results.Json(new { error = "新密码跟旧的一样，换一个" }, statusCode: 400);

            await acc.ChangePasswordAsync(row.Id, Accounts.HashPassword(newPw));
            ctx.Response.Cookies.Delete(CookieName, new CookieOptions { Path = "/" });
            return Results.Ok(new { ok = true, message = "密码已更新，所有登录状态都失效了，请重新登录" });
        });

        // ---- 忘记密码：发重置链接 ----
        app.MapPost("/account/forgot", async (LoginReq req, Accounts acc, IMailer mail, CloudConfig cfg, HttpContext ctx) =>
        {
            if (!RateLimit("forgot:" + ClientIp(ctx), 5, TimeSpan.FromMinutes(10)))
                return Results.Json(new { error = "申请太频繁了，歇一会儿再试" }, statusCode: 429);

            var email = (req.Email ?? "").Trim().ToLowerInvariant();
            if (!IsEmail(email))
                return Results.Json(new { error = "邮箱格式看着不太对" }, statusCode: 400);
            if (!RateLimit("forgot:" + email, 2, TimeSpan.FromHours(1)))
                return Results.Json(new { error = "这个邮箱刚申请过，过一小时再来" }, statusCode: 429);

            // 不管号在不在，响应都一样，免得被拿来枚举用户
            var generic = new { ok = true, message = "如果这个邮箱注册过，重置链接已经发出，去收件箱和垃圾箱看看" };
            var row = await acc.GetByEmailAsync(email);
            if (row is null || row.Status != "active") return Results.Ok(generic);

            var token = await acc.IssueEmailTokenAsync(row.Id, "reset", TimeSpan.FromMinutes(60));
            var link = $"{cfg.PublicUrl}/account/reset?token={token}";
            var (html, text) = MailTemplates.Reset(link, email, 60);

            try
            {
                await mail.SendAsync(email, "重置你的 C2H6O 开放平台密码", html, text);
            }
            catch (Exception ex)
            {
                // 发信失败也只记日志：回 502 等于告诉别人这个邮箱存在
                app.Logger.LogError(ex, "发重置邮件失败 {Email}", email);
                return Results.Ok(generic);
            }

            if (!mail.Configured)
                return Results.Ok(new { ok = true, mailConfigured = false, devResetUrl = link });
            return Results.Ok(generic);
        });

        // ---- 重置页（邮件点进来的落地页）----
        app.MapGet("/account/reset", async (string? token, Accounts acc) =>
        {
            var t = (token ?? "").Trim().ToLowerInvariant();
            var id = string.IsNullOrWhiteSpace(t) ? null : await acc.PeekEmailTokenAsync(t, "reset");
            if (id is null)
                return Results.Content(Page("链接失效", "这个重置链接过期了，或者已经被用过一次。回开放平台重新申请一封就行。", false),
                    "text/html; charset=utf-8", Encoding.UTF8, 400);
            return Results.Content(ResetPage(t, null), "text/html; charset=utf-8", Encoding.UTF8);
        });

        // ---- 提交新密码（原生表单，不走 JSON）----
        app.MapPost("/account/reset", async (HttpContext ctx, Accounts acc) =>
        {
            IFormCollection form;
            try { form = await ctx.Request.ReadFormAsync(); }
            catch { return Results.Content(Page("提交失败", "表单没读到，回开放平台重来一次。", false), "text/html; charset=utf-8", Encoding.UTF8, 400); }

            var t = form["token"].ToString().Trim().ToLowerInvariant();
            var pw = form["password"].ToString();
            var pw2 = form["confirm"].ToString();

            if (pw.Length is < 10 or > 128)
                return Results.Content(ResetPage(t, "密码至少 10 位"), "text/html; charset=utf-8", Encoding.UTF8, 400);
            if (pw != pw2)
                return Results.Content(ResetPage(t, "两次输入的密码不一样"), "text/html; charset=utf-8", Encoding.UTF8, 400);

            var id = await acc.ConsumeEmailTokenAsync(t, "reset");
            if (id is null)
                return Results.Content(Page("链接失效", "这个重置链接过期了，或者已经被用过一次。回开放平台重新申请一封就行。", false),
                    "text/html; charset=utf-8", Encoding.UTF8, 400);

            await acc.ChangePasswordAsync(id.Value, Accounts.HashPassword(pw));
            ctx.Response.Cookies.Delete(CookieName, new CookieOptions { Path = "/" });
            return Results.Content(Page("密码已经换好了", "用新密码登录就行，之前所有设备上的登录状态都已经失效。", true),
                "text/html; charset=utf-8", Encoding.UTF8);
        });
    }

    private static async Task<Accounts.AccountRow?> CurrentAccount(Accounts acc, HttpContext ctx)
    {
        var sid = ctx.Request.Cookies[CookieName];
        return string.IsNullOrWhiteSpace(sid) ? null : await acc.GetSessionAccountAsync(sid);
    }

    private static string Page(string title, string body, bool ok) => $$"""
        <!doctype html><meta charset="utf-8">
        <title>{{title}} · C2H6O</title>
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <style>
          body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f7fb;
               font:15.5px/1.7 -apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC',sans-serif;color:#0f1729}
          .box{background:#fff;border:1px solid #e4e9f2;border-radius:16px;padding:34px 30px;max-width:460px;
               box-shadow:0 1px 2px rgba(16,24,40,.04),0 10px 28px rgba(16,24,40,.07);text-align:center}
          .dot{width:46px;height:46px;border-radius:50%;display:grid;place-items:center;margin:0 auto 16px;
               background:{{(!ok ? "#fef3f2" : "#ecfdf3")}};color:{{(!ok ? "#d92d20" : "#067647")}};font-size:22px}
          h2{margin:0 0 10px;font-size:19px;letter-spacing:-.01em}
          p{margin:0 0 22px;color:#56637a;font-size:14px}
          a{display:inline-block;background:#1f6feb;color:#fff;text-decoration:none;font-size:14px;
             font-weight:600;padding:10px 22px;border-radius:10px}
        </style>
        <div class="box">
          <div class="dot">{{(ok ? "✓" : "!")}}</div>
          <h2>{{title}}</h2>
          <p>{{body}}</p>
          <a href="/open.html">回到开放平台</a>
        </div>
        """;

    /// <summary>邮件里点进来的重置表单页。token 放 hidden，提交时才真正消费。</summary>
    private static string ResetPage(string token, string? error)
    {
        var err = error is null ? "" : $"<div class=\"err\">{WebUtility.HtmlEncode(error)}</div>";
        return $$"""
        <!doctype html><meta charset="utf-8">
        <title>重置密码 · C2H6O</title>
        <meta name="viewport" content="width=device-width,initial-scale=1">
        <style>
          body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f4f7fb;
               font:15.5px/1.7 -apple-system,BlinkMacSystemFont,'Segoe UI','PingFang SC',sans-serif;color:#0f1729}
          .box{background:#fff;border:1px solid #e4e9f2;border-radius:16px;padding:32px 30px;width:min(420px,92vw);
               box-shadow:0 1px 2px rgba(16,24,40,.04),0 10px 28px rgba(16,24,40,.07)}
          h2{margin:0 0 6px;font-size:19px;letter-spacing:-.01em}
          p{margin:0 0 22px;color:#56637a;font-size:13.5px;line-height:1.7}
          label{display:block;font-size:12.5px;font-weight:600;color:#475467;margin:0 0 6px}
          input{width:100%;box-sizing:border-box;padding:11px 13px;border:1px solid #d5dce8;border-radius:10px;
                font-size:14.5px;font-family:inherit;background:#fbfcfe;margin-bottom:16px}
          input:focus{outline:none;border-color:#1f6feb;background:#fff;box-shadow:0 0 0 3px rgba(31,111,235,.12)}
          button{width:100%;padding:12px;border:0;border-radius:10px;background:#1f6feb;color:#fff;
                 font-size:14.5px;font-weight:600;font-family:inherit;cursor:pointer}
          .err{background:#fef3f2;color:#b42318;border:1px solid #fecdca;border-radius:9px;padding:9px 12px;
               font-size:13px;margin:0 0 16px}
        </style>
        <form class="box" method="post" action="/account/reset">
          <h2>设置新密码</h2>
          <p>设完之后，其它设备上的登录状态会全部失效。</p>
          {{err}}
          <input type="hidden" name="token" value="{{token}}">
          <label for="pw">新密码</label>
          <input id="pw" name="password" type="password" autocomplete="new-password" placeholder="至少 10 位" required minlength="10">
          <label for="pw2">再输一次</label>
          <input id="pw2" name="confirm" type="password" autocomplete="new-password" placeholder="跟上面一致" required minlength="10">
          <button type="submit">改密码</button>
        </form>
        """;
    }
}
