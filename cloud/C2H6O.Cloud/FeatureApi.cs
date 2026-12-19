using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Npgsql;

namespace C2H6O.Cloud;

public sealed record FeatureInfo(string Id, string Name, string Desc);

/// <summary>
/// 功能开关：超级管理员可临时关闭某个可选功能，关闭前有 30 秒倒计时与全站实时同步提示。
/// 官网首页、站内通知与应急页不在此列表内，永远不会被关闭。
/// </summary>
public sealed class FeatureApi
{
    private const string AdminCookie = "c2h6o_adm";
    public const int CloseDelaySeconds = 30;
    private readonly NpgsqlDataSource _ds;

    public FeatureApi(Storage storage) => _ds = storage.Ds;

    public static readonly FeatureInfo[] Catalog =
    {
        new("open", "开放平台", "开放平台控制台 /open、登录注册、样本上传与 /v1 云查 API"),
        new("studio", "软件 UI 自定义", "/studio、/workshop 及相关编辑与生成接口"),
        new("download", "客户端下载", "/download 下载页及 /download/ 下载接口"),
        new("docs", "接口文档", "/docs 接口文档页面"),
        new("events", "专题与纪念页", "/special、/event、/memorial 专题页"),
    };

    public static FeatureInfo? Find(string? id) =>
        Catalog.FirstOrDefault(x => string.Equals(x.Id, id, StringComparison.OrdinalIgnoreCase));

    /// <summary>把请求路径映射到功能 ID；官网核心页面和通知/应急页返回 null，永不拦截。</summary>
    public static string? FeatureForPath(PathString path)
    {
        var s = (path.Value ?? "").ToLowerInvariant();
        if (s == "/open" || s == "/open/" || s == "/scan" || s.StartsWith("/account/") || s == "/v1" || s.StartsWith("/v1/"))
            return "open";
        if (s == "/studio" || s == "/studio/" || s == "/workshop" || s == "/workshop/" || s == "/admin-workshop"
            || s.StartsWith("/studio/") || s.StartsWith("/workshop/"))
            return "studio";
        if (s == "/download" || s == "/download/" || s.StartsWith("/download/")
            || s == "/dl" || s.StartsWith("/dl/"))
            return "download";
        if (s == "/docs" || s == "/docs/")
            return "docs";
        if (s == "/special" || s == "/memorial" || s == "/event" || s.StartsWith("/event/"))
            return "events";
        return null;
    }

    public async Task EnsureSchemaAsync()
    {
        const string sql = """
            create table if not exists site_feature_switches (
                feature    text        primary key,
                state      text        not null default 'open',   -- open | closing | closed
                close_at   timestamptz,
                reason     text        not null default '',
                updated_by text        not null default '',
                updated_at timestamptz not null default now()
            );
            alter table site_feature_switches add column if not exists reason text not null default '';
            """;
        await using var cmd = _ds.CreateCommand(sql);
        await cmd.ExecuteNonQueryAsync();
    }

    private sealed record AdminRow(Guid Id, string Username, string Role);
    private sealed record SwitchRow(string State, long? CloseAtMs, string UpdatedBy, string UpdatedAt, string Reason = "");

    private static string NormalizeReason(string? raw)
    {
        var v = (raw ?? "").Replace("\r\n", "\n").Trim();
        return v.Length > 200 ? v[..200] : v;
    }

    private static async Task<string?> ReadReasonBodyAsync(HttpContext ctx)
    {
        try
        {
            using var doc = await JsonDocument.ParseAsync(ctx.Request.Body);
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("reason", out var p) &&
                p.ValueKind == JsonValueKind.String)
                return p.GetString();
        }
        catch (JsonException) { }
        return null;
    }

    private static string Sha256Hex(string raw) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant();

    private static long ToEpochMs(DateTime dt) =>
        new DateTimeOffset(DateTime.SpecifyKind(dt.ToUniversalTime(), DateTimeKind.Utc)).ToUnixTimeMilliseconds();

    private async Task<AdminRow?> SessionSuperAdminAsync(HttpContext ctx)
    {
        var sid = ctx.Request.Cookies[AdminCookie];
        if (string.IsNullOrEmpty(sid) || sid.Length != 64) return null;
        await using var cmd = _ds.CreateCommand(
            """
            select a.id, a.username, a.role
              from admin_sessions s join admins a on a.id = s.admin_id
             where s.sid = $1 and s.expires_at > now() and a.status = 'active'
            """);
        cmd.Parameters.AddWithValue(Sha256Hex(sid));
        await using var rd = await cmd.ExecuteReaderAsync();
        if (!await rd.ReadAsync()) return null;
        return new AdminRow(rd.GetGuid(0), rd.GetString(1), rd.GetString(2));
    }

    private async Task AuditAsync(Guid adminId, string action, string? detail, HttpContext ctx)
    {
        try
        {
            await using var cmd = _ds.CreateCommand(
                "insert into admin_audit (admin_id, action, detail, ip) values ($1, $2, $3, $4)");
            cmd.Parameters.AddWithValue(adminId);
            cmd.Parameters.AddWithValue(action);
            cmd.Parameters.AddWithValue((object?)detail ?? DBNull.Value);
            cmd.Parameters.AddWithValue(Net.ClientIp(ctx));
            await cmd.ExecuteNonQueryAsync();
        }
        catch (NpgsqlException) { /* 审计失败不拖垮主流程 */ }
    }

    private async Task ExpireAsync()
    {
        await using var cmd = _ds.CreateCommand(
            "update site_feature_switches set state = 'closed', updated_at = now() " +
            "where state = 'closing' and close_at is not null and close_at <= now()");
        await cmd.ExecuteNonQueryAsync();
    }

    private async Task<Dictionary<string, SwitchRow>> LoadRowsAsync(bool expire = true)
    {
        if (expire) await ExpireAsync();
        var map = new Dictionary<string, SwitchRow>(StringComparer.OrdinalIgnoreCase);
        await using var cmd = _ds.CreateCommand(
            "select feature, state, close_at, updated_by, updated_at, reason from site_feature_switches");
        await using var rd = await cmd.ExecuteReaderAsync();
        while (await rd.ReadAsync())
        {
            var feature = rd.GetString(0);
            var state = rd.GetString(1);
            long? closeAt = rd.IsDBNull(2) ? null : ToEpochMs(rd.GetDateTime(2));
            var by = rd.GetString(3);
            var at = ToEpochMs(rd.GetDateTime(4));
            var reason = rd.GetString(5);
            map[feature] = new SwitchRow(state, closeAt, by, at.ToString(), reason);
        }
        return map;
    }

    private async Task<SwitchRow> GetRowAsync(string feature)
    {
        await using var cmd = _ds.CreateCommand(
            "select state, close_at, updated_by, updated_at, reason from site_feature_switches where feature = $1");
        cmd.Parameters.AddWithValue(feature);
        await using var rd = await cmd.ExecuteReaderAsync();
        if (!await rd.ReadAsync()) return new SwitchRow("open", null, "", "0", "");
        var state = rd.GetString(0);
        long? closeAt = rd.IsDBNull(1) ? null : ToEpochMs(rd.GetDateTime(1));
        if (state == "closing" && closeAt.HasValue && closeAt.Value <= DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())
            state = "closed";
        return new SwitchRow(state, state == "closing" ? closeAt : null, rd.GetString(2), ToEpochMs(rd.GetDateTime(3)).ToString(), rd.GetString(4));
    }

    public async Task<string> GetStateAsync(string feature) => (await GetRowAsync(feature)).State;

    /// <summary>API 与页面接口拦截（仅在 nginx 代理到后端的路径上生效）。</summary>
    public static void UseFeatureGuard(WebApplication app)
    {
        app.Use(async (ctx, next) =>
        {
            var feature = FeatureForPath(ctx.Request.Path);
            if (feature is null) { await next(); return; }
            var api = app.Services.GetRequiredService<FeatureApi>();
            var state = await api.GetStateAsync(feature);
            if (state != "closed") { await next(); return; }

            ctx.Response.Headers.CacheControl = "no-store";
            var accept = ctx.Request.Headers.Accept.ToString();
            if (accept.Contains("text/html", StringComparison.OrdinalIgnoreCase))
            {
                var nextPath = (ctx.Request.Path.Value ?? "/") + (ctx.Request.QueryString.Value ?? "");
                ctx.Response.Redirect("/feature-closed?feature=" + Uri.EscapeDataString(feature) +
                                      "&next=" + Uri.EscapeDataString(nextPath));
                return;
            }
            ctx.Response.StatusCode = StatusCodes.Status503ServiceUnavailable;
            await ctx.Response.WriteAsJsonAsync(new
            {
                error = "此功能已经临时关闭，请稍后再试",
                code = "feature_closed",
                feature,
            });
        });
    }

    public static void MapFeatureApi(WebApplication app)
    {
        var self = app.Services.GetRequiredService<FeatureApi>();

        // 公开状态：供前端实时同步倒计时和关闭状态（不暴露管理员信息）
        app.MapGet("/feature/status", async (HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            var rows = await self.LoadRowsAsync();
            var features = new Dictionary<string, object>();
            foreach (var f in Catalog)
            {
                rows.TryGetValue(f.Id, out var r);
                var state = r?.State ?? "open";
                long? closeAt = state == "closing" ? r?.CloseAtMs : null;
                if (state == "closing" && closeAt.HasValue &&
                    closeAt.Value <= DateTimeOffset.UtcNow.ToUnixTimeMilliseconds())
                {
                    state = "closed";
                    closeAt = null;
                }
                var reason = state == "open" ? "" : (r?.Reason ?? "");
                features[f.Id] = new { name = f.Name, state, closeAt, reason };
            }
            return Results.Json(new
            {
                ok = true,
                now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                closeSeconds = CloseDelaySeconds,
                features,
            });
        });

        // 供 nginx auth_request 调用的内部校验：204 放行，403 表示功能已关闭并带 X-Feature-Closed 头
        app.MapGet("/feature/check", async (HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            var raw = ctx.Request.Headers["X-Original-URI"].ToString();
            var path = raw.Split('?')[0];
            if (string.IsNullOrEmpty(path)) path = "/";
            var feature = FeatureForPath(new PathString(path));
            if (feature is null) return Results.StatusCode(StatusCodes.Status204NoContent);
            var state = await self.GetStateAsync(feature);
            if (state != "closed") return Results.StatusCode(StatusCodes.Status204NoContent);
            ctx.Response.Headers["X-Feature-Closed"] = feature;
            return Results.StatusCode(StatusCodes.Status403Forbidden);
        });

        // 后台：列出功能与当前状态
        app.MapGet("/admin/api/features", async (HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            var me = await self.SessionSuperAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (me.Role != "super") return Results.Json(new { error = "仅超级管理员可操作功能开关" }, statusCode: 403);

            var rows = await self.LoadRowsAsync();
            var now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();
            var items = new List<object>();
            foreach (var f in Catalog)
            {
                rows.TryGetValue(f.Id, out var r);
                var state = r?.State ?? "open";
                long? closeAt = state == "closing" ? r?.CloseAtMs : null;
                if (state == "closing" && closeAt.HasValue && closeAt.Value <= now)
                {
                    state = "closed";
                    closeAt = null;
                }
                items.Add(new
                {
                    id = f.Id,
                    name = f.Name,
                    desc = f.Desc,
                    state,
                    closeAt,
                    reason = r?.Reason ?? "",
                    updatedBy = r?.UpdatedBy ?? "",
                    updatedAt = r is null ? null : (long?)long.Parse(r.UpdatedAt),
                });
            }
            return Results.Json(new { ok = true, now, closeSeconds = CloseDelaySeconds, features = items });
        });

        // 后台：开始关闭（30 秒倒计时，生效前仍可取消）
        app.MapPost("/admin/api/features/{id}/close", async (string id, HttpContext ctx) =>
        {
            var me = await self.SessionSuperAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (me.Role != "super") return Results.Json(new { error = "仅超级管理员可操作功能开关" }, statusCode: 403);
            var f = Find(id);
            if (f is null) return Results.Json(new { error = "未知功能" }, statusCode: 404);

            var cur = await self.GetRowAsync(f.Id);
            var postedReason = NormalizeReason(await ReadReasonBodyAsync(ctx));
            var reason = postedReason.Length > 0 ? postedReason : cur.Reason;
            if (cur.State == "closed")
                return Results.Json(new { ok = true, id = f.Id, state = "closed", closeAt = (long?)null, reason, now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() });
            if (cur.State == "closing")
                return Results.Json(new { ok = true, id = f.Id, state = "closing", closeAt = cur.CloseAtMs, reason, now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() });

            await using var cmd = self._ds.CreateCommand(
                """
                insert into site_feature_switches (feature, state, close_at, reason, updated_by, updated_at)
                values ($1, 'closing', now() + interval '30 seconds', $3, $2, now())
                on conflict (feature) do update
                   set state = 'closing', close_at = excluded.close_at, reason = excluded.reason,
                       updated_by = excluded.updated_by, updated_at = now()
                returning state, close_at
                """);
            cmd.Parameters.AddWithValue(f.Id);
            cmd.Parameters.AddWithValue(me.Username);
            cmd.Parameters.AddWithValue(reason);
            await using var rd = await cmd.ExecuteReaderAsync();
            await rd.ReadAsync();
            var closeAt = ToEpochMs(rd.GetDateTime(1));
            await rd.CloseAsync();
            await self.AuditAsync(me.Id, "feature_close_start", $"{f.Id} ({f.Name})" + (reason.Length > 0 ? $"：{reason}" : ""), ctx);
            return Results.Json(new { ok = true, id = f.Id, state = "closing", closeAt, reason, now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() });
        });

        // 后台：保存/补写关闭原因（任何状态都可写，关闭后也能补写，用户关闭提示页会实时更新）
        app.MapPost("/admin/api/features/{id}/reason", async (string id, HttpContext ctx) =>
        {
            var me = await self.SessionSuperAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (me.Role != "super") return Results.Json(new { error = "仅超级管理员可操作功能开关" }, statusCode: 403);
            var f = Find(id);
            if (f is null) return Results.Json(new { error = "未知功能" }, statusCode: 404);
            var reason = NormalizeReason(await ReadReasonBodyAsync(ctx));

            await using (var cmd = self._ds.CreateCommand(
                """
                insert into site_feature_switches (feature, state, reason, updated_by, updated_at)
                values ($1, 'open', $2, $3, now())
                on conflict (feature) do update
                   set reason = excluded.reason, updated_by = excluded.updated_by, updated_at = now()
                """))
            {
                cmd.Parameters.AddWithValue(f.Id);
                cmd.Parameters.AddWithValue(reason);
                cmd.Parameters.AddWithValue(me.Username);
                await cmd.ExecuteNonQueryAsync();
            }
            await self.AuditAsync(me.Id, "feature_reason", $"{f.Id} ({f.Name})：" + (reason.Length > 0 ? reason : "（清空）"), ctx);
            return Results.Json(new { ok = true, id = f.Id, reason, now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() });
        });

        // 后台：取消关闭 / 重新开放（开放立即生效）
        app.MapPost("/admin/api/features/{id}/open", async (string id, HttpContext ctx) =>
        {
            var me = await self.SessionSuperAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (me.Role != "super") return Results.Json(new { error = "仅超级管理员可操作功能开关" }, statusCode: 403);
            var f = Find(id);
            if (f is null) return Results.Json(new { error = "未知功能" }, statusCode: 404);

            await using (var cmd = self._ds.CreateCommand(
                """
                insert into site_feature_switches (feature, state, close_at, updated_by, updated_at)
                values ($1, 'open', null, $2, now())
                on conflict (feature) do update
                   set state = 'open', close_at = null,
                       updated_by = excluded.updated_by, updated_at = now()
                """))
            {
                cmd.Parameters.AddWithValue(f.Id);
                cmd.Parameters.AddWithValue(me.Username);
                await cmd.ExecuteNonQueryAsync();
            }
            await self.AuditAsync(me.Id, "feature_open", $"{f.Id} ({f.Name})", ctx);
            return Results.Json(new { ok = true, id = f.Id, state = "open", closeAt = (long?)null, now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() });
        });
    }
}
