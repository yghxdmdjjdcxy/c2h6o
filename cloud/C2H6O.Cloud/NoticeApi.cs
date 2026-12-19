using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Npgsql;

namespace C2H6O.Cloud;

public sealed record NoticeReq(string? Level, string? Content, bool? Active);

/// <summary>
/// 站内通知：管理员 / 超级管理员在后台快速发一条横幅，每个访客每次打开网站都会看到。
/// 公开读取接口匿名可访问（只返回当前生效的通知，不含发布人）；写入全部要求管理员会话。
/// </summary>
public sealed class NoticeApi
{
    private const string AdminCookie = "c2h6o_adm";
    private const int MaxContent = 500;
    private static readonly string[] Levels = { "info", "important", "urgent", "extreme" };

    private readonly NpgsqlDataSource _ds;

    public NoticeApi(Storage storage) => _ds = storage.Ds;

    public async Task EnsureSchemaAsync()
    {
        const string sql = """
            create table if not exists site_notices (
                id            bigserial   primary key,
                level         text        not null default 'info',   -- info | important | urgent | extreme
                content       text        not null,
                active        boolean     not null default true,
                created_by    text        not null default '',
                created_by_id uuid,
                created_at    timestamptz not null default now(),
                updated_at    timestamptz not null default now()
            );
            create index if not exists site_notices_active_idx on site_notices (active, created_at desc);
            """;
        await using var cmd = _ds.CreateCommand(sql);
        await cmd.ExecuteNonQueryAsync();
    }

    private sealed record AdminRow(Guid Id, string Username, string Role);

    private static string Sha256Hex(string raw) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant();

    private async Task<AdminRow?> SessionAdminAsync(HttpContext ctx)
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
        return await rd.ReadAsync() ? new AdminRow(rd.GetGuid(0), rd.GetString(1), rd.GetString(2)) : null;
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

    /// <summary>清洗正文：去首尾空白，把连续空行压成单换行，超长截断。</summary>
    private static string CleanContent(string? raw)
    {
        var s = (raw ?? "").Replace("\r\n", "\n").Replace('\r', '\n').Trim();
        s = Regex.Replace(s, @"\n{3,}", "\n\n");
        return s.Length > MaxContent ? s[..MaxContent] : s;
    }

    private static string CleanLevel(string? raw)
    {
        var lv = (raw ?? "").Trim().ToLowerInvariant();
        return Levels.Contains(lv) ? lv : "info";
    }

    public static void MapNoticeApi(WebApplication app)
    {
        var self = app.Services.GetRequiredService<NoticeApi>();

        // ---- 公开：当前生效的通知（每个访客每次访问都拉一次，不缓存）----
        app.MapGet("/notice/active", async (HttpContext ctx) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            await using var cmd = self._ds.CreateCommand("""
                select id, level, content, created_at
                  from site_notices
                 where active = true
                 order by case level when 'extreme' then 0 when 'urgent' then 1 when 'important' then 2 else 3 end,
                          created_at desc
                 limit 5
                """);
            await using var rd = await cmd.ExecuteReaderAsync();
            var items = new List<object>();
            while (await rd.ReadAsync())
            {
                items.Add(new
                {
                    id = rd.GetInt64(0),
                    level = rd.GetString(1),
                    content = rd.GetString(2),
                    at = rd.GetDateTime(3).ToString("o"),
                });
            }
            return Results.Json(new { ok = true, items });
        });

        // ---- 后台：列表 ----
        app.MapGet("/admin/api/notices", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            await using var cmd = self._ds.CreateCommand("""
                select id, level, content, active, created_by, created_at, updated_at
                  from site_notices order by created_at desc limit 50
                """);
            await using var rd = await cmd.ExecuteReaderAsync();
            var items = new List<object>();
            while (await rd.ReadAsync())
            {
                items.Add(new
                {
                    id = rd.GetInt64(0),
                    level = rd.GetString(1),
                    content = rd.GetString(2),
                    active = rd.GetBoolean(3),
                    createdBy = rd.GetString(4),
                    createdAt = rd.GetDateTime(5).ToString("o"),
                    updatedAt = rd.GetDateTime(6).ToString("o"),
                });
            }
            return Results.Json(new { ok = true, me = new { username = me.Username, role = me.Role }, items });
        });

        // ---- 后台：快速发布 ----
        app.MapPost("/admin/api/notices", async (NoticeReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            var content = CleanContent(req.Content);
            if (content.Length == 0) return Results.Json(new { error = "通知内容不能为空" }, statusCode: 400);
            var level = CleanLevel(req.Level);
            var active = req.Active ?? true;

            await using var cmd = self._ds.CreateCommand("""
                insert into site_notices (level, content, active, created_by, created_by_id)
                values ($1, $2, $3, $4, $5)
                returning id
                """);
            cmd.Parameters.AddWithValue(level);
            cmd.Parameters.AddWithValue(content);
            cmd.Parameters.AddWithValue(active);
            cmd.Parameters.AddWithValue(me.Username);
            cmd.Parameters.AddWithValue(me.Id);
            var id = (long)(await cmd.ExecuteScalarAsync())!;
            if (level == "extreme" && active)
            {
                await using var off = self._ds.CreateCommand(
                    "update site_notices set active = false, updated_at = now() where level = 'extreme' and active = true and id <> $1");
                off.Parameters.AddWithValue(id);
                await off.ExecuteNonQueryAsync();
            }

            await self.AuditAsync(me.Id, "notice_create", $"#{id} [{level}] {content[..Math.Min(content.Length, 60)]}", ctx);
            return Results.Json(new { ok = true, id });
        });

        // ---- 后台：修改内容 / 等级 / 上下线 ----
        app.MapPost("/admin/api/notices/{id:long}", async (long id, NoticeReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);

            // 先读旧值，按「只改传进来的字段」合并
            string oldLevel, oldContent; bool oldActive;
            await using (var q = self._ds.CreateCommand(
                "select level, content, active from site_notices where id = $1"))
            {
                q.Parameters.AddWithValue(id);
                await using var rd = await q.ExecuteReaderAsync();
                if (!await rd.ReadAsync()) return Results.Json(new { error = "通知不存在" }, statusCode: 404);
                oldLevel = rd.GetString(0); oldContent = rd.GetString(1); oldActive = rd.GetBoolean(2);
            }
            var level = req.Level is null ? oldLevel : CleanLevel(req.Level);
            var content = req.Content is null ? oldContent : CleanContent(req.Content);
            if (content.Length == 0) return Results.Json(new { error = "通知内容不能为空" }, statusCode: 400);
            var active = req.Active ?? oldActive;

            await using var cmd = self._ds.CreateCommand("""
                update site_notices set level = $1, content = $2, active = $3, updated_at = now()
                 where id = $4
                """);
            cmd.Parameters.AddWithValue(level);
            cmd.Parameters.AddWithValue(content);
            cmd.Parameters.AddWithValue(active);
            cmd.Parameters.AddWithValue(id);
            await cmd.ExecuteNonQueryAsync();
            if (level == "extreme" && active)
            {
                await using var off = self._ds.CreateCommand(
                    "update site_notices set active = false, updated_at = now() where level = 'extreme' and active = true and id <> $1");
                off.Parameters.AddWithValue(id);
                await off.ExecuteNonQueryAsync();
            }

            await self.AuditAsync(me.Id, "notice_update",
                $"#{id} [{level}] {(active ? "online" : "offline")} {content[..Math.Min(content.Length, 60)]}", ctx);
            return Results.Json(new { ok = true });
        });

        // ---- 后台：删除 ----
        app.MapDelete("/admin/api/notices/{id:long}", async (long id, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            await using var cmd = self._ds.CreateCommand("delete from site_notices where id = $1");
            cmd.Parameters.AddWithValue(id);
            var n = await cmd.ExecuteNonQueryAsync();
            if (n == 0) return Results.Json(new { error = "通知不存在" }, statusCode: 404);
            await self.AuditAsync(me.Id, "notice_delete", $"#{id}", ctx);
            return Results.Json(new { ok = true });
        });
    }
}