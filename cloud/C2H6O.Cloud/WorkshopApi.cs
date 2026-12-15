using System.Security.Cryptography;
using System.Text;
using Npgsql;
using NpgsqlTypes;

namespace C2H6O.Cloud;

public sealed record WorkshopCreateReq(string? FilePath, string? Title, string? Email);
public sealed record WorkshopSaveReq(string? Content, string? Email);
public sealed record WorkshopReviewReq(string? Action, string? Note, bool? Deploy);
public sealed record WorkshopContributorReq(string? Name, string? Role, string? Note, string? Link);

/// <summary>
/// 站点协作修改。公开用户/登录用户/管理员都能编辑白名单内的站点文件；
/// 保存先过静态闸并镜像到 Cloudreve，沙箱 worker 做语法与结构校验，
/// 提交后进入超级管理员复核，复核通过才允许写生产站点。
/// </summary>
public sealed class WorkshopApi
{
    private const string GuestCookie = "c2h6o_guest";
    private const string CsrfCookie = "c2h6o_ws_csrf";
    private const string AdminCookie = "c2h6o_adm";
    private const string AccountCookie = "c2h6o_sid";

    private readonly Storage _storage;
    private readonly Accounts _accounts;
    private readonly IMailer _mail;
    private readonly CloudConfig _cfg;
    private readonly ILogger<WorkshopApi> _log;
    private readonly SemaphoreSlim _uploadGate = new(1, 1);

    public WorkshopApi(Storage storage, Accounts accounts, IMailer mail, CloudConfig cfg,
        ILogger<WorkshopApi> log)
    {
        _storage = storage;
        _accounts = accounts;
        _mail = mail;
        _cfg = cfg;
        _log = log;
    }

    private NpgsqlDataSource Ds => _storage.Ds;
    private string SiteRoot => (Environment.GetEnvironmentVariable("C2H6O_SITE_ROOT")
                                ?? "/srv/c2h6o-site").TrimEnd('/');

    public async Task EnsureSchemaAsync()
    {
        const string sql = """
            create table if not exists workshop_changes (
                id                    uuid primary key default gen_random_uuid(),
                change_no             text        not null unique,
                file_path             text        not null,
                title                 text        not null default '',
                author_kind           text        not null,
                author_id             text        not null,
                author_name           text        not null default '',
                author_email          text,
                status                text        not null default 'draft',
                revision              int         not null default 1,
                current_content_sha   char(64),
                validation            jsonb,
                validation_at         timestamptz,
                validation_started_at timestamptz,
                submitted_at          timestamptz,
                reviewed_at           timestamptz,
                reviewed_by           text,
                review_note           text,
                deployed_at           timestamptz,
                notified_validation_at timestamptz,
                notified_review_at    timestamptz,
                created_at            timestamptz not null default now(),
                updated_at            timestamptz not null default now()
            );
            create index if not exists workshop_changes_author_idx on workshop_changes (author_kind, author_id, updated_at desc);
            create index if not exists workshop_changes_status_idx on workshop_changes (status, updated_at desc);

            create table if not exists workshop_revisions (
                id                bigserial primary key,
                change_id         uuid        not null references workshop_changes(id) on delete cascade,
                revision          int         not null,
                content           text        not null,
                sha256            char(64)    not null,
                author_name       text        not null default '',
                validation        jsonb,
                validation_status text        not null default 'pending',
                created_at        timestamptz not null default now(),
                unique (change_id, revision)
            );
            create index if not exists workshop_revisions_change_idx on workshop_revisions (change_id, revision desc);

            create table if not exists workshop_notifications (
                id             bigserial primary key,
                change_id      uuid        not null references workshop_changes(id) on delete cascade,
                recipient_kind text        not null, -- admin | account | guest
                recipient_id   text        not null,
                title          text        not null,
                body           text        not null default '',
                read_at        timestamptz,
                created_at     timestamptz not null default now()
            );
            create index if not exists workshop_notifications_recipient_idx
                on workshop_notifications (recipient_kind, recipient_id, created_at desc);

            create table if not exists workshop_events (
                id         bigserial primary key,
                change_id  uuid references workshop_changes(id) on delete cascade,
                kind       text not null,
                detail     text,
                ip         text,
                created_at timestamptz not null default now()
            );
            create index if not exists workshop_events_change_idx on workshop_events (change_id, created_at desc);

            create table if not exists contributors (
                id         bigserial primary key,
                name       text not null,
                role       text not null default '',
                note       text not null default '',
                link       text,
                sort       int not null default 100,
                visible    boolean not null default true,
                created_at timestamptz not null default now()
            );

            alter table workshop_changes add column if not exists notified_validation_at timestamptz;
            alter table workshop_changes add column if not exists notified_review_at timestamptz;
            """;
        await using var cmd = Ds.CreateCommand(sql);
        await cmd.ExecuteNonQueryAsync();
    }

    // ---------------------------------------------------------------- identity

    private sealed record Identity(string Kind, string Id, string Name, string? Email,
        bool IsAdmin, bool IsSuper, Guid? AdminId);

    private sealed record AdminIdentity(Guid Id, string Email, string Username, string Role);

    private static string Sha256Hex(string raw) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant();

    private async Task<AdminIdentity?> AdminAsync(HttpContext ctx)
    {
        var sid = ctx.Request.Cookies[AdminCookie];
        if (string.IsNullOrWhiteSpace(sid) || sid.Length != 64) return null;

        await using var cmd = Ds.CreateCommand("""
            select a.id, a.email, a.username, a.role
              from admin_sessions s join admins a on a.id = s.admin_id
             where s.sid = $1 and s.expires_at > now() and a.status = 'active'
            """);
        cmd.Parameters.AddWithValue(Sha256Hex(sid));
        await using var rd = await cmd.ExecuteReaderAsync();
        return await rd.ReadAsync()
            ? new AdminIdentity(rd.GetGuid(0), rd.GetString(1), rd.GetString(2), rd.GetString(3))
            : null;
    }

    private async Task<Identity> IdentityAsync(HttpContext ctx)
    {
        var admin = await AdminAsync(ctx);
        if (admin is not null)
            return new Identity("admin", admin.Id.ToString(), admin.Username, admin.Email,
                IsAdmin: true, IsSuper: admin.Role == "super", admin.Id);

        var sid = ctx.Request.Cookies[AccountCookie];
        if (!string.IsNullOrWhiteSpace(sid) && await _accounts.GetSessionAccountAsync(sid) is { } account)
            return new Identity("account", account.Id.ToString(),
                string.IsNullOrWhiteSpace(account.Name) ? account.Email : account.Name!,
                account.Email, IsAdmin: false, IsSuper: false, null);

        var guest = ctx.Request.Cookies[GuestCookie];
        if (string.IsNullOrWhiteSpace(guest) || guest.Length < 16)
        {
            guest = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            ctx.Response.Cookies.Append(GuestCookie, guest, new CookieOptions
            {
                HttpOnly = true, SameSite = SameSiteMode.Lax, Secure = ctx.Request.IsHttps,
                Path = "/", MaxAge = TimeSpan.FromDays(180),
            });
        }
        var guestId = Sha256Hex(guest)[..32];
        return new Identity("guest", guestId, "访客 " + guestId[..6], null,
            IsAdmin: false, IsSuper: false, null);
    }

    private static string Csrf(HttpContext ctx)
    {
        var token = ctx.Request.Cookies[CsrfCookie];
        if (string.IsNullOrWhiteSpace(token) || token.Length < 24)
        {
            token = Convert.ToHexString(RandomNumberGenerator.GetBytes(24)).ToLowerInvariant();
            ctx.Response.Cookies.Append(CsrfCookie, token, new CookieOptions
            {
                HttpOnly = false, SameSite = SameSiteMode.Lax, Secure = ctx.Request.IsHttps,
                Path = "/", MaxAge = TimeSpan.FromDays(1),
            });
        }
        return token;
    }

    private static bool CsrfOk(HttpContext ctx)
    {
        var cookie = ctx.Request.Cookies[CsrfCookie] ?? "";
        var header = ctx.Request.Headers["X-C2H6O-WS"].ToString();
        return cookie.Length >= 24 && header.Length == cookie.Length &&
               CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(cookie), Encoding.UTF8.GetBytes(header));
    }

    private static string? CleanEmail(string? email)
    {
        email = (email ?? "").Trim().ToLowerInvariant();
        if (email.Length is < 5 or > 160 || !email.Contains('@') || email.Contains(' ')) return null;
        return email;
    }

    // ---------------------------------------------------------------- site files

    private string? SiteFile(string path)
    {
        if (!WorkshopFiles.IsAllowed(path)) return null;
        var full = Path.GetFullPath(Path.Combine(SiteRoot, path.Replace('/', Path.DirectorySeparatorChar)));
        var root = Path.GetFullPath(SiteRoot) + Path.DirectorySeparatorChar;
        if (!full.StartsWith(root, StringComparison.Ordinal)) return null;
        return full;
    }

    private string ReadSite(string path)
    {
        var full = SiteFile(path);
        if (full is null || !File.Exists(full)) return "";
        try { return File.ReadAllText(full); }
        catch (Exception) { return ""; }
    }

    // ---------------------------------------------------------------- data helpers

    private sealed record ChangeRow(
        Guid Id, string ChangeNo, string FilePath, string Title, string AuthorKind, string AuthorId,
        string AuthorName, string? AuthorEmail, string Status, int Revision, string Content,
        string? ValidationJson, DateTime UpdatedAt, DateTime? SubmittedAt, DateTime? ReviewedAt,
        string? ReviewedBy, string? ReviewNote, DateTime? DeployedAt);

    private static ChangeRow ReadChange(NpgsqlDataReader rd) => new(
        rd.GetGuid(0), rd.GetString(1), rd.GetString(2), rd.GetString(3), rd.GetString(4),
        rd.GetString(5), rd.GetString(6), rd.IsDBNull(7) ? null : rd.GetString(7),
        rd.GetString(8), rd.GetInt32(9), rd.GetString(10),
        rd.IsDBNull(11) ? null : rd.GetString(11), rd.GetDateTime(12),
        rd.IsDBNull(13) ? null : rd.GetDateTime(13),
        rd.IsDBNull(14) ? null : rd.GetDateTime(14),
        rd.IsDBNull(15) ? null : rd.GetString(15),
        rd.IsDBNull(16) ? null : rd.GetString(16),
        rd.IsDBNull(17) ? null : rd.GetDateTime(17));

    private const string ChangeSelect = """
        select c.id, c.change_no, c.file_path, c.title, c.author_kind, c.author_id,
               c.author_name, c.author_email, c.status, c.revision,
               coalesce(r.content, ''), c.validation::text, c.updated_at, c.submitted_at,
               c.reviewed_at, c.reviewed_by, c.review_note, c.deployed_at
          from workshop_changes c
          left join lateral (
              select content from workshop_revisions
               where change_id = c.id order by revision desc limit 1
          ) r on true
        """;

    private async Task<ChangeRow?> GetChangeAsync(Guid id)
    {
        await using var cmd = Ds.CreateCommand(ChangeSelect + " where c.id = $1");
        cmd.Parameters.AddWithValue(id);
        await using var rd = await cmd.ExecuteReaderAsync();
        return await rd.ReadAsync() ? ReadChange(rd) : null;
    }

    private static bool OwnedBy(ChangeRow c, Identity me) =>
        me.IsAdmin || (c.AuthorKind == me.Kind && c.AuthorId == me.Id);

    private static string StatusText(string status) => status switch
    {
        "draft" => "草稿",
        "validating" => "沙箱校验中",
        "validated" => "自动校验通过",
        "needs_fix" => "需要修改",
        "submitted" => "等待超级管理员复核",
        "approved" => "已通过，待发布",
        "rejected" => "未通过",
        "deployed" => "已发布",
        _ => status,
    };

    private static string NewChangeNo()
    {
        var tail = Convert.ToHexString(RandomNumberGenerator.GetBytes(2));
        return $"CHG-{DateTime.UtcNow:yyyyMMdd}-{tail}";
    }

    private async Task<string> MirrorAsync(string changeNo, int revision, string filePath, string content)
    {
        if (!Cloudrive.Enabled) return "disabled";
        await _uploadGate.WaitAsync();
        var temp = "";
        try
        {
            var dir = Path.Combine(_cfg.DataDir, "workshop", "upload");
            Directory.CreateDirectory(dir);
            temp = Path.Combine(dir, Guid.NewGuid().ToString("N") + ".txt");
            await File.WriteAllTextAsync(temp, content, new UTF8Encoding(false));
            var safeName = filePath.Replace('/', '_').Replace('\\', '_');
            var result = await Cloudrive.PutFileAsync($"workshop/{changeNo}/r{revision}/{safeName}", temp);
            return result;
        }
        catch (Exception ex)
        {
            _log.LogWarning(ex, "Cloudrive 镜像失败 {Change} r{Revision}", changeNo, revision);
            return "error";
        }
        finally
        {
            if (temp.Length > 0) try { File.Delete(temp); } catch { }
            _uploadGate.Release();
        }
    }

    private async Task NotifyAsync(Guid changeId, string kind, string recipientId,
        string title, string body)
    {
        await using var cmd = Ds.CreateCommand("""
            insert into workshop_notifications (change_id, recipient_kind, recipient_id, title, body)
            values ($1, $2, $3, $4, $5)
            """);
        cmd.Parameters.AddWithValue(changeId);
        cmd.Parameters.AddWithValue(kind);
        cmd.Parameters.AddWithValue(recipientId);
        cmd.Parameters.AddWithValue(title);
        cmd.Parameters.AddWithValue(body);
        await cmd.ExecuteNonQueryAsync();
    }

    private async Task<List<(Guid? Id, string Email)>> SuperAdminsAsync()
    {
        var list = new List<(Guid?, string)>();
        await using (var cmd = Ds.CreateCommand(
            "select id, email from admins where role = 'super' and status = 'active' order by created_at"))
        await using (var rd = await cmd.ExecuteReaderAsync())
        {
            while (await rd.ReadAsync()) list.Add((rd.GetGuid(0), rd.GetString(1)));
        }
        if (list.Count == 0) list.Add((null, AdminApi.SuperEmail));
        return list;
    }

    private async Task EventAsync(Guid? changeId, string kind, string? detail, HttpContext ctx)
    {
        try
        {
            await using var cmd = Ds.CreateCommand(
                "insert into workshop_events (change_id, kind, detail, ip) values ($1,$2,$3,$4)");
            cmd.Parameters.AddWithValue((object?)changeId ?? DBNull.Value);
            cmd.Parameters.AddWithValue(kind);
            cmd.Parameters.AddWithValue((object?)detail ?? DBNull.Value);
            cmd.Parameters.AddWithValue((object?)ctx.Connection.RemoteIpAddress?.ToString() ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync();
        }
        catch (NpgsqlException) { }
    }

    private string ChangeUrl(Guid id) => _cfg.PublicUrl.TrimEnd('/') + "/workshop?change=" + id;

    private async Task SendAsync(string? to, string subject, string html, string text)
    {
        if (string.IsNullOrWhiteSpace(to) || !_mail.Configured) return;
        try { await _mail.SendAsync(to, subject, html, text); }
        catch (Exception ex) { _log.LogWarning(ex, "协作邮件发送失败 {To}", to); }
    }

    // ---------------------------------------------------------------- public endpoints

    public static void MapWorkshopApi(WebApplication app)
    {
        var self = app.Services.GetRequiredService<WorkshopApi>();

        app.MapGet("/workshop/api/bootstrap", async (HttpContext ctx) =>
        {
            var me = await self.IdentityAsync(ctx);
            var csrf = Csrf(ctx);
            var files = WorkshopFiles.All.Select(kv => new
            {
                path = kv.Key,
                label = kv.Value,
                bytes = self.ReadSite(kv.Key).Length,
            });

            var mine = new List<object>();
            await using (var cmd = self.Ds.CreateCommand("""
                select id, change_no, file_path, title, status, revision, updated_at
                  from workshop_changes
                 where author_kind = $1 and author_id = $2
                 order by updated_at desc limit 30
                """))
            {
                cmd.Parameters.AddWithValue(me.Kind);
                cmd.Parameters.AddWithValue(me.Id);
                await using var rd = await cmd.ExecuteReaderAsync();
                while (await rd.ReadAsync())
                    mine.Add(new
                    {
                        id = rd.GetGuid(0), changeNo = rd.GetString(1), filePath = rd.GetString(2),
                        title = rd.GetString(3), status = rd.GetString(4), statusText = StatusText(rd.GetString(4)),
                        revision = rd.GetInt32(5), updatedAt = rd.GetDateTime(6),
                    });
            }

            var unread = 0;
            await using (var cmd = self.Ds.CreateCommand(
                "select count(*) from workshop_notifications where recipient_kind=$1 and recipient_id=$2 and read_at is null"))
            {
                cmd.Parameters.AddWithValue(me.Kind);
                cmd.Parameters.AddWithValue(me.Id);
                unread = Convert.ToInt32(await cmd.ExecuteScalarAsync() ?? 0);
            }

            return Results.Json(new
            {
                ok = true,
                identity = new
                {
                    kind = me.Kind, name = me.Name, email = me.Email,
                    loggedIn = me.Kind != "guest", admin = me.IsAdmin, super = me.IsSuper,
                },
                csrf,
                files,
                changes = mine,
                unread,
            });
        });

        app.MapGet("/workshop/api/file", (string? path, HttpContext ctx) =>
        {
            if (path is null || !WorkshopFiles.IsAllowed(path))
                return Results.Json(new { error = "不在可编辑白名单" }, statusCode: 400);
            return Results.Json(new { ok = true, path, content = self.ReadSite(path) });
        });

        app.MapGet("/workshop/api/change/{id:guid}", async (Guid id, HttpContext ctx) =>
        {
            var me = await self.IdentityAsync(ctx);
            var c = await self.GetChangeAsync(id);
            if (c is null) return Results.Json(new { error = "修改不存在" }, statusCode: 404);
            if (!OwnedBy(c, me)) return Results.Json(new { error = "没有权限" }, statusCode: 403);
            return Results.Json(new
            {
                ok = true, id = c.Id, changeNo = c.ChangeNo, filePath = c.FilePath, title = c.Title,
                status = c.Status, statusText = StatusText(c.Status), revision = c.Revision,
                content = c.Content, validation = c.ValidationJson, original = self.ReadSite(c.FilePath),
                submittedAt = c.SubmittedAt, reviewedAt = c.ReviewedAt, reviewedBy = c.ReviewedBy,
                reviewNote = c.ReviewNote, deployedAt = c.DeployedAt,
            });
        });

        app.MapGet("/workshop/api/change/by-no/{changeNo}", async (string changeNo, HttpContext ctx) =>
        {
            var me = await self.IdentityAsync(ctx);
            Guid id;
            await using (var cmd = self.Ds.CreateCommand(
                "select id from workshop_changes where change_no = $1 limit 1"))
            {
                cmd.Parameters.AddWithValue((changeNo ?? "").Trim().ToUpperInvariant());
                var value = await cmd.ExecuteScalarAsync();
                if (value is not Guid found)
                    return Results.Json(new { error = "修改号不存在" }, statusCode: 404);
                id = found;
            }
            var c = await self.GetChangeAsync(id);
            if (c is null) return Results.Json(new { error = "修改不存在" }, statusCode: 404);
            if (!OwnedBy(c, me)) return Results.Json(new { error = "这个修改号不属于当前浏览器或账号" }, statusCode: 403);
            return Results.Json(new { ok = true, id = c.Id, changeNo = c.ChangeNo });
        });

        app.MapPost("/workshop/api/change", async (WorkshopCreateReq req, HttpContext ctx) =>
        {
            if (!CsrfOk(ctx)) return Results.Json(new { error = "CSRF 校验失败，刷新页面重试" }, statusCode: 403);
            var me = await self.IdentityAsync(ctx);
            var path = (req.FilePath ?? "").Trim();
            if (!WorkshopFiles.IsAllowed(path))
                return Results.Json(new { error = "只能编辑站点白名单文件" }, statusCode: 400);

            var content = self.ReadSite(path);
            var email = me.Email ?? CleanEmail(req.Email);
            var title = string.IsNullOrWhiteSpace(req.Title) ? "修改 " + path : req.Title!.Trim()[..Math.Min(60, req.Title.Trim().Length)];
            var id = Guid.NewGuid();
            var changeNo = NewChangeNo();
            var sha = WorkshopGuard.Sha256Hex(content);

            await using var conn = await self.Ds.OpenConnectionAsync();
            await using var tx = await conn.BeginTransactionAsync();
            await using (var cmd = conn.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
                    insert into workshop_changes
                        (id, change_no, file_path, title, author_kind, author_id, author_name,
                         author_email, status, revision, current_content_sha)
                    values ($1,$2,$3,$4,$5,$6,$7,$8,'draft',1,$9)
                    """;
                cmd.Parameters.AddWithValue(id);
                cmd.Parameters.AddWithValue(changeNo);
                cmd.Parameters.AddWithValue(path);
                cmd.Parameters.AddWithValue(title);
                cmd.Parameters.AddWithValue(me.Kind);
                cmd.Parameters.AddWithValue(me.Id);
                cmd.Parameters.AddWithValue(me.Name);
                cmd.Parameters.AddWithValue((object?)email ?? DBNull.Value);
                cmd.Parameters.AddWithValue(sha);
                await cmd.ExecuteNonQueryAsync();
            }
            await using (var cmd = conn.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
                    insert into workshop_revisions
                        (change_id, revision, content, sha256, author_name)
                    values ($1,1,$2,$3,$4)
                    """;
                cmd.Parameters.AddWithValue(id);
                cmd.Parameters.AddWithValue(content);
                cmd.Parameters.AddWithValue(sha);
                cmd.Parameters.AddWithValue(me.Name);
                await cmd.ExecuteNonQueryAsync();
            }
            await tx.CommitAsync();

            await self.EventAsync(id, "create", $"{path} by {me.Kind}", ctx);
            return Results.Json(new
            {
                ok = true, id, changeNo, filePath = path, content, status = "draft",
                statusText = StatusText("draft"), revision = 1,
            });
        });

        app.MapPost("/workshop/api/change/{id:guid}/save", async (Guid id, WorkshopSaveReq req, HttpContext ctx) =>
        {
            if (!CsrfOk(ctx)) return Results.Json(new { error = "CSRF 校验失败，刷新页面重试" }, statusCode: 403);
            var me = await self.IdentityAsync(ctx);
            var c = await self.GetChangeAsync(id);
            if (c is null) return Results.Json(new { error = "修改不存在" }, statusCode: 404);
            if (!OwnedBy(c, me)) return Results.Json(new { error = "没有权限" }, statusCode: 403);
            if (c.Status is "submitted" or "approved" or "deployed")
                return Results.Json(new { error = "已经提交或发布，不能继续覆盖" }, statusCode: 409);

            var content = req.Content ?? "";
            var checks = WorkshopGuard.Validate(c.FilePath, content);
            if (!WorkshopGuard.AllOk(checks))
            {
                await self.EventAsync(id, "guard-reject", string.Join("; ", checks.Where(x => !x.Ok).Select(x => x.Name)), ctx);
                return Results.Json(new
                {
                    error = "内容没有通过静态安全校验，未保存到云盘",
                    checks = checks.Select(x => new { name = x.Name, ok = x.Ok, detail = x.Detail }),
                }, statusCode: 422);
            }

            var next = c.Revision + 1;
            var sha = WorkshopGuard.Sha256Hex(content);
            var email = me.Email ?? CleanEmail(req.Email) ?? c.AuthorEmail;

            await using var conn = await self.Ds.OpenConnectionAsync();
            await using var tx = await conn.BeginTransactionAsync();
            await using (var cmd = conn.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
                    update workshop_changes
                       set revision = $2, current_content_sha = $3, author_email = coalesce($4, author_email),
                           status = 'draft', validation = null, validation_at = null,
                           validation_started_at = null, updated_at = now()
                     where id = $1
                    """;
                cmd.Parameters.AddWithValue(id);
                cmd.Parameters.AddWithValue(next);
                cmd.Parameters.AddWithValue(sha);
                cmd.Parameters.AddWithValue((object?)email ?? DBNull.Value);
                await cmd.ExecuteNonQueryAsync();
            }
            await using (var cmd = conn.CreateCommand())
            {
                cmd.Transaction = tx;
                cmd.CommandText = """
                    insert into workshop_revisions
                        (change_id, revision, content, sha256, author_name)
                    values ($1,$2,$3,$4,$5)
                    """;
                cmd.Parameters.AddWithValue(id);
                cmd.Parameters.AddWithValue(next);
                cmd.Parameters.AddWithValue(content);
                cmd.Parameters.AddWithValue(sha);
                cmd.Parameters.AddWithValue(me.Name);
                await cmd.ExecuteNonQueryAsync();
            }
            await tx.CommitAsync();

            var cloud = await self.MirrorAsync(c.ChangeNo, next, c.FilePath, content);
            await self.EventAsync(id, "save", $"r{next} cloud={cloud}", ctx);
            return Results.Json(new
            {
                ok = true, revision = next, status = "draft", statusText = StatusText("draft"),
                cloud, checks = checks.Select(x => new { name = x.Name, ok = x.Ok, detail = x.Detail }),
                updatedAt = DateTime.Now,
            });
        });

        app.MapPost("/workshop/api/change/{id:guid}/validate", async (Guid id, HttpContext ctx) =>
        {
            if (!CsrfOk(ctx)) return Results.Json(new { error = "CSRF 校验失败，刷新页面重试" }, statusCode: 403);
            var me = await self.IdentityAsync(ctx);
            var c = await self.GetChangeAsync(id);
            if (c is null) return Results.Json(new { error = "修改不存在" }, statusCode: 404);
            if (!OwnedBy(c, me)) return Results.Json(new { error = "没有权限" }, statusCode: 403);
            if (c.Status is "submitted" or "approved" or "deployed")
                return Results.Json(new { error = "已经提交或发布" }, statusCode: 409);

            await using var cmd = self.Ds.CreateCommand("""
                update workshop_changes
                   set status = 'validating', validation = null, validation_at = null,
                       validation_started_at = null, updated_at = now()
                 where id = $1
                """);
            cmd.Parameters.AddWithValue(id);
            await cmd.ExecuteNonQueryAsync();
            await self.EventAsync(id, "validate-request", $"r{c.Revision}", ctx);
            return Results.Json(new { ok = true, status = "validating", statusText = StatusText("validating") });
        });

        app.MapGet("/workshop/api/change/{id:guid}/status", async (Guid id, HttpContext ctx) =>
        {
            var me = await self.IdentityAsync(ctx);
            var c = await self.GetChangeAsync(id);
            if (c is null) return Results.Json(new { error = "修改不存在" }, statusCode: 404);
            if (!OwnedBy(c, me)) return Results.Json(new { error = "没有权限" }, statusCode: 403);
            return Results.Json(new
            {
                ok = true, status = c.Status, statusText = StatusText(c.Status),
                revision = c.Revision, validation = c.ValidationJson,
                reviewNote = c.ReviewNote, updatedAt = c.UpdatedAt,
            });
        });

        app.MapPost("/workshop/api/change/{id:guid}/submit", async (Guid id, HttpContext ctx) =>
        {
            if (!CsrfOk(ctx)) return Results.Json(new { error = "CSRF 校验失败，刷新页面重试" }, statusCode: 403);
            var me = await self.IdentityAsync(ctx);
            var c = await self.GetChangeAsync(id);
            if (c is null) return Results.Json(new { error = "修改不存在" }, statusCode: 404);
            if (!OwnedBy(c, me)) return Results.Json(new { error = "没有权限" }, statusCode: 403);
            if (c.Status != "validated")
                return Results.Json(new { error = "必须先通过沙箱自动校验才能提交", status = c.Status }, statusCode: 409);

            var checks = WorkshopGuard.Validate(c.FilePath, c.Content);
            if (!WorkshopGuard.AllOk(checks))
                return Results.Json(new { error = "内容在提交前复核时没有通过静态检查" }, statusCode: 422);

            var submittedCloud = await self.MirrorAsync(c.ChangeNo + "-submitted", c.Revision, c.FilePath, c.Content);
            await using (var cmd = self.Ds.CreateCommand("""
                update workshop_changes
                   set status = 'submitted', submitted_at = now(), updated_at = now(),
                       notified_review_at = null
                 where id = $1
                """))
            {
                cmd.Parameters.AddWithValue(id);
                await cmd.ExecuteNonQueryAsync();
            }

            var admins = await self.SuperAdminsAsync();
            foreach (var (adminId, email) in admins)
            {
                if (adminId is { } aid)
                    await self.NotifyAsync(id, "admin", aid.ToString(), "新的协作修改待复核",
                        $"{c.ChangeNo} · {c.FilePath} · {me.Name}");
                var (html, text) = MailTemplates.Notice(
                    "新的协作修改待复核",
                    $"{me.Name} 提交了 {c.ChangeNo}，已经通过静态闸和沙箱自动校验。",
                    new[]
                    {
                        ("修改号", c.ChangeNo), ("文件", c.FilePath), ("提交人", me.Name),
                        ("自动校验", "通过"), ("状态", "等待超级管理员试用"),
                    },
                    self._cfg.PublicUrl.TrimEnd('/') + "/admin-workshop.html?change=" + id,
                    "打开后台试用与复核",
                    "只有超级管理员确认后才会写入生产站点。");
                await self.SendAsync(email, $"[C2H6O] 待复核修改：{c.ChangeNo}", html, text);
            }

            await self.NotifyAsync(id, me.Kind, me.Id, "修改已提交",
                $"{c.ChangeNo} 已进入超级管理员复核，结果会在这里和邮箱通知你。");
            if (c.AuthorEmail is { Length: > 0 })
            {
                var (html, text) = MailTemplates.Notice(
                    "修改已提交，等待复核",
                    $"{c.ChangeNo} 已经通过自动校验，超级管理员会试用后决定是否发布。",
                    new[] { ("修改号", c.ChangeNo), ("文件", c.FilePath), ("状态", "等待人工复核") },
                    self.ChangeUrl(id), "查看修改进度");
                await self.SendAsync(c.AuthorEmail, $"[C2H6O] 修改已提交：{c.ChangeNo}", html, text);
            }

            await self.EventAsync(id, "submit", $"cloud={submittedCloud}", ctx);
            return Results.Json(new
            {
                ok = true, status = "submitted", statusText = StatusText("submitted"),
                changeNo = c.ChangeNo, cloud = submittedCloud,
            });
        });

        app.MapPost("/workshop/api/change/{id:guid}/copy-event", async (Guid id, HttpContext ctx) =>
        {
            var me = await self.IdentityAsync(ctx);
            var c = await self.GetChangeAsync(id);
            if (c is not null && OwnedBy(c, me))
                await self.EventAsync(id, "copy-attempt", "clipboard blocked", ctx);
            return Results.Json(new { ok = true });
        });

        app.MapGet("/workshop/api/notifications", async (HttpContext ctx) =>
        {
            var me = await self.IdentityAsync(ctx);
            var rows = new List<object>();
            await using var cmd = self.Ds.CreateCommand("""
                select n.id, n.change_id, n.title, n.body, n.read_at, n.created_at,
                       c.change_no, c.file_path, c.status
                  from workshop_notifications n join workshop_changes c on c.id = n.change_id
                 where n.recipient_kind = $1 and n.recipient_id = $2
                 order by n.created_at desc limit 40
                """);
            cmd.Parameters.AddWithValue(me.Kind);
            cmd.Parameters.AddWithValue(me.Id);
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                rows.Add(new
                {
                    id = rd.GetInt64(0), changeId = rd.GetGuid(1), title = rd.GetString(2),
                    body = rd.GetString(3), readAt = rd.IsDBNull(4) ? (DateTime?)null : rd.GetDateTime(4),
                    createdAt = rd.GetDateTime(5), changeNo = rd.GetString(6),
                    filePath = rd.GetString(7), status = rd.GetString(8),
                });
            return Results.Json(new { ok = true, items = rows });
        });

        app.MapPost("/workshop/api/notifications/read", async (HttpContext ctx) =>
        {
            if (!CsrfOk(ctx)) return Results.Json(new { error = "CSRF 校验失败" }, statusCode: 403);
            var me = await self.IdentityAsync(ctx);
            await using var cmd = self.Ds.CreateCommand("""
                update workshop_notifications set read_at = now()
                 where recipient_kind = $1 and recipient_id = $2 and read_at is null
                """);
            cmd.Parameters.AddWithValue(me.Kind);
            cmd.Parameters.AddWithValue(me.Id);
            await cmd.ExecuteNonQueryAsync();
            return Results.Json(new { ok = true });
        });

        app.MapGet("/thanks/api/list", async () =>
        {
            var manual = new List<object>();
            await using (var cmd = self.Ds.CreateCommand("""
                select id, name, role, note, link from contributors
                 where visible = true order by sort, id
                """))
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                while (await rd.ReadAsync())
                    manual.Add(new
                    {
                        id = rd.GetInt64(0), name = rd.GetString(1), role = rd.GetString(2),
                        note = rd.GetString(3), link = rd.IsDBNull(4) ? null : rd.GetString(4),
                    });
            }

            var authors = new List<object>();
            await using (var cmd = self.Ds.CreateCommand("""
                select author_name, count(*)::int, max(updated_at), max(change_no)
                  from workshop_changes
                 where status in ('approved','deployed') and author_name <> ''
                 group by author_name order by count(*) desc, max(updated_at) desc limit 30
                """))
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                while (await rd.ReadAsync())
                    authors.Add(new
                    {
                        name = rd.GetString(0), changes = rd.GetInt32(1),
                        lastAt = rd.GetDateTime(2), changeNo = rd.GetString(3),
                    });
            }

            return Results.Json(new { ok = true, manual, authors });
        });

        // ------------------------------------------------------------ admin

        app.MapGet("/admin/api/workshop", async (string? status, HttpContext ctx) =>
        {
            if (await self.AdminAsync(ctx) is null)
                return Results.Json(new { error = "未登录" }, statusCode: 401);
            var rows = new List<object>();
            var sql = """
                select c.id, c.change_no, c.file_path, c.title, c.author_name, c.author_kind,
                       c.status, c.revision, c.updated_at, c.submitted_at,
                       (select count(*) from workshop_notifications n
                         where n.change_id=c.id and n.recipient_kind='admin' and n.read_at is null) as unread
                  from workshop_changes c
                """;
            if (!string.IsNullOrWhiteSpace(status)) sql += " where c.status = $1";
            sql += " order by c.updated_at desc limit 200";
            await using var cmd = self.Ds.CreateCommand(sql);
            if (!string.IsNullOrWhiteSpace(status)) cmd.Parameters.AddWithValue(status);
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                rows.Add(new
                {
                    id = rd.GetGuid(0), changeNo = rd.GetString(1), filePath = rd.GetString(2),
                    title = rd.GetString(3), author = rd.GetString(4), authorKind = rd.GetString(5),
                    status = rd.GetString(6), statusText = StatusText(rd.GetString(6)),
                    revision = rd.GetInt32(7), updatedAt = rd.GetDateTime(8),
                    submittedAt = rd.IsDBNull(9) ? (DateTime?)null : rd.GetDateTime(9),
                    unread = Convert.ToInt32(rd.GetInt64(10)),
                });
            return Results.Json(new { ok = true, items = rows });
        });

        app.MapGet("/admin/api/workshop/{id:guid}", async (Guid id, HttpContext ctx) =>
        {
            if (await self.AdminAsync(ctx) is null)
                return Results.Json(new { error = "未登录" }, statusCode: 401);
            var c = await self.GetChangeAsync(id);
            if (c is null) return Results.Json(new { error = "修改不存在" }, statusCode: 404);
            var revisions = new List<object>();
            await using (var cmd = self.Ds.CreateCommand("""
                select revision, sha256, created_at, validation_status, validation::text
                  from workshop_revisions where change_id = $1 order by revision desc limit 30
                """))
            {
                cmd.Parameters.AddWithValue(id);
                await using var rd = await cmd.ExecuteReaderAsync();
                while (await rd.ReadAsync())
                    revisions.Add(new
                    {
                        revision = rd.GetInt32(0), sha256 = rd.GetString(1), createdAt = rd.GetDateTime(2),
                        validationStatus = rd.GetString(3), validation = rd.IsDBNull(4) ? null : rd.GetString(4),
                    });
            }
            return Results.Json(new
            {
                ok = true, id = c.Id, changeNo = c.ChangeNo, filePath = c.FilePath, title = c.Title,
                author = c.AuthorName, authorKind = c.AuthorKind, authorEmail = c.AuthorEmail,
                status = c.Status, statusText = StatusText(c.Status), revision = c.Revision,
                content = c.Content, original = self.ReadSite(c.FilePath), validation = c.ValidationJson,
                submittedAt = c.SubmittedAt, reviewedAt = c.ReviewedAt, reviewedBy = c.ReviewedBy,
                reviewNote = c.ReviewNote, deployedAt = c.DeployedAt, revisions,
            });
        });

        app.MapPost("/admin/api/workshop/{id:guid}/review", async (Guid id, WorkshopReviewReq req, HttpContext ctx) =>
        {
            var admin = await self.AdminAsync(ctx);
            if (admin is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (admin.Role != "super")
                return Results.Json(new { error = "只有超级管理员可以复核和发布" }, statusCode: 403);

            var c = await self.GetChangeAsync(id);
            if (c is null) return Results.Json(new { error = "修改不存在" }, statusCode: 404);
            var action = (req.Action ?? "").Trim().ToLowerInvariant();
            if (action is not ("approve" or "reject" or "request_changes"))
                return Results.Json(new { error = "action 只能是 approve/reject/request_changes" }, statusCode: 400);

            var note = (req.Note ?? "").Trim();
            if (note.Length > 1000) note = note[..1000];
            var status = action switch
            {
                "approve" => "approved",
                "reject" => "rejected",
                _ => "needs_fix",
            };
            var deploy = action == "approve" && req.Deploy == true;
            if (deploy)
            {
                try
                {
                    await self.PublishAsync(c);
                    status = "deployed";
                }
                catch (Exception ex)
                {
                    await self.EventAsync(id, "deploy-failed", ex.Message, ctx);
                    return Results.Json(new { error = "审核已通过，但写入站点失败：" + ex.Message }, statusCode: 500);
                }
            }

            await using (var cmd = self.Ds.CreateCommand("""
                update workshop_changes
                   set status = $2, reviewed_at = now(), reviewed_by = $3, review_note = $4,
                       deployed_at = case when $2 = 'deployed' then now() else deployed_at end,
                       updated_at = now(), notified_review_at = now()
                 where id = $1
                """))
            {
                cmd.Parameters.AddWithValue(id);
                cmd.Parameters.AddWithValue(status);
                cmd.Parameters.AddWithValue(admin.Username);
                cmd.Parameters.AddWithValue((object?)note ?? DBNull.Value);
                await cmd.ExecuteNonQueryAsync();
            }

            var title = status switch
            {
                "deployed" => "修改已发布",
                "approved" => "修改已通过，等待发布",
                "rejected" => "修改未通过",
                _ => "修改需要继续调整",
            };
            await self.NotifyAsync(id, c.AuthorKind, c.AuthorId, title,
                note!.Length == 0 ? $"{c!.ChangeNo} {StatusText(status)}" : $"{c!.ChangeNo}：{note}");
            if (c.AuthorEmail is { Length: > 0 })
            {
                var (html, text) = MailTemplates.Notice(
                    title,
                    note.Length == 0 ? $"{c.ChangeNo} 的复核结果：{StatusText(status)}。" : note,
                    new[] { ("修改号", c.ChangeNo), ("文件", c.FilePath), ("结果", StatusText(status)) },
                    self.ChangeUrl(id), "查看修改");
                await self.SendAsync(c.AuthorEmail, $"[C2H6O] {title}：{c.ChangeNo}", html, text);
            }

            await self.EventAsync(id, "review-" + action, note, ctx);
            return Results.Json(new { ok = true, status, statusText = StatusText(status) });
        });

        app.MapGet("/admin/api/workshop/notifications", async (HttpContext ctx) =>
        {
            var admin = await self.AdminAsync(ctx);
            if (admin is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            var rows = new List<object>();
            await using var cmd = self.Ds.CreateCommand("""
                select n.id, n.change_id, n.title, n.body, n.read_at, n.created_at,
                       c.change_no, c.file_path
                  from workshop_notifications n join workshop_changes c on c.id = n.change_id
                 where n.recipient_kind='admin' and n.recipient_id=$1
                 order by n.created_at desc limit 60
                """);
            cmd.Parameters.AddWithValue(admin.Id.ToString());
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                rows.Add(new
                {
                    id = rd.GetInt64(0), changeId = rd.GetGuid(1), title = rd.GetString(2),
                    body = rd.GetString(3), readAt = rd.IsDBNull(4) ? (DateTime?)null : rd.GetDateTime(4),
                    createdAt = rd.GetDateTime(5), changeNo = rd.GetString(6), filePath = rd.GetString(7),
                });
            return Results.Json(new { ok = true, items = rows });
        });

        app.MapPost("/admin/api/workshop/notifications/read", async (HttpContext ctx) =>
        {
            var admin = await self.AdminAsync(ctx);
            if (admin is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            await using var cmd = self.Ds.CreateCommand("""
                update workshop_notifications set read_at = now()
                 where recipient_kind='admin' and recipient_id=$1 and read_at is null
                """);
            cmd.Parameters.AddWithValue(admin.Id.ToString());
            await cmd.ExecuteNonQueryAsync();
            return Results.Json(new { ok = true });
        });

        app.MapPost("/admin/api/workshop/contributors", async (WorkshopContributorReq req, HttpContext ctx) =>
        {
            var admin = await self.AdminAsync(ctx);
            if (admin is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            var name = (req.Name ?? "").Trim();
            if (name.Length is < 1 or > 40)
                return Results.Json(new { error = "名字 1~40 个字符" }, statusCode: 400);
            await using var cmd = self.Ds.CreateCommand("""
                insert into contributors (name, role, note, link) values ($1,$2,$3,$4)
                """);
            cmd.Parameters.AddWithValue(name);
            cmd.Parameters.AddWithValue((req.Role ?? "").Trim()[..Math.Min(40, (req.Role ?? "").Trim().Length)]);
            cmd.Parameters.AddWithValue((req.Note ?? "").Trim()[..Math.Min(300, (req.Note ?? "").Trim().Length)]);
            cmd.Parameters.AddWithValue((object?)(req.Link ?? "").Trim() ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync();
            return Results.Json(new { ok = true });
        });
    }

    private async Task PublishAsync(ChangeRow c)
    {
        var checks = WorkshopGuard.Validate(c.FilePath, c.Content);
        if (!WorkshopGuard.AllOk(checks))
            throw new InvalidOperationException("发布前静态检查没通过");

        var target = SiteFile(c.FilePath) ?? throw new InvalidOperationException("站点文件不在白名单");
        var backupDir = Path.Combine(_cfg.DataDir, "workshop", "backups");
        Directory.CreateDirectory(backupDir);
        if (File.Exists(target))
        {
            var safe = c.FilePath.Replace('/', '_');
            File.Copy(target, Path.Combine(backupDir, $"{safe}.{DateTime.UtcNow:yyyyMMddHHmmss}.bak"), true);
        }

        var tmp = target + ".ws-tmp-" + Guid.NewGuid().ToString("N")[..8];
        await File.WriteAllTextAsync(tmp, c.Content, new UTF8Encoding(false));
        File.Move(tmp, target, true);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(target, UnixFileMode.UserRead | UnixFileMode.UserWrite |
                                        UnixFileMode.GroupRead | UnixFileMode.OtherRead);
    }
}
