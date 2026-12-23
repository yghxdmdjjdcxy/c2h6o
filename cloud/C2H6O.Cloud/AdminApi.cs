using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Http.Features;
using Npgsql;
using NpgsqlTypes;

namespace C2H6O.Cloud;

public sealed record AdminRegisterReq(string Email, string Username, string Password, string? Ticket);
public sealed record AdminLoginReq(string Email, string Password);
public sealed record AdminVerdictReq(string Verdict);
public sealed record SampleDeleteReq(string? Cloud);
public sealed record CloudMkdirReq(string? Path, string? Name);
public sealed record CloudRenameReq(string? Path, string? Name);
public sealed record CloudDeleteReq(List<string>? Paths);
public sealed record RejectReq(string? Reason);
public sealed record BanReq(string? Ip, string? Reason, int? Minutes);
public sealed record AllowReq(string? Sha256, string? Note);
public sealed record FeedbackReq(string? Kind, string? Email, string? Subject, string? Body, string? Note);
public sealed record FpAdminReq(string? Action, string? Note);
public sealed record AdminPasswordReq(string? OldPassword, string? NewPassword);

/// <summary>
/// 管理后台。跟开放平台的账号体系完全是两套东西：独立表、独立 Cookie，
/// 而且要主管理员审核通过才生效 —— 否则任何人注册个号就能看全站数据。
/// </summary>
public sealed class AdminApi
{
    /// <summary>首个管理员。用这个邮箱注册直接拿超级权限，不需要别人审。</summary>
    public const string SuperEmail = "18088255969@163.com";

    private const string CookieName = "c2h6o_adm";
    private const int Pbkdf2Iterations = 120_000;
    private const string SiteUrl = "https://c2h6o-antivirus.ccwu.cc";
    private static readonly TimeSpan SessionTtl = TimeSpan.FromDays(3);

    private readonly NpgsqlDataSource _ds;
    private readonly IMailer _mail;
    private readonly string _dataDir;
    private static readonly ConcurrentDictionary<string, SampleDeleteJob> DeleteJobs = new();

    private sealed class SampleDeleteJob
    {
        private readonly object _sync = new();
        private readonly List<Dictionary<string, object?>> _steps = new();

        public string Id { get; } = Guid.NewGuid().ToString("N");
        public string Sha { get; }
        public bool DeleteCloud { get; }
        public string Name { get; set; } = "";
        public string State { get; private set; } = "running";
        public int Progress { get; private set; }
        public string CurrentStep { get; private set; } = "准备删除";
        public string? Error { get; private set; }
        public Dictionary<string, object?>? Result { get; private set; }
        public long UpdatedUnix { get; private set; } = DateTimeOffset.UtcNow.ToUnixTimeSeconds();

        public SampleDeleteJob(string sha, bool deleteCloud)
        {
            Sha = sha;
            DeleteCloud = deleteCloud;
        }

        private void Put(string key, string label, string state, string note, int progress)
        {
            lock (_sync)
            {
                var item = new Dictionary<string, object?>
                {
                    ["key"] = key, ["label"] = label, ["state"] = state, ["note"] = note,
                };
                var idx = _steps.FindIndex(x => (string?)x["key"] == key);
                if (idx >= 0) _steps[idx] = item; else _steps.Add(item);
                Progress = Math.Clamp(progress, 0, 100);
                CurrentStep = note.Length > 0 ? label + "：" + note : label;
                UpdatedUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            }
        }

        public void StartStep(string key, string label, int progress) => Put(key, label, "running", "", progress);
        public void FinishStep(string key, string label, string note, int progress) => Put(key, label, "ok", note, progress);

        public void Done(Dictionary<string, object?> result)
        {
            lock (_sync)
            {
                State = "done";
                Progress = 100;
                CurrentStep = "删除完成";
                Result = result;
                UpdatedUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            }
        }

        public void Fail(string message)
        {
            lock (_sync)
            {
                State = "failed";
                Error = message;
                CurrentStep = message;
                for (var i = _steps.Count - 1; i >= 0; i--)
                {
                    if ((string?)_steps[i]["state"] == "running")
                    {
                        _steps[i]["state"] = "fail";
                        _steps[i]["note"] = message;
                        break;
                    }
                }
                UpdatedUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            }
        }

        public Dictionary<string, object?> Snapshot()
        {
            lock (_sync)
            {
                return new Dictionary<string, object?>
                {
                    ["id"] = Id, ["sha"] = Sha, ["name"] = Name,
                    ["cloud"] = DeleteCloud ? "delete" : "keep",
                    ["state"] = State, ["progress"] = Progress, ["step"] = CurrentStep,
                    ["error"] = Error, ["result"] = Result,
                    ["steps"] = _steps.Select(x => new Dictionary<string, object?>(x)).ToList(),
                    ["updatedAt"] = UpdatedUnix,
                };
            }
        }
    }

    public AdminApi(Storage storage, IMailer mail)
    {
        _ds = storage.Ds;
        _mail = mail;
        _dataDir = storage.DataDir;

        var root = Environment.GetEnvironmentVariable("C2H6O_VAULT");
        VaultRoot = string.IsNullOrWhiteSpace(root)
            ? Path.Combine(storage.DataDir, "vault")
            : root;

        foreach (var lv in new[] { "malicious", "suspicious", "clean" })
            Directory.CreateDirectory(Path.Combine(VaultRoot, lv));
    }

    /// <summary>云病毒库根目录。挂到 Cloudrive / rclone / S3 挂载点时改 C2H6O_VAULT 即可。</summary>
    public string VaultRoot { get; }

    /// <summary>样本原文件路径：/data/samples/&lt;sha前两位&gt;/&lt;sha&gt;.bin</summary>
    private string? SamplePath(string sha)
    {
        if (sha.Length < 3) return null;
        var p = Path.Combine(_dataDir, "samples", sha[..2], sha + ".bin");
        return File.Exists(p) ? p : null;
    }

    private int RemoveVaultLinks(string sha)
    {
        var removed = 0;
        foreach (var lv in new[] { "malicious", "suspicious", "clean" })
        {
            try
            {
                var link = Path.Combine(VaultRoot, lv, sha + ".bin");
                if (File.Exists(link) || new FileInfo(link).LinkTarget is not null)
                {
                    File.Delete(link);
                    removed++;
                }
            }
            catch (Exception) { }
        }
        return removed;
    }

    /// <summary>
    /// 删除样本（可后台执行并提供进度）：可只删本地样本库并保留云端镜像，
    /// 也可连同云盘文件和 vault_mirror 索引一起删除。先删云端，云端失败就不动本地，方便重试。
    /// </summary>
    private async Task ExecuteSampleDeleteAsync(SampleDeleteJob job, string sha, Guid adminId, string? ip)
    {
        job.StartStep("lookup", "读取样本与云端镜像信息", 5);
        string? name = null, verdict = null, mirrorLevel = null;
        long mirrorBytes = 0;
        var hasMirror = false; var found = false;
        await using (var cmd = _ds.CreateCommand(
            """
            select s.name, s.verdict, m.level, m.bytes
              from samples s
              left join vault_mirror m on m.sha256 = s.sha256
             where s.sha256 = $1
            """))
        {
            cmd.Parameters.AddWithValue(sha);
            await using var rd = await cmd.ExecuteReaderAsync();
            if (await rd.ReadAsync())
            {
                found = true;
                name = rd.IsDBNull(0) ? null : rd.GetString(0);
                verdict = rd.IsDBNull(1) ? null : rd.GetString(1);
                hasMirror = !rd.IsDBNull(2);
                mirrorLevel = hasMirror ? rd.GetString(2) : null;
                mirrorBytes = hasMirror && !rd.IsDBNull(3) ? rd.GetInt64(3) : 0;
            }
        }
        if (!found)
        {
            job.Fail("样本不存在或已被删除");
            return;
        }
        job.Name = string.IsNullOrWhiteSpace(name) ? sha : name!;
        job.FinishStep("lookup", "读取样本与云端镜像信息",
            hasMirror ? $"已镜像到云盘 {mirrorLevel}" : "云端无镜像记录", 10);

        var cloudResult = "skipped";
        if (job.DeleteCloud)
        {
            job.StartStep("cloud", "删除云盘镜像文件", 25);
            if (hasMirror)
            {
                if (!Cloudrive.Enabled)
                {
                    job.Fail("云盘未配置，无法删除云端副本");
                    return;
                }
                var lv = !string.IsNullOrWhiteSpace(mirrorLevel) ? mirrorLevel! : (verdict ?? "");
                if (lv is not ("malicious" or "suspicious" or "clean"))
                {
                    job.Fail($"无法确定云盘目录等级（{lv}）");
                    return;
                }
                cloudResult = await Cloudrive.DeleteFileAsync(Cloudrive.PathOf(lv, sha));
                if (cloudResult is not ("ok" or "missing"))
                {
                    job.Fail("云盘删除失败：" + cloudResult);
                    return;
                }
                job.FinishStep("cloud", "删除云盘镜像文件",
                    cloudResult == "ok" ? "已从云盘移除" : "云端文件已不存在", 45);
            }
            else
            {
                cloudResult = "none";
                job.FinishStep("cloud", "删除云盘镜像文件", "云端没有该样本的镜像，跳过", 45);
            }
        }
        else
        {
            job.StartStep("cloud", "保留云端镜像", 30);
            job.FinishStep("cloud", "保留云端镜像",
                hasMirror ? "云端文件和索引保留，仍可从云盘取回" : "云端本来没有镜像", 45);
        }

        job.StartStep("local", "清理本地样本文件与样本库链接", 55);
        var localDeleted = false;
        if (sha.Length >= 3)
        {
            var local = Path.Combine(_dataDir, "samples", sha[..2], sha + ".bin");
            try
            {
                if (File.Exists(local))
                {
                    File.Delete(local);
                    localDeleted = true;
                }
            }
            catch (Exception ex)
            {
                job.Fail("本地样本文件删除失败：" + ex.Message);
                return;
            }
        }
        var links = RemoveVaultLinks(sha);
        try
        {
            var shots = Path.Combine(_dataDir, "sandbox", "shots", sha);
            if (Directory.Exists(shots)) Directory.Delete(shots, true);
        }
        catch (Exception) { }
        job.FinishStep("local", "清理本地样本文件与样本库链接",
            (localDeleted ? "已删除本地文件" : "本地文件不存在") +
            (links > 0 ? $"，清理 {links} 个样本库链接" : ""), 70);

        job.StartStep("record", "删除样本库记录", 80);
        int rows;
        await using (var cmd = _ds.CreateCommand("delete from samples where sha256 = $1"))
        {
            cmd.Parameters.AddWithValue(sha);
            rows = await cmd.ExecuteNonQueryAsync();
        }
        job.FinishStep("record", "删除样本库记录", $"移除 {rows} 条记录", 86);

        if (job.DeleteCloud)
        {
            job.StartStep("mirror", "清理云端镜像索引", 92);
            var n = await Cloudrive.ForgetAsync(_ds, sha);
            job.FinishStep("mirror", "清理云端镜像索引", $"移除 {n} 条镜像记录", 97);
        }
        else if (hasMirror)
        {
            job.StartStep("mirror", "保留云端镜像索引", 92);
            job.FinishStep("mirror", "保留云端镜像索引", "该样本计入云端保留", 97);
        }

        await AuditAsync(adminId, "delete-sample",
            $"{sha} cloud={(job.DeleteCloud ? "delete" : "keep")} cloudResult={cloudResult} rows={rows}",
            ip);
        job.Done(new Dictionary<string, object?>
        {
            ["sha"] = sha,
            ["name"] = job.Name,
            ["cloud"] = job.DeleteCloud ? "delete" : "keep",
            ["cloudResult"] = cloudResult,
            ["localDeleted"] = localDeleted,
            ["linksRemoved"] = links,
            ["rowsDeleted"] = rows,
            ["mirrorBytes"] = mirrorBytes,
        });
    }

    /// <summary>把一个等级的样本同步成 symlink 视图，返回链接总数。</summary>
    internal async Task<int> SyncVaultAsync(string level)
    {
        var dir = Path.Combine(VaultRoot, level);
        Directory.CreateDirectory(dir);

        var shas = new List<string>();
        await using (var cmd = _ds.CreateCommand(
            "select sha256 from samples where verdict = $1 order by last_seen desc limit 20000"))
        {
            cmd.Parameters.AddWithValue(level);
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync()) shas.Add(rd.GetString(0));
        }

        foreach (var sha in shas)
        {
            var link = Path.Combine(dir, sha + ".bin");
            try
            {
                if (File.Exists(link) || new FileInfo(link).LinkTarget is not null) continue;
                var src = SamplePath(sha);
                if (src is null) continue;
                File.CreateSymbolicLink(link, src);
            }
            catch (Exception)
            {
                // 单个链接失败不影响整体
            }
        }
        return shas.Count;
    }

    public async Task EnsureSchemaAsync()
    {
        const string sql = """
            create table if not exists admins (
                id          uuid primary key default gen_random_uuid(),
                email       text        not null,
                username    text        not null,
                pass_hash   text        not null,
                role        text        not null default 'admin',    -- super | admin
                status      text        not null default 'pending',  -- pending | active | rejected
                created_at  timestamptz not null default now(),
                approved_at timestamptz,
                approved_by text,
                last_login_at timestamptz,
                reject_reason text
            );
            create unique index if not exists admins_email_idx on admins (lower(email));
            alter table admins add column if not exists reject_reason text;
            alter table admins add column if not exists last_login_at timestamptz;

            create table if not exists admin_sessions (
                sid        char(64)    primary key,
                admin_id   uuid        not null references admins(id) on delete cascade,
                created_at timestamptz not null default now(),
                expires_at timestamptz not null
            );
            create index if not exists admin_sessions_admin_idx on admin_sessions (admin_id);


            create table if not exists allowlist (
                sha256     char(64) primary key,
                note       text,
                created_at timestamptz not null default now()
            );

            create table if not exists ip_bans (
                ip         text primary key,
                reason     text,
                created_by text,
                created_at timestamptz not null default now(),
                expires_at timestamptz
            );

            create table if not exists admin_audit (
                id         bigserial   primary key,
                admin_id   uuid,
                action     text        not null,
                detail     text,
                ip         text,
                created_at timestamptz not null default now()
            );
            create index if not exists admin_audit_at_idx on admin_audit (created_at desc);

            -- 访客/被封禁用户的申诉与反馈，落到后台统一看
            create table if not exists feedback (
                id         bigserial   primary key,
                ip         text,
                email      text,
                kind       text        not null default 'appeal',   -- appeal | bug | other | mail
                subject    text,
                body       text        not null,
                handled    boolean     not null default false,
                handled_by text,
                handled_at timestamptz,
                note       text,
                created_at timestamptz not null default now()
            );
            alter table feedback add column if not exists message_id text;
            create unique index if not exists feedback_message_id_idx on feedback (message_id);
            create index if not exists feedback_at_idx on feedback (created_at desc);
            create index if not exists feedback_open_idx on feedback (handled) where handled = false;
            """;
        await using var cmd = _ds.CreateCommand(sql);
        await cmd.ExecuteNonQueryAsync();
    }

    // ---------------------------------------------------------------- helpers

    private static string HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var key = Rfc2898DeriveBytes.Pbkdf2(password, salt, Pbkdf2Iterations,
                                            HashAlgorithmName.SHA256, 32);
        return $"pbkdf2-sha256${Pbkdf2Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(key)}";
    }

    private static bool VerifyPassword(string password, string stored)
    {
        var parts = stored.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256") return false;
        if (!int.TryParse(parts[1], out var iterations)) return false;
        var salt = Convert.FromBase64String(parts[2]);
        var expected = Convert.FromBase64String(parts[3]);
        var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iterations,
                                               HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    private static string Sha256Hex(string raw) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant();

    private sealed record AdminRow(Guid Id, string Email, string Username, string Role, string Status);

    private async Task<AdminRow?> SessionAdminAsync(HttpContext ctx)
    {
        var sid = ctx.Request.Cookies[CookieName];
        if (string.IsNullOrEmpty(sid) || sid.Length != 64) return null;

        await using var cmd = _ds.CreateCommand(
            """
            select a.id, a.email, a.username, a.role, a.status
              from admin_sessions s
              join admins a on a.id = s.admin_id
             where s.sid = $1 and s.expires_at > now() and a.status = 'active'
            """);
        cmd.Parameters.AddWithValue(Sha256Hex(sid));
        await using var rd = await cmd.ExecuteReaderAsync();
        if (!await rd.ReadAsync()) return null;
        return new AdminRow(rd.GetGuid(0), rd.GetString(1), rd.GetString(2), rd.GetString(3), rd.GetString(4));
    }

    private void SetCookie(HttpContext ctx, string sid) =>
        ctx.Response.Cookies.Append(CookieName, sid, new CookieOptions
        {
            HttpOnly = true,
            SameSite = SameSiteMode.Lax,
            Secure = Net.IsHttps(ctx),
            Path = "/",
            MaxAge = SessionTtl,
        });

    private async Task AuditAsync(Guid? adminId, string action, string? detail, string? ip)
    {
        try
        {
            await using var cmd = _ds.CreateCommand(
                "insert into admin_audit (admin_id, action, detail, ip) values ($1, $2, $3, $4)");
            cmd.Parameters.AddWithValue((object?)adminId ?? DBNull.Value);
            cmd.Parameters.AddWithValue(action);
            cmd.Parameters.AddWithValue((object?)detail ?? DBNull.Value);
            cmd.Parameters.AddWithValue((object?)ip ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync();
        }
        catch (NpgsqlException)
        {
            // 审计失败不能拖垮主流程
        }
    }

    /// <summary>VM 运行时截图的落盘根目录。</summary>
    public const string ShotsRoot = "/data/sandbox/shots";

    private static bool ShotsOk(string sha) =>
        sha.Length == 64 && sha.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));


    /// <summary>nginx 的 geo 从这个文件读名单。</summary>
    public const string BanMapPath = "/etc/nginx/c2h6o-ban.map";

    /// <summary>把库里的名单落到 nginx map 文件并 reload，返回生效条数。</summary>
    internal async Task<int> SyncBanMapAsync()
    {
        var ips = new List<string>();
        await using (var cmd = _ds.CreateCommand(
            """
            delete from ip_bans where expires_at is not null and expires_at <= now();
            select ip from ip_bans order by created_at desc;
            """))
        {
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync()) ips.Add(rd.GetString(0));
        }

        var txt = "# C2H6O 后台生成，勿手改\n" +
                  string.Join("\n", ips.Select(x => x + " 1;")) + "\n";
        try
        {
            await File.WriteAllTextAsync(BanMapPath, txt);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[ban] 写 map 失败: {ex.Message}");
            return ips.Count;
        }

        // reload 交给 systemd 的 c2h6o-ban.path 监听文件变更触发
        return ips.Count;
    }

    private async Task<List<string>> SuperEmailsAsync()
    {
        var list = new List<string>();
        await using var cmd = _ds.CreateCommand(
            "select email from admins where role = 'super' and status = 'active'");
        await using var rd = await cmd.ExecuteReaderAsync();
        while (await rd.ReadAsync()) list.Add(rd.GetString(0));
        if (list.Count == 0) list.Add(SuperEmail);   // 还没人注册时，通知落到预置地址
        return list;
    }

    // ---------------------------------------------------------------- endpoints

    public static void MapAdminApi(WebApplication app)
    {
        var self = app.Services.GetRequiredService<AdminApi>();
        var scanner = app.Services.GetRequiredService<SecurityScanService>();

        app.MapPost("/admin/api/register", async (AdminRegisterReq req, Captcha captcha, HttpContext ctx) =>
        {
            var email = (req.Email ?? "").Trim().ToLowerInvariant();
            var user = (req.Username ?? "").Trim();
            if (email.Length < 5 || !email.Contains('@'))
                return Results.Json(new { error = "邮箱不对" }, statusCode: 400);
            if (user.Length < 2 || user.Length > 24)
                return Results.Json(new { error = "用户名 2~24 个字符" }, statusCode: 400);
            if ((req.Password ?? "").Length < 10)
                return Results.Json(new { error = "密码至少 10 位" }, statusCode: 400);
            if (!captcha.ConsumeTicket(req.Ticket))
                return Results.Json(new { error = "人机验证没过或者过期了", code = "captcha" }, statusCode: 400);

            // 预置邮箱只在「库里还没有在任超级管理员」时做一次性引导；
            // 已有超管后它和普通邮箱一样走申请审核（重复邮箱会 409），
            // 避免公开仓库里写死的邮箱变成任何人可自助提权的后门。
            var hasSuper = false;
            await using (var chk = self._ds.CreateCommand(
                "select exists(select 1 from admins where role = 'super' and status = 'active')"))
                hasSuper = (bool)(await chk.ExecuteScalarAsync())!;
            var isSuper = email == SuperEmail && !hasSuper;
            var hash = HashPassword(req.Password!);

            try
            {
                await using var cmd = self._ds.CreateCommand(
                    """
                    insert into admins (email, username, pass_hash, role, status, approved_at, approved_by)
                    values ($1, $2, $3, $4, $5, $6, $7)
                    returning id
                    """);
                cmd.Parameters.AddWithValue(email);
                cmd.Parameters.AddWithValue(user);
                cmd.Parameters.AddWithValue(hash);
                cmd.Parameters.AddWithValue(isSuper ? "super" : "admin");
                cmd.Parameters.AddWithValue(isSuper ? "active" : "pending");
                cmd.Parameters.AddWithValue(isSuper ? DateTime.UtcNow : DBNull.Value);
                cmd.Parameters.AddWithValue(isSuper ? "bootstrap" : DBNull.Value);
                var id = (Guid)(await cmd.ExecuteScalarAsync())!;

                await self.AuditAsync(id, "register", $"{email} as {(isSuper ? "super" : "admin")}",
                                      Net.ClientIp(ctx));

                if (!isSuper)
                {
                    foreach (var to in await self.SuperEmailsAsync())
                    {
                        try
                        {
                            var (mh, mt) = MailTemplates.AdminApply(
                                email, user,
                                DateTime.UtcNow.AddHours(8).ToString("yyyy-MM-dd HH:mm"),
                                Net.ClientIp(ctx) ?? "未知");
                            await self._mail.SendAsync(to, $"[C2H6O] 新的管理员申请：{user}", mh, mt);
                        }
                        catch (Exception)
                        {
                            // 邮件挂了不影响注册本身
                        }
                    }
                }

                return Results.Json(new
                {
                    ok = true,
                    status = isSuper ? "active" : "pending",
                    message = isSuper
                        ? "超级管理员已激活，可以直接登录"
                        : "申请已提交，等主管理员审核通过后会发邮件通知你",
                });
            }
            catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
            {
                return Results.Json(new { error = "这个邮箱已经申请过了" }, statusCode: 409);
            }
        });

        app.MapPost("/admin/api/login", async (AdminLoginReq req, Captcha captcha, HttpContext ctx) =>
        {
            var email = (req.Email ?? "").Trim().ToLowerInvariant();
            await using var cmd = self._ds.CreateCommand(
                "select id, username, pass_hash, role, status from admins where lower(email) = $1");
            cmd.Parameters.AddWithValue(email);
            await using var rd = await cmd.ExecuteReaderAsync();
            if (!await rd.ReadAsync())
                return Results.Json(new { error = "邮箱或密码不对" }, statusCode: 401);

            var id = rd.GetGuid(0);
            var username = rd.GetString(1);
            var passHash = rd.GetString(2);
            var role = rd.GetString(3);
            var status = rd.GetString(4);

            if (!VerifyPassword(req.Password ?? "", passHash))
                return Results.Json(new { error = "邮箱或密码不对" }, statusCode: 401);
            if (status == "pending")
                return Results.Json(new { error = "还在等主管理员审核", code = "pending" }, statusCode: 403);
            if (status != "active")
                return Results.Json(new { error = "这个管理员账号已被拒绝或停用", code = status }, statusCode: 403);

            var sid = Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();
            await using (var ins = self._ds.CreateCommand(
                "insert into admin_sessions (sid, admin_id, expires_at) values ($1, $2, now() + interval '3 days')"))
            {
                ins.Parameters.AddWithValue(Sha256Hex(sid));
                ins.Parameters.AddWithValue(id);
                await ins.ExecuteNonQueryAsync();
            }
            await using (var touch = self._ds.CreateCommand("update admins set last_login_at = now() where id = $1"))
            {
                touch.Parameters.AddWithValue(id);
                await touch.ExecuteNonQueryAsync();
            }

            self.SetCookie(ctx, sid);
            await self.AuditAsync(id, "login", null, Net.ClientIp(ctx));
            return Results.Json(new { ok = true, username, role });
        });

        app.MapPost("/admin/api/logout", async (HttpContext ctx) =>
        {
            var sid = ctx.Request.Cookies[CookieName];
            if (!string.IsNullOrEmpty(sid) && sid.Length == 64)
            {
                await using var cmd = self._ds.CreateCommand("delete from admin_sessions where sid = $1");
                cmd.Parameters.AddWithValue(Sha256Hex(sid));
                await cmd.ExecuteNonQueryAsync();
            }
            ctx.Response.Cookies.Delete(CookieName, new CookieOptions { Path = "/" });
            return Results.Json(new { ok = true });
        });

        app.MapGet("/admin/api/me", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            return me is null
                ? Results.Json(new { error = "未登录" }, statusCode: 401)
                : Results.Json(new { ok = true, email = me.Email, username = me.Username, role = me.Role });
        });

        // 管理员改自己的密码：要先验旧密码，改完把其它设备上的会话踢掉
        app.MapPost("/admin/api/password", async (AdminPasswordReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var oldPw = req.OldPassword ?? "";
            var newPw = req.NewPassword ?? "";
            if (newPw.Length < 10) return Results.Json(new { error = "新密码至少 10 位" }, statusCode: 400);
            if (newPw == oldPw) return Results.Json(new { error = "新旧密码不能一样" }, statusCode: 400);

            string? stored;
            await using (var chk = self._ds.CreateCommand("select pass_hash from admins where id = $1"))
            {
                chk.Parameters.AddWithValue(me.Id);
                stored = (string?)await chk.ExecuteScalarAsync();
            }
            if (stored is null || !VerifyPassword(oldPw, stored))
                return Results.Json(new { error = "旧密码不对" }, statusCode: 401);

            await using (var upd = self._ds.CreateCommand("update admins set pass_hash = $1 where id = $2"))
            {
                upd.Parameters.AddWithValue(HashPassword(newPw));
                upd.Parameters.AddWithValue(me.Id);
                await upd.ExecuteNonQueryAsync();
            }

            var sid = ctx.Request.Cookies[CookieName] ?? "";
            await using (var kick = self._ds.CreateCommand(
                "delete from admin_sessions where admin_id = $1 and sid <> $2"))
            {
                kick.Parameters.AddWithValue(me.Id);
                kick.Parameters.AddWithValue(Sha256Hex(sid));
                await kick.ExecuteNonQueryAsync();
            }

            await self.AuditAsync(me.Id, "password_change", null, Net.ClientIp(ctx));
            return Results.Json(new { ok = true });
        });

        // 超级管理员重置某个开放平台账号的密码（不验旧密码，改完踢掉该账号所有会话）
        app.MapPost("/admin/api/accounts/{id:guid}/password", async (Guid id, AdminPasswordReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (me.Role != "super") return Results.Json(new { error = "只有超级管理员能重置" }, statusCode: 403);

            var pw = req.NewPassword ?? "";
            if (pw.Length < 10) return Results.Json(new { error = "新密码至少 10 位" }, statusCode: 400);

            string? email;
            await using (var upd = self._ds.CreateCommand(
                "update accounts set pass_hash = $1 where id = $2 returning email"))
            {
                upd.Parameters.AddWithValue(HashPassword(pw));
                upd.Parameters.AddWithValue(id);
                email = (string?)await upd.ExecuteScalarAsync();
            }
            if (email is null) return Results.Json(new { error = "没有这个账号" }, statusCode: 404);

            await using (var kick = self._ds.CreateCommand("delete from sessions where account_id = $1"))
            {
                kick.Parameters.AddWithValue(id);
                await kick.ExecuteNonQueryAsync();
            }

            await self.AuditAsync(me.Id, "account_password_reset", email, Net.ClientIp(ctx));
            return Results.Json(new { ok = true, email });
        });

        // ---- 网站安全扫描（管理后台）
        // 只做被动体检：爬同源页面、读响应头、探测常见泄露文件；不发送注入/爆破 payload。
        app.MapGet("/admin/api/security/target", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            return Results.Json(new { ok = true, baseUrl = scanner.DefaultTarget, targets = scanner.Targets, note = "支持本站与同学网站" });
        });

        app.MapPost("/admin/api/security/scan", async (SecurityScanReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            if (!scanner.Start(req.BaseUrl, out var error))
                return Results.Json(new { error }, statusCode: 409);

            await self.AuditAsync(me.Id, "security-scan-start", req.BaseUrl,
                Net.ClientIp(ctx));
            return Results.Json(new { ok = true, started = true });
        });

        app.MapGet("/admin/api/security/status", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            return Results.Json(scanner.Status());
        });

        // ---- 审核（仅超级管理员）

        app.MapGet("/admin/api/pending", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null || me.Role != "super") return Results.Json(new { error = "没权限" }, statusCode: 403);

            var rows = new List<object>();
            await using var cmd = self._ds.CreateCommand(
                """
                select id, email, username, created_at
                  from admins where status = 'pending' order by created_at
                """);
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                rows.Add(new { id = rd.GetGuid(0), email = rd.GetString(1), username = rd.GetString(2),
                               createdAt = rd.GetDateTime(3).ToString("yyyy-MM-dd HH:mm") });
            return Results.Json(new { ok = true, items = rows });
        });

        app.MapPost("/admin/api/approve/{id:guid}", async (Guid id, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null || me.Role != "super") return Results.Json(new { error = "没权限" }, statusCode: 403);

            string? email = null, user = null;
            await using (var cmd = self._ds.CreateCommand(
                "update admins set status = 'active', approved_at = now(), approved_by = $2 where id = $1 and status = 'pending' returning email, username"))
            {
                cmd.Parameters.AddWithValue(id);
                cmd.Parameters.AddWithValue(me.Email);
                await using var rd = await cmd.ExecuteReaderAsync();
                if (await rd.ReadAsync()) { email = rd.GetString(0); user = rd.GetString(1); }
            }
            if (email is null) return Results.Json(new { error = "没有这个待审申请" }, statusCode: 404);

            try
            {
                var (ah, at) = MailTemplates.AdminApproved(email, user ?? email);
                await self._mail.SendAsync(email, "[C2H6O] 管理员申请已通过", ah, at);
            }
            catch (Exception) { }

            await self.AuditAsync(me.Id, "approve", email, Net.ClientIp(ctx));
            return Results.Json(new { ok = true, email, username = user ?? email });
        });

        app.MapPost("/admin/api/reject/{id:guid}", async (Guid id, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null || me.Role != "super") return Results.Json(new { error = "没权限" }, statusCode: 403);

            string? reason = null;
            try
            {
                if (ctx.Request.ContentLength is > 0)
                {
                    var body = await System.Text.Json.JsonSerializer.DeserializeAsync<RejectReq>(
                        ctx.Request.Body, new System.Text.Json.JsonSerializerOptions { PropertyNameCaseInsensitive = true });
                    reason = body?.Reason;
                }
            }
            catch (Exception) { }

            await using var cmd = self._ds.CreateCommand(
                """
                update admins set status = 'rejected', approved_by = $2, reject_reason = $3
                 where id = $1 and status = 'pending'
                returning email, username
                """);
            cmd.Parameters.AddWithValue(id);
            cmd.Parameters.AddWithValue(me.Email);
            cmd.Parameters.AddWithValue((object?)reason ?? DBNull.Value);

            string? mailTo = null, mailUser = null;
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                if (await rd.ReadAsync())
                {
                    mailTo = rd.GetString(0);
                    mailUser = rd.GetString(1);
                }
            }

            await self.AuditAsync(me.Id, "reject", $"{mailTo ?? id.ToString()} {reason}".Trim(),
                                  Net.ClientIp(ctx));

            if (mailTo is not null)
            {
                try
                {
                    var (rh, rt) = MailTemplates.AdminRejected(mailTo, mailUser ?? mailTo, reason ?? "");
                    await self._mail.SendAsync(mailTo, "[C2H6O] 管理员申请未通过", rh, rt);
                }
                catch (Exception) { }
            }

            return Results.Json(new { ok = mailTo is not null });
        });


        // ---- 云病毒库（只读）
        // 不复制文件：samples 里每个样本只落一份盘，按 sha 前两位分目录。
        // 库里按危险等级建 symlink 视图，既满足"每个等级一个库"，
        // 又不会把同一个样本存三份。外部同步工具（rclone / 挂载盘）也能直接读这个目录。

        app.MapGet("/admin/api/vault", async (string? level, string? q, int? limit, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var lv = string.IsNullOrWhiteSpace(level) ? "malicious" : level.Trim().ToLowerInvariant();
            if (lv is not ("malicious" or "suspicious" or "clean" or "all"))
                return Results.Json(new { error = "level 只能是 malicious / suspicious / clean / all" }, statusCode: 400);

            var take = Math.Clamp(limit ?? 60, 1, 500);
            var kw = (q ?? "").Trim();

            await using var cmd = self._ds.CreateCommand(
                """
                select sha256, name, size, verdict, score, tier, source,
                       first_seen, last_seen, sandbox_status
                  from samples
                 where ($1 = 'all' or verdict = $1)
                   and ($2 = '' or sha256 like $2 || '%' or coalesce(name,'') ilike '%' || $2 || '%')
                 order by last_seen desc
                 limit $3
                """);
            cmd.Parameters.AddWithValue(lv);
            cmd.Parameters.AddWithValue(kw);
            cmd.Parameters.AddWithValue(take);

            var rows = new List<object>();
            var missing = 0;
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                while (await rd.ReadAsync())
                {
                    var sha = rd.GetString(0);
                    var src = self.SamplePath(sha);
                    var exists = src is not null && File.Exists(src);
                    if (!exists) missing++;
                    rows.Add(new
                    {
                        sha256 = sha,
                        name = rd.IsDBNull(1) ? null : rd.GetString(1),
                        size = rd.GetInt64(2),
                        verdict = rd.IsDBNull(3) ? "unknown" : rd.GetString(3),
                        score = rd.IsDBNull(4) ? (int?)null : rd.GetInt32(4),
                        tier = rd.IsDBNull(5) ? null : rd.GetString(5),
                        source = rd.IsDBNull(6) ? null : rd.GetString(6),
                        firstSeen = rd.GetDateTime(7).ToString("MM-dd HH:mm"),
                        lastSeen = rd.GetDateTime(8).ToString("MM-dd HH:mm"),
                        sandbox = rd.IsDBNull(9) ? null : rd.GetString(9),
                        stored = exists,
                    });
                }
            }

            return Results.Json(new
            {
                ok = true,
                level = lv,
                root = self.VaultRoot,
                items = rows,
                missing,
            });
        });

        // 把某个等级的样本同步成 symlink 视图（幂等，重复调用无副作用）
        app.MapPost("/admin/api/vault/sync", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var report = new Dictionary<string, int>();
            foreach (var lv in new[] { "malicious", "suspicious", "clean" })
                report[lv] = await self.SyncVaultAsync(lv);

            await self.AuditAsync(me.Id, "vault-sync",
                string.Join(", ", report.Select(kv => $"{kv.Key}={kv.Value}")),
                Net.ClientIp(ctx));

            return Results.Json(new { ok = true, linked = report, root = self.VaultRoot });
        });

        // 云盘（Cloudreve）镜像状态：多少样本已经进云盘、还有多少在排队
        app.MapGet("/admin/api/vault/cloudrive", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            return Results.Json(await Cloudrive.StatusAsync(self._ds));
        });

        // 清理云端孤儿镜像（样本库已删除但 vault_mirror 还留着的记录）：删除云端文件 + 索引，让镜像数回到 X/X
        app.MapPost("/admin/api/vault/cloudrive/prune", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (!Cloudrive.Enabled)
                return Results.Json(new { error = "云盘未配置，检查 C2H6O_CDRIVE_URL / USER / PASS" }, statusCode: 400);

            var r = await Cloudrive.PruneOrphansAsync(self._ds, self.VaultRoot);
            await self.AuditAsync(me.Id, "vault-cloudrive-prune",
                $"removed={r.Removed} failed={r.Failed} missing={r.Missing} bytes={r.Bytes}",
                Net.ClientIp(ctx));
            var after = await Cloudrive.StatusAsync(self._ds);
            return Results.Json(new
            {
                ok = r.Failed == 0,
                removed = r.Removed,
                failed = r.Failed,
                missing = r.Missing,
                bytes = r.Bytes,
                errors = r.Errors,
                after,
            });
        });

        // 手动催一次镜像，不等后台那 90 秒一轮
        app.MapPost("/admin/api/vault/cloudrive/sync", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (!Cloudrive.Enabled)
                return Results.Json(new { error = "云盘未配置，检查 C2H6O_CDRIVE_URL / USER / PASS" }, statusCode: 400);

            var (ok, fail, skip) = await Cloudrive.MirrorOnceAsync(self._ds, self._dataDir, 8);
            await self.AuditAsync(me.Id, "vault-cloudrive-sync", $"ok={ok} fail={fail} skip={skip}",
                Net.ClientIp(ctx));
            return Results.Json(new { ok, fail, skip });
        });

        // ================= 云端快速管理（Cloudreve 文件管理，只有超级管理员能访问） =================

        // ClamAV 本地签名引擎状态（仅超级管理员）
        app.MapGet("/admin/api/clamav/status", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (me.Role != "super")
                return Results.Json(new { error = "只有超级管理员能查看 ClamAV 引擎状态" }, statusCode: 403);
            var st = await ClamAv.StatusAsync(self._ds);
            return Results.Json(new
            {
                ok = st.Online,
                enabled = st.Enabled,
                online = st.Online,
                mode = st.Mode,
                version = st.Version,
                dbVersion = st.DbVersion,
                dbDate = st.DbDate,
                dbUpdatedAt = st.DbUpdatedAt,
                latencyMs = st.LatencyMs,
                error = st.Error,
                scanned = st.Scanned,
                hit = st.Hit,
                errors = st.Errors,
            });
        });

        // 供 nginx auth_request 使用：只有超级管理员会话返回 200
        app.MapGet("/admin/api/cloud/authcheck", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.StatusCode(401);
            if (me.Role != "super") return Results.StatusCode(403);
            return Results.Json(new { ok = true });
        });

        // 列目录 + 容量
        app.MapGet("/admin/api/cloud/list", async (string? path, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (me.Role != "super")
                return Results.Json(new { error = "只有超级管理员能访问云端快速管理" }, statusCode: 403);

            var norm = Cloudrive.NormPath(path);
            if (norm is null) return Results.Json(new { error = "路径不合法" }, statusCode: 400);
            var l = await Cloudrive.ListAsync(norm);
            return Results.Json(new
            {
                ok = l.Ok,
                error = l.Error,
                code = l.Code,
                path = l.Path,
                parent = l.Parent,
                used = l.Used,
                total = l.Total,
                truncated = l.Truncated,
                files = l.Files.Select(f => new
                {
                    name = f.Name,
                    type = f.Type,
                    size = f.Size,
                    path = f.Path,
                    updatedAt = f.UpdatedAt,
                }),
            });
        });

        // 新建文件夹
        app.MapPost("/admin/api/cloud/mkdir", async (CloudMkdirReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (me.Role != "super")
                return Results.Json(new { error = "只有超级管理员能访问云端快速管理" }, statusCode: 403);

            var parent = Cloudrive.NormPath(req.Path);
            var name = Cloudrive.NormName(req.Name);
            if (parent is null || name is null)
                return Results.Json(new { error = "文件夹名称不合法" }, statusCode: 400);
            var full = parent.Length == 0 ? name : parent + "/" + name;
            if (full.Length > 1024) return Results.Json(new { error = "路径过长" }, statusCode: 400);

            var (ok, err) = await Cloudrive.CreateFolderAsync(parent, name);
            if (!ok) return Results.Json(new { error = err ?? "新建文件夹失败" }, statusCode: 502);
            await self.AuditAsync(me.Id, "cloud-mkdir", full, Net.ClientIp(ctx));
            return Results.Json(new { ok = true, path = full });
        });

        // 重命名（文件/文件夹）
        app.MapPost("/admin/api/cloud/rename", async (CloudRenameReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (me.Role != "super")
                return Results.Json(new { error = "只有超级管理员能访问云端快速管理" }, statusCode: 403);

            var path = Cloudrive.NormPath(req.Path);
            var name = Cloudrive.NormName(req.Name);
            if (string.IsNullOrEmpty(path) || name is null)
                return Results.Json(new { error = "路径或新名称不合法" }, statusCode: 400);

            var (ok, err) = await Cloudrive.RenameAsync(path, name);
            if (!ok) return Results.Json(new { error = err ?? "重命名失败" }, statusCode: 502);
            var parent = path.Contains('/') ? path[..path.LastIndexOf('/')] : "";
            var newPath = parent.Length == 0 ? name : parent + "/" + name;
            await self.AuditAsync(me.Id, "cloud-rename", $"{path} -> {newPath}", Net.ClientIp(ctx));
            return Results.Json(new { ok = true, path = newPath });
        });

        // 删除（硬删除，直接进回收站前就跳过软删）
        app.MapPost("/admin/api/cloud/delete", async (CloudDeleteReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (me.Role != "super")
                return Results.Json(new { error = "只有超级管理员能访问云端快速管理" }, statusCode: 403);

            var raw = req.Paths ?? new List<string>();
            if (raw.Count == 0 || raw.Count > 100)
                return Results.Json(new { error = "一次请提供 1–100 个路径" }, statusCode: 400);
            var paths = new List<string>();
            foreach (var p in raw)
            {
                var norm = Cloudrive.NormPath(p);
                if (string.IsNullOrEmpty(norm))
                    return Results.Json(new { error = "待删除路径不合法" }, statusCode: 400);
                paths.Add(norm);
            }

            var (ok, err) = await Cloudrive.DeleteManyAsync(paths);
            if (!ok) return Results.Json(new { error = err ?? "删除失败" }, statusCode: 502);
            await self.AuditAsync(me.Id, "cloud-delete", string.Join(",", paths.Take(10)), Net.ClientIp(ctx));
            return Results.Json(new { ok = true, count = paths.Count });
        });

        // 上传文件（原始请求体，前端 fetch body 直接传 File；最多 512 MB）
        app.MapPost("/admin/api/cloud/upload", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (me.Role != "super")
                return Results.Json(new { error = "只有超级管理员能访问云端快速管理" }, statusCode: 403);

            var parent = Cloudrive.NormPath(ctx.Request.Query["path"].ToString());
            var name = Cloudrive.NormName(ctx.Request.Query["name"].ToString());
            if (parent is null || name is null)
                return Results.Json(new { error = "上传目录或文件名不合法" }, statusCode: 400);
            var target = parent.Length == 0 ? name : parent + "/" + name;
            if (target.Length > 1024) return Results.Json(new { error = "路径过长" }, statusCode: 400);
            if (!Cloudrive.Enabled)
                return Results.Json(new { error = "云盘未配置" }, statusCode: 400);

            const long maxBytes = 512L * 1024 * 1024;
            var sizeFeature = ctx.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (sizeFeature is not null && !sizeFeature.IsReadOnly)
                sizeFeature.MaxRequestBodySize = maxBytes + 1;

            var tmp = Path.Combine(Path.GetTempPath(), "c2h6o-cloud-up-" + Guid.NewGuid().ToString("N"));
            long total = 0;
            try
            {
                await using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None,
                                 1 << 20, FileOptions.Asynchronous))
                {
                    var buf = new byte[1 << 16];
                    int n;
                    while ((n = await ctx.Request.Body.ReadAsync(buf, ctx.RequestAborted)) > 0)
                    {
                        total += n;
                        if (total > maxBytes)
                            return Results.Json(new { error = "文件超过 512 MB 上限" }, statusCode: 413);
                        await fs.WriteAsync(buf.AsMemory(0, n), ctx.RequestAborted);
                    }
                }

                var r = await Cloudrive.PutFileAsync(target, tmp);
                if (r == "ok")
                {
                    await self.AuditAsync(me.Id, "cloud-upload", $"{target} bytes={total}", Net.ClientIp(ctx));
                    return Results.Json(new { ok = true, path = target, size = total });
                }
                if (r == "exists")
                    return Results.Json(new { error = "同名文件已存在，未覆盖" }, statusCode: 409);
                return Results.Json(new { error = "上传到云盘失败：" + r }, statusCode: 502);
            }
            catch (Exception ex)
            {
                return Results.Json(new { error = "上传失败：" + ex.Message }, statusCode: 500);
            }
            finally
            {
                try { if (File.Exists(tmp)) File.Delete(tmp); } catch (Exception) { }
            }
        });

        // 下载（服务端代取签名地址再流式转发，浏览器不需要知道 Cloudreve 内网地址）
        app.MapGet("/admin/api/cloud/download", async (string? path, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (me.Role != "super")
                return Results.Json(new { error = "只有超级管理员能访问云端快速管理" }, statusCode: 403);

            var norm = Cloudrive.NormPath(path);
            if (string.IsNullOrEmpty(norm))
                return Results.Json(new { error = "缺少文件路径" }, statusCode: 400);

            var (dl, err) = await Cloudrive.OpenDownloadAsync(norm);
            if (dl is null) return Results.Json(new { error = err ?? "下载失败" }, statusCode: 404);
            using (dl.Response)
            {
                var fileName = norm.Split('/')[^1];
                ctx.Response.ContentType = "application/octet-stream";
                ctx.Response.Headers["Content-Disposition"] = new Microsoft.Net.Http.Headers.ContentDispositionHeaderValue("attachment")
                {
                    FileNameStar = fileName,
                }.ToString();
                ctx.Response.Headers["Cache-Control"] = "no-store";
                if (dl.Length >= 0) ctx.Response.ContentLength = dl.Length;
                await dl.Response.Content.CopyToAsync(ctx.Response.Body, ctx.RequestAborted);
            }
            await self.AuditAsync(me.Id, "cloud-download", norm, Net.ClientIp(ctx));
            return Results.Empty;
        });

        // 清空 Cloudreve 回收站
        app.MapPost("/admin/api/cloud/trash/empty", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (me.Role != "super")
                return Results.Json(new { error = "只有超级管理员能访问云端快速管理" }, statusCode: 403);
            var (ok, err) = await Cloudrive.EmptyTrashAsync();
            if (!ok) return Results.Json(new { error = err ?? "清空回收站失败" }, statusCode: 502);
            await self.AuditAsync(me.Id, "cloud-trash-empty", null, Net.ClientIp(ctx));
            return Results.Json(new { ok = true });
        });

        // 打包下载：一个样本一个文件夹，里面是本体 + sha256.txt + 带运行截图的 report.html
        app.MapGet("/admin/api/vault/pack", async (string? level, int? limit, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var lv = string.IsNullOrWhiteSpace(level) ? "malicious" : level.Trim().ToLowerInvariant();
            if (lv is not ("malicious" or "suspicious" or "clean" or "all"))
                return Results.Json(new { error = "level 只能是 malicious / suspicious / clean / all" }, statusCode: 400);

            var items = await VaultPack.LoadAsync(self._ds, lv, limit ?? 60);
            if (items.Count == 0)
                return Results.Json(new { error = "这个等级下还没有可打包的样本" }, statusCode: 404);

            // 整包加密：口令由前端随机生成（6 位，数字/字母/符号混合），这里只负责校验和落地
            var pw = (ctx.Request.Query["pw"].ToString() ?? "").Trim();
            if (pw.Length is < 6 or > 32)
                return Results.Json(new { error = "打包需要 6–32 位解压密码，请带 ?pw= 参数" }, statusCode: 400);

            var stamp = DateTime.Now.ToString("yyyyMMdd-HHmm");
            // ZipArchive 是同步写的，这个响应里单独放开，别去动全局开关
            var bodyCtrl = ctx.Features.Get<Microsoft.AspNetCore.Http.Features.IHttpBodyControlFeature>();
            if (bodyCtrl is not null) bodyCtrl.AllowSynchronousIO = true;

            ctx.Response.ContentType = "application/zip";
            ctx.Response.Headers["Content-Disposition"] =
                $"attachment; filename=\"c2h6o-vault-{lv}-{stamp}.zip\"";
            ctx.Response.Headers["Cache-Control"] = "no-store";

            var packed = 0;
            var missing = 0;
            var manifest = new System.Text.StringBuilder();
            manifest.AppendLine("C2H6O 云病毒库导出包");
            manifest.AppendLine("等级      : " + lv);
            manifest.AppendLine("导出时间  : " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"));
            manifest.AppendLine("样本数量  : " + items.Count);
            manifest.AppendLine();
            manifest.AppendLine("目录结构：");
            manifest.AppendLine("  <sha>_<文件名>/            一个样本一个文件夹");
            manifest.AppendLine("    <原文件名>               样本本体（可执行文件）");
            manifest.AppendLine("    sha256.txt               哈希、判定、时间等元信息");
            manifest.AppendLine("    report.html              带运行截图的检测报告，浏览器直接打开");
            manifest.AppendLine("  README.txt                 本文件");
            manifest.AppendLine();
            manifest.AppendLine("警告：包内全部是可执行恶意样本。请只在断网虚拟机里解压分析，");
            manifest.AppendLine("      不要在本机双击，也不要让它们进入共享目录。");
            manifest.AppendLine();

            using (var zip = new ICSharpCode.SharpZipLib.Zip.ZipOutputStream(ctx.Response.Body)
                   {
                       IsStreamOwner = false,
                       Password = pw,
                       UseZip64 = ICSharpCode.SharpZipLib.Zip.UseZip64.Dynamic,
                   })
            {
                foreach (var it in items)
                {
                    var folder = VaultPack.FolderName(it);
                    var (data, from) = await VaultPack.FetchAsync(it.Sha, self._dataDir, it.Verdict);

                    VaultPack.AddText(zip, folder + "/sha256.txt", VaultPack.BuildShaTxt(it, from));
                    var shots = Path.Combine(self._dataDir, "sandbox", "shots", it.Sha);
                    VaultPack.AddText(zip, folder + "/report.html", VaultPack.SafeReportHtml(it, shots));

                    if (data is null)
                    {
                        missing++;
                        manifest.AppendLine($"[缺本体] {it.Sha}  {VaultPack.FileNameOfPublic(it)}  来源={from}");
                        continue;
                    }

                    VaultPack.AddBytes(zip, folder + "/" + VaultPack.BodyName(it), data);
                    packed++;
                    manifest.AppendLine($"[已打包] {it.Sha}  {VaultPack.FileNameOfPublic(it)}  {VaultPack.Human(it.Size)}  来源={from}");
                }

                VaultPack.AddText(zip, "README.txt", manifest.ToString());
                zip.Finish();
            }

            await self.AuditAsync(me.Id, "vault-pack", $"level={lv} packed={packed} missing={missing} aes=1",
                Net.ClientIp(ctx));

            return Results.Empty;
        });

        // ---- 白名单

        app.MapGet("/admin/api/allowlist", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var rows = new List<object>();
            await using var cmd = self._ds.CreateCommand(
                "select sha256, note, created_at from allowlist order by created_at desc limit 200");
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                rows.Add(new
                {
                    sha256 = rd.GetString(0).Trim(),
                    note = rd.IsDBNull(1) ? "" : rd.GetString(1),
                    createdAt = rd.GetDateTime(2),
                });
            return Results.Json(new { ok = true, items = rows });
        });

        app.MapPost("/admin/api/allowlist", async (AllowReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var sha = (req.Sha256 ?? "").Trim().ToLowerInvariant();
            if (sha.Length != 64 || !sha.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
                return Results.Json(new { error = "要 64 位十六进制的 SHA-256" }, statusCode: 400);

            await using (var cmd = self._ds.CreateCommand(
                """
                insert into allowlist (sha256, note) values ($1, $2)
                on conflict (sha256) do update set note = excluded.note
                """))
            {
                cmd.Parameters.AddWithValue(sha);
                cmd.Parameters.AddWithValue((object?)req.Note ?? DBNull.Value);
                await cmd.ExecuteNonQueryAsync();
            }

            // 已入库的立刻翻成干净，并把可能排着队的任务撤掉
            await using (var cmd = self._ds.CreateCommand(
                """
                update samples
                   set verdict = 'clean', tier = 'clean', score = 0, sandbox_status = 'n/a',
                       report = jsonb_build_object('engine','allowlist','verdict','clean',
                                                   'tier','clean','score',0,
                                                   'schema','c2h6o.analysis/v1')::jsonb
                 where sha256 = $1
                """))
            {
                cmd.Parameters.AddWithValue(sha);
                await cmd.ExecuteNonQueryAsync();
            }

            await self.AuditAsync(me.Id, "allow-add", sha + " " + (req.Note ?? ""),
                Net.ClientIp(ctx));
            return Results.Json(new { ok = true, sha256 = sha });
        });

        app.MapDelete("/admin/api/allowlist/{sha}", async (string sha, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            await using (var cmd = self._ds.CreateCommand("delete from allowlist where sha256 = $1"))
            {
                cmd.Parameters.AddWithValue(sha);
                await cmd.ExecuteNonQueryAsync();
            }
            await self.AuditAsync(me.Id, "allow-del", sha,
                Net.ClientIp(ctx));
            return Results.Json(new { ok = true });
        });

        // ---- 反馈 / 申诉：站点公开提交，后台统一处理

        app.MapPost("/feedback", async (FeedbackReq req, HttpContext ctx) =>
        {
            var ip = Net.ClientIp(ctx) ?? "?";
            var body = (req.Body ?? "").Trim();
            if (body.Length < 5) return Results.Json(new { error = "请把情况写清楚一点" }, statusCode: 400);
            if (body.Length > 4000) body = body[..4000];

            var kind = (req.Kind ?? "appeal").Trim();
            if (kind is not ("appeal" or "bug" or "other")) kind = "other";

            var email = (req.Email ?? "").Trim();
            if (email.Length > 200) email = email[..200];
            var subject = (req.Subject ?? "").Trim();
            if (subject.Length > 200) subject = subject[..200];

            // 同一来源十分钟内最多三条，挡住脚本刷屏
            await using (var chk = self._ds.CreateCommand(
                "select count(*) from feedback where ip = $1 and created_at > now() - interval '10 minutes'"))
            {
                chk.Parameters.AddWithValue(ip);
                var n = Convert.ToInt64(await chk.ExecuteScalarAsync());
                if (n >= 3)
                    return Results.Json(new { error = "提交过于频繁，请十分钟后再试" }, statusCode: 429);
            }

            long id;
            await using (var ins = self._ds.CreateCommand(
                "insert into feedback (ip, email, kind, subject, body) values ($1,$2,$3,$4,$5) returning id"))
            {
                ins.Parameters.AddWithValue(ip);
                ins.Parameters.AddWithValue(email);
                ins.Parameters.AddWithValue(kind);
                ins.Parameters.AddWithValue(subject);
                ins.Parameters.AddWithValue(body);
                id = Convert.ToInt64(await ins.ExecuteScalarAsync());
            }
            return Results.Json(new { ok = true, id });
        });

        app.MapGet("/admin/api/feedback", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var rows = new List<object>();
            await using var cmd = self._ds.CreateCommand(
                "select id, ip, email, kind, subject, body, handled, handled_by, handled_at, note, created_at " +
                "from feedback order by handled asc, created_at desc limit 300");
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                rows.Add(new
                {
                    id = rd.GetInt64(0),
                    ip = rd.IsDBNull(1) ? "" : rd.GetString(1),
                    email = rd.IsDBNull(2) ? "" : rd.GetString(2),
                    kind = rd.GetString(3),
                    subject = rd.IsDBNull(4) ? "" : rd.GetString(4),
                    body = rd.GetString(5),
                    handled = rd.GetBoolean(6),
                    handledBy = rd.IsDBNull(7) ? "" : rd.GetString(7),
                    handledAt = rd.IsDBNull(8) ? (DateTime?)null : rd.GetDateTime(8),
                    note = rd.IsDBNull(9) ? "" : rd.GetString(9),
                    createdAt = rd.GetDateTime(10),
                });

            await using var cnt = self._ds.CreateCommand(
                "select count(*) from feedback where handled = false");
            var open = Convert.ToInt64(await cnt.ExecuteScalarAsync());
            return Results.Json(new { ok = true, open, items = rows });
        });

        app.MapPost("/admin/api/feedback/{id:long}", async (long id, FeedbackReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            await using var cmd = self._ds.CreateCommand(
                "update feedback set handled = true, handled_by = $2, handled_at = now(), note = $3 where id = $1");
            cmd.Parameters.AddWithValue(id);
            cmd.Parameters.AddWithValue(me.Username);
            cmd.Parameters.AddWithValue(req?.Note ?? "");
            var n = await cmd.ExecuteNonQueryAsync();
            if (n == 0) return Results.Json(new { error = "没这条反馈" }, statusCode: 404);

            await self.AuditAsync(me.Id, "feedback-done", id.ToString(),
                Net.ClientIp(ctx));

            string? to = null;
            string kind = "appeal";
            await using (var q = self._ds.CreateCommand("select email, kind from feedback where id = $1"))
            {
                q.Parameters.AddWithValue(id);
                await using var r = await q.ExecuteReaderAsync();
                if (await r.ReadAsync())
                {
                    to = r.IsDBNull(0) ? null : r.GetString(0);
                    kind = r.GetString(1);
                }
            }
            if (!string.IsNullOrWhiteSpace(to))
            {
                var (mh, mt) = MailTemplates.Notice(
                    kind == "appeal" ? "申诉已受理" : "反馈已收到",
                    "你提交的内容我们已经看过并处理，下面是这次的处理结果。",
                    new[]
                    {
                        ("编号", "#" + id),
                        ("处理人", me.Username),
                        ("备注", string.IsNullOrWhiteSpace(req?.Note) ? "无" : WebUtility.HtmlEncode(req!.Note!)),
                        ("状态", "已处理"),
                    },
                    SiteUrl, "打开 C2H6O", "如果问题仍未解决，可以直接回复本邮件说明。");
                await self._mail.SendAsync(to!.Trim(), "[C2H6O] 你的提交已处理", mh, mt);
            }
            return Results.Json(new { ok = true, notified = to ?? "" });
        });

        app.MapDelete("/admin/api/feedback/{id:long}", async (long id, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            await using var cmd = self._ds.CreateCommand("delete from feedback where id = $1");
            cmd.Parameters.AddWithValue(id);
            await cmd.ExecuteNonQueryAsync();
            await self.AuditAsync(me.Id, "feedback-del", id.ToString(),
                Net.ClientIp(ctx));
            return Results.Json(new { ok = true });
        });

        // ---- 误报反馈：后台查看、人工复核、确认后写入白名单

        app.MapGet("/admin/api/fp", async (string? status, string? q, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var st = (status ?? "open").Trim().ToLowerInvariant();
            var query = (q ?? "").Trim();
            if (query.Length > 100) query = query[..100];

            var where = new List<string>();
            await using var conn = await self._ds.OpenConnectionAsync();

            await using (var cnt = conn.CreateCommand())
            {
                cnt.CommandText = """
                    select count(*) filter (where status <> 'done'),
                           count(*) filter (where status = 'submitted'),
                           count(*) filter (where status = 'analyzing'),
                           count(*) filter (where status = 'pending_review'),
                           count(*) filter (where status = 'done'),
                           count(*) filter (where conclusion = 'confirmed_fp'),
                           count(*) filter (where conclusion = 'not_fp')
                      from fp_reports
                    """;
                await using var rd = await cnt.ExecuteReaderAsync();
                await rd.ReadAsync();
                var counts = new
                {
                    open = rd.GetInt64(0),
                    submitted = rd.GetInt64(1),
                    analyzing = rd.GetInt64(2),
                    pendingReview = rd.GetInt64(3),
                    done = rd.GetInt64(4),
                    confirmed = rd.GetInt64(5),
                    rejected = rd.GetInt64(6),
                };

                await rd.CloseAsync();
                await using var list = conn.CreateCommand();
                var sql = new StringBuilder("""
                    select id, token, sha256, file_name, reason, detail, email, status, conclusion,
                           block_reason, threat_level, score, sample_status, analysis_note, admin_note,
                           handled_by, handled_at, analyzed_at, completed_at, created_at, updated_at,
                           file_size, source, sandbox_status, analysis_engine
                      from fp_reports
                    """);
                if (st == "open") where.Add("status <> 'done'");
                else if (st is "pending_review" or "submitted" or "analyzing" or "done" or "confirmed" or "rejected")
                {
                    if (st == "confirmed") where.Add("conclusion = 'confirmed_fp'");
                    else if (st == "rejected") where.Add("conclusion = 'not_fp'");
                    else
                    {
                        where.Add("status = @st");
                        list.Parameters.AddWithValue("@st", st);
                    }
                }
                if (query.Length > 0)
                {
                    where.Add("(sha256::text ilike @q or file_name ilike @q or coalesce(email,'') ilike @q or coalesce(admin_note,'') ilike @q or token::text ilike @q)");
                    list.Parameters.AddWithValue("@q", "%" + query + "%");
                }
                if (where.Count > 0) sql.Append(" where ").Append(string.Join(" and ", where));
                sql.Append(" order by (status <> 'done') desc, created_at desc limit 200");
                list.CommandText = sql.ToString();

                var items = new List<object>();
                await using var lr = await list.ExecuteReaderAsync();
                while (await lr.ReadAsync())
                {
                    var tk = lr.GetString(1).Trim();
                    var reason = lr.GetString(4);
                    items.Add(new
                    {
                        id = lr.GetInt64(0),
                        t = tk,
                        shortId = tk[..8] + "..." + tk[^4..],
                        sha256 = lr.GetString(2).Trim(),
                        fileName = lr.GetString(3),
                        reason,
                        reasonLabel = FalsePositiveApi.ReasonText(reason),
                        detail = lr.GetString(5),
                        email = lr.IsDBNull(6) ? "" : lr.GetString(6),
                        status = lr.GetString(7),
                        conclusion = lr.IsDBNull(8) ? null : lr.GetString(8),
                        blockReason = lr.IsDBNull(9) ? null : lr.GetString(9),
                        threatLevel = lr.IsDBNull(10) ? null : lr.GetString(10),
                        score = lr.IsDBNull(11) ? (int?)null : lr.GetInt32(11),
                        sampleStatus = lr.IsDBNull(12) ? null : lr.GetString(12),
                        analysisNote = lr.IsDBNull(13) ? null : lr.GetString(13),
                        adminNote = lr.IsDBNull(14) ? null : lr.GetString(14),
                        handledBy = lr.IsDBNull(15) ? null : lr.GetString(15),
                        handledAt = lr.IsDBNull(16) ? (DateTime?)null : lr.GetDateTime(16),
                        analyzedAt = lr.IsDBNull(17) ? (DateTime?)null : lr.GetDateTime(17),
                        completedAt = lr.IsDBNull(18) ? (DateTime?)null : lr.GetDateTime(18),
                        createdAt = lr.GetDateTime(19),
                        updatedAt = lr.GetDateTime(20),
                        fileSize = lr.IsDBNull(21) ? 0L : lr.GetInt64(21),
                        source = lr.IsDBNull(22) ? "web" : lr.GetString(22),
                        sourceLabel = (lr.IsDBNull(22) ? "web" : lr.GetString(22)) == "app" ? "APP 客户端" : "网页",
                        sandboxStatus = lr.IsDBNull(23) ? null : lr.GetString(23),
                        analysisEngine = lr.IsDBNull(24) ? null : lr.GetString(24),
                    });
                }
                return Results.Json(new { ok = true, counts, items });
            }
        });

        // 单条误报工单详情：给管理员看完整证据链（用户说明 + 静态分析 + 沙箱报告 + 关联样本）
        app.MapGet("/admin/api/fp/{id:long}", async (long id, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            await using var cmd = self._ds.CreateCommand(
                """
                select id, token, sha256, file_name, file_size, source, reason, detail, email, ip,
                       status, conclusion, block_reason, threat_level, score, sample_status,
                       sandbox_status, analysis_engine, analysis_note, admin_note, handled_by,
                       handled_at, analyzed_at, completed_at, created_at, updated_at
                  from fp_reports where id = $1
                """);
            cmd.Parameters.AddWithValue(id);
            object? report = null;
            string sha;
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                if (!await rd.ReadAsync()) return Results.Json(new { error = "找不到这条误报反馈" }, statusCode: 404);
                sha = rd.GetString(2).Trim();
                var src = rd.IsDBNull(5) ? "web" : rd.GetString(5);
                var rs = rd.GetString(6);
                report = new
                {
                    id = rd.GetInt64(0),
                    token = rd.GetString(1).Trim(),
                    sha256 = sha,
                    fileName = rd.GetString(3),
                    fileSize = rd.GetInt64(4),
                    source = src,
                    sourceLabel = src == "app" ? "APP 客户端" : "网页",
                    reason = rs,
                    reasonLabel = FalsePositiveApi.ReasonText(rs),
                    detail = rd.GetString(7),
                    email = rd.IsDBNull(8) ? "" : rd.GetString(8),
                    ip = rd.IsDBNull(9) ? "" : rd.GetString(9),
                    status = rd.GetString(10),
                    conclusion = rd.IsDBNull(11) ? null : rd.GetString(11),
                    blockReason = rd.IsDBNull(12) ? null : rd.GetString(12),
                    threatLevel = rd.IsDBNull(13) ? null : rd.GetString(13),
                    score = rd.IsDBNull(14) ? (int?)null : rd.GetInt32(14),
                    sampleStatus = rd.IsDBNull(15) ? null : rd.GetString(15),
                    sandboxStatus = rd.IsDBNull(16) ? null : rd.GetString(16),
                    analysisEngine = rd.IsDBNull(17) ? null : rd.GetString(17),
                    analysisNote = rd.IsDBNull(18) ? null : rd.GetString(18),
                    adminNote = rd.IsDBNull(19) ? null : rd.GetString(19),
                    handledBy = rd.IsDBNull(20) ? null : rd.GetString(20),
                    handledAt = rd.IsDBNull(21) ? (DateTime?)null : rd.GetDateTime(21),
                    analyzedAt = rd.IsDBNull(22) ? (DateTime?)null : rd.GetDateTime(22),
                    completedAt = rd.IsDBNull(23) ? (DateTime?)null : rd.GetDateTime(23),
                    createdAt = rd.GetDateTime(24),
                    updatedAt = rd.GetDateTime(25),
                };
            }

            object? sample = null;
            await using (var sc = self._ds.CreateCommand(
                """
                select name, verdict, tier, score, size, status, sandbox_status, source,
                       first_seen, last_seen, report::text, sandbox_report::text
                  from samples where sha256 = $1
                """))
            {
                sc.Parameters.AddWithValue(sha);
                await using var sr = await sc.ExecuteReaderAsync();
                if (await sr.ReadAsync())
                {
                    sample = new
                    {
                        name = sr.IsDBNull(0) ? null : sr.GetString(0),
                        verdict = sr.IsDBNull(1) ? null : sr.GetString(1),
                        tier = sr.IsDBNull(2) ? null : sr.GetString(2),
                        score = sr.IsDBNull(3) ? (int?)null : sr.GetInt32(3),
                        size = sr.GetInt64(4),
                        status = sr.IsDBNull(5) ? null : sr.GetString(5),
                        sandboxStatus = sr.IsDBNull(6) ? null : sr.GetString(6),
                        source = sr.IsDBNull(7) ? null : sr.GetString(7),
                        firstSeen = sr.GetDateTime(8).ToString("yyyy-MM-dd HH:mm"),
                        lastSeen = sr.GetDateTime(9).ToString("yyyy-MM-dd HH:mm"),
                        report = sr.IsDBNull(10) ? null : sr.GetString(10),
                        sandboxReport = sr.IsDBNull(11) ? null : sr.GetString(11),
                    };
                }
            }

            bool allowed;
            await using (var ac = self._ds.CreateCommand("select exists(select 1 from allowlist where sha256 = $1)"))
            {
                ac.Parameters.AddWithValue(sha);
                allowed = (bool)(await ac.ExecuteScalarAsync() ?? false);
            }

            return Results.Json(new { ok = true, report, sample, allowed });
        });

        app.MapPost("/admin/api/fp/{id:long}", async (long id, FpAdminReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var action = (req.Action ?? "").Trim().ToLowerInvariant();
            if (action is not ("confirm" or "reject"))
                return Results.Json(new { error = "action 只能是 confirm 或 reject" }, statusCode: 400);

            var note = (req.Note ?? "").Trim();
            if (note.Length > 500) note = note[..500];

            await using var conn = await self._ds.OpenConnectionAsync();
            string sha;
            string currentStatus;
            await using (var chk = conn.CreateCommand())
            {
                chk.CommandText = "select sha256, status from fp_reports where id = $1";
                chk.Parameters.AddWithValue(id);
                await using var rd = await chk.ExecuteReaderAsync();
                if (!await rd.ReadAsync()) return Results.Json(new { error = "找不到这条误报反馈" }, statusCode: 404);
                sha = rd.GetString(0).Trim();
                currentStatus = rd.GetString(1);
            }
            if (currentStatus == "done")
                return Results.Json(new { error = "这条工单已经处理过了" }, statusCode: 409);

            var finalNote = note.Length > 0
                ? note
                : action == "confirm" ? "人工复核确认为误报" : "人工复核维持原判定";

            await using var tx = await conn.BeginTransactionAsync();
            await using (var up = conn.CreateCommand())
            {
                up.Transaction = tx;
                up.CommandText = """
                    update fp_reports
                       set status = 'done', conclusion = $3, admin_note = $4, handled_by = $5,
                           handled_at = now(), completed_at = now(), updated_at = now()
                     where id = $1
                    """;
                up.Parameters.AddWithValue(id);
                up.Parameters.AddWithValue(me.Username);
                up.Parameters.AddWithValue(action == "confirm" ? "confirmed_fp" : "not_fp");
                up.Parameters.AddWithValue(finalNote);
                up.Parameters.AddWithValue(me.Username);
                await up.ExecuteNonQueryAsync();
            }

            if (action == "confirm")
            {
                var allowNote = "误报反馈 #" + id + (note.Length > 0 ? "：" + note : "");
                if (allowNote.Length > 400) allowNote = allowNote[..400];
                await using (var al = conn.CreateCommand())
                {
                    al.Transaction = tx;
                    al.CommandText = """
                        insert into allowlist (sha256, note) values ($1, $2)
                        on conflict (sha256) do update set note = excluded.note
                        """;
                    al.Parameters.AddWithValue(sha);
                    al.Parameters.AddWithValue(allowNote);
                    await al.ExecuteNonQueryAsync();
                }
                await using (var sm = conn.CreateCommand())
                {
                    sm.Transaction = tx;
                    sm.CommandText = """
                        update samples
                           set verdict = 'clean', tier = 'clean', score = 0, sandbox_status = 'n/a',
                               report = jsonb_build_object('engine','allowlist','verdict','clean',
                                                           'tier','clean','score',0,
                                                           'schema','c2h6o.analysis/v1')::jsonb
                         where sha256 = $1
                        """;
                    sm.Parameters.AddWithValue(sha);
                    await sm.ExecuteNonQueryAsync();
                }
            }
            await tx.CommitAsync();

            await self.AuditAsync(me.Id, action == "confirm" ? "fp-confirm" : "fp-reject",
                $"#{id} {sha} {finalNote}", Net.ClientIp(ctx));

            return Results.Json(new
            {
                ok = true,
                conclusion = action == "confirm" ? "confirmed_fp" : "not_fp",
                allowlisted = action == "confirm",
            });
        });

        // ---- 沙箱运行时截图

        app.MapGet("/admin/api/samples/{sha}/shots", async (string sha, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (!ShotsOk(sha)) return Results.Json(new { error = "sha 不合法" }, statusCode: 400);

            var dir = Path.Combine(ShotsRoot, sha);
            var items = new List<object>();
            if (Directory.Exists(dir))
                foreach (var f in Directory.GetFiles(dir, "*.png").OrderBy(x => x, StringComparer.Ordinal))
                {
                    var fi = new FileInfo(f);
                    items.Add(new { file = fi.Name, bytes = fi.Length });
                }
            return Results.Json(new { ok = true, items, total = items.Count });
        });

        app.MapGet("/admin/api/samples/{sha}/shots/{file}", async (string sha, string file, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (!ShotsOk(sha)) return Results.StatusCode(400);
            if (!System.Text.RegularExpressions.Regex.IsMatch(file, @"^t\d{2}s\.png$"))
                return Results.StatusCode(400);

            var path = Path.Combine(ShotsRoot, sha, file);
            if (!System.IO.File.Exists(path)) return Results.StatusCode(404);
            return Results.File(path, "image/png");
        });

        // ---- IP 封禁

        app.MapGet("/admin/api/bans", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var rows = new List<object>();
            await using var cmd = self._ds.CreateCommand(
                """
                select ip, reason, created_at, expires_at, created_by
                  from ip_bans order by created_at desc limit 500
                """);
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                rows.Add(new
                {
                    ip = rd.GetString(0),
                    reason = rd.IsDBNull(1) ? "" : rd.GetString(1),
                    createdAt = rd.GetDateTime(2),
                    expiresAt = rd.IsDBNull(3) ? (DateTime?)null : rd.GetDateTime(3),
                    by = rd.IsDBNull(4) ? "" : rd.GetString(4),
                });

            return Results.Json(new { ok = true, items = rows, map = BanMapPath });
        });

        app.MapPost("/admin/api/bans", async (BanReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var ip = (req.Ip ?? "").Trim();
            if (!System.Net.IPAddress.TryParse(ip, out _))
                return Results.Json(new { error = "IP 格式不对" }, statusCode: 400);

            await using (var cmd = self._ds.CreateCommand(
                """
                insert into ip_bans (ip, reason, created_by, expires_at)
                values ($1, $2, $3,
                        case when $4::int is null then null
                             else now() + make_interval(mins => $4::int) end)
                on conflict (ip) do update
                   set reason = excluded.reason,
                       created_by = excluded.created_by,
                       expires_at = excluded.expires_at,
                       created_at = now()
                """))
            {
                cmd.Parameters.AddWithValue(ip);
                cmd.Parameters.AddWithValue((object?)req.Reason ?? DBNull.Value);
                cmd.Parameters.AddWithValue(me.Email);
                cmd.Parameters.Add(new NpgsqlParameter { Value = (object?)req.Minutes ?? DBNull.Value,
                    NpgsqlDbType = NpgsqlDbType.Integer });
                await cmd.ExecuteNonQueryAsync();
            }

            var n = await self.SyncBanMapAsync();
            await self.AuditAsync(me.Id, "ip-ban", ip + " " + (req.Reason ?? ""),
                Net.ClientIp(ctx));
            return Results.Json(new { ok = true, ip, applied = n });
        });

        app.MapDelete("/admin/api/bans/{ip}", async (string ip, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            await using (var cmd = self._ds.CreateCommand("delete from ip_bans where ip = $1"))
            {
                cmd.Parameters.AddWithValue(ip);
                await cmd.ExecuteNonQueryAsync();
            }
            var n = await self.SyncBanMapAsync();
            await self.AuditAsync(me.Id, "ip-unban", ip,
                Net.ClientIp(ctx));

            // 该 IP 之前申诉时留过邮箱的，回一封解封通知
            string? notifyTo = null;
            await using (var q = self._ds.CreateCommand(
                "select email from feedback where ip = $1 and email <> '' order by created_at desc limit 1"))
            {
                q.Parameters.AddWithValue(ip);
                await using var r = await q.ExecuteReaderAsync();
                if (await r.ReadAsync()) notifyTo = r.GetString(0);
            }
            if (!string.IsNullOrWhiteSpace(notifyTo))
            {
                var (mh, mt) = MailTemplates.Notice(
                    "访问限制已解除",
                    "你此前反馈的访问限制已经解除，现在可以正常访问本站。",
                    new[] { ("IP 地址", WebUtility.HtmlEncode(ip)), ("处理人", me.Username), ("状态", "已解封") },
                    SiteUrl, "打开 C2H6O", "如果仍然无法访问，请清理浏览器缓存后重试，或回复本邮件说明。");
                await self._mail.SendAsync(notifyTo!.Trim(), "[C2H6O] 访问限制已解除", mh, mt);
            }

            return Results.Json(new { ok = true, ip, applied = n, notified = notifyTo ?? "" });
        });

        // ---- 概览

        app.MapGet("/admin/api/overview", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            await using var cmd = self._ds.CreateCommand(
                """
                select
                  (select count(*) from samples)                                        as samples,
                  (select count(*) from samples where verdict = 'malicious')            as malicious,
                  (select count(*) from samples where last_seen > now() - interval '1 day') as today,
                  (select count(*) from accounts)                                       as accounts,
                  (select count(*) from accounts where status = 'active')               as accounts_active,
                  (select count(*) from orders)                                         as orders,
                  (select coalesce(sum(fen), 0) from orders where paid_at is not null) as revenue,
                  (select count(*) from samples where sandbox_status = 'running')       as sandbox_busy,
                  (select count(*) from admins where status = 'pending')                as pending_admins
                """);
            await using var rd = await cmd.ExecuteReaderAsync();
            await rd.ReadAsync();
            return Results.Json(new
            {
                ok = true,
                samples = rd.GetInt64(0),
                malicious = rd.GetInt64(1),
                today = rd.GetInt64(2),
                accounts = rd.GetInt64(3),
                accountsActive = rd.GetInt64(4),
                orders = rd.GetInt64(5),
                revenueCents = rd.GetInt64(6),
                sandboxBusy = rd.GetInt64(7),
                pendingAdmins = rd.GetInt64(8),
                me = new { email = me.Email, username = me.Username, role = me.Role },
            });
        });

        // ---- 样本

        // ---- 样本列表：搜索 + 判定筛选 + 分数下限 + 折叠噪音 + 分页
        // ---- 概览：KPI（含较昨日）
        app.MapGet("/admin/api/overview/kpi", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            await using var cmd = self._ds.CreateCommand(
                """
                select
                  (select count(*) from samples) total,
                  (select count(*) from samples where first_seen >= current_date) today,
                  (select count(*) from samples where first_seen >= current_date - interval '1 day'
                     and first_seen < current_date) yesterday,
                  (select count(*) from samples where verdict = 'malicious') mal,
                  (select count(*) from samples where verdict = 'malicious'
                     and first_seen >= current_date) mal_today,
                  (select count(*) from samples where verdict = 'malicious'
                     and first_seen >= current_date - interval '1 day'
                     and first_seen < current_date) mal_yesterday,
                  (select count(*) from samples where sandbox_status = 'running') busy,
                  (select count(*) from accounts) acc,
                  (select count(*) from orders) ord,
                  (select coalesce(sum(fen), 0) from orders where paid_at is not null) rev,
                  (select count(*) from admins where status = 'pending') pend
                """);
            await using var rd = await cmd.ExecuteReaderAsync();
            await rd.ReadAsync();

            return Results.Json(new
            {
                ok = true,
                total = rd.GetInt64(0),
                today = rd.GetInt64(1),
                yesterday = rd.GetInt64(2),
                malicious = rd.GetInt64(3),
                maliciousToday = rd.GetInt64(4),
                maliciousYesterday = rd.GetInt64(5),
                sandboxBusy = rd.GetInt64(6),
                accounts = rd.GetInt64(7),
                orders = rd.GetInt64(8),
                revenueCents = rd.GetInt64(9),
                pendingAdmins = rd.GetInt64(10),
            });
        });

        // ---- 概览：按天的提交 & 恶意趋势
        app.MapGet("/admin/api/overview/trend", async (int? days, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var n = Math.Clamp(days ?? 7, 2, 30);
            await using var cmd = self._ds.CreateCommand(
                """
                select d::date,
                       (select count(*) from samples where first_seen >= d and first_seen < d + interval '1 day'),
                       (select count(*) from samples where verdict = 'malicious'
                          and first_seen >= d and first_seen < d + interval '1 day')
                  from generate_series(current_date - ($1::int - 1), current_date, interval '1 day') d
                 order by 1
                """);
            cmd.Parameters.AddWithValue(n);

            var labels = new List<string>();
            var submits = new List<long>();
            var mals = new List<long>();
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                while (await rd.ReadAsync())
                {
                    labels.Add(rd.GetDateTime(0).ToString("MM-dd"));
                    submits.Add(rd.GetInt64(1));
                    mals.Add(rd.GetInt64(2));
                }
            }
            return Results.Json(new { ok = true, labels, submits, malicious = mals });
        });

        // ---- 概览：判定分布
        app.MapGet("/admin/api/overview/verdicts", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            await using var cmd = self._ds.CreateCommand(
                "select coalesce(verdict, 'unknown') v, count(*) n from samples group by 1");
            var list = new List<object>();
            long total = 0;
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                while (await rd.ReadAsync())
                {
                    var n = rd.GetInt64(1);
                    total += n;
                    list.Add(new { verdict = rd.GetString(0), count = n });
                }
            }
            return Results.Json(new { ok = true, total, items = list });
        });

        // ---- 概览：最新恶意
        app.MapGet("/admin/api/overview/latest-malicious", async (int? limit, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var take = Math.Clamp(limit ?? 10, 1, 50);
            await using var cmd = self._ds.CreateCommand(
                """
                select sha256, name, score, size, last_seen, sandbox_status
                  from samples where verdict = 'malicious'
                 order by last_seen desc limit $1
                """);
            cmd.Parameters.AddWithValue(take);

            var rows = new List<object>();
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                while (await rd.ReadAsync())
                    rows.Add(new
                    {
                        sha256 = rd.GetString(0),
                        name = rd.IsDBNull(1) ? null : rd.GetString(1),
                        score = rd.IsDBNull(2) ? (int?)null : rd.GetInt32(2),
                        size = rd.GetInt64(3),
                        lastSeen = rd.GetDateTime(4).ToString("MM-dd HH:mm"),
                        sandbox = rd.IsDBNull(5) ? null : rd.GetString(5),
                    });
            }
            return Results.Json(new { ok = true, items = rows });
        });

        // ---- 概览：待办
        app.MapGet("/admin/api/overview/todos", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            await using var cmd = self._ds.CreateCommand(
                """
                select
                  (select count(*) from admins where status = 'pending') pending_admins,
                  (select count(*) from samples where sandbox_status in ('fail', 'error')) sandbox_failed,
                  (select count(*) from samples where verdict = 'malicious'
                     and first_seen >= current_date) mal_today,
                  (select count(*) from orders where paid_at is null) pending_orders
                """);
            await using var rd = await cmd.ExecuteReaderAsync();
            await rd.ReadAsync();

            var pend = rd.GetInt64(0);
            var failed = rd.GetInt64(1);
            var malToday = rd.GetInt64(2);
            var pendOrders = rd.GetInt64(3);

            var items = new List<object>();
            if (pend > 0) items.Add(new { kind = "admins", text = $"有 {pend} 个管理员申请待审核", count = pend, view = "pending" });
            if (failed > 0) items.Add(new { kind = "sandbox", text = $"有 {failed} 个沙箱任务失败", count = failed, view = "samples" });
            if (malToday > 0) items.Add(new { kind = "malicious", text = $"今天新增 {malToday} 个恶意样本", count = malToday, view = "samples" });
            if (pendOrders > 0) items.Add(new { kind = "orders", text = $"有 {pendOrders} 笔订单未支付", count = pendOrders, view = "orders" });

            return Results.Json(new { ok = true, items });
        });

        // ---- 概览：最近动态
        app.MapGet("/admin/api/overview/activity", async (int? limit, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var take = Math.Clamp(limit ?? 20, 5, 50);
            await using var cmd = self._ds.CreateCommand(
                """
                select * from (
                  select 'sample' as kind,
                         coalesce(name, sha256) as subject,
                         coalesce(verdict, 'unknown') as detail,
                         coalesce(score, 0) as score,
                         last_seen as at
                    from samples
                   order by last_seen desc limit $1
                ) s
                union all
                select * from (
                  select 'order' as kind, id as subject, coalesce(plan, '') as detail,
                         fen as score, created_at as at
                    from orders order by created_at desc limit 5
                ) o
                order by at desc limit $1
                """);
            cmd.Parameters.AddWithValue(take);

            var rows = new List<object>();
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                while (await rd.ReadAsync())
                    rows.Add(new
                    {
                        kind = rd.GetString(0),
                        subject = rd.GetString(1),
                        detail = rd.IsDBNull(2) ? null : rd.GetString(2),
                        score = rd.GetInt32(3),
                        at = rd.GetDateTime(4).ToString("MM-dd HH:mm"),
                    });
            }
            return Results.Json(new { ok = true, items = rows });
        });

        app.MapGet("/admin/api/samples", async (
            string? q, string? verdict, int? minScore, bool? hideSkipped,
            int? offset, int? limit, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var take = Math.Clamp(limit ?? 50, 1, 200);
            var skip = Math.Max(offset ?? 0, 0);
            var kw = (q ?? "").Trim().ToLowerInvariant();
            var lv = string.IsNullOrWhiteSpace(verdict) ? "all" : verdict.Trim().ToLowerInvariant();
            if (lv is not ("all" or "malicious" or "suspicious" or "clean" or "unknown"))
                return Results.Json(new { error = "verdict 取值不对" }, statusCode: 400);

            var floor = Math.Clamp(minScore ?? 0, 0, 100);
            var hide = hideSkipped ?? true;

            await using var cmd = self._ds.CreateCommand(
                """
                select sha256, name, verdict, tier, score, size, status, sandbox_status,
                       first_seen, last_seen, source,
                       count(*) over() as total
                  from samples
                 where ($1 = '' or sha256 like $1 || '%' or lower(coalesce(name, '')) like '%' || $1 || '%')
                   and ($2 = 'all' or coalesce(verdict, 'unknown') = $2)
                   and ($3 = 0 or coalesce(score, 0) >= $3)
                   and (not $4 or not (coalesce(verdict, '') = 'clean' and coalesce(sandbox_status, '') in ('skip', 'n/a')))
                 order by
                   case coalesce(verdict, 'unknown')
                     when 'malicious' then 0 when 'suspicious' then 1 when 'unknown' then 2 else 3 end,
                   coalesce(score, 0) desc,
                   last_seen desc
                 offset $5 limit $6
                """);
            cmd.Parameters.AddWithValue(kw);
            cmd.Parameters.AddWithValue(lv);
            cmd.Parameters.AddWithValue(floor);
            cmd.Parameters.AddWithValue(hide);
            cmd.Parameters.AddWithValue(skip);
            cmd.Parameters.AddWithValue(take);

            var rows = new List<object>();
            long total = 0;
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                while (await rd.ReadAsync())
                {
                    total = rd.GetInt64(11);
                    rows.Add(new
                    {
                        sha256 = rd.GetString(0),
                        name = rd.IsDBNull(1) ? null : rd.GetString(1),
                        verdict = rd.IsDBNull(2) ? null : rd.GetString(2),
                        tier = rd.IsDBNull(3) ? null : rd.GetString(3),
                        score = rd.IsDBNull(4) ? (int?)null : rd.GetInt32(4),
                        size = rd.GetInt64(5),
                        status = rd.IsDBNull(6) ? null : rd.GetString(6),
                        sandbox = rd.IsDBNull(7) ? null : rd.GetString(7),
                        firstSeen = rd.GetDateTime(8).ToString("yyyy-MM-dd HH:mm"),
                        lastSeen = rd.GetDateTime(9).ToString("yyyy-MM-dd HH:mm"),
                        source = rd.IsDBNull(10) ? null : rd.GetString(10),
                    });
                }
            }

            // 各档数量，给顶部 Tab 用（不受当前筛选影响）
            var counts = new Dictionary<string, long>();
            await using (var c2 = self._ds.CreateCommand(
                "select coalesce(verdict, 'unknown') v, count(*) n from samples group by 1"))
            {
                await using var rd = await c2.ExecuteReaderAsync();
                while (await rd.ReadAsync()) counts[rd.GetString(0)] = rd.GetInt64(1);
            }

            return Results.Json(new { ok = true, items = rows, total, offset = skip, counts });
        });

        // ---- 单样本详情（抽屉用）
        app.MapGet("/admin/api/samples/{sha}", async (string sha, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            await using var cmd = self._ds.CreateCommand(
                """
                select sha256, name, verdict, tier, score, size, status, sandbox_status,
                       first_seen, last_seen, source, report, sandbox_report
                  from samples where sha256 = $1
                """);
            cmd.Parameters.AddWithValue(sha);

            await using var rd = await cmd.ExecuteReaderAsync();
            if (!await rd.ReadAsync()) return Results.Json(new { error = "没这个样本" }, statusCode: 404);

            return Results.Json(new
            {
                ok = true,
                sha256 = rd.GetString(0),
                name = rd.IsDBNull(1) ? null : rd.GetString(1),
                verdict = rd.IsDBNull(2) ? null : rd.GetString(2),
                tier = rd.IsDBNull(3) ? null : rd.GetString(3),
                score = rd.IsDBNull(4) ? (int?)null : rd.GetInt32(4),
                size = rd.GetInt64(5),
                status = rd.IsDBNull(6) ? null : rd.GetString(6),
                sandbox = rd.IsDBNull(7) ? null : rd.GetString(7),
                firstSeen = rd.GetDateTime(8).ToString("yyyy-MM-dd HH:mm"),
                lastSeen = rd.GetDateTime(9).ToString("yyyy-MM-dd HH:mm"),
                source = rd.IsDBNull(10) ? null : rd.GetString(10),
                report = rd.IsDBNull(11) ? null : rd.GetString(11),
                sandboxReport = rd.IsDBNull(12) ? null : rd.GetString(12),
            });
        });

        app.MapPost("/admin/api/samples/{sha}/verdict", async (string sha, AdminVerdictReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var v = (req.Verdict ?? "").Trim().ToLowerInvariant();
            if (v is not ("clean" or "suspicious" or "malicious"))
                return Results.Json(new { error = "只能设 clean / suspicious / malicious" }, statusCode: 400);

            await using var cmd = self._ds.CreateCommand(
                "update samples set verdict = $2, tier = $2 where sha256 = $1");
            cmd.Parameters.AddWithValue(sha.ToLowerInvariant());
            cmd.Parameters.AddWithValue(v);
            var n = await cmd.ExecuteNonQueryAsync();
            await self.AuditAsync(me.Id, "set-verdict", $"{sha} -> {v}", Net.ClientIp(ctx));
            return Results.Json(new { ok = n > 0 });
        });

        // 异步删除样本（前端拿 jobId 轮询进度条）：cloud=keep 保留云端，cloud=delete 连同云端镜像一起删
        app.MapPost("/admin/api/samples/{sha}/delete", async (string sha, SampleDeleteReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var key = sha.Trim().ToLowerInvariant();
            if (key.Length != 64 || !key.All(Uri.IsHexDigit))
                return Results.Json(new { error = "SHA-256 不合法" }, statusCode: 400);
            var mode = (req.Cloud ?? "keep").Trim().ToLowerInvariant();
            if (mode is not ("keep" or "delete"))
                return Results.Json(new { error = "cloud 只能是 keep 或 delete" }, statusCode: 400);

            var nowUnix = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            foreach (var kv in DeleteJobs)
                if (nowUnix - kv.Value.UpdatedUnix > 3600) DeleteJobs.TryRemove(kv.Key, out _);

            var job = new SampleDeleteJob(key, mode == "delete");
            DeleteJobs[job.Id] = job;
            var adminId = me.Id;
            var ip = Net.ClientIp(ctx);
            _ = Task.Run(async () =>
            {
                try { await self.ExecuteSampleDeleteAsync(job, key, adminId, ip); }
                catch (Exception ex) { job.Fail("删除异常：" + ex.Message); }
            });
            return Results.Json(new { ok = true, jobId = job.Id });
        });

        app.MapGet("/admin/api/samples/delete-jobs/{id}", async (string id, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (!DeleteJobs.TryGetValue(id, out var job))
                return Results.Json(new { error = "删除任务不存在或已过期" }, statusCode: 404);
            return Results.Json(job.Snapshot());
        });

        // 旧同步删除接口，保留兼容；cloud=delete 时同时删除云端镜像
        app.MapDelete("/admin/api/samples/{sha}", async (string sha, string? cloud, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var key = sha.Trim().ToLowerInvariant();
            if (key.Length != 64 || !key.All(Uri.IsHexDigit))
                return Results.Json(new { error = "SHA-256 不合法" }, statusCode: 400);
            var deleteCloud = string.Equals(cloud, "delete", StringComparison.OrdinalIgnoreCase);
            var job = new SampleDeleteJob(key, deleteCloud);
            try { await self.ExecuteSampleDeleteAsync(job, key, me.Id, Net.ClientIp(ctx)); }
            catch (Exception ex) { job.Fail("删除异常：" + ex.Message); }
            var snap = job.Snapshot();
            if ((string?)snap["state"] != "done")
                return Results.Json(new { error = snap["error"], job = snap }, statusCode: 500);
            snap["ok"] = true;
            return Results.Json(snap);
        });

        // ---- 账号与订单

        app.MapGet("/admin/api/accounts", async (string? q, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var kw = (q ?? "").Trim().ToLowerInvariant();
            await using var cmd = self._ds.CreateCommand(
                """
                select id, email, coalesce(display_name, ''), status, created_at,
                       coalesce(last_login_at, created_at)
                  from accounts
                 where $1 = '' or lower(email) like $2
                 order by created_at desc limit 100
                """);
            cmd.Parameters.AddWithValue(kw);
            cmd.Parameters.AddWithValue($"{kw}%");

            var rows = new List<object>();
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                rows.Add(new
                {
                    id = rd.GetGuid(0),
                    email = rd.GetString(1),
                    name = rd.GetString(2),
                    status = rd.GetString(3),
                    createdAt = rd.GetDateTime(4).ToString("yyyy-MM-dd"),
                    lastLogin = rd.GetDateTime(5).ToString("MM-dd HH:mm"),
                });
            return Results.Json(new { ok = true, items = rows });
        });

        app.MapGet("/admin/api/orders", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);

            var rows = new List<object>();
            await using var cmd = self._ds.CreateCommand(
                """
                select id, account_id, plan, fen, status, created_at
                  from orders order by created_at desc limit 100
                """);
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                rows.Add(new
                {
                    id = rd.GetString(0),
                    account = rd.IsDBNull(1) ? null : rd.GetGuid(1).ToString(),
                    plan = rd.IsDBNull(2) ? null : rd.GetString(2),
                    amount = rd.GetInt32(3),
                    status = rd.IsDBNull(4) ? null : rd.GetString(4),
                    createdAt = rd.GetDateTime(5).ToString("MM-dd HH:mm"),
                });
            return Results.Json(new { ok = true, items = rows });
        });

        // ---- VPS 重启台：只给超级管理员（ROOT）用
        // 应用本身不碰 root：只往 /var/lib/c2h6o/restart 写一份请求，
        // 服务器的 systemd path 单元接手，之后由 root 脚本停服、落盘、重启、拉起。
        app.MapGet("/admin/api/restart/state", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (me.Role != "super") return Results.Json(new { error = "只有超级管理员能看重启台" }, statusCode: 403);

            var services = await RestartOps.ServiceStatesAsync();
            System.Text.Json.Nodes.JsonNode stateNode;
            try
            {
                stateNode = System.Text.Json.Nodes.JsonNode.Parse(RestartOps.ReadStateRaw())
                            ?? new System.Text.Json.Nodes.JsonObject();
            }
            catch
            {
                stateNode = new System.Text.Json.Nodes.JsonObject();
            }

            var payload = System.Text.Json.JsonSerializer.Serialize(new
            {
                ok = true,
                server = Environment.MachineName,
                busy = RestartOps.Busy(out _),
                stateMtime = RestartOps.StateMtimeUnix(),
                services,
                state = stateNode,
            });
            return Results.Text(payload, "application/json; charset=utf-8");
        });

        // 注意：这里直接写 Response，不能返回 IResult —— (HttpContext) => Task 会被 ASP.NET Core 当成
        // RequestDelegate 处理，返回值被丢弃，接口会变成空的 200。
        async Task RestartConsoleAsync(HttpContext ctx)
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null)
            {
                ctx.Response.StatusCode = 401;
                ctx.Response.ContentType = "text/plain; charset=utf-8";
                await ctx.Response.WriteAsync("未登录");
                return;
            }
            if (me.Role != "super")
            {
                ctx.Response.StatusCode = 403;
                ctx.Response.ContentType = "text/plain; charset=utf-8";
                await ctx.Response.WriteAsync("只有超级管理员能打开重启台");
                return;
            }

            // 只传 Host：scheme 由页面按自身协议推断（反代后 Scheme 恒为 http，写死会造成混合内容被浏览器拦掉）
            var host = ctx.Request.Host.Value ?? "c2h6o-antivirus.ccwu.cc";
            var html = RestartOps.ConsoleHtml(
                host,
                Environment.MachineName,
                me.Username,
                DateTimeOffset.Now.ToString("yyyy-MM-dd HH:mm:ss zzz"));
            // 允许同源打开；不允许被别的站 iframe
            ctx.Response.Headers["Cache-Control"] = "no-store";
            ctx.Response.ContentType = "text/html; charset=utf-8";
            var bytes = System.Text.Encoding.UTF8.GetBytes(html);
            ctx.Response.ContentLength = bytes.Length;
            await ctx.Response.Body.WriteAsync(bytes, 0, bytes.Length);
        }
        // 同源地址：缓存副本在 blob 里跑不了联网，实时操作走这一份才稳
        app.MapGet("/admin/restart", RestartConsoleAsync);
        app.MapGet("/admin/api/restart/console", RestartConsoleAsync);

        app.MapPost("/admin/api/restart/request", async (RestartRequestReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "未登录" }, statusCode: 401);
            if (me.Role != "super") return Results.Json(new { error = "只有超级管理员能重启服务器" }, statusCode: 403);

            var reason = (req.Reason ?? "").Trim();
            var mode = (req.Mode ?? "restart").Trim();
            if (reason.Length < 8) return Results.Json(new { error = "重启原因至少 8 个字，方便以后查" }, statusCode: 400);
            if (reason.Length > 500) return Results.Json(new { error = "原因太长了，500 字以内" }, statusCode: 400);
            if (mode is not ("restart" or "dry-run")) return Results.Json(new { error = "mode 只能是 restart 或 dry-run" }, statusCode: 400);

            if (RestartOps.Busy(out var busyPhase))
                return Results.Json(new { error = $"上一次重启还没结束（{busyPhase}），等它跑完" }, statusCode: 409);

            if (!RestartOps.EnsureDir())
                return Results.Json(new { error = $"写不了 {RestartOps.Dir}，检查目录权限（应属于 c2h6o）" }, statusCode: 500);

            var ip = Net.ClientIp(ctx) ?? "未知";
            var id = RestartOps.WriteRequest(reason, mode, me.Username, ip);
            await self.AuditAsync(me.Id, mode == "dry-run" ? "restart-dry-run" : "restart",
                                  $"{id} · {reason}", ip);

            return Results.Json(new { ok = true, id, mode });
        });
    }
}
