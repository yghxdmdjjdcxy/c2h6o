using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Npgsql;

namespace C2H6O.Cloud;

public sealed record CodeFileSaveReq(string? Path, string? Content);
public sealed record CodeCommitReq(string? Message);
public sealed record CodePathReq(string? Path);

/// <summary>
/// 代码维护：在 VPS 的独立 git 工作区里浏览/编辑/提交代码，并通过 root 侧固定部署脚本构建发布。
/// 审批与权限：
///   - 超级管理员可直接编辑、提交、同步、发版；
///   - 普通管理员默认只读，必须先在快速维护里提交「代码维护授权」报备并由超级管理员批准，
///     在有效期内可编辑/提交（每次保存都重新校验授权）；发版需要单独的「构建并部署代码」报备审批。
/// 应用进程用户 c2h6o 只写 /var/lib/c2h6o/code/deploy-request.json，
/// root 的 systemd path 单元接手固定脚本构建、备份、替换、重启和健康检查；应用不能传任意命令。
/// </summary>
public sealed class CodeMaintenanceApi
{
    private const string AdminCookie = "c2h6o_adm";
    public static readonly string RepoDir =
        Environment.GetEnvironmentVariable("C2H6O_CODE_REPO") is { Length: > 0 } r ? r : "/opt/c2h6o-code/repo";
    public static readonly string DeployDir = "/var/lib/c2h6o/code";
    public static readonly string DeployRequestPath = Path.Combine(DeployDir, "deploy-request.json");
    public static readonly string DeployStatusPath = Path.Combine(DeployDir, "deploy-status.json");
    public static readonly string DeployLogPath = Path.Combine(DeployDir, "deploy.log");
    private const int MaxFileBytes = 512 * 1024;
    private const int MaxTreeFiles = 5000;

    private static readonly HashSet<string> AllowedExt = new(StringComparer.OrdinalIgnoreCase)
    {
        ".cs", ".csproj", ".sln", ".props", ".targets", ".html", ".htm", ".css", ".js", ".json", ".md",
        ".txt", ".py", ".sh", ".conf", ".yml", ".yaml", ".sql", ".svg", ".xml", ".ps1", ".bat", ".iss",
        ".gitignore", ".gitattributes", ".editorconfig", ".in", ".map", ".toml", ".ini",
    };
    private static readonly HashSet<string> AllowedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "Dockerfile", "Makefile", "README", "LICENSE", ".gitignore", ".gitattributes", ".editorconfig",
    };
    private static readonly HashSet<string> SkipDirs = new(StringComparer.OrdinalIgnoreCase)
    {
        ".git", "bin", "obj", "node_modules", ".vs", "publish", "dist", ".nuget", ".dotnet",
    };

    private readonly NpgsqlDataSource _ds;
    private readonly IMailer _mail;

    public CodeMaintenanceApi(Storage storage, IMailer mail)
    {
        _ds = storage.Ds;
        _mail = mail;
        try { Directory.CreateDirectory(DeployDir); } catch { /* 运行时目录由部署脚本创建 */ }
    }

    // ---------------------------------------------------------------- auth / audit

    private sealed record AdminRow(Guid Id, string Email, string Username, string Role);

    private static string Sha256Hex(string raw) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant();

    private async Task<AdminRow?> SessionAdminAsync(HttpContext ctx)
    {
        var sid = ctx.Request.Cookies[AdminCookie];
        if (string.IsNullOrEmpty(sid) || sid.Length != 64) return null;
        await using var cmd = _ds.CreateCommand(
            """
            select a.id, a.email, a.username, a.role
              from admin_sessions s join admins a on a.id = s.admin_id
             where s.sid = $1 and s.expires_at > now() and a.status = 'active'
            """);
        cmd.Parameters.AddWithValue(Sha256Hex(sid));
        await using var rd = await cmd.ExecuteReaderAsync();
        if (!await rd.ReadAsync()) return null;
        return new AdminRow(rd.GetGuid(0), rd.GetString(1), rd.GetString(2), rd.GetString(3));
    }

    private async Task AuditAsync(Guid? adminId, string action, string? detail, HttpContext ctx)
    {
        try
        {
            await using var cmd = _ds.CreateCommand(
                "insert into admin_audit (admin_id, action, detail, ip) values ($1, $2, $3, $4)");
            cmd.Parameters.AddWithValue((object?)adminId ?? DBNull.Value);
            cmd.Parameters.AddWithValue(action);
            cmd.Parameters.AddWithValue((object?)detail ?? DBNull.Value);
            cmd.Parameters.AddWithValue((object?)(Net.ClientIp(ctx) ?? "?") ?? DBNull.Value);
            await cmd.ExecuteNonQueryAsync();
        }
        catch (NpgsqlException) { /* 审计失败不拖垮主流程 */ }
    }

    private static string Iso(DateTime? dt) =>
        dt is null ? "" : new DateTimeOffset(DateTime.SpecifyKind(dt.Value.ToUniversalTime(), DateTimeKind.Utc)).ToString("o");

    private static string Iso(DateTime dt) => Iso((DateTime?)dt);

    // ---------------------------------------------------------------- git helpers

    private async Task<(int Code, string Out, string Err)> RunGitAsync(
        IEnumerable<string> args, int timeoutMs = 30000)
    {
        if (!Directory.Exists(RepoDir)) return (-1, "", $"代码工作区不存在：{RepoDir}");
        try
        {
            var psi = new ProcessStartInfo("git")
            {
                WorkingDirectory = RepoDir,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            psi.Environment["GIT_TERMINAL_PROMPT"] = "0";
            using var p = Process.Start(psi);
            if (p is null) return (-1, "", "无法启动 git");
            var outTask = p.StandardOutput.ReadToEndAsync();
            var errTask = p.StandardError.ReadToEndAsync();
            using var cts = new CancellationTokenSource(timeoutMs);
            try
            {
                await p.WaitForExitAsync(cts.Token);
            }
            catch (OperationCanceledException)
            {
                try { p.Kill(true); } catch { }
                return (-1, "", "git 命令超时");
            }
            return (p.ExitCode, (await outTask).Trim(), (await errTask).Trim());
        }
        catch (Exception ex)
        {
            return (-1, "", ex.Message);
        }
    }

    private static string CombineGitError((int Code, string Out, string Err) r) =>
        !string.IsNullOrWhiteSpace(r.Err) ? r.Err : !string.IsNullOrWhiteSpace(r.Out) ? r.Out : $"git exit={r.Code}";

    private sealed record RepoInfo(string Branch, string Head, string HeadShort, List<ChangeItem> Changed, bool Clean);

    private sealed record ChangeItem(string Status, string Path);

    private async Task<RepoInfo> LoadRepoInfoAsync()
    {
        var branchR = await RunGitAsync(["rev-parse", "--abbrev-ref", "HEAD"], 5000);
        var headR = await RunGitAsync(["rev-parse", "HEAD"], 5000);
        var statusR = await RunGitAsync(["status", "--porcelain=v1"], 10000);
        var branch = branchR.Code == 0 ? branchR.Out : "unknown";
        var head = headR.Code == 0 ? headR.Out : "";
        var changed = new List<ChangeItem>();
        if (statusR.Code == 0)
        {
            foreach (var line in statusR.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                if (line.Length < 4) continue;
                var st = line[..2].Trim();
                var path = line[3..].Trim();
                if (path.Contains(" -> ")) path = path[(path.LastIndexOf(" -> ", StringComparison.Ordinal) + 4)..];
                changed.Add(new ChangeItem(st.Length == 0 ? "?" : st, path));
            }
        }
        return new RepoInfo(branch, head, head.Length >= 8 ? head[..8] : head, changed, changed.Count == 0);
    }

    private static bool IsAllowedExt(string path)
    {
        var name = Path.GetFileName(path);
        if (AllowedNames.Contains(name)) return true;
        var ext = Path.GetExtension(path);
        return ext.Length > 0 && AllowedExt.Contains(ext);
    }

    private static bool TrySafePath(string? raw, out string rel, out string full, out string error)
    {
        rel = ""; full = ""; error = "";
        var p = (raw ?? "").Trim().Replace('\\', '/');
        while (p.StartsWith('/')) p = p[1..];
        if (p.Length == 0) { error = "路径不能为空"; return false; }
        if (p.Length > 320) { error = "路径过长"; return false; }
        if (p.Contains('\0')) { error = "路径不合法"; return false; }
        var segs = p.Split('/');
        if (segs.Any(s => s.Length == 0 || s == "." || s == ".."))
        {
            error = "路径不合法";
            return false;
        }
        if (SkipDirs.Contains(segs[0]) || segs.Any(s => SkipDirs.Contains(s)))
        {
            error = "不能访问该目录";
            return false;
        }
        rel = string.Join("/", segs);
        var rootFull = Path.GetFullPath(RepoDir);
        full = Path.GetFullPath(Path.Combine(rootFull, rel));
        if (!full.StartsWith(rootFull + Path.DirectorySeparatorChar, StringComparison.Ordinal))
        {
            error = "路径越界";
            return false;
        }
        try
        {
            var fi = new FileInfo(full);
            if (fi.Exists && fi.LinkTarget is not null) { error = "不允许访问符号链接"; return false; }
            var parent = fi.Directory;
            while (parent is not null && parent.FullName.Length >= rootFull.Length)
            {
                if (parent.Exists && parent.LinkTarget is not null) { error = "不允许访问符号链接"; return false; }
                if (parent.FullName == rootFull) break;
                parent = parent.Parent;
            }
        }
        catch { /* ignore */ }
        return true;
    }

    private static List<string> EnumerateWorkspaceFiles()
    {
        var files = new List<string>();
        if (!Directory.Exists(RepoDir)) return files;
        void Walk(string dir, string prefix, int depth)
        {
            if (files.Count >= MaxTreeFiles || depth > 12) return;
            IEnumerable<string> dirs, fs;
            try
            {
                dirs = Directory.EnumerateDirectories(dir);
                fs = Directory.EnumerateFiles(dir);
            }
            catch { return; }
            foreach (var f in fs)
            {
                if (files.Count >= MaxTreeFiles) return;
                var name = Path.GetFileName(f);
                var rel = prefix.Length == 0 ? name : prefix + "/" + name;
                if (!IsAllowedExt(rel)) continue;
                try
                {
                    var fi = new FileInfo(f);
                    if (fi.LinkTarget is not null || fi.Length > MaxFileBytes) continue;
                }
                catch { continue; }
                files.Add(rel);
            }
            foreach (var d in dirs)
            {
                var name = Path.GetFileName(d);
                if (SkipDirs.Contains(name)) continue;
                var rel = prefix.Length == 0 ? name : prefix + "/" + name;
                Walk(d, rel, depth + 1);
            }
        }
        Walk(RepoDir, "", 0);
        files.Sort(StringComparer.OrdinalIgnoreCase);
        return files;
    }

    private async Task ExpireCodeRequestsAsync()
    {
        try
        {
            await using var cmd = _ds.CreateCommand(
                """
                update maintenance_requests set status = 'expired'
                 where action in ('code_maintenance', 'code_deploy')
                   and status = 'approved' and expires_at is not null and expires_at <= now()
                """);
            await cmd.ExecuteNonQueryAsync();
        }
        catch (NpgsqlException) { }
    }

    private async Task<(bool Ok, string? Error, long? GrantId, string? ExpiresAt)> CanEditAsync(AdminRow me)
    {
        if (me.Role == "super") return (true, null, null, null);
        await ExpireCodeRequestsAsync();
        await using var cmd = _ds.CreateCommand(
            """
            select id, expires_at from maintenance_requests
             where admin_id = $1 and action = 'code_maintenance' and status = 'approved' and expires_at > now()
             order by expires_at desc limit 1
            """);
        cmd.Parameters.AddWithValue(me.Id);
        await using var rd = await cmd.ExecuteReaderAsync();
        if (await rd.ReadAsync())
            return (true, null, rd.GetInt64(0), Iso(rd.GetDateTime(1)));
        return (false, "当前为只读模式：普通管理员需先提交代码维护报备，经超级管理员批准并在有效期内才能编辑/提交", null, null);
    }

    private JsonElement? ReadDeployStatus()
    {
        try
        {
            if (!File.Exists(DeployStatusPath)) return null;
            using var doc = JsonDocument.Parse(File.ReadAllText(DeployStatusPath));
            return doc.RootElement.Clone();
        }
        catch { return null; }
    }

    private string ReadDeployLogTail()
    {
        try
        {
            if (!File.Exists(DeployLogPath)) return "";
            var fi = new FileInfo(DeployLogPath);
            if (fi.Length <= 12000) return File.ReadAllText(DeployLogPath);
            using var fs = new FileStream(DeployLogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            fs.Seek(-12000, SeekOrigin.End);
            using var sr = new StreamReader(fs, Encoding.UTF8);
            return sr.ReadToEnd();
        }
        catch { return ""; }
    }

    private async Task<List<object>> LoadCodeRequestsAsync(AdminRow me)
    {
        var rows = new List<object>();
        var sql = """
            select r.id, r.admin_id, a.username, a.email, r.action, r.target, r.params, r.summary, r.reason,
                   r.duration_min, r.status, r.created_at, r.reviewed_by, r.reviewed_at, r.review_note,
                   r.expires_at, r.executed_at, r.executed_by
              from maintenance_requests r join admins a on a.id = r.admin_id
             where r.action in ('code_maintenance', 'code_deploy')
            """;
        if (me.Role != "super") sql += " and r.admin_id = $1";
        sql += " order by r.created_at desc limit 60";
        await using var cmd = _ds.CreateCommand(sql);
        if (me.Role != "super") cmd.Parameters.AddWithValue(me.Id);
        await using var rd = await cmd.ExecuteReaderAsync();
        while (await rd.ReadAsync())
        {
            var id = rd.GetInt64(0);
            var adminId = rd.GetGuid(1);
            var action = rd.GetString(4);
            var status = rd.GetString(10);
            var createdAt = rd.GetDateTime(11);
            var reviewedAt = rd.IsDBNull(13) ? (DateTime?)null : rd.GetDateTime(13);
            var expiresAt = rd.IsDBNull(15) ? (DateTime?)null : rd.GetDateTime(15);
            var executedAt = rd.IsDBNull(16) ? (DateTime?)null : rd.GetDateTime(16);
            var active = status == "approved" && expiresAt is not null &&
                         new DateTimeOffset(DateTime.SpecifyKind(expiresAt.Value.ToUniversalTime(), DateTimeKind.Utc)) > DateTimeOffset.UtcNow;
            rows.Add(new
            {
                id,
                adminId,
                adminUsername = rd.GetString(2),
                adminEmail = rd.GetString(3),
                action,
                target = rd.GetString(5),
                paramsJson = rd.GetString(6),
                summary = rd.GetString(7),
                reason = rd.GetString(8),
                durationMin = rd.GetInt32(9),
                status,
                createdAt = Iso(createdAt),
                reviewedBy = rd.IsDBNull(12) ? "" : rd.GetString(12),
                reviewedAt = Iso(reviewedAt),
                reviewNote = rd.GetString(14),
                expiresAt = Iso(expiresAt),
                executedAt = Iso(executedAt),
                executedBy = rd.IsDBNull(17) ? "" : rd.GetString(17),
                isGrant = action == "code_maintenance",
                canReview = me.Role == "super" && status == "pending",
                canExecute = action == "code_deploy" && active && (adminId == me.Id || me.Role == "super"),
                canCancel = (status is "pending" or "approved") && adminId == me.Id,
                canRevoke = me.Role == "super" && action == "code_maintenance" && (status is "pending" or "approved"),
            });
        }
        return rows;
    }

    // ---------------------------------------------------------------- deploy queue

    public async Task<(bool Ok, string? Error, object? Data)> QueueDeployAsync(string commit, string actor, Guid? adminId, HttpContext ctx)
    {
        if (!Directory.Exists(RepoDir)) return (false, "代码工作区不存在：" + RepoDir, null);
        var commitNorm = (commit ?? "").Trim().ToLowerInvariant();
        if (commitNorm.Length is < 7 or > 40 || !commitNorm.All(c => char.IsAsciiHexDigitLower(c) || char.IsAsciiDigit(c)))
            return (false, "提交标识不合法", null);

        var info = await LoadRepoInfoAsync();
        if (info.Head.Length == 0) return (false, "无法读取代码工作区 HEAD", null);
        if (!info.Clean) return (false, "代码工作区有未提交更改，请先在代码维护页面提交后再发版", null);
        if (!info.Head.StartsWith(commitNorm, StringComparison.OrdinalIgnoreCase))
            return (false, $"目标提交 {commitNorm[..Math.Min(8, commitNorm.Length)]} 与当前工作区 HEAD {info.HeadShort} 不一致", null);

        try { Directory.CreateDirectory(DeployDir); } catch { }
        if (File.Exists(DeployRequestPath))
            return (false, "已有发版请求正在排队处理", null);

        var cur = ReadDeployStatus();
        if (cur is { ValueKind: JsonValueKind.Object } stObj)
        {
            var phase = stObj.TryGetProperty("phase", out var ph) && ph.ValueKind == JsonValueKind.String ? ph.GetString() : "";
            long startedMs = 0;
            if (stObj.TryGetProperty("startedAtMs", out var sm) && sm.ValueKind == JsonValueKind.Number) sm.TryGetInt64(out startedMs);
            var ageMin = startedMs > 0 ? (DateTimeOffset.UtcNow.ToUnixTimeMilliseconds() - startedMs) / 60000.0 : 999;
            if (phase is "queued" or "running" && ageMin < 10)
                return (false, "已有发版任务正在进行（" + phase + "），请等待完成", null);
        }

        var id = Guid.NewGuid().ToString("N")[..12];
        var payload = new
        {
            id,
            commit = info.Head,
            actor,
            at = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
        };
        var tmp = DeployRequestPath + ".tmp";
        await File.WriteAllTextAsync(tmp, JsonSerializer.Serialize(payload), new UTF8Encoding(false));
        File.Move(tmp, DeployRequestPath, true);

        await AuditAsync(adminId, "code-deploy-queue",
            $"deploy={id} commit={info.HeadShort} actor={actor}", ctx);
        return (true, null, new
        {
            queued = true,
            deployId = id,
            commit = info.Head,
            commitShort = info.HeadShort,
            message = "已提交构建部署任务，root 侧部署脚本会自动构建、备份、发布并重启服务",
        });
    }

    // ---------------------------------------------------------------- endpoints

    public static void MapCodeMaintenanceApi(WebApplication app)
    {
        var self = app.Services.GetRequiredService<CodeMaintenanceApi>();

        // ---- 总览 ----
        app.MapGet("/admin/api/code/overview", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            ctx.Items["code_admin_id"] = me.Id;
            await self.ExpireCodeRequestsAsync();

            var repo = await self.LoadRepoInfoAsync();
            var edit = await self.CanEditAsync(me);
            var requests = await self.LoadCodeRequestsAsync(me);
            var deploy = self.ReadDeployStatus();
            var logTail = self.ReadDeployLogTail();

            return Results.Json(new
            {
                ok = true,
                now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                me = new { id = me.Id, username = me.Username, email = me.Email, role = me.Role },
                canEdit = edit.Ok,
                editError = edit.Error ?? "",
                grant = edit.GrantId is null ? null : new { id = edit.GrantId, expiresAt = edit.ExpiresAt ?? "" },
                repo = new
                {
                    branch = repo.Branch,
                    head = repo.Head,
                    headShort = repo.HeadShort,
                    clean = repo.Clean,
                    changed = repo.Changed.Select(c => new { status = c.Status, path = c.Path }),
                },
                deploy,
                deployLogTail = logTail,
                requests,
                limits = new { maxFileBytes = MaxFileBytes, maxTreeFiles = MaxTreeFiles },
                note = "VPS 工作区提交仅保存在本机；GitHub 未配置推送凭据，可用「下载补丁」同步到 GitHub。",
            });
        });

        // ---- 文件树 ----
        app.MapGet("/admin/api/code/tree", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            var files = EnumerateWorkspaceFiles();
            var items = new List<object>(files.Count);
            foreach (var rel in files)
            {
                long size = 0;
                try { size = new FileInfo(Path.Combine(RepoDir, rel)).Length; } catch { }
                items.Add(new { path = rel, size });
            }
            return Results.Json(new { ok = true, files = items });
        });

        // ---- 读取文件 ----
        app.MapGet("/admin/api/code/file", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (!TrySafePath(ctx.Request.Query["path"].ToString(), out var rel, out var full, out var perr))
                return Results.Json(new { error = perr }, statusCode: 400);
            if (!IsAllowedExt(rel))
                return Results.Json(new { error = "该文件类型不支持在代码维护界面编辑" }, statusCode: 400);
            if (!File.Exists(full))
                return Results.Json(new { error = "文件不存在" }, statusCode: 404);
            var fi = new FileInfo(full);
            if (fi.Length > MaxFileBytes)
                return Results.Json(new { error = "文件过大（超过 512KB）" }, statusCode: 400);
            string content;
            try { content = await File.ReadAllTextAsync(full, Encoding.UTF8); }
            catch (Exception ex) { return Results.Json(new { error = "读取失败：" + ex.Message }, statusCode: 500); }
            return Results.Json(new { ok = true, path = rel, size = fi.Length, content });
        });

        // ---- 保存文件 ----
        app.MapPost("/admin/api/code/file", async (CodeFileSaveReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            var edit = await self.CanEditAsync(me);
            if (!edit.Ok) return Results.Json(new { error = edit.Error }, statusCode: 403);
            if (!TrySafePath(req.Path, out var rel, out var full, out var perr))
                return Results.Json(new { error = perr }, statusCode: 400);
            if (!IsAllowedExt(rel))
                return Results.Json(new { error = "该文件类型不允许编辑" }, statusCode: 400);
            var content = req.Content ?? "";
            if (Encoding.UTF8.GetByteCount(content) > MaxFileBytes)
                return Results.Json(new { error = "文件内容超过 512KB 上限" }, statusCode: 400);
            var existed = File.Exists(full);
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(full)!);
                await File.WriteAllTextAsync(full, content, new UTF8Encoding(false));
            }
            catch (Exception ex)
            {
                return Results.Json(new { error = "保存失败：" + ex.Message }, statusCode: 500);
            }
            await self.AuditAsync(me.Id, "code-save",
                $"{rel} ({content.Length} chars{(existed ? "" : ", 新建")})", ctx);
            return Results.Json(new { ok = true, path = rel, size = Encoding.UTF8.GetByteCount(content), created = !existed });
        });

        // ---- 文件内容搜索 ----
        app.MapGet("/admin/api/code/search", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            var q = (ctx.Request.Query["q"].ToString() ?? "").Trim();
            if (q.Length < 2) return Results.Json(new { ok = true, matches = Array.Empty<object>() });
            if (q.Length > 100) return Results.Json(new { error = "搜索关键词过长" }, statusCode: 400);
            var matches = new List<object>();
            foreach (var rel in EnumerateWorkspaceFiles())
            {
                if (matches.Count >= 120) break;
                try
                {
                    var lines = await File.ReadAllLinesAsync(Path.Combine(RepoDir, rel), Encoding.UTF8);
                    for (var i = 0; i < lines.Length && matches.Count < 120; i++)
                    {
                        var idx = lines[i].IndexOf(q, StringComparison.OrdinalIgnoreCase);
                        if (idx < 0) continue;
                        var text = lines[i].Trim();
                        if (text.Length > 220) text = text[..220] + "…";
                        matches.Add(new { path = rel, line = i + 1, text });
                        if (matches.Count >= 120) break;
                    }
                }
                catch { /* skip unreadable */ }
            }
            return Results.Json(new { ok = true, matches });
        });

        // ---- Git 变更 / diff ----
        app.MapGet("/admin/api/code/diff", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            string? rel = null;
            string? fullPath = null;
            if (!string.IsNullOrWhiteSpace(ctx.Request.Query["path"].ToString()))
            {
                if (!TrySafePath(ctx.Request.Query["path"].ToString(), out var r, out var f, out var perr))
                    return Results.Json(new { error = perr }, statusCode: 400);
                rel = r; fullPath = f;
            }
            var args1 = new List<string> { "diff", "--no-color" };
            var args2 = new List<string> { "diff", "--cached", "--no-color" };
            if (rel is not null) { args1.Add("--"); args1.Add(rel); args2.Add("--"); args2.Add(rel); }
            var r1 = await self.RunGitAsync(args1, 10000);
            var r2 = await self.RunGitAsync(args2, 10000);
            var diff = string.Join("\n", new[] { r1.Out, r2.Out }.Where(s => !string.IsNullOrWhiteSpace(s)));
            // git diff 不展示未跟踪的新文件；单文件查询时合成一份 unified diff 方便页面预览
            if (rel is not null && fullPath is not null && string.IsNullOrWhiteSpace(diff) && IsAllowedExt(rel) && File.Exists(fullPath))
            {
                var st = await self.RunGitAsync(["status", "--porcelain=v1", "--", rel], 5000);
                if (st.Out.StartsWith("??"))
                {
                    try
                    {
                        var fi = new FileInfo(fullPath);
                        if (fi.Length <= MaxFileBytes)
                        {
                            var text = (await File.ReadAllTextAsync(fullPath)).Replace("\r\n", "\n").TrimEnd('\n');
                            var lines = text.Length == 0 ? Array.Empty<string>() : text.Split('\n');
                            var sb = new System.Text.StringBuilder();
                            sb.Append("diff --git a/").Append(rel).Append(" b/").Append(rel).Append('\n');
                            sb.Append("new file mode 100644\n--- /dev/null\n+++ b/").Append(rel).Append('\n');
                            sb.Append("@@ -0,0 +1,").Append(lines.Length).Append(" @@\n");
                            foreach (var line in lines) sb.Append('+').Append(line).Append('\n');
                            diff = sb.ToString();
                        }
                    }
                    catch { /* 忽略读取失败，保持空 diff */ }
                }
            }
            if (diff.Length > 250_000) diff = diff[..250_000] + "\n…（已截断）";
            return Results.Json(new { ok = true, path = rel ?? "", diff });
        });

        // ---- 放弃单个文件更改 ----
        app.MapPost("/admin/api/code/discard", async (CodePathReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            var edit = await self.CanEditAsync(me);
            if (!edit.Ok) return Results.Json(new { error = edit.Error }, statusCode: 403);
            if (!TrySafePath(req.Path, out var rel, out var full, out var perr))
                return Results.Json(new { error = perr }, statusCode: 400);
            var st = await self.RunGitAsync(["status", "--porcelain=v1", "--", rel], 5000);
            var line = st.Out.Split('\n', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
            if (line.StartsWith("??"))
            {
                if (File.Exists(full)) File.Delete(full);
            }
            else if (line.Length > 0)
            {
                var restore = await self.RunGitAsync(["checkout", "--", rel], 10000);
                if (restore.Code != 0)
                    return Results.Json(new { error = "还原失败：" + CombineGitError(restore) }, statusCode: 500);
            }
            else
            {
                return Results.Json(new { error = "该文件没有未提交的更改" }, statusCode: 409);
            }
            await self.AuditAsync(me.Id, "code-discard", rel, ctx);
            return Results.Json(new { ok = true, path = rel });
        });

        // ---- 提交 ----
        app.MapPost("/admin/api/code/commit", async (CodeCommitReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            var edit = await self.CanEditAsync(me);
            if (!edit.Ok) return Results.Json(new { error = edit.Error }, statusCode: 403);
            var message = (req.Message ?? "").Trim();
            if (message.Length < 3) return Results.Json(new { error = "提交说明至少 3 个字" }, statusCode: 400);
            if (message.Length > 300) message = message[..300];

            var status = await self.RunGitAsync(["status", "--porcelain=v1"], 10000);
            if (status.Out.Length == 0)
                return Results.Json(new { error = "工作区没有可提交的更改" }, statusCode: 409);
            var add = await self.RunGitAsync(["add", "-A"], 15000);
            if (add.Code != 0)
                return Results.Json(new { error = "git add 失败：" + CombineGitError(add) }, statusCode: 500);
            var commit = await self.RunGitAsync(
                ["-c", "user.name=C2H6O Admin", "-c", "user.email=admin@c2h6o.local", "commit", "-m", message], 20000);
            if (commit.Code != 0)
                return Results.Json(new { error = "git commit 失败：" + CombineGitError(commit) }, statusCode: 500);
            var head = await self.RunGitAsync(["rev-parse", "HEAD"], 5000);
            var sha = head.Code == 0 ? head.Out : "";
            await self.AuditAsync(me.Id, "code-commit",
                $"{(sha.Length >= 8 ? sha[..8] : sha)} {message}", ctx);
            return Results.Json(new
            {
                ok = true,
                commit = sha,
                commitShort = sha.Length >= 8 ? sha[..8] : sha,
                message,
                output = commit.Out.Length > 1200 ? commit.Out[..1200] : commit.Out,
            });
        });

        // ---- 同步远程 main（仅干净工作区 fast-forward）----
        app.MapPost("/admin/api/code/pull", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            var edit = await self.CanEditAsync(me);
            if (!edit.Ok) return Results.Json(new { error = edit.Error }, statusCode: 403);
            var info = await self.LoadRepoInfoAsync();
            if (!info.Clean)
                return Results.Json(new { error = "工作区有未提交更改，请先提交或放弃更改后再同步" }, statusCode: 409);
            var fetch = await self.RunGitAsync(["fetch", "origin", "main"], 45000);
            if (fetch.Code != 0)
                return Results.Json(new { error = "git fetch 失败：" + CombineGitError(fetch) }, statusCode: 500);
            var merge = await self.RunGitAsync(["merge", "--ff-only", "origin/main"], 20000);
            if (merge.Code != 0)
                return Results.Json(new { error = "无法快进合并（本地可能有领先提交）：" + CombineGitError(merge) }, statusCode: 409);
            var after = await self.LoadRepoInfoAsync();
            await self.AuditAsync(me.Id, "code-pull", $"HEAD={after.HeadShort} {merge.Out.Split('\n').FirstOrDefault()}", ctx);
            return Results.Json(new
            {
                ok = true,
                head = after.Head,
                headShort = after.HeadShort,
                output = (merge.Out + "\n" + fetch.Out).Trim(),
            });
        });

        // ---- 下载补丁 ----
        app.MapGet("/admin/api/code/patch", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            var commit = (ctx.Request.Query["commit"].ToString() ?? "").Trim();
            if (commit.Length == 0) commit = "HEAD";
            if (commit != "HEAD" && (commit.Length is < 7 or > 40 || !commit.All(c => char.IsAsciiHexDigit(c))))
                return Results.Json(new { error = "提交标识不合法" }, statusCode: 400);
            var r = await self.RunGitAsync(
                ["show", "--no-color", "--stat", "--patch", "--format=fuller", commit], 15000);
            if (r.Code != 0)
                return Results.Json(new { error = "生成补丁失败：" + CombineGitError(r) }, statusCode: 500);
            var patch = r.Out;
            if (patch.Length > 800_000) patch = patch[..800_000] + "\n…（已截断）";
            return Results.Json(new { ok = true, commit, patch });
        });

        // ---- 撤销代码维护授权（仅超级管理员）----
        app.MapPost("/admin/api/code/revoke/{id:long}", async (long id, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (me.Role != "super")
                return Results.Json(new { error = "只有超级管理员可以撤销代码维护授权" }, statusCode: 403);
            await self.ExpireCodeRequestsAsync();
            await using var cmd = self._ds.CreateCommand(
                """
                update maintenance_requests
                   set status = 'cancelled', reviewed_by = $2, reviewed_by_id = $3, reviewed_at = now(),
                       review_note = case when review_note = '' then '超级管理员撤销授权' else review_note end
                 where id = $1 and action = 'code_maintenance' and status in ('pending', 'approved')
                returning summary
                """);
            cmd.Parameters.AddWithValue(id);
            cmd.Parameters.AddWithValue(me.Username);
            cmd.Parameters.AddWithValue(me.Id);
            var summary = await cmd.ExecuteScalarAsync();
            if (summary is null)
                return Results.Json(new { error = "报备不存在或当前状态不能撤销" }, statusCode: 404);
            await self.AuditAsync(me.Id, "code-revoke", $"#{id} {summary}", ctx);
            return Results.Json(new { ok = true });
        });

        // ---- 发版状态轻量接口 ----
        app.MapGet("/admin/api/code/deploy/status", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            return Results.Json(new
            {
                ok = true,
                now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                deploy = self.ReadDeployStatus(),
                logTail = self.ReadDeployLogTail(),
            });
        });
    }
}