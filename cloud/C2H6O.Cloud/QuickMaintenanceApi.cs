using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Npgsql;

namespace C2H6O.Cloud;

public sealed record MaintRequestCreate(string? Action, string? Target, JsonElement? Params, string? Reason, int? DurationMin);
public sealed record MaintReviewReq(string? Decision, string? Note, int? DurationMin);
public sealed record MaintExecuteReq(string? Action, string? Target, JsonElement? Params, long? RequestId);

/// <summary>
/// 快速维护：把常用的站点维护动作集中到一个页面。
/// 超级管理员可以直接执行；普通管理员必须先提交「维护报备」，由超级管理员审批后，
/// 在批准的有效期内按报备内容执行（一次性、限时、带完整审计）。
/// </summary>
public sealed class QuickMaintenanceApi
{
    private const string AdminCookie = "c2h6o_adm";
    private readonly NpgsqlDataSource _ds;
    private readonly Storage _storage;
    private readonly AdminApi _admin;
    private readonly SecurityScanService _scanner;
    private readonly IMailer _mail;
    private readonly CodeMaintenanceApi _code;

    public QuickMaintenanceApi(Storage storage, AdminApi admin, SecurityScanService scanner, IMailer mail, CodeMaintenanceApi code)
    {
        _storage = storage;
        _ds = storage.Ds;
        _admin = admin;
        _scanner = scanner;
        _mail = mail;
        _code = code;
    }

    public async Task EnsureSchemaAsync()
    {
        const string sql = """
            create table if not exists maintenance_requests (
                id             bigserial   primary key,
                admin_id       uuid        not null references admins(id) on delete cascade,
                action         text        not null,
                target         text        not null default '',
                params         text        not null default '{}',
                summary        text        not null default '',
                reason         text        not null default '',
                duration_min   int         not null default 30,
                status         text        not null default 'pending',  -- pending | approved | rejected | cancelled | used | expired
                created_at     timestamptz not null default now(),
                reviewed_by    text,
                reviewed_by_id uuid,
                reviewed_at    timestamptz,
                review_note    text        not null default '',
                expires_at     timestamptz,
                executed_at    timestamptz,
                executed_by    text,
                executed_ip    text
            );
            create index if not exists maintenance_requests_status_idx on maintenance_requests (status, created_at desc);
            create index if not exists maintenance_requests_admin_idx on maintenance_requests (admin_id, created_at desc);
            """;
        await using var cmd = _ds.CreateCommand(sql);
        await cmd.ExecuteNonQueryAsync();
    }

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

    private static string CleanText(string? raw, int max)
    {
        var v = (raw ?? "").Replace("\r\n", "\n").Replace('\r', '\n').Trim();
        if (v.Length > max) v = v[..max];
        return v;
    }

    private static string Short(string raw, int max) =>
        raw.Length <= max ? raw : raw[..max] + "…";

    private static string? GetString(JsonElement? el, string name)
    {
        if (el is not { ValueKind: JsonValueKind.Object } obj) return null;
        if (!obj.TryGetProperty(name, out var p)) return null;
        return p.ValueKind switch
        {
            JsonValueKind.String => p.GetString(),
            JsonValueKind.Number or JsonValueKind.True or JsonValueKind.False => p.GetRawText(),
            _ => null,
        };
    }

    private static string SerializeDict(Dictionary<string, string> map)
    {
        // 固定字段顺序，保证“报备内容”和“执行内容”严格一致
        using var ms = new MemoryStream();
        using (var w = new Utf8JsonWriter(ms))
        {
            w.WriteStartObject();
            foreach (var kv in map) w.WriteString(kv.Key, kv.Value);
            w.WriteEndObject();
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private sealed record NormalizedAction(string Action, string Target, string ParamsJson, string Summary,
        Dictionary<string, string> Values);

    private static readonly object[] ActionCatalog =
    [
        new { id = "feature_close", name = "临时关闭功能开关", desc = "进入 30 秒倒计时后关闭指定功能，面向用户展示关闭原因", risk = "中", targetLabel = "功能" },
        new { id = "feature_open", name = "恢复功能开关", desc = "立即重新开放被临时关闭的功能", risk = "低", targetLabel = "功能" },
        new { id = "notice_publish", name = "发布维护公告", desc = "发布一条站内维护/故障公告（可选 info / important / urgent）", risk = "中", targetLabel = "站点" },
        new { id = "vault_sync", name = "同步云病毒库索引", desc = "重新生成 malicious / suspicious / clean 三个等级的符号链接视图", risk = "低", targetLabel = "云病毒库" },
        new { id = "cloudrive_sync", name = "立即镜像样本到云盘", desc = "催一次 Cloudrive 镜像队列，不等后台 90 秒轮询", risk = "低", targetLabel = "Cloudrive" },
        new { id = "ban_sync", name = "刷新 IP 封禁名单", desc = "清理过期封禁并把最新名单写入 nginx map", risk = "中", targetLabel = "nginx" },
        new { id = "housekeeping", name = "清理过期数据", desc = "清理过期管理员会话、用户会话、过期封禁与 180 天前状态探测记录", risk = "中", targetLabel = "系统" },
        new { id = "security_scan", name = "启动安全体检", desc = "被动扫描本站或同学网站页面与响应头，不会发送注入 payload", risk = "低", targetLabel = "扫描目标" },
        new { id = "code_maintenance", name = "代码维护授权", desc = "在类 VS Code 编程界面中查看、编辑并提交 VPS 代码工作区", risk = "高", targetLabel = "代码仓库" },
        new { id = "code_deploy", name = "构建并部署代码", desc = "从 VPS 代码工作区构建并发布到线上，工作区必须干净且提交与 HEAD 一致", risk = "高", targetLabel = "代码提交" },
    ];

    private static bool TryNormalize(string? actionRaw, string? targetRaw, JsonElement? paramsEl,
        out NormalizedAction? norm, out string error)
    {
        norm = null;
        error = "";
        var action = (actionRaw ?? "").Trim().ToLowerInvariant();
        var target = (targetRaw ?? "").Trim().ToLowerInvariant();

        switch (action)
        {
            case "feature_close":
            {
                var f = FeatureApi.Find(target);
                if (f is null) { error = "未知功能 ID"; return false; }
                var reason = CleanText(GetString(paramsEl, "reason"), 200);
                var map = new Dictionary<string, string> { ["reason"] = reason };
                var summary = $"临时关闭功能「{f.Name}」" + (reason.Length > 0 ? $"（原因：{Short(reason, 80)}）" : "（未填写原因）");
                norm = new NormalizedAction(action, f.Id, SerializeDict(map), summary, map);
                return true;
            }
            case "feature_open":
            {
                var f = FeatureApi.Find(target);
                if (f is null) { error = "未知功能 ID"; return false; }
                var map = new Dictionary<string, string>();
                norm = new NormalizedAction(action, f.Id, SerializeDict(map), $"恢复功能「{f.Name}」", map);
                return true;
            }
            case "notice_publish":
            {
                if (target.Length == 0) target = "site";
                if (target != "site") { error = "公告目标只能是 site"; return false; }
                var level = (GetString(paramsEl, "level") ?? "important").Trim().ToLowerInvariant();
                if (level is not ("info" or "important" or "urgent"))
                    { error = "公告等级只能是 info / important / urgent"; return false; }
                var content = CleanText(GetString(paramsEl, "content"), 500);
                if (content.Length == 0) { error = "公告内容不能为空"; return false; }
                var map = new Dictionary<string, string> { ["content"] = content, ["level"] = level };
                var levelName = level switch { "info" => "提示", "important" => "重要", _ => "紧急" };
                norm = new NormalizedAction(action, "site", SerializeDict(map),
                    $"发布站内公告 [{levelName}]：{Short(content, 60)}", map);
                return true;
            }
            case "vault_sync":
            case "cloudrive_sync":
            case "ban_sync":
            case "housekeeping":
            {
                var expected = action switch
                {
                    "vault_sync" => "vault",
                    "cloudrive_sync" => "cloudrive",
                    "ban_sync" => "bans",
                    _ => "system",
                };
                if (target.Length == 0) target = expected;
                if (target != expected) { error = $"该维护动作的目标只能是 {expected}"; return false; }
                var summary = action switch
                {
                    "vault_sync" => "同步云病毒库索引（malicious / suspicious / clean）",
                    "cloudrive_sync" => "立即镜像样本到 Cloudrive 云盘",
                    "ban_sync" => "刷新 IP 封禁名单并清理过期条目",
                    _ => "清理过期管理员会话、用户会话、过期封禁与旧状态探测记录",
                };
                var map = new Dictionary<string, string>();
                norm = new NormalizedAction(action, expected, SerializeDict(map), summary, map);
                return true;
            }
            case "security_scan":
            {
                if (target.Length == 0) target = "self";
                if (target is not ("self" or "friend"))
                    { error = "扫描目标只能是 self 或 friend"; return false; }
                var map = new Dictionary<string, string>();
                var label = target == "self" ? "C2H6O 官网（本站）" : "同学网站 · 小游戏合集";
                norm = new NormalizedAction(action, target, SerializeDict(map), $"启动站点安全体检：{label}", map);
                return true;
            }
            case "code_maintenance":
            {
                if (target.Length == 0) target = "repo";
                if (target != "repo") { error = "代码维护目标只能是 repo"; return false; }
                var map = new Dictionary<string, string>();
                norm = new NormalizedAction(action, "repo", SerializeDict(map),
                    "代码维护授权（编辑并提交 VPS 代码工作区）", map);
                return true;
            }
            case "code_deploy":
            {
                var c = (targetRaw ?? "").Trim().ToLowerInvariant();
                if (c.Length is < 7 or > 40 || !c.All(ch => (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')))
                    { error = "代码提交标识不合法"; return false; }
                var map = new Dictionary<string, string>();
                norm = new NormalizedAction(action, c, SerializeDict(map),
                    $"构建并部署代码提交 {c[..Math.Min(8, c.Length)]}", map);
                return true;
            }
            default:
                error = "不支持的维护动作";
                return false;
        }
    }

    private async Task<string[]> SuperEmailsAsync()
    {
        var list = new List<string>();
        await using (var cmd = _ds.CreateCommand(
            "select email from admins where role = 'super' and status = 'active' and email <> ''"))
        {
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync()) list.Add(rd.GetString(0).Trim());
        }
        if (list.Count == 0) list.Add(AdminApi.SuperEmail);
        return list.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    private async Task NotifySupersAsync(long requestId, AdminRow applicant, NormalizedAction norm, string reason, int durationMin)
    {
        try
        {
            var subject = $"[C2H6O] 维护报备待审批：{applicant.Username} · {norm.Summary}";
            var html = $"""
                <div style="font:14px/1.8 -apple-system,'Segoe UI','Microsoft YaHei',sans-serif;color:#1e293b">
                  <h2 style="font-size:18px">有新的维护报备等待审批</h2>
                  <p><b>报备编号：</b>#{requestId}</p>
                  <p><b>申请人：</b>{WebUtility.HtmlEncode(applicant.Username)}（{WebUtility.HtmlEncode(applicant.Email)}）</p>
                  <p><b>维护内容：</b>{WebUtility.HtmlEncode(norm.Summary)}</p>
                  <p><b>报备原因：</b>{WebUtility.HtmlEncode(reason)}</p>
                  <p><b>申请有效期：</b>{durationMin} 分钟（批准后开始计时）</p>
                  <p>请登录 <a href="https://c2h6o-antivirus.ccwu.cc/admin">管理后台 → 快速维护</a> 审批。批准前申请人无法执行该维护动作。</p>
                </div>
                """;
            var text = $"维护报备 #{requestId}\n申请人：{applicant.Username}（{applicant.Email}）\n维护内容：{norm.Summary}\n原因：{reason}\n申请有效期：{durationMin} 分钟\n请登录管理后台 → 快速维护 审批。";
            foreach (var to in await SuperEmailsAsync())
            {
                try { await _mail.SendAsync(to, subject, html, text); }
                catch (Exception ex) { Console.Error.WriteLine($"[maint] 通知超管失败 {to}: {ex.Message}"); }
            }
        }
        catch (Exception ex) { Console.Error.WriteLine($"[maint] 通知超管异常: {ex.Message}"); }
    }

    private async Task NotifyApplicantAsync(string email, string subject, string html, string text)
    {
        if (string.IsNullOrWhiteSpace(email)) return;
        try { await _mail.SendAsync(email.Trim(), subject, html, text); }
        catch (Exception ex) { Console.Error.WriteLine($"[maint] 通知申请人失败 {email}: {ex.Message}"); }
    }

    private sealed record FeatureRowJson(string Id, string Name, string Desc, string State, string CloseAt, long CloseAtMs, string Reason, string UpdatedBy, string UpdatedAt);

    private sealed record RequestRow(
        long Id, Guid AdminId, string AdminUsername, string AdminEmail, string Action, string Target,
        string ParamsJson, string Summary, string Reason, int DurationMin, string Status,
        DateTime CreatedAt, string? ReviewedBy, DateTime? ReviewedAt, string ReviewNote,
        DateTime? ExpiresAt, DateTime? ExecutedAt, string? ExecutedBy);

    private async Task<RequestRow?> LoadRequestAsync(long id)
    {
        await using var cmd = _ds.CreateCommand(
            """
            select r.id, r.admin_id, a.username, a.email, r.action, r.target, r.params, r.summary, r.reason,
                   r.duration_min, r.status, r.created_at, r.reviewed_by, r.reviewed_at, r.review_note,
                   r.expires_at, r.executed_at, r.executed_by
              from maintenance_requests r join admins a on a.id = r.admin_id
             where r.id = $1
            """);
        cmd.Parameters.AddWithValue(id);
        await using var rd = await cmd.ExecuteReaderAsync();
        if (!await rd.ReadAsync()) return null;
        return new RequestRow(
            rd.GetInt64(0), rd.GetGuid(1), rd.GetString(2), rd.GetString(3), rd.GetString(4), rd.GetString(5),
            rd.GetString(6), rd.GetString(7), rd.GetString(8), rd.GetInt32(9), rd.GetString(10),
            rd.GetDateTime(11), rd.IsDBNull(12) ? null : rd.GetString(12),
            rd.IsDBNull(13) ? null : rd.GetDateTime(13), rd.GetString(14),
            rd.IsDBNull(15) ? null : rd.GetDateTime(15),
            rd.IsDBNull(16) ? null : rd.GetDateTime(16),
            rd.IsDBNull(17) ? null : rd.GetString(17));
    }

    private async Task ExpireRequestsAsync()
    {
        await using var cmd = _ds.CreateCommand(
            "update maintenance_requests set status = 'expired' where status = 'approved' and expires_at is not null and expires_at <= now()");
        await cmd.ExecuteNonQueryAsync();
    }

    private static string Iso(DateTime? dt) =>
        dt is null ? "" : new DateTimeOffset(DateTime.SpecifyKind(dt.Value.ToUniversalTime(), DateTimeKind.Utc)).ToString("o");

    private static string Iso(DateTime dt) => Iso((DateTime?)dt);

    private static object RequestJson(RequestRow r, AdminRow me)
    {
        var canExecute = r.Action != "code_maintenance" && r.Status == "approved" && r.ExpiresAt is not null &&
                         new DateTimeOffset(DateTime.SpecifyKind(r.ExpiresAt.Value.ToUniversalTime(), DateTimeKind.Utc)) > DateTimeOffset.UtcNow &&
                         (r.AdminId == me.Id || me.Role == "super");
        var canCancel = (r.Status is "pending" or "approved") && r.AdminId == me.Id;
        return new
        {
            id = r.Id,
            adminId = r.AdminId,
            adminUsername = r.AdminUsername,
            adminEmail = r.AdminEmail,
            action = r.Action,
            target = r.Target,
            paramsJson = r.ParamsJson,
            summary = r.Summary,
            reason = r.Reason,
            durationMin = r.DurationMin,
            status = r.Status,
            createdAt = Iso(r.CreatedAt),
            reviewedBy = r.ReviewedBy ?? "",
            reviewedAt = Iso(r.ReviewedAt),
            reviewNote = r.ReviewNote,
            expiresAt = Iso(r.ExpiresAt),
            executedAt = Iso(r.ExecutedAt),
            executedBy = r.ExecutedBy ?? "",
            canExecute,
            canCancel,
            canReview = me.Role == "super" && r.Status == "pending",
        };
    }

    private async Task<Dictionary<string, int>> ExecuteCountsAsync(params (string Key, string Sql)[] items)
    {
        var counts = new Dictionary<string, int>();
        foreach (var (key, sql) in items)
        {
            await using var cmd = _ds.CreateCommand(sql);
            counts[key] = await cmd.ExecuteNonQueryAsync();
        }
        return counts;
    }

    private async Task<(bool Ok, string? Error, object? Data)> ExecuteActionAsync(
        NormalizedAction norm, AdminRow me, HttpContext ctx, long? requestId, string source)
    {
        try
        {
            object data;
            switch (norm.Action)
            {
                case "feature_close":
                {
                    var f = FeatureApi.Find(norm.Target)!;
                    var reason = norm.Values.GetValueOrDefault("reason", "");
                    await using var cmd = _ds.CreateCommand(
                        """
                        insert into site_feature_switches (feature, state, close_at, reason, updated_by, updated_at)
                        values ($1, 'closing', now() + ($2 * interval '1 second'), $3, $4, now())
                        on conflict (feature) do update
                          set state = 'closing',
                              close_at = case when site_feature_switches.state = 'closing' and site_feature_switches.close_at > now()
                                              then site_feature_switches.close_at
                                              else now() + ($2 * interval '1 second') end,
                              reason = excluded.reason,
                              updated_by = excluded.updated_by,
                              updated_at = now()
                        returning state, close_at, reason
                        """);
                    cmd.Parameters.AddWithValue(f.Id);
                    cmd.Parameters.AddWithValue(FeatureApi.CloseDelaySeconds);
                    cmd.Parameters.AddWithValue(reason);
                    cmd.Parameters.AddWithValue(me.Username);
                    await using var rd = await cmd.ExecuteReaderAsync();
                    await rd.ReadAsync();
                    var state = rd.GetString(0);
                    var closeAt = rd.GetDateTime(1);
                    data = new
                    {
                        feature = f.Id,
                        name = f.Name,
                        state,
                        closeAt = Iso(closeAt),
                        closeAtMs = new DateTimeOffset(DateTime.SpecifyKind(closeAt.ToUniversalTime(), DateTimeKind.Utc)).ToUnixTimeMilliseconds(),
                        reason,
                    };
                    break;
                }
                case "feature_open":
                {
                    var f = FeatureApi.Find(norm.Target)!;
                    await using var cmd = _ds.CreateCommand(
                        """
                        insert into site_feature_switches (feature, state, close_at, reason, updated_by, updated_at)
                        values ($1, 'open', null, '', $2, now())
                        on conflict (feature) do update
                          set state = 'open', close_at = null, updated_by = excluded.updated_by, updated_at = now()
                        """);
                    cmd.Parameters.AddWithValue(f.Id);
                    cmd.Parameters.AddWithValue(me.Username);
                    await cmd.ExecuteNonQueryAsync();
                    data = new { feature = f.Id, name = f.Name, state = "open" };
                    break;
                }
                case "notice_publish":
                {
                    var content = norm.Values.GetValueOrDefault("content", "");
                    var level = norm.Values.GetValueOrDefault("level", "important");
                    await using var cmd = _ds.CreateCommand(
                        """
                        insert into site_notices (level, content, active, created_by, created_by_id)
                        values ($1, $2, true, $3, $4)
                        returning id
                        """);
                    cmd.Parameters.AddWithValue(level);
                    cmd.Parameters.AddWithValue(content);
                    cmd.Parameters.AddWithValue(me.Username);
                    cmd.Parameters.AddWithValue(me.Id);
                    var id = (long)(await cmd.ExecuteScalarAsync())!;
                    data = new { noticeId = id, level, content };
                    break;
                }
                case "vault_sync":
                {
                    var report = new Dictionary<string, int>();
                    foreach (var lv in new[] { "malicious", "suspicious", "clean" })
                        report[lv] = await _admin.SyncVaultAsync(lv);
                    data = new { linked = report };
                    break;
                }
                case "cloudrive_sync":
                {
                    if (!Cloudrive.Enabled)
                        return (false, "云盘未配置，检查 C2H6O_CDRIVE_URL / USER / PASS", null);
                    var (ok, fail, skip) = await Cloudrive.MirrorOnceAsync(_ds, _storage.DataDir, 8);
                    data = new { ok, fail, skip };
                    break;
                }
                case "ban_sync":
                {
                    var count = await _admin.SyncBanMapAsync();
                    data = new { activeBans = count };
                    break;
                }
                case "housekeeping":
                {
                    var counts = await ExecuteCountsAsync(
                        ("adminSessions", "delete from admin_sessions where expires_at <= now()"),
                        ("userSessions", "delete from sessions where expires_at <= now()"),
                        ("ipBans", "delete from ip_bans where expires_at is not null and expires_at <= now()"),
                        ("statusProbes", "delete from status_probe where ts < now() - interval '180 days'"));
                    var bansLeft = await _admin.SyncBanMapAsync();
                    data = new { deleted = counts, activeBans = bansLeft };
                    break;
                }
                case "security_scan":
                {
                    var targetUrl = norm.Target == "friend" ? _scanner.FriendTarget : _scanner.DefaultTarget;
                    if (!_scanner.Start(targetUrl, out var error))
                        return (false, error, null);
                    data = new { started = true, target = targetUrl, targetId = norm.Target };
                    break;
                }
                case "code_maintenance":
                    return (false, "代码维护授权无需执行，请直接打开代码维护页面", null);
                case "code_deploy":
                {
                    var (qok, qerr, qdata) = await _code.QueueDeployAsync(norm.Target, me.Username, me.Id, ctx);
                    if (!qok) return (false, qerr, null);
                    data = qdata!;
                    break;
                }
                default:
                    return (false, "不支持的维护动作", null);
            }

            var sourceLabel = source == "super" ? "超级管理员直接执行" : $"报备获批执行（报备 #{requestId}）";
            await AuditAsync(me.Id, "maint-exec",
                $"{norm.Summary} | {sourceLabel} | {JsonSerializer.Serialize(data)}", ctx);
            return (true, null, data);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"[maint] 执行失败 {norm.Action}/{norm.Target}: {ex}");
            return (false, "执行失败：" + ex.Message, null);
        }
    }

    public static void MapQuickMaintenanceApi(WebApplication app)
    {
        var self = app.Services.GetRequiredService<QuickMaintenanceApi>();

        // ---- 总览：当前身份、快捷动作目录、功能列表、报备列表、最近维护流水 ----
        app.MapGet("/admin/api/maintenance/overview", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            await self.ExpireRequestsAsync();

            var features = new List<FeatureRowJson>();
            await using (var cmd = self._ds.CreateCommand(
                "select feature, state, close_at, reason, updated_by, updated_at from site_feature_switches"))
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                while (await rd.ReadAsync())
                {
                    var id = rd.GetString(0);
                    var info = FeatureApi.Find(id);
                    var state = rd.GetString(1);
                    var closeAt = rd.IsDBNull(2) ? (DateTime?)null : rd.GetDateTime(2);
                    if (state == "closing" && closeAt is not null && closeAt <= DateTime.UtcNow) state = "closed";
                    features.Add(new FeatureRowJson(
                        id,
                        info?.Name ?? id,
                        info?.Desc ?? "",
                        state,
                        Iso(closeAt),
                        closeAt is null ? 0 : new DateTimeOffset(DateTime.SpecifyKind(closeAt.Value.ToUniversalTime(), DateTimeKind.Utc)).ToUnixTimeMilliseconds(),
                        rd.GetString(3),
                        rd.GetString(4),
                        Iso(rd.GetDateTime(5))));
                }
            }
            // 未在表里出现过的功能视为开放
            foreach (var f in FeatureApi.Catalog)
            {
                if (features.Any(x => x.Id == f.Id)) continue;
                features.Add(new FeatureRowJson(f.Id, f.Name, f.Desc, "open", "", 0, "", "", ""));
            }
            features = features
                .OrderBy(x => Array.FindIndex(FeatureApi.Catalog, f => f.Id == x.Id))
                .ToList();

            var requests = new List<object>();
            var rsql = """
                select r.id, r.admin_id, a.username, a.email, r.action, r.target, r.params, r.summary, r.reason,
                       r.duration_min, r.status, r.created_at, r.reviewed_by, r.reviewed_at, r.review_note,
                       r.expires_at, r.executed_at, r.executed_by
                  from maintenance_requests r join admins a on a.id = r.admin_id
                """;
            if (me.Role != "super") rsql += " where r.admin_id = $1";
            rsql += " order by r.created_at desc limit 100";
            await using (var cmd = self._ds.CreateCommand(rsql))
            {
                if (me.Role != "super") cmd.Parameters.AddWithValue(me.Id);
                await using var rd = await cmd.ExecuteReaderAsync();
                while (await rd.ReadAsync())
                {
                    var row = new RequestRow(
                        rd.GetInt64(0), rd.GetGuid(1), rd.GetString(2), rd.GetString(3), rd.GetString(4), rd.GetString(5),
                        rd.GetString(6), rd.GetString(7), rd.GetString(8), rd.GetInt32(9), rd.GetString(10),
                        rd.GetDateTime(11), rd.IsDBNull(12) ? null : rd.GetString(12),
                        rd.IsDBNull(13) ? null : rd.GetDateTime(13), rd.GetString(14),
                        rd.IsDBNull(15) ? null : rd.GetDateTime(15),
                        rd.IsDBNull(16) ? null : rd.GetDateTime(16),
                        rd.IsDBNull(17) ? null : rd.GetString(17));
                    requests.Add(RequestJson(row, me));
                }
            }

            var logs = new List<object>();
            await using (var cmd = self._ds.CreateCommand(
                """
                select l.created_at, coalesce(a.username, '系统'), l.action, coalesce(l.detail, '')
                  from admin_audit l left join admins a on a.id = l.admin_id
                 where l.action like 'maint-%'
                 order by l.created_at desc limit 50
                """))
            await using (var rd = await cmd.ExecuteReaderAsync())
            {
                while (await rd.ReadAsync())
                {
                    logs.Add(new
                    {
                        at = Iso(rd.GetDateTime(0)),
                        admin = rd.GetString(1),
                        action = rd.GetString(2),
                        detail = rd.GetString(3),
                    });
                }
            }

            int pendingCount, approvedCount, todayOps;
            await using (var cmd = self._ds.CreateCommand(
                """
                select
                  (select count(*) from maintenance_requests where status = 'pending' and ($1 or admin_id = $2)),
                  (select count(*) from maintenance_requests where status = 'approved' and expires_at > now() and ($1 or admin_id = $2)),
                  (select count(*) from admin_audit where action = 'maint-exec' and (created_at at time zone 'Asia/Shanghai')::date = (now() at time zone 'Asia/Shanghai')::date)
                """))
            {
                cmd.Parameters.AddWithValue(me.Role == "super");
                cmd.Parameters.AddWithValue(me.Id);
                await using var rd = await cmd.ExecuteReaderAsync();
                await rd.ReadAsync();
                pendingCount = (int)rd.GetInt64(0);
                approvedCount = (int)rd.GetInt64(1);
                todayOps = (int)rd.GetInt64(2);
            }

            return Results.Json(new
            {
                ok = true,
                now = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                closeSeconds = FeatureApi.CloseDelaySeconds,
                me = new { id = me.Id, username = me.Username, email = me.Email, role = me.Role },
                stats = new
                {
                    pending = pendingCount,
                    activeApproved = approvedCount,
                    closedFeatures = features.Count(x => x.State is "closed" or "closing"),
                    todayOps,
                },
                actions = ActionCatalog,
                features,
                requests,
                logs,
            });
        });

        // ---- 提交维护报备（普通管理员）----
        app.MapPost("/admin/api/maintenance/requests", async (MaintRequestCreate req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (me.Role == "super")
                return Results.Json(new { error = "超级管理员无需报备，请直接执行" }, statusCode: 400);

            if (!TryNormalize(req.Action, req.Target, req.Params, out var norm, out var err) || norm is null)
                return Results.Json(new { error = err }, statusCode: 400);

            var reason = CleanText(req.Reason, 300);
            if (reason.Length < 6)
                return Results.Json(new { error = "请填写至少 6 个字的维护报备原因" }, statusCode: 400);
            var duration = Math.Clamp(req.DurationMin ?? 30, 5, 180);

            // 防止重复提交相同的待审报备
            await using (var dup = self._ds.CreateCommand(
                """
                select id from maintenance_requests
                 where admin_id = $1 and action = $2 and target = $3 and params = $4 and status = 'pending'
                 order by created_at desc limit 1
                """))
            {
                dup.Parameters.AddWithValue(me.Id);
                dup.Parameters.AddWithValue(norm.Action);
                dup.Parameters.AddWithValue(norm.Target);
                dup.Parameters.AddWithValue(norm.ParamsJson);
                var existing = await dup.ExecuteScalarAsync();
                if (existing is not null)
                    return Results.Json(new { error = $"已有相同的待审报备 #{existing}，请等待超级管理员处理", id = (long)existing }, statusCode: 409);
            }

            long id;
            await using (var cmd = self._ds.CreateCommand(
                """
                insert into maintenance_requests (admin_id, action, target, params, summary, reason, duration_min)
                values ($1, $2, $3, $4, $5, $6, $7)
                returning id
                """))
            {
                cmd.Parameters.AddWithValue(me.Id);
                cmd.Parameters.AddWithValue(norm.Action);
                cmd.Parameters.AddWithValue(norm.Target);
                cmd.Parameters.AddWithValue(norm.ParamsJson);
                cmd.Parameters.AddWithValue(norm.Summary);
                cmd.Parameters.AddWithValue(reason);
                cmd.Parameters.AddWithValue(duration);
                id = (long)(await cmd.ExecuteScalarAsync())!;
            }

            await self.AuditAsync(me.Id, "maint-request", $"#{id} {norm.Summary} | 申请 {duration} 分钟 | {Short(reason, 120)}", ctx);
            _ = self.NotifySupersAsync(id, me, norm, reason, duration);
            return Results.Json(new { ok = true, id, status = "pending" });
        });

        // ---- 撤销自己的报备 ----
        app.MapPost("/admin/api/maintenance/requests/{id:long}/cancel", async (long id, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            await self.ExpireRequestsAsync();
            await using var cmd = self._ds.CreateCommand(
                """
                update maintenance_requests set status = 'cancelled'
                 where id = $1 and admin_id = $2 and status in ('pending', 'approved')
                returning summary
                """);
            cmd.Parameters.AddWithValue(id);
            cmd.Parameters.AddWithValue(me.Id);
            var summary = await cmd.ExecuteScalarAsync();
            if (summary is null)
                return Results.Json(new { error = "报备不存在、已处理或已过期" }, statusCode: 404);
            await self.AuditAsync(me.Id, "maint-cancel", $"#{id} {summary}", ctx);
            return Results.Json(new { ok = true });
        });

        // ---- 超级管理员审批 ----
        app.MapPost("/admin/api/maintenance/requests/{id:long}/review", async (long id, MaintReviewReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (me.Role != "super")
                return Results.Json(new { error = "只有超级管理员可以审批维护报备" }, statusCode: 403);
            await self.ExpireRequestsAsync();

            var decision = (req.Decision ?? "").Trim().ToLowerInvariant();
            if (decision is not ("approve" or "reject"))
                return Results.Json(new { error = "decision 只能是 approve 或 reject" }, statusCode: 400);
            var note = CleanText(req.Note, 300);

            var row = await self.LoadRequestAsync(id);
            if (row is null) return Results.Json(new { error = "报备不存在" }, statusCode: 404);
            if (row.Status != "pending")
                return Results.Json(new { error = "该报备已经处理过了（当前状态：" + row.Status + "）" }, statusCode: 409);

            if (decision == "approve")
            {
                var duration = Math.Clamp(req.DurationMin ?? row.DurationMin, 5, 180);
                await using var cmd = self._ds.CreateCommand(
                    """
                    update maintenance_requests
                       set status = 'approved', reviewed_by = $2, reviewed_by_id = $3, reviewed_at = now(),
                           review_note = $4, duration_min = $5, expires_at = now() + ($5 * interval '1 minute')
                     where id = $1 and status = 'pending'
                    """);
                cmd.Parameters.AddWithValue(id);
                cmd.Parameters.AddWithValue(me.Username);
                cmd.Parameters.AddWithValue(me.Id);
                cmd.Parameters.AddWithValue(note);
                cmd.Parameters.AddWithValue(duration);
                if (await cmd.ExecuteNonQueryAsync() == 0)
                    return Results.Json(new { error = "该报备已经被处理" }, statusCode: 409);

                await self.AuditAsync(me.Id, "maint-approve", $"#{id} 批准 {duration} 分钟 | {row.Summary} | {Short(note, 120)}", ctx);
                var subject = $"[C2H6O] 维护报备已批准：{row.Summary}";
                var html = $"""
                    <div style="font:14px/1.8 -apple-system,'Segoe UI','Microsoft YaHei',sans-serif;color:#1e293b">
                      <h2 style="font-size:18px">你的维护报备已通过审批</h2>
                      <p><b>报备编号：</b>#{id}</p>
                      <p><b>维护内容：</b>{WebUtility.HtmlEncode(row.Summary)}</p>
                      <p><b>批准有效期：</b>{duration} 分钟（请在有效期内到 <a href="https://c2h6o-antivirus.ccwu.cc/admin">管理后台 → 快速维护</a> 点击执行；过期作废，一次有效）</p>
                      <p><b>审批备注：</b>{WebUtility.HtmlEncode(note.Length > 0 ? note : "无")}</p>
                    </div>
                    """;
                var text = $"维护报备 #{id} 已批准\n维护内容：{row.Summary}\n有效期：{duration} 分钟\n审批备注：{(note.Length > 0 ? note : "无")}\n请登录管理后台 → 快速维护 执行（限时、一次性）。";
                _ = self.NotifyApplicantAsync(row.AdminEmail, subject, html, text);
                return Results.Json(new { ok = true, status = "approved", durationMin = duration });
            }
            else
            {
                await using var cmd = self._ds.CreateCommand(
                    """
                    update maintenance_requests
                       set status = 'rejected', reviewed_by = $2, reviewed_by_id = $3, reviewed_at = now(), review_note = $4
                     where id = $1 and status = 'pending'
                    """);
                cmd.Parameters.AddWithValue(id);
                cmd.Parameters.AddWithValue(me.Username);
                cmd.Parameters.AddWithValue(me.Id);
                cmd.Parameters.AddWithValue(note);
                if (await cmd.ExecuteNonQueryAsync() == 0)
                    return Results.Json(new { error = "该报备已经被处理" }, statusCode: 409);

                await self.AuditAsync(me.Id, "maint-reject", $"#{id} 驳回 | {row.Summary} | {Short(note, 120)}", ctx);
                var subject = $"[C2H6O] 维护报备未通过：{row.Summary}";
                var html = $"""
                    <div style="font:14px/1.8 -apple-system,'Segoe UI','Microsoft YaHei',sans-serif;color:#1e293b">
                      <h2 style="font-size:18px">你的维护报备未通过</h2>
                      <p><b>报备编号：</b>#{id}</p>
                      <p><b>维护内容：</b>{WebUtility.HtmlEncode(row.Summary)}</p>
                      <p><b>审批备注：</b>{WebUtility.HtmlEncode(note.Length > 0 ? note : "无")}</p>
                    </div>
                    """;
                var text = $"维护报备 #{id} 未通过\n维护内容：{row.Summary}\n审批备注：{(note.Length > 0 ? note : "无")}";
                _ = self.NotifyApplicantAsync(row.AdminEmail, subject, html, text);
                return Results.Json(new { ok = true, status = "rejected" });
            }
        });

        // ---- 执行：超管直接执行；普通管理员必须带已批准且未过期的 requestId；超管也可代执行已批准报备 ----
        app.MapPost("/admin/api/maintenance/execute", async (MaintExecuteReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            await self.ExpireRequestsAsync();

            if (req.RequestId is { } rid)
            {
                var row = await self.LoadRequestAsync(rid);
                if (row is null) return Results.Json(new { error = "报备不存在" }, statusCode: 404);
                if (row.AdminId != me.Id && me.Role != "super")
                    return Results.Json(new { error = "不能执行他人的维护报备" }, statusCode: 403);
                if (row.Status != "approved")
                    return Results.Json(new { error = "该报备当前状态为 " + row.Status + "，不能执行" }, statusCode: 409);
                if (row.ExpiresAt is null ||
                    new DateTimeOffset(DateTime.SpecifyKind(row.ExpiresAt.Value.ToUniversalTime(), DateTimeKind.Utc)) <= DateTimeOffset.UtcNow)
                    return Results.Json(new { error = "该报备已过期，请重新提交报备" }, statusCode: 409);

                if (!TryNormalize(row.Action, row.Target, JsonDocument.Parse(row.ParamsJson).RootElement, out var rnorm, out var rerr) || rnorm is null)
                    return Results.Json(new { error = "报备内容不合法：" + rerr }, statusCode: 400);

                // 原子抢占，防止同一条报备被并发执行两次
                var ip = Net.ClientIp(ctx) ?? "?";
                await using (var claim = self._ds.CreateCommand(
                    """
                    update maintenance_requests set status = 'executing', executed_by = $2, executed_ip = $3
                     where id = $1 and status = 'approved' and expires_at > now()
                    """))
                {
                    claim.Parameters.AddWithValue(rid);
                    claim.Parameters.AddWithValue(me.Username);
                    claim.Parameters.AddWithValue(ip);
                    if (await claim.ExecuteNonQueryAsync() == 0)
                        return Results.Json(new { error = "该报备已被执行、撤销或已过期" }, statusCode: 409);
                }

                var (ok, error, data) = await self.ExecuteActionAsync(rnorm, me, ctx, rid, "approved");
                if (!ok)
                {
                    await using var rollback = self._ds.CreateCommand(
                        "update maintenance_requests set status = 'approved', executed_by = null, executed_ip = null where id = $1 and status = 'executing'");
                    rollback.Parameters.AddWithValue(rid);
                    await rollback.ExecuteNonQueryAsync();
                    return Results.Json(new { error = error ?? "执行失败" }, statusCode: 500);
                }

                await using var done = self._ds.CreateCommand(
                    """
                    update maintenance_requests
                       set status = 'used', executed_at = now()
                     where id = $1 and status = 'executing'
                    """);
                done.Parameters.AddWithValue(rid);
                await done.ExecuteNonQueryAsync();
                return Results.Json(new { ok = true, requestId = rid, data });
            }

            if (me.Role != "super")
                return Results.Json(new { error = "普通管理员需先提交维护报备，经超级管理员批准后执行" }, statusCode: 403);

            if (!TryNormalize(req.Action, req.Target, req.Params, out var norm, out var err) || norm is null)
                return Results.Json(new { error = err }, statusCode: 400);

            var (sok, serror, sdata) = await self.ExecuteActionAsync(norm, me, ctx, null, "super");
            if (!sok) return Results.Json(new { error = serror ?? "执行失败" }, statusCode: 500);
            return Results.Json(new { ok = true, data = sdata });
        });
    }
}