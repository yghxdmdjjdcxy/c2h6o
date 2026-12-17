using System.Diagnostics;
using System.IO.Compression;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using Npgsql;
using NpgsqlTypes;

namespace C2H6O.Cloud;

public sealed record StudioCreateReq(string? Name);
public sealed record StudioSaveReq(string? Name, JsonElement? Layout);

/// <summary>
/// 「软件 UI 自定义」：在线画布 → 生成完整 XAML + C# partial → 交叉编译成定制 C2H6O.UI.exe。
/// 编译跑在专用 systemd user scope 里（CPUQuota=200%，即 2 核），不抢官网和沙箱的资源。
/// </summary>
public sealed class UiStudioApi
{
    private const string AccountCookie = "c2h6o_sid";

    private static readonly HashSet<string> AllowedTypes = new()
    {
        "text", "button", "panel", "icon", "image", "progress", "badge", "divider", "list", "input",
    };

    private static readonly HashSet<string> AllowedProps = new()
    {
        "text", "size", "bold", "color", "align", "icon", "bg", "fg", "border", "radius", "title",
        "tcolor", "glyph", "src", "style", "thickness", "track", "dot", "placeholder",
    };

    private readonly Storage _storage;
    private readonly Accounts _accounts;
    private readonly CloudConfig _cfg;
    private readonly ILogger<UiStudioApi> _log;

    public UiStudioApi(Storage storage, Accounts accounts, CloudConfig cfg, ILogger<UiStudioApi> log)
    {
        _storage = storage;
        _accounts = accounts;
        _cfg = cfg;
        _log = log;
    }

    private NpgsqlDataSource Ds => _storage.Ds;

    public static string TemplateDir =>
        Environment.GetEnvironmentVariable("C2H6O_UITEMPLATE") is { Length: > 0 } v ? v.TrimEnd('/') : "/opt/c2h6o-cloud/uitemplate";

    private string DataRoot => Path.Combine(_cfg.DataDir, "uistudio");
    private string WorkRoot => Path.Combine(DataRoot, "work");
    private string OutRoot => Path.Combine(DataRoot, "out");

    private string CatalogFile => UiCatalog.CatalogPath(TemplateDir, Path.Combine(AppContext.BaseDirectory, "uistudio-catalog.json"));

    public async Task EnsureSchemaAsync()
    {
        const string sql = """
            create table if not exists studio_projects (
                id          uuid primary key default gen_random_uuid(),
                account_id  uuid        not null references accounts(id) on delete cascade,
                name        text        not null default '我的界面',
                layout      jsonb       not null default '{}'::jsonb,
                revision    int         not null default 1,
                created_at  timestamptz not null default now(),
                updated_at  timestamptz not null default now()
            );
            create index if not exists studio_projects_account_idx on studio_projects (account_id, updated_at desc);

            create table if not exists studio_builds (
                id          uuid primary key default gen_random_uuid(),
                project_id  uuid        not null references studio_projects(id) on delete cascade,
                account_id  uuid        not null,
                status      text        not null default 'queued',
                stage       text        not null default '排队中',
                detail      text        not null default '',
                log         text        not null default '',
                file_path   text,
                sha256      char(64),
                size_bytes  bigint,
                created_at  timestamptz not null default now(),
                started_at  timestamptz,
                finished_at timestamptz
            );
            create index if not exists studio_builds_project_idx on studio_builds (project_id, created_at desc);
            create index if not exists studio_builds_status_idx on studio_builds (status, created_at);
            """;
        await using var conn = await Ds.OpenConnectionAsync();
        await using var cmd = new NpgsqlCommand(sql, conn);
        await cmd.ExecuteNonQueryAsync();

        // 上次进程退出时没跑完的构建，标记为中断
        await using var fix = new NpgsqlCommand("""
            update studio_builds
               set status = 'error', stage = '失败',
                   detail = '服务重启，构建中断，请重新生成',
                   finished_at = now()
             where status in ('generating', 'compiling')
            """, conn);
        await fix.ExecuteNonQueryAsync();

        Directory.CreateDirectory(WorkRoot);
        Directory.CreateDirectory(OutRoot);
    }

    private async Task<Accounts.AccountRow?> CurrentAccount(HttpContext ctx)
    {
        var sid = ctx.Request.Cookies[AccountCookie];
        if (string.IsNullOrWhiteSpace(sid)) return null;
        return await _accounts.GetSessionAccountAsync(sid);
    }

    private static IResult Json(object o, int status = 200) =>
        Results.Json(o, UiCatalog.JsonOpts, statusCode: status);

    // ==================== 端点 ====================

    public void MapUiStudioApi(WebApplication app)
    {
        // 目录：屏幕 / 组件 / 数据源 / 动作 / 图标
        app.MapGet("/studio/api/catalog", () =>
        {
            if (!File.Exists(CatalogFile)) return Json(new { error = "目录还没准备好" }, 503);
            var cat = UiCatalog.Load(CatalogFile);
            return Json(cat);
        });

        // ---- 项目列表 ----
        app.MapGet("/studio/api/projects", async (HttpContext ctx) =>
        {
            var acc = await CurrentAccount(ctx);
            if (acc is null) return Json(new { error = "没登录" }, 401);

            var list = new List<object>();
            await using var conn = await Ds.OpenConnectionAsync();
            await using var cmd = new NpgsqlCommand("""
                select p.id, p.name, p.revision, p.updated_at, p.layout,
                       (select count(*) from jsonb_object_keys(coalesce(p.layout->'screens', '{}'::jsonb))) as screens
                  from studio_projects p
                 where p.account_id = $1
                 order by p.updated_at desc
                 limit 100
                """, conn);
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
            await using var r = await cmd.ExecuteReaderAsync();
            while (await r.ReadAsync())
            {
                list.Add(new
                {
                    id = r.GetGuid(0),
                    name = r.GetString(1),
                    revision = r.GetInt32(2),
                    updatedAt = r.GetDateTime(3),
                    screens = (int)(r.GetInt64(4)),
                });
            }
            return Json(new { ok = true, projects = list });
        });

        // ---- 新建 ----
        app.MapPost("/studio/api/projects", async (StudioCreateReq req, HttpContext ctx) =>
        {
            var acc = await CurrentAccount(ctx);
            if (acc is null) return Json(new { error = "没登录" }, 401);

            var name = CleanName(req?.Name);
            await using var conn = await Ds.OpenConnectionAsync();
            await using (var cnt = new NpgsqlCommand("select count(*) from studio_projects where account_id = $1", conn))
            {
                cnt.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
                if ((long)(await cnt.ExecuteScalarAsync() ?? 0L) >= 30)
                    return Json(new { error = "项目太多了（上限 30 个），先删掉不用的" }, 400);
            }

            await using var cmd = new NpgsqlCommand("""
                insert into studio_projects (account_id, name, layout)
                values ($1, $2, '{}'::jsonb)
                returning id, name, revision, updated_at
                """, conn);
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = name });
            await using var r = await cmd.ExecuteReaderAsync();
            await r.ReadAsync();
            return Json(new
            {
                ok = true,
                id = r.GetGuid(0),
                name = r.GetString(1),
                revision = r.GetInt32(2),
                updatedAt = r.GetDateTime(3),
                layout = new { version = 1, name, screens = new Dictionary<string, object>() },
            });
        });

        // ---- 读取 ----
        app.MapGet("/studio/api/projects/{id:guid}", async (Guid id, HttpContext ctx) =>
        {
            var acc = await CurrentAccount(ctx);
            if (acc is null) return Json(new { error = "没登录" }, 401);

            await using var conn = await Ds.OpenConnectionAsync();
            await using var cmd = new NpgsqlCommand(
                "select id, name, revision, updated_at, layout::text from studio_projects where id = $1 and account_id = $2", conn);
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
            await using var r = await cmd.ExecuteReaderAsync();
            if (!await r.ReadAsync()) return Json(new { error = "项目不存在" }, 404);
            return Results.Content(
                $$"""{"ok":true,"id":"{{r.GetGuid(0)}}","name":{{JsonSerializer.Serialize(r.GetString(1))}},"revision":{{r.GetInt32(2)}},"updatedAt":"{{r.GetDateTime(3):o}}","layout":{{r.GetString(4)}}}""",
                "application/json", Encoding.UTF8);
        });

        // ---- 保存 ----
        app.MapPut("/studio/api/projects/{id:guid}", async (Guid id, StudioSaveReq req, HttpContext ctx) =>
        {
            var acc = await CurrentAccount(ctx);
            if (acc is null) return Json(new { error = "没登录" }, 401);

            var cat = UiCatalog.Load(CatalogFile);
            var layout = NormalizeLayout(req?.Layout, cat, out var err);
            if (err is not null) return Json(new { error = err }, 400);
            var layoutJson = JsonSerializer.Serialize(layout, UiCatalog.JsonOpts);

            await using var conn = await Ds.OpenConnectionAsync();
            await using var cmd = new NpgsqlCommand("""
                update studio_projects
                   set name = coalesce($3, name),
                       layout = $4::jsonb,
                       revision = revision + 1,
                       updated_at = now()
                 where id = $1 and account_id = $2
                returning name, revision, updated_at
                """, conn);
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)CleanNameOrNull(req?.Name) ?? DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = layoutJson });
            await using var r = await cmd.ExecuteReaderAsync();
            if (!await r.ReadAsync()) return Json(new { error = "项目不存在" }, 404);
            return Json(new
            {
                ok = true,
                name = r.GetString(0),
                revision = r.GetInt32(1),
                updatedAt = r.GetDateTime(2),
                elements = layout.Screens.Values.Sum(s => s.Elements.Count),
                screens = layout.Screens.Count(s => s.Value.Elements.Count > 0),
            });
        });

        // ---- 删除 ----
        app.MapDelete("/studio/api/projects/{id:guid}", async (Guid id, HttpContext ctx) =>
        {
            var acc = await CurrentAccount(ctx);
            if (acc is null) return Json(new { error = "没登录" }, 401);

            await using var conn = await Ds.OpenConnectionAsync();
            await using var cmd = new NpgsqlCommand("delete from studio_projects where id = $1 and account_id = $2 returning id", conn);
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
            var gone = await cmd.ExecuteScalarAsync();
            if (gone is null) return Json(new { error = "项目不存在" }, 404);
            TryDeleteDir(Path.Combine(OutRoot, id.ToString()));
            return Json(new { ok = true });
        });

        // ---- 发起生成 ----
        app.MapPost("/studio/api/projects/{id:guid}/build", async (Guid id, HttpContext ctx) =>
        {
            var acc = await CurrentAccount(ctx);
            if (acc is null) return Json(new { error = "没登录" }, 401);

            await using var conn = await Ds.OpenConnectionAsync();

            // 项目归属 + 有没有可生成的内容
            string? layoutText;
            await using (var q = new NpgsqlCommand("select layout::text from studio_projects where id = $1 and account_id = $2", conn))
            {
                q.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
                q.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
                layoutText = await q.ExecuteScalarAsync() as string;
            }
            if (layoutText is null) return Json(new { error = "项目不存在" }, 404);

            var layout = UiStudioGen.ParseLayout(layoutText);
            if (layout is null || layout.Screens.Values.All(s => s.Elements.Count == 0))
                return Json(new { error = "画布还是空的，先拖几个组件再生成" }, 400);

            // 同一账号同时只允许一个构建在跑
            await using (var busy = new NpgsqlCommand(
                "select count(*) from studio_builds where account_id = $1 and status in ('queued','generating','compiling')", conn))
            {
                busy.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
                if ((long)(await busy.ExecuteScalarAsync() ?? 0L) > 0)
                    return Json(new { error = "已经有一个生成任务在跑了，等它结束再点" }, 409);
            }
            // 每小时最多 12 次
            await using (var hr = new NpgsqlCommand(
                "select count(*) from studio_builds where account_id = $1 and created_at > now() - interval '1 hour'", conn))
            {
                hr.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
                if ((long)(await hr.ExecuteScalarAsync() ?? 0L) >= 12)
                    return Json(new { error = "这一小时生成太多次了（上限 12 次），歇会儿再来" }, 429);
            }

            await using var ins = new NpgsqlCommand("""
                insert into studio_builds (project_id, account_id, status, stage, detail)
                values ($1, $2, 'queued', '排队中', '正在等编译位')
                returning id, created_at
                """, conn);
            ins.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
            ins.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
            await using var r = await ins.ExecuteReaderAsync();
            await r.ReadAsync();
            return Json(new { ok = true, id = r.GetGuid(0), status = "queued", createdAt = r.GetDateTime(1) });
        });

        // ---- 构建状态 ----
        app.MapGet("/studio/api/builds/{id:guid}", async (Guid id, HttpContext ctx) =>
        {
            var acc = await CurrentAccount(ctx);
            if (acc is null) return Json(new { error = "没登录" }, 401);

            await using var conn = await Ds.OpenConnectionAsync();
            await using var cmd = new NpgsqlCommand("""
                select b.id, b.project_id, b.status, b.stage, b.detail, b.sha256, b.size_bytes,
                       b.created_at, b.started_at, b.finished_at, b.log
                  from studio_builds b
                 where b.id = $1 and b.account_id = $2
                """, conn);
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
            await using var r = await cmd.ExecuteReaderAsync();
            if (!await r.ReadAsync()) return Json(new { error = "构建不存在" }, 404);
            var status = r.GetString(2);
            var log = r.IsDBNull(10) ? "" : r.GetString(10);
            if (log.Length > 2400) log = "…" + log[^2400..];
            return Json(new
            {
                ok = true,
                id = r.GetGuid(0),
                projectId = r.GetGuid(1),
                status,
                stage = r.GetString(3),
                detail = r.GetString(4),
                sha256 = r.IsDBNull(5) ? null : r.GetString(5).Trim(),
                sizeBytes = r.IsDBNull(6) ? (long?)null : r.GetInt64(6),
                createdAt = r.GetDateTime(7),
                startedAt = r.IsDBNull(8) ? (DateTime?)null : r.GetDateTime(8),
                finishedAt = r.IsDBNull(9) ? (DateTime?)null : r.GetDateTime(9),
                log,
                downloadUrl = status == "done" ? $"/studio/api/builds/{id}/download" : null,
            });
        });

        // ---- 某项目最近的构建 ----
        app.MapGet("/studio/api/projects/{id:guid}/builds", async (Guid id, HttpContext ctx) =>
        {
            var acc = await CurrentAccount(ctx);
            if (acc is null) return Json(new { error = "没登录" }, 401);

            var list = new List<object>();
            await using var conn = await Ds.OpenConnectionAsync();
            await using var cmd = new NpgsqlCommand("""
                select b.id, b.status, b.stage, b.detail, b.size_bytes, b.created_at, b.finished_at
                  from studio_builds b
                 where b.project_id = $1 and b.account_id = $2
                 order by b.created_at desc
                 limit 10
                """, conn);
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
            await using var r = await cmd.ExecuteReaderAsync();
            while (await r.ReadAsync())
            {
                list.Add(new
                {
                    id = r.GetGuid(0),
                    status = r.GetString(1),
                    stage = r.GetString(2),
                    detail = r.GetString(3),
                    sizeBytes = r.IsDBNull(4) ? (long?)null : r.GetInt64(4),
                    createdAt = r.GetDateTime(5),
                    finishedAt = r.IsDBNull(6) ? (DateTime?)null : r.GetDateTime(6),
                });
            }
            return Json(new { ok = true, builds = list });
        });

        // ---- 下载 ----
        app.MapGet("/studio/api/builds/{id:guid}/download", async (Guid id, HttpContext ctx) =>
        {
            var acc = await CurrentAccount(ctx);
            if (acc is null) return Json(new { error = "没登录" }, 401);

            await using var conn = await Ds.OpenConnectionAsync();
            await using var cmd = new NpgsqlCommand("""
                select b.file_path, b.status, p.name
                  from studio_builds b join studio_projects p on p.id = b.project_id
                 where b.id = $1 and b.account_id = $2
                """, conn);
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = acc.Id });
            await using var r = await cmd.ExecuteReaderAsync();
            if (!await r.ReadAsync()) return Json(new { error = "构建不存在" }, 404);
            var path = r.IsDBNull(0) ? null : r.GetString(0);
            var status = r.GetString(1);
            var pname = r.GetString(2);
            if (status != "done" || path is null || !File.Exists(path))
                return Json(new { error = "这一版还没生成完，或者文件已经清理了" }, 404);

            var safe = Regex.Replace(pname, "[\"\\\\/:*?<>|\\r\\n]", "_");
            ctx.Response.Headers["Content-Disposition"] =
                $"attachment; filename=\"C2H6O.UI-custom.exe\"; filename*=UTF-8''{Uri.EscapeDataString("C2H6O.UI-" + safe + ".exe")}";
            return Results.File(path, "application/octet-stream", enableRangeProcessing: true);
        });
    }

    // ==================== 校验 / 规范化 ====================

    public static UiLayout NormalizeLayout(JsonElement? raw, UiCatalog cat, out string? err)
    {
        err = null;
        var empty = new UiLayout();
        if (raw is null || raw.Value.ValueKind is JsonValueKind.Null or JsonValueKind.Undefined)
        {
            err = "缺少布局数据";
            return empty;
        }
        var text = raw.Value.GetRawText();
        if (text.Length > 1_500_000)
        {
            err = "布局太大了（上限 1.5MB）";
            return empty;
        }
        var layout = UiStudioGen.ParseLayout(text);
        if (layout is null)
        {
            err = "布局不是合法的 JSON";
            return empty;
        }

        var screens = cat.Screens.ToDictionary(s => s.Key, s => s);
        var clean = new UiLayout { Version = 1, Name = CleanName(layout.Name), Screens = new() };
        int total = 0;

        foreach (var (key, sl) in layout.Screens ?? new())
        {
            if (!screens.TryGetValue(key, out var def)) continue;
            if (sl is null) continue;
            if (sl.Elements is null) sl.Elements = new();
            if (sl.Elements.Count > 400)
            {
                err = $"「{def.Label}」组件太多了（上限 400 个）";
                return empty;
            }
            total += sl.Elements.Count;
            if (total > 2000)
            {
                err = "整个项目组件太多了（上限 2000 个）";
                return empty;
            }

            var sourceKinds = def.Sources.ToDictionary(s => s.Key, s => s.Kind);
            var actionIds = new HashSet<string>(def.Actions.Select(a => a.Id));
            var outSl = new UiScreenLayout { Bg = CleanColor(sl.Bg, CleanColor(def.Bg, "#0f1117")), Elements = new() };

            // 背景色校验
            foreach (var el in sl.Elements)
            {
                if (el is null) continue;
                var type = (el.Type ?? "").Trim().ToLowerInvariant();
                if (!AllowedTypes.Contains(type)) continue;

                var ne = new UiEl
                {
                    Id = CleanId(el.Id),
                    Type = type,
                    X = ClampNum(el.X, -4000, 4000),
                    Y = ClampNum(el.Y, -4000, 4000),
                    W = ClampNum(el.W, 0, 4000),
                    H = ClampNum(el.H, 0, 4000),
                    Props = new(),
                };

                if (el.Props is not null)
                {
                    foreach (var (pk, pv) in el.Props)
                    {
                        var pkey = pk.ToLowerInvariant();
                        if (!AllowedProps.Contains(pkey)) continue;
                        switch (pv.ValueKind)
                        {
                            case JsonValueKind.String:
                                var sv = pv.GetString() ?? "";
                                if (sv.Length > 1000) sv = sv[..1000];
                                if (pkey is "color" or "bg" or "fg" or "border" or "track" or "dot" or "tcolor")
                                    sv = CleanColorOrKeep(sv);
                                ne.Props[pkey] = JsonSerializer.SerializeToElement(sv, UiCatalog.JsonOpts);
                                break;
                            case JsonValueKind.Number:
                                if (pv.TryGetDouble(out var dv) && !double.IsNaN(dv) && !double.IsInfinity(dv))
                                    ne.Props[pkey] = JsonSerializer.SerializeToElement(Math.Clamp(dv, -1000, 4000), UiCatalog.JsonOpts);
                                break;
                            case JsonValueKind.True:
                            case JsonValueKind.False:
                                ne.Props[pkey] = JsonSerializer.SerializeToElement(pv.GetBoolean(), UiCatalog.JsonOpts);
                                break;
                        }
                    }
                }

                // 绑定：只认该屏幕目录里登记的 key，且类别要对得上
                if (!string.IsNullOrWhiteSpace(el.Bind) && sourceKinds.TryGetValue(el.Bind!.Trim(), out var sk))
                {
                    var ok = type switch
                    {
                        "text" or "badge" or "progress" => sk == "text",
                        "list" => sk == "list",
                        "input" => sk == "input",
                        _ => false,
                    };
                    if (ok) ne.Bind = el.Bind!.Trim();
                }

                // 动作
                if (el.Action is not null)
                {
                    var ak = (el.Action.Kind ?? "none").Trim().ToLowerInvariant();
                    var aid = (el.Action.Id ?? "").Trim();
                    var arg = (el.Action.Arg ?? "").Trim();
                    if (ak == "builtin" && actionIds.Contains(aid))
                        ne.Action = new UiAction { Kind = "builtin", Id = aid };
                    else if (ak == "url" && Regex.IsMatch(arg, "^https?://", RegexOptions.IgnoreCase) && arg.Length <= 1500)
                        ne.Action = new UiAction { Kind = "url", Arg = arg };
                    else if (ak == "program" && arg.Length is >= 3 and <= 400 && !arg.Any(char.IsControl))
                        ne.Action = new UiAction { Kind = "program", Arg = arg, Id = aid.Length > 400 ? aid[..400] : aid };
                }

                outSl.Elements.Add(ne);
            }

            if (outSl.Elements.Count > 0) clean.Screens[key] = outSl;
        }

        return clean;
    }

    // ==================== 构建流水线 ====================

    public sealed record BuildRow(Guid Id, Guid ProjectId, Guid AccountId, string LayoutJson, string ProjectName);

    public async Task<BuildRow?> PickQueuedAsync()
    {
        await using var conn = await Ds.OpenConnectionAsync();
        await using var tx = await conn.BeginTransactionAsync();
        await using var cmd = new NpgsqlCommand("""
            select b.id, b.project_id, b.account_id, p.layout::text, p.name
              from studio_builds b
              join studio_projects p on p.id = b.project_id
             where b.status = 'queued'
             order by b.created_at
             limit 1
             for update of b skip locked
            """, conn, tx);
        await using var r = await cmd.ExecuteReaderAsync();
        if (!await r.ReadAsync())
        {
            await r.DisposeAsync();
            await tx.CommitAsync();
            return null;
        }
        var row = new BuildRow(r.GetGuid(0), r.GetGuid(1), r.GetGuid(2), r.GetString(3), r.GetString(4));
        await r.DisposeAsync();
        await using (var up = new NpgsqlCommand(
            "update studio_builds set status = 'generating', stage = '准备模板', detail = '', started_at = now() where id = $1", conn, tx))
        {
            up.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = row.Id });
            await up.ExecuteNonQueryAsync();
        }
        await tx.CommitAsync();
        return row;
    }

    private async Task SetBuildAsync(Guid id, string? status = null, string? stage = null, string? detail = null,
        string? log = null, string? filePath = null, string? sha256 = null, long? size = null, bool finish = false)
    {
        await using var conn = await Ds.OpenConnectionAsync();
        await using var cmd = new NpgsqlCommand("""
            update studio_builds
               set status = coalesce($2, status),
                   stage = coalesce($3, stage),
                   detail = coalesce($4, detail),
                   log = coalesce($5, log),
                   file_path = coalesce($6, file_path),
                   sha256 = coalesce($7, sha256),
                   size_bytes = coalesce($8, size_bytes),
                   finished_at = case when $9 then now() else finished_at end
             where id = $1
            """, conn);
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)status ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)stage ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)detail ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)log ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)filePath ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = (object?)sha256 ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = (object?)size ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Boolean, Value = finish });
        await cmd.ExecuteNonQueryAsync();
    }

    /// <summary>跑一个排队中的构建。没有任务返回 false。</summary>
    public async Task<bool> ProcessNextAsync(CancellationToken ct)
    {
        var job = await PickQueuedAsync();
        if (job is null) return false;

        var log = new StringBuilder();
        var workDir = Path.Combine(WorkRoot, job.Id.ToString("N"));
        var outDir = Path.Combine(OutRoot, job.Id.ToString("N"));
        var finalExe = Path.Combine(OutRoot, job.Id.ToString("N"), "C2H6O.UI.exe");

        void Log(string s)
        {
            lock (log)
            {
                log.AppendLine($"[{DateTime.Now:HH:mm:ss}] {s}");
                if (log.Length > 20000) log.Remove(0, log.Length - 20000);
            }
        }
        async Task FlushLog(string? detail = null)
        {
            string text;
            lock (log) text = log.ToString();
            await SetBuildAsync(job.Id, detail: detail, log: text);
        }

        try
        {
            var cat = UiCatalog.Load(CatalogFile);
            var layout = UiStudioGen.ParseLayout(job.LayoutJson);
            if (layout is null || layout.Screens.Values.All(s => s.Elements.Count == 0))
                throw new InvalidOperationException("布局是空的，没法生成");

            // 1) 模板复制到工作目录
            await SetBuildAsync(job.Id, stage: "准备模板", detail: "复制 C2H6O.UI 源码模板");
            Log("准备模板 → " + workDir);
            TryDeleteDir(workDir);
            TryDeleteDir(outDir);
            Directory.CreateDirectory(workDir);
            CopyDir(Path.Combine(TemplateDir, "gui"), Path.Combine(workDir, "gui"));
            CopyDir(Path.Combine(TemplateDir, "shared"), Path.Combine(workDir, "shared"));
            // 清掉可能带进来的旧产物
            TryDeleteDir(Path.Combine(workDir, "gui", "C2H6O.UI", "bin"));
            TryDeleteDir(Path.Combine(workDir, "gui", "C2H6O.UI", "obj"));

            // 2) 生成 XAML + 代码
            await SetBuildAsync(job.Id, status: "generating", stage: "生成界面代码", detail: "把画布翻译成 XAML 与 C# 代码");
            var gen = UiStudioGen.Generate(workDir, layout, cat, Log);
            Log($"生成完成：{gen.Screens} 个屏幕 / {gen.Elements} 个组件 / {string.Join(",", gen.Files)}");
            await FlushLog($"已生成 {gen.Screens} 个屏幕、{gen.Elements} 个组件");

            // 3) 交叉编译（2 核限额）
            await SetBuildAsync(job.Id, status: "compiling", stage: "编译 EXE（限 2 核）", detail: "dotnet publish · 首次可能要一两分钟");
            Log("开始 dotnet publish -c Release -r win-x64 …");
            var proj = Path.Combine(workDir, "gui", "C2H6O.UI", "C2H6O.UI.csproj");
            var args = new List<string>
            {
                "publish", proj, "-c", "Release", "-r", "win-x64", "--self-contained", "true",
                "-p:PublishSingleFile=true", "-p:IncludeNativeLibrariesForSelfExtract=true",
                "-p:DebugType=none", "-p:DebugSymbols=false",
                "-p:Version=" + (cat.AppVersion ?? "0.6.2"),
                "--nologo", "-v", "minimal",
                "-o", outDir,
            };
            var (code, outText) = await RunDotnetAsync(args, workDir, async line =>
            {
                if (string.IsNullOrWhiteSpace(line)) return;
                Log(line);
                await SetBuildAsync(job.Id, detail: Trunc(line.Trim(), 200));
            }, ct);
            Log("dotnet publish 退出码 " + code);
            if (code != 0)
                throw new InvalidOperationException("编译失败（退出码 " + code + "）：" + Trunc(TailLines(outText, 3), 300));
            if (!File.Exists(finalExe))
                throw new InvalidOperationException("编译结束但没找到 C2H6O.UI.exe");

            var fi = new FileInfo(finalExe);
            string sha;
            await using (var fs = File.OpenRead(finalExe))
                sha = Convert.ToHexString(await SHA256.HashDataAsync(fs, ct)).ToLowerInvariant();
            await SetBuildAsync(job.Id, status: "done", stage: "完成", detail: $"C2H6O.UI.exe · {fi.Length / 1048576.0:F1} MB",
                log: log.ToString(), filePath: finalExe, sha256: sha, size: fi.Length, finish: true);
            _log.LogInformation("[uistudio] build {Id} done {Size}MB", job.Id, fi.Length / 1048576.0);

            // 只保留这个项目最近 2 个成品
            await PruneOldBuildsAsync(job.ProjectId, job.Id);
            return true;
        }
        catch (Exception ex)
        {
            Log("失败：" + ex.Message);
            _log.LogWarning(ex, "[uistudio] build {Id} failed", job.Id);
            try
            {
                await SetBuildAsync(job.Id, status: "error", stage: "失败", detail: Trunc(ex.Message, 400),
                    log: log.ToString(), finish: true);
            }
            catch { }
            return true;
        }
        finally
        {
            try { TryDeleteDir(workDir); } catch { }
        }
    }

    private async Task PruneOldBuildsAsync(Guid projectId, Guid keepBuildId)
    {
        try
        {
            var obsolete = new List<(Guid Id, string? Path)>();
            await using var conn = await Ds.OpenConnectionAsync();
            await using var cmd = new NpgsqlCommand("""
                select id, file_path from studio_builds
                 where project_id = $1 and status = 'done' and id <> $2
                 order by created_at desc offset 1
                """, conn);
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = projectId });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = keepBuildId });
            await using (var r = await cmd.ExecuteReaderAsync())
                while (await r.ReadAsync())
                    obsolete.Add((r.GetGuid(0), r.IsDBNull(1) ? null : r.GetString(1)));
            foreach (var (bid, p) in obsolete)
            {
                if (!string.IsNullOrEmpty(p))
                {
                    try { if (File.Exists(p)) File.Delete(p); } catch { }
                    try { var d = Path.GetDirectoryName(p); if (d is not null && Directory.Exists(d)) Directory.Delete(d, true); } catch { }
                }
                await using var upd = new NpgsqlCommand("update studio_builds set file_path = null, detail = '旧版本已清理' where id = $1", conn);
                upd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = bid });
                await upd.ExecuteNonQueryAsync();
            }
        }
        catch (Exception ex) { _log.LogWarning(ex, "[uistudio] prune failed"); }
    }

    // ---------------- 受限的 dotnet 子进程 ----------------

    [DllImport("libc", EntryPoint = "geteuid")]
    private static extern uint geteuid();

    private static bool? _systemdOk;

    /// <summary>Linux 上交叉编译 WPF 需要 .NET 9/10 SDK（8 的 WPF 编译任务只有 Windows 版），优先用 /opt/dotnet。</summary>
    private static string DotnetPath()
    {
        foreach (var c in new[] { "/opt/dotnet/dotnet", "/usr/bin/dotnet" })
            if (File.Exists(c)) return c;
        return "dotnet";
    }

    private async Task<(int Code, string Output)> RunDotnetAsync(List<string> dotnetArgs, string workDir,
        Func<string, Task> onLine, CancellationToken ct)
    {
        var env = new Dictionary<string, string?>
        {
            ["HOME"] = Environment.GetEnvironmentVariable("HOME") ?? "/home/c2h6o",
            ["PATH"] = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            ["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1",
            ["DOTNET_NOLOGO"] = "1",
            ["DOTNET_SKIP_FIRST_TIME_EXPERIENCE"] = "1",
            ["DOTNET_CLI_HOME"] = Environment.GetEnvironmentVariable("HOME") ?? "/home/c2h6o",
            ["MSBUILDDISABLENODEREUSE"] = "1",
        };
        var uid = geteuid();
        env["XDG_RUNTIME_DIR"] = $"/run/user/{uid}";
        env["DBUS_SESSION_BUS_ADDRESS"] = $"unix:path=/run/user/{uid}/bus";

        if (_systemdOk is null) _systemdOk = await ProbeSystemdRunAsync(env);

        string file;
        var argv = new List<string>();
        if (_systemdOk == true)
        {
            // 2 核 CPU 限额（CPUQuota=200%），内存也给个顶
            file = "/usr/bin/systemd-run";
            argv.AddRange(new[]
            {
                "--user", "--scope", "--quiet", "--collect",
                "-p", "CPUQuota=200%", "-p", "MemoryMax=2560M",
                "--", DotnetPath(),
            });
            argv.AddRange(dotnetArgs);
            onLine("已用 systemd-run 启动编译：CPUQuota=200%（2 核）").GetAwaiter().GetResult();
        }
        else
        {
            file = "/usr/bin/taskset";
            argv.AddRange(new[] { "-c", "0,1", "nice", "-n", "10", DotnetPath() });
            argv.AddRange(dotnetArgs);
            onLine("systemd-run 不可用，退回 taskset 限 2 核 + 低优先级").GetAwaiter().GetResult();
        }

        return await RunProcessAsync(file, argv, workDir, env, onLine, ct);
    }

    private static async Task<bool> ProbeSystemdRunAsync(Dictionary<string, string?> env)
    {
        try
        {
            var (code, _) = await RunProcessAsync("/usr/bin/systemd-run",
                new List<string> { "--user", "--scope", "--quiet", "-p", "CPUQuota=200%", "/bin/true" },
                "/tmp", env, _ => Task.CompletedTask, CancellationToken.None, 15000);
            return code == 0;
        }
        catch { return false; }
    }

    private static async Task<(int Code, string Output)> RunProcessAsync(string file, List<string> argv, string cwd,
        Dictionary<string, string?> env, Func<string, Task> onLine, CancellationToken ct, int timeoutMs = 0)
    {
        var psi = new ProcessStartInfo
        {
            FileName = file,
            WorkingDirectory = cwd,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var a in argv) psi.ArgumentList.Add(a);
        foreach (var (k, v) in env) psi.Environment[k] = v;

        var all = new StringBuilder();
        using var p = new Process { StartInfo = psi };
        var lines = System.Threading.Channels.Channel.CreateUnbounded<string>();
        p.OutputDataReceived += (_, e) => { if (e.Data is not null) lines.Writer.TryWrite(e.Data); };
        p.ErrorDataReceived += (_, e) => { if (e.Data is not null) lines.Writer.TryWrite(e.Data); };
        if (!p.Start()) throw new InvalidOperationException("启动失败: " + file);
        p.BeginOutputReadLine();
        p.BeginErrorReadLine();

        var drain = Task.Run(async () =>
        {
            await foreach (var line in lines.Reader.ReadAllAsync())
            {
                all.AppendLine(line);
                try { await onLine(line); } catch { }
            }
        });
        lines.Writer.TryComplete();

        Task wait = p.WaitForExitAsync(ct);
        if (timeoutMs > 0)
        {
            var done = await Task.WhenAny(wait, Task.Delay(timeoutMs, ct));
            if (done != wait)
            {
                try { p.Kill(true); } catch { }
                return (-999, "timeout");
            }
        }
        else
        {
            await wait;
        }
        await drain;
        return (p.ExitCode, all.ToString());
    }

    // ---------------- 小工具 ----------------

    private static string CleanId(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return Guid.NewGuid().ToString("N")[..8];
        var t = Regex.Replace(s, "[^A-Za-z0-9_-]", "");
        return t.Length > 40 ? t[..40] : (t.Length == 0 ? Guid.NewGuid().ToString("N")[..8] : t);
    }

    private static string CleanName(string? s)
    {
        var t = (s ?? "").Trim();
        t = Regex.Replace(t, "[\\x00-\\x1f]", "");
        return t.Length == 0 ? "我的界面" : (t.Length > 30 ? t[..30] : t);
    }

    private static string? CleanNameOrNull(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        return CleanName(s);
    }

    private static string CleanColor(string? s, string def)
    {
        if (string.IsNullOrWhiteSpace(s)) return def;
        s = s.Trim();
        return Regex.IsMatch(s, "^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$") ? s : def;
    }

    private static string CleanColorOrKeep(string s)
    {
        s = s.Trim();
        if (s.Equals("transparent", StringComparison.OrdinalIgnoreCase)) return "transparent";
        return Regex.IsMatch(s, "^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$") ? s : "#0f1117";
    }

    private static double ClampNum(double v, double min, double max)
    {
        if (double.IsNaN(v) || double.IsInfinity(v)) return min;
        var r = Math.Round(v, 1);
        return Math.Clamp(r, min, max);
    }

    private static string Trunc(string s, int n) => s.Length <= n ? s : s[..n] + "…";

    private static string TailLines(string s, int n)
    {
        var parts = s.Split('\n', StringSplitOptions.RemoveEmptyEntries);
        return string.Join(" / ", parts.TakeLast(n).Select(x => x.Trim()));
    }

    private static void TryDeleteDir(string dir)
    {
        try { if (Directory.Exists(dir)) Directory.Delete(dir, true); } catch { }
    }

    private static void CopyDir(string src, string dst)
    {
        if (!Directory.Exists(src)) throw new InvalidOperationException("模板缺少目录: " + src);
        Directory.CreateDirectory(dst);
        foreach (var f in Directory.GetFiles(src))
            File.Copy(f, Path.Combine(dst, Path.GetFileName(f)), true);
        foreach (var d in Directory.GetDirectories(src))
        {
            var name = Path.GetFileName(d);
            if (name is "bin" or "obj" || name.StartsWith(".")) continue;
            CopyDir(d, Path.Combine(dst, name));
        }
    }
}

/// <summary>轮询排队中的 UI 自定义构建任务，同一时刻只跑一个（编译天然吃满 2 核）。</summary>
public sealed class UiStudioBuildWorker : BackgroundService
{
    private readonly IServiceProvider _sp;
    private readonly ILogger<UiStudioBuildWorker> _log;

    public UiStudioBuildWorker(IServiceProvider sp, ILogger<UiStudioBuildWorker> log)
    {
        _sp = sp;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                using var scope = _sp.CreateScope();
                var api = scope.ServiceProvider.GetRequiredService<UiStudioApi>();
                var ran = await api.ProcessNextAsync(stoppingToken);
                if (!ran) await Task.Delay(3000, stoppingToken);
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "[uistudio] worker loop error");
                await Task.Delay(5000, stoppingToken);
            }
        }
    }
}