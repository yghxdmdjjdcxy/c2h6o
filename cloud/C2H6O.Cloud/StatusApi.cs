using System.Diagnostics;
using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using Npgsql;

namespace C2H6O.Cloud;

/// <summary>对外公开的六个探测点。URL 只在服务端使用，接口永远不返回 URL/IP。</summary>
public sealed record StatusComponent(string Key, string Label, string Description,
    string Url, string Region, string Method = "GET", string? Body = null);

public static class StatusComponents
{
    public static IReadOnlyList<StatusComponent> All(CloudConfig cfg) => new[]
    {
        new StatusComponent("site", "官网", "首页是否可访问", cfg.PublicUrl.TrimEnd('/') + "/", "公网合成"),
        new StatusComponent("online", "在线检查", "匿名健康检查", cfg.PublicUrl.TrimEnd('/') + "/healthz", "公网合成"),
        new StatusComponent("origin", "云端源站", "绕过公网入口直连源站", "http://127.0.0.1:5080/healthz", "本站源站"),
        new StatusComponent("scan", "云查杀", "云端哈希查询链路", "http://127.0.0.1:5080/v1/lookup", "本站源站", "POST",
            """{"sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"}"""),
        new StatusComponent("update", "更新服务", "组件清单可下载", cfg.PublicUrl.TrimEnd('/') + "/dl/manifest.txt", "公网合成"),
        new StatusComponent("defs", "哈希库", "病毒库清单可下载", cfg.PublicUrl.TrimEnd('/') + "/defs/defs.json", "公网合成"),
    };
}

public sealed class StatusStore
{
    private readonly NpgsqlDataSource _ds;

    public StatusStore(Storage storage) => _ds = storage.Ds;

    public async Task EnsureSchemaAsync()
    {
        const string sql = """
            create table if not exists status_probe (
                id         bigserial primary key,
                component  text        not null,
                ts         timestamptz not null default now(),
                ok         boolean     not null,
                latency_ms int         not null default 0,
                region     text        not null default '',
                note       text        not null default ''
            );
            create index if not exists status_probe_component_ts_idx on status_probe (component, ts desc);
            create index if not exists status_probe_ts_idx on status_probe (ts);

            create table if not exists status_incidents (
                id         bigserial primary key,
                component  text        not null,
                started_at timestamptz not null default now(),
                ended_at   timestamptz,
                title      text        not null,
                summary    text        not null default '',
                severity   text        not null default 'outage'
            );
            create index if not exists status_incidents_component_idx on status_incidents (component, started_at desc);
            """;
        await using var cmd = _ds.CreateCommand(sql);
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task InsertProbeAsync(string component, bool ok, int latencyMs, string region, string note)
    {
        await using var cmd = _ds.CreateCommand("""
            insert into status_probe (component, ok, latency_ms, region, note)
            values ($1,$2,$3,$4,$5)
            """);
        cmd.Parameters.AddWithValue(component);
        cmd.Parameters.AddWithValue(ok);
        cmd.Parameters.AddWithValue(latencyMs);
        cmd.Parameters.AddWithValue(region);
        cmd.Parameters.AddWithValue(note);
        await cmd.ExecuteNonQueryAsync();

        if (!ok)
        {
            var last = await RecentOkAsync(component, 3);
            if (last.Count == 3 && last.All(x => !x))
            {
                await using var open = _ds.CreateCommand("""
                    insert into status_incidents (component, title, summary, severity)
                    select $1, '探测连续失败', '连续 3 次探测失败，等待恢复。', 'outage'
                    where not exists (select 1 from status_incidents where component=$1 and ended_at is null)
                    """);
                open.Parameters.AddWithValue(component);
                await open.ExecuteNonQueryAsync();
            }
        }
        else
        {
            var last = await RecentOkAsync(component, 2);
            if (last.Count == 2 && last.All(x => x))
            {
                await using var close = _ds.CreateCommand("""
                    update status_incidents set ended_at = now(), summary = '已恢复。'
                     where component=$1 and ended_at is null
                    """);
                close.Parameters.AddWithValue(component);
                await close.ExecuteNonQueryAsync();
            }
        }

        // 保留 120 天，避免无限增长。
        if (DateTime.UtcNow.Minute % 11 == 0)
        {
            await using var trim = _ds.CreateCommand(
                "delete from status_probe where ts < now() - interval '120 days'");
            await trim.ExecuteNonQueryAsync();
        }
    }

    private async Task<List<bool>> RecentOkAsync(string component, int limit)
    {
        var list = new List<bool>();
        await using var cmd = _ds.CreateCommand("""
            select ok from status_probe where component=$1 order by ts desc limit $2
            """);
        cmd.Parameters.AddWithValue(component);
        cmd.Parameters.AddWithValue(limit);
        await using var rd = await cmd.ExecuteReaderAsync();
        while (await rd.ReadAsync()) list.Add(rd.GetBoolean(0));
        return list;
    }

    public async Task<object> SummaryAsync(CloudConfig cfg)
    {
        var components = StatusComponents.All(cfg);
        var since = DateTime.UtcNow.Date.AddDays(-89);
        var agg = new Dictionary<string, Dictionary<string, (int Total, int Ok, int Fail, int Avg)>>();
        await using (var cmd = _ds.CreateCommand("""
            select component, (ts at time zone 'Asia/Shanghai')::date as day,
                   count(*)::int, count(*) filter (where ok)::int,
                   count(*) filter (where not ok)::int,
                   coalesce(avg(latency_ms)::int,0)
              from status_probe where ts >= $1 group by 1,2
            """))
        {
            cmd.Parameters.AddWithValue(since);
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
            {
                var key = rd.GetString(0);
                var day = rd.GetDateTime(1).ToString("yyyy-MM-dd");
                if (!agg.TryGetValue(key, out var byDay)) agg[key] = byDay = new();
                byDay[day] = (rd.GetInt32(2), rd.GetInt32(3), rd.GetInt32(4), rd.GetInt32(5));
            }
        }

        var latest = new Dictionary<string, (int Ms, DateTime At, string Region)>();
        await using (var cmd = _ds.CreateCommand("""
            select distinct on (component) component, latency_ms, ts, region
              from status_probe order by component, ts desc
            """))
        await using (var rd = await cmd.ExecuteReaderAsync())
        {
            while (await rd.ReadAsync())
                latest[rd.GetString(0)] = (rd.GetInt32(1), rd.GetDateTime(2), rd.GetString(3));
        }

        // 头部状态只回答“现在怎样”：固定 15 分钟窗口，避免被 1 分钟一次的采样压成“最近 3 次”。
        var recent = new Dictionary<string, List<bool>>();
        await using (var cmd = _ds.CreateCommand("""
            select component, ok from status_probe
             where ts >= now() - interval '15 minutes'
             order by ts desc
            """))
        await using (var rd = await cmd.ExecuteReaderAsync())
        {
            while (await rd.ReadAsync())
            {
                var key = rd.GetString(0);
                if (!recent.TryGetValue(key, out var list)) recent[key] = list = new();
                list.Add(rd.GetBoolean(1));
            }
        }

        var result = new List<object>();
        foreach (var c in components)
        {
            agg.TryGetValue(c.Key, out var byDay);
            recent.TryGetValue(c.Key, out var last);
            last ??= new List<bool>();
            var total = byDay?.Values.Sum(x => x.Total) ?? 0;
            var ok = byDay?.Values.Sum(x => x.Ok) ?? 0;
            var days = new List<object>();
            for (int i = 0; i < 90; i++)
            {
                var d = since.AddDays(i).ToString("yyyy-MM-dd");
                if (byDay is null || !byDay.TryGetValue(d, out var v) || v.Total == 0)
                {
                    days.Add(new { date = d, state = "nodata", ms = (int?)null, probes = 0 });
                }
                else
                {
                    // 日状态按当天可用率分级，而不是“一次失败就整格变橙”。
                    var dayPct = v.Ok * 100.0 / v.Total;
                    var dayState = dayPct >= 99.5 ? "ok" : dayPct >= 90 ? "degraded" : "down";
                    days.Add(new
                    {
                        date = d,
                        state = dayState,
                        ms = v.Avg,
                        probes = v.Total,
                        fails = v.Fail,
                        uptime = Math.Round(dayPct, 2),
                    });
                }
            }

            var state = last.Count == 0 ? "nodata"
                : last.All(x => x) ? "ok"
                : last.All(x => !x) ? "down" : "degraded";
            latest.TryGetValue(c.Key, out var latestRow);
            result.Add(new
            {
                key = c.Key,
                label = c.Label,
                description = c.Description,
                state,
                stateWindowMinutes = 15,
                uptime90 = total == 0 ? (double?)null : Math.Round(ok * 100.0 / total, 2),
                lastMs = latest.ContainsKey(c.Key) ? latestRow.Ms : (int?)null,
                lastAt = latest.ContainsKey(c.Key) ? latestRow.At : (DateTime?)null,
                lastRegion = latest.ContainsKey(c.Key) ? latestRow.Region : c.Region,
                days,
            });
        }

        var incidents = new List<object>();
        await using (var cmd = _ds.CreateCommand("""
            select component, started_at, ended_at, title, summary, severity
              from status_incidents order by started_at desc limit 30
            """))
        await using (var rd = await cmd.ExecuteReaderAsync())
        {
            while (await rd.ReadAsync())
                incidents.Add(new
                {
                    component = rd.GetString(0), startedAt = rd.GetDateTime(1),
                    endedAt = rd.IsDBNull(2) ? (DateTime?)null : rd.GetDateTime(2),
                    title = rd.GetString(3), summary = rd.GetString(4), severity = rd.GetString(5),
                });
        }

        return new
        {
            ok = true,
            generatedAt = DateTimeOffset.Now,
            components = result,
            incidents,
            redaction = "所有探测地址、源 IP 与内部端口均已隐藏；区域为合成标签。",
        };
    }

    public async Task<object?> ComponentAsync(CloudConfig cfg, string key)
    {
        var comp = StatusComponents.All(cfg).FirstOrDefault(x => x.Key == key);
        if (comp is null) return null;

        var rows = new List<object>();
        await using (var cmd = _ds.CreateCommand("""
            select ts, ok, latency_ms, region, note
              from status_probe where component=$1 order by ts desc limit 60
            """))
        {
            cmd.Parameters.AddWithValue(key);
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                rows.Add(new
                {
                    time = rd.GetDateTime(0), ok = rd.GetBoolean(1), ms = rd.GetInt32(2),
                    region = rd.GetString(3), note = rd.GetString(4),
                });
        }

        return new
        {
            ok = true, key = comp.Key, label = comp.Label, description = comp.Description,
            regionLabel = comp.Region, recent = rows,
            redaction = "延迟为服务端合成探测；不返回真实 IP、源站地址或内部路径。",
        };
    }
}

/// <summary>每分钟探测一次；主页 /things 只读数据库。</summary>
public sealed class StatusMonitor : BackgroundService
{
    private readonly StatusStore _store;
    private readonly CloudConfig _cfg;
    private readonly ILogger<StatusMonitor> _log;
    private readonly HttpClient _http;

    public StatusMonitor(StatusStore store, CloudConfig cfg, ILogger<StatusMonitor> log)
    {
        _store = store;
        _cfg = cfg;
        _log = log;
        _http = new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = true,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.All,
        })
        {
            Timeout = TimeSpan.FromSeconds(8),
        };
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("C2H6O-StatusProbe/1.0");
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        await Task.Delay(TimeSpan.FromSeconds(12), stoppingToken);
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(1));
        do
        {
            foreach (var c in StatusComponents.All(_cfg))
            {
                try { await ProbeAsync(c, stoppingToken); }
                catch (Exception ex) { _log.LogWarning(ex, "状态探测失败 {Key}", c.Key); }
            }
        } while (await timer.WaitForNextTickAsync(stoppingToken));
    }

    private async Task ProbeAsync(StatusComponent c, CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var ok = false;
        var note = "";
        try
        {
            using var req = new HttpRequestMessage(new HttpMethod(c.Method), c.Url);
            if (c.Method == "POST")
            {
                req.Content = new StringContent(c.Body ?? "{}", System.Text.Encoding.UTF8, "application/json");
                var token = (_cfg.Token ?? "").Split(',', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                if (token.Length > 0) req.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", token);
            }

            using var resp = await _http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead, ct);
            var code = (int)resp.StatusCode;
            var body = "";
            if (resp.Content.Headers.ContentLength is not > 0 or < 200_000)
                body = await resp.Content.ReadAsStringAsync(ct);
            ok = resp.IsSuccessStatusCode;
            if (c.Key is "online" or "origin")
                ok = ok && body.Contains("\"ok\":true", StringComparison.OrdinalIgnoreCase);
            else if (c.Key == "update")
                ok = ok && body.Contains("version=", StringComparison.Ordinal);
            else if (c.Key == "defs")
                ok = ok && body.Contains("\"version\"", StringComparison.OrdinalIgnoreCase);
            note = ok ? $"HTTP {code}" : $"HTTP {code}";
        }
        catch (Exception ex)
        {
            note = ex.GetType().Name;
            ok = false;
        }
        sw.Stop();
        await _store.InsertProbeAsync(c.Key, ok, (int)Math.Min(sw.ElapsedMilliseconds, int.MaxValue), c.Region, note);
    }
}

public static class StatusApi
{
    public static void MapStatusApi(WebApplication app)
    {
        app.MapGet("/status/api/summary", async (StatusStore store, CloudConfig cfg) =>
            Results.Json(await store.SummaryAsync(cfg)));

        app.MapGet("/status/api/components/{key}", async (string key, StatusStore store, CloudConfig cfg) =>
        {
            var result = await store.ComponentAsync(cfg, key);
            return result is null
                ? Results.Json(new { error = "unknown component" }, statusCode: 404)
                : Results.Json(result);
        });
    }
}
