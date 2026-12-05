using System.Security.Cryptography;
using System.Text.Json;

namespace C2H6O.Cloud;

/// <summary>
/// 网页端的样本通道，跟 /v1/samples 的区别是不用 API Key：
/// 登录用户走 Cookie 会话，没登录的匿名也能传，按 IP 限流。
///
/// 两条路：
///  - 小于 4 MB 的文件，POST /scan 一次性流式上传；
///  - 更大的文件切成 4 MB 分片走 /scan/chunk，传完 /scan/commit 合并。
///    分片记录在 Redis（24 小时过期），断线后客户端带同一个 id 问 /scan/resume 就能续传。
/// </summary>
public static class SampleApi
{
    /// <summary>低于这个剩余空间就不再收文件，避免把分析节点写满。</summary>
    private const long MinFreeBytes = 5L * 1024 * 1024 * 1024;

    /// <summary>超过这个大小只做头部解析 + 抽样熵，避免 worker 把整个文件读进内存。</summary>
    private const long DeepScanLimit = 100L * 1024 * 1024;

    /// <summary>分片大小，前后端各写死一份。压到 2 MB 是为了让中小文件也能多路并发。</summary>
    private const int ChunkSize = 2 * 1024 * 1024;

    private static readonly TimeSpan UploadTtl = TimeSpan.FromHours(24);

    private static readonly Dictionary<string, (int Count, DateTime Reset)> Hits = new();
    private static readonly object Gate = new();

    private static string UploadKey(string id) => "scan:up:" + id + ":chunks";

    private static bool ValidId(string? id) => id is { Length: 32 } && id.All(Uri.IsHexDigit);

    private static bool RateLimit(string key, int max, TimeSpan window)
    {
        lock (Gate)
        {
            var now = DateTime.UtcNow;
            if (Hits.TryGetValue(key, out var h) && now < h.Reset)
            {
                if (h.Count >= max) return false;
                Hits[key] = (h.Count + 1, h.Reset);
                return true;
            }

            Hits[key] = (1, now + window);
            if (Hits.Count > 3000)
                foreach (var kv in Hits.Where(kv => kv.Value.Reset < now).Take(500).ToList())
                    Hits.Remove(kv.Key);
            return true;
        }
    }

    private static async Task<Accounts.AccountRow?> Session(Accounts acc, HttpContext ctx)
    {
        var sid = ctx.Request.Cookies["c2h6o_sid"];
        return string.IsNullOrEmpty(sid) ? null : await acc.GetSessionAccountAsync(sid);
    }

    private static string ClientIp(HttpContext ctx)
    {
        var real = ctx.Request.Headers["X-Real-IP"].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(real)) return real.Trim();
        var fwd = ctx.Request.Headers["X-Forwarded-For"].FirstOrDefault();
        if (!string.IsNullOrWhiteSpace(fwd)) return fwd.Split(',')[0].Trim();
        return ctx.Connection.RemoteIpAddress?.ToString() ?? "?";
    }

    private static long FreeBytes(string dir)
    {
        try
        {
            var full = Path.GetFullPath(dir);
            var root = Path.GetPathRoot(full);
            return string.IsNullOrEmpty(root) ? long.MaxValue : new DriveInfo(root).AvailableFreeSpace;
        }
        catch
        {
            return long.MaxValue;
        }
    }

    /// <summary>粗估还要等多久：排在前面的每个按 2.5 秒均摊，自身按每 64MB 4 秒折算。</summary>
    private static int Eta(long ahead, long size)
    {
        var own = Math.Max(3.0, size / (double)DeepScanLimit * 4.0);
        return (int)Math.Round(ahead * 2.5 + own);
    }

    // 被限流时给浏览器一个人话页面，给 API 客户端仍然是 JSON
    private const string BlockedPage = """
<!doctype html><html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow"><title>请求已被拦截 · C2H6O 安全</title>
<style>
*{box-sizing:border-box}html,body{height:100%}
body{margin:0;background:#070d18;color:#dfe8f6;display:grid;place-items:center;padding:26px 18px;
font:14px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;
background-image:radial-gradient(900px 420px at 50% -12%,rgba(220,38,38,.16),transparent 70%)}
.card{width:100%;max-width:500px;background:#0d1626;border:1px solid #1e2b42;border-radius:18px;
padding:34px 30px 26px;text-align:center;box-shadow:0 30px 80px rgba(0,0,0,.55)}
svg{width:54px;height:54px;margin-bottom:16px}
.code{font-size:10.5px;letter-spacing:.16em;color:#7f8fa8;text-transform:uppercase;margin-bottom:8px}
h1{margin:0 0 10px;font-size:19px;font-weight:650;color:#fff}
.sub{margin:0 0 20px;color:#93a5bd;font-size:13px}
.btn{display:block;padding:12px 16px;border-radius:11px;border:1px solid #2b6fd6;
background:linear-gradient(180deg,#2f7ae5,#2563eb);color:#fff;font-size:13.5px;font-weight:600;
text-decoration:none;box-shadow:0 8px 22px rgba(37,99,235,.28)}
.note{margin:16px 0 0;padding:9px 12px;border-radius:9px;background:rgba(220,38,38,.09);
border:1px solid rgba(220,38,38,.26);color:#f0a3a3;font-size:12px}
.timer{margin-top:13px;font-size:12px;color:#8fa3bf}
.timer b{color:#dfe8f6;font-variant-numeric:tabular-nums}
</style></head><body><div class="card">
<svg viewBox="0 0 64 64" fill="none"><defs><linearGradient id="g" x1="0" y1="0" x2="0" y2="1">
<stop offset="0" stop-color="#f87171"/><stop offset="1" stop-color="#b91c1c"/></linearGradient></defs>
<path d="M32 4 8 13v19c0 14 10.2 24.4 24 28 13.8-3.6 24-14 24-28V13L32 4Z" fill="url(#g)" opacity=".14"
stroke="url(#g)" stroke-width="2.2" stroke-linejoin="round"/>
<path d="M32 20v14" stroke="#fca5a5" stroke-width="3.4" stroke-linecap="round"/>
<circle cx="32" cy="43" r="2.4" fill="#fca5a5"/></svg>
<div class="code">HTTP 429 · Rate Limited</div>
<h1>您的请求已被 TCP 安全拦截</h1>
<p class="sub">请稍后再试，或完成人机验证后继续访问。</p>
<a class="btn" href="/blocked.html">前往 C2H6O 安全人机验证通道</a>
<div class="note">您的 IP 已在 1 分钟内进行限制，请稍等</div>
<div class="timer">约 <b id="t">120</b> 秒后解除</div>
</div><script>
var n=120,e=document.getElementById('t');
setInterval(function(){n--;if(n<=0){n=0;}e.textContent=n;},1000);
</script></body></html>
""";

    private static IResult Blocked(HttpContext ctx)
    {
        if (ctx.Request.Headers.Accept.ToString().Contains("text/html", StringComparison.OrdinalIgnoreCase))
            return Results.Content(BlockedPage, "text/html; charset=utf-8", statusCode: 429);
        return Results.Json(new { error = "传得太频繁了，歇两分钟再来" }, statusCode: 429);
    }

    public static void MapSampleApi(this WebApplication app)
    {
        // ---- 落盘之后的统一入库：查库、入队、给前端算排队位置 ----
        async Task<IResult> Ingest(string hex, long total, bool anonymous, Storage db, Queue q, string? name = null)
        {
            var row = await db.LookupAsync(hex);
            var queued = false;
            long ahead = 0;

            if (row is null)
            {
                // 白名单里的（官方构建等）直接判干净，不进队列
                if (await db.IsAllowedAsync(hex))
                {
                    await db.InsertAllowedAsync(hex, total, anonymous ? "anon" : "console", name);
                    row = await db.LookupAsync(hex);
                }
                else
                {
                    queued = await db.InsertPendingAsync(hex, total, anonymous ? "anon" : "console", name);
                    if (queued)
                    {
                        await q.EnqueueSampleAsync(hex, total);
                        ahead = await q.DepthAheadAsync(total);
                    }

                    row = await db.LookupAsync(hex);
                }
            }
            else
            {
                await db.TouchAsync(hex);
            }

            var merged = row is null ? (null, null, (int?)null) : MergeVerdict(row);

            return Results.Ok(new
            {
                ok = true,
                sha256 = hex,
                size = total,
                status = row?.Status ?? "queued",
                verdict = merged.Item1,
                tier = merged.Item2,
                score = merged.Item3,
                staticVerdict = row?.Verdict,
                source = row?.Source,
                queued,
                anonymous,
                firstSeen = row?.FirstSeen,
                queuedAhead = ahead,
                etaSeconds = queued ? Eta(ahead, total) : 0,
                deepScan = total <= DeepScanLimit,
                summary = Summarize(row?.Report),
                sandbox = SandboxSummary(row?.SandboxStatus, row?.SandboxReport),
                reportUrl = row?.Report is null ? null : $"/v1/analysis/{hex}",
            });
        }

        // ---- 小文件直传：原始字节直接进 body，边写盘边算 sha256，不限大小 ----
        async Task<IResult> Upload(HttpRequest request, string? name, Accounts acc, Storage db, Queue q, CloudConfig c, HttpContext ctx)
        {
            var who = await Session(acc, ctx);
            var anonymous = who is null;

            var limiterKey = anonymous ? "scan-ip:" + ClientIp(ctx) : "scan:" + who!.Id;
            if (!RateLimit(limiterKey, anonymous ? 30 : 120, TimeSpan.FromMinutes(10)))
                return Blocked(ctx);

            if (FreeBytes(c.DataDir) < MinFreeBytes)
                return Results.Json(new { error = "分析节点的磁盘快满了，等会儿再试" }, statusCode: 507);

            var samplesDir = Path.Combine(c.DataDir, "samples");
            Directory.CreateDirectory(samplesDir);
            var tmp = Path.Combine(samplesDir, $".ui-{Guid.NewGuid():N}");
            var buf = new byte[262144];
            long total = 0;
            var hex = "";

            try
            {
                await using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 262144, true))
                using (var sha = SHA256.Create())
                {
                    int read;
                    while ((read = await request.Body.ReadAsync(buf, ctx.RequestAborted)) > 0)
                    {
                        total += read;
                        await fs.WriteAsync(buf.AsMemory(0, read), ctx.RequestAborted);
                        sha.TransformBlock(buf, 0, read, null, 0);
                    }

                    sha.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
                    hex = Convert.ToHexString(sha.Hash!).ToLowerInvariant();
                }
            }
            catch
            {
                TryDelete(tmp);
                throw;
            }

            if (total == 0)
            {
                TryDelete(tmp);
                return Results.Json(new { error = "文件是空的" }, statusCode: 400);
            }

            var dir = Path.Combine(samplesDir, hex[..2]);
            Directory.CreateDirectory(dir);
            var finalPath = Path.Combine(dir, hex + ".bin");
            if (File.Exists(finalPath)) TryDelete(tmp);
            else File.Move(tmp, finalPath);

            return await Ingest(hex, total, anonymous, db, q, name);
        }

        app.MapPost("/scan", Upload);
        app.MapPost("/account/scan", Upload);

        // ---- 分片：先问已经收到哪几片，断点续传靠这个 ----
        app.MapGet("/scan/resume/{id}", async (string id, Queue q) =>
        {
            if (!ValidId(id)) return Results.Json(new { error = "上传标识不对" }, statusCode: 400);

            var members = await q.Db.SetMembersAsync(UploadKey(id));
            var received = members.Select(m => (long)m).OrderBy(x => x).ToArray();
            return Results.Ok(new { ok = true, id, chunkSize = ChunkSize, received });
        });

        // ---- 收一个分片：按 offset 写到临时文件的对应位置，允许乱序和覆盖重传 ----
        app.MapPost("/scan/chunk/{id}", async (string id, long offset, HttpRequest request, Queue q, CloudConfig c, HttpContext ctx) =>
        {
            if (!ValidId(id)) return Results.Json(new { error = "上传标识不对" }, statusCode: 400);
            if (offset < 0 || offset % ChunkSize != 0)
                return Results.Json(new { error = "分片偏移必须是 2 MB 的整数倍" }, statusCode: 400);

            if (FreeBytes(c.DataDir) < MinFreeBytes)
                return Results.Json(new { error = "分析节点的磁盘快满了，等会儿再试" }, statusCode: 507);

            var upDir = Path.Combine(c.DataDir, "samples", ".up");
            Directory.CreateDirectory(upDir);
            var part = Path.Combine(upDir, id + ".part");

            var buf = new byte[131072];
            long wrote = 0;

            await using (var fs = new FileStream(part, FileMode.OpenOrCreate, FileAccess.Write, FileShare.ReadWrite))
            {
                fs.Seek(offset, SeekOrigin.Begin);
                int read;
                while ((read = await request.Body.ReadAsync(buf, ctx.RequestAborted)) > 0)
                {
                    wrote += read;
                    if (wrote > ChunkSize)
                        return Results.Json(new { error = "单个分片超过 2 MB" }, statusCode: 413);

                    await fs.WriteAsync(buf.AsMemory(0, read), ctx.RequestAborted);
                }

                await fs.FlushAsync(ctx.RequestAborted);
            }

            if (wrote == 0)
                return Results.Json(new { error = "空分片" }, statusCode: 400);

            var key = UploadKey(id);
            await q.Db.SetAddAsync(key, offset / ChunkSize);
            await q.Db.KeyExpireAsync(key, UploadTtl);
            var count = await q.Db.SetLengthAsync(key);

            return Results.Ok(new { ok = true, index = offset / ChunkSize, bytes = wrote, received = count });
        });

        // ---- 合并：校验大小、算 sha256、移入样本库、入队 ----
        app.MapPost("/scan/commit/{id}", async (string id, string? name, long size, Accounts acc, Storage db, Queue q, CloudConfig c, HttpContext ctx) =>
        {
            if (!ValidId(id)) return Results.Json(new { error = "上传标识不对" }, statusCode: 400);

            var who = await Session(acc, ctx);
            var anonymous = who is null;
            var limiterKey = anonymous ? "scan-ip:" + ClientIp(ctx) : "scan:" + who!.Id;
            if (!RateLimit(limiterKey, anonymous ? 30 : 120, TimeSpan.FromMinutes(10)))
                return Blocked(ctx);

            var part = Path.Combine(c.DataDir, "samples", ".up", id + ".part");
            if (!File.Exists(part))
                return Results.Json(new { error = "没有这个上传任务，重新传一次" }, statusCode: 404);

            var len = new FileInfo(part).Length;
            if (size > 0 && len != size)
                return Results.Json(new { error = $"只收到 {len} 字节，还差 {size - len} 字节没传完" }, statusCode: 409);

            if (len == 0)
            {
                TryDelete(part);
                return Results.Json(new { error = "文件是空的" }, statusCode: 400);
            }

            string hex;
            await using (var fs = new FileStream(part, FileMode.Open, FileAccess.Read, FileShare.Read, 262144, true))
            using (var sha = SHA256.Create())
            {
                hex = Convert.ToHexString(await sha.ComputeHashAsync(fs, ctx.RequestAborted)).ToLowerInvariant();
            }

            var dir = Path.Combine(c.DataDir, "samples", hex[..2]);
            Directory.CreateDirectory(dir);
            var finalPath = Path.Combine(dir, hex + ".bin");
            if (File.Exists(finalPath)) TryDelete(part);
            else File.Move(part, finalPath);

            await q.Db.KeyDeleteAsync(UploadKey(id));

            return await Ingest(hex, len, anonymous, db, q, name);
        });

        // ---- 轮询：worker 分析完这里就能拿到判定；哈希本身就是凭据，匿名可查 ----
        async Task<IResult> Poll(string sha, Storage db)
        {
            sha = (sha ?? "").Trim().ToLowerInvariant();
            if (sha.Length != 64 || !sha.All(Uri.IsHexDigit))
                return Results.Json(new { error = "哈希格式不对" }, statusCode: 400);

            var row = await db.LookupAsync(sha);
            if (row is null) return Results.Json(new { error = "没有这个样本" }, statusCode: 404);

            var merged = MergeVerdict(row);

            return Results.Ok(new
            {
                ok = true,
                sha256 = row.Sha256,
                size = row.Size,
                status = row.Status,
                verdict = merged.Item1,
                tier = merged.Item2,
                score = merged.Item3,
                staticVerdict = row.Verdict,
                firstSeen = row.FirstSeen,
                lastSeen = row.LastSeen,
                summary = Summarize(row.Report),
                sandbox = SandboxSummary(row.SandboxStatus, row.SandboxReport),
                reportUrl = row.Report is null ? null : $"/v1/analysis/{sha}",
            });
        }

        app.MapGet("/scan/{sha}", Poll);
        app.MapGet("/account/scan/{sha}", Poll);
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    /// <summary>静态判定和沙箱判定取更严的那个——脚本静态看着干净、跑起来才露马脚的太多了。</summary>
    private static (string? Verdict, string? Tier, int? Score) MergeVerdict(Storage.SampleRow row)
    {
        var verdict = row.Verdict?.ToLowerInvariant();
        var tier = row.Tier;
        var score = row.Score;

        if (string.IsNullOrWhiteSpace(row.SandboxReport)) return (verdict, tier, score);

        try
        {
            using var doc = JsonDocument.Parse(row.SandboxReport);
            var r = doc.RootElement;
            var sv = r.TryGetProperty("verdict", out var x) ? x.GetString()?.ToLowerInvariant() : null;
            var st = r.TryGetProperty("tier", out var y) ? y.GetString() : null;
            var ss = r.TryGetProperty("score", out var z) && z.ValueKind == JsonValueKind.Number
                ? z.GetInt32() : (int?)null;

            static int Rank(string? a) => a switch
            {
                "malicious" => 2,
                "suspicious" => 1,
                "unknown" => 1,
                _ => 0,
            };

            if (Rank(sv) > Rank(verdict))
            {
                verdict = sv;
                tier ??= st;
                if (st is not null) tier = st;
            }

            if (ss.HasValue && (!score.HasValue || ss.Value > score.Value)) score = ss;
        }
        catch
        {
            // 沙箱报告坏了就按静态的算
        }

        return (verdict, tier, score);
    }

    /// <summary>把沙箱报告压成前端能画的一小块。</summary>
    private static object? SandboxSummary(string? status, string? report)
    {
        if (status is null && string.IsNullOrWhiteSpace(report)) return null;
        if (string.IsNullOrWhiteSpace(report)) return new { status };

        try
        {
            using var doc = JsonDocument.Parse(report);
            var r = doc.RootElement;

            var signals = new List<string>();
            if (r.TryGetProperty("signals", out var sg) && sg.ValueKind == JsonValueKind.Array)
                foreach (var x in sg.EnumerateArray().Take(5))
                    if (x.GetString() is { Length: > 0 } sv) signals.Add(sv);

            var watch = new List<string>();
            if (r.TryGetProperty("watchApis", out var wa) && wa.ValueKind == JsonValueKind.Array)
                foreach (var x in wa.EnumerateArray().Take(10))
                    if (x.GetString() is { Length: > 0 } wv) watch.Add(wv);

            var indicators = new List<string>();
            if (r.TryGetProperty("indicators", out var idc) && idc.ValueKind == JsonValueKind.Array)
                foreach (var x in idc.EnumerateArray().Take(6))
                    if (x.TryGetProperty("name", out var nm) && nm.GetString() is { Length: > 0 } iv) indicators.Add(iv);

            int? apiCount = null;
            if (r.TryGetProperty("apiCount", out var ac) && ac.ValueKind == JsonValueKind.Number)
                apiCount = ac.GetInt32();

            bool? dynamicCode = null;
            if (r.TryGetProperty("dynamicCode", out var dc)) dynamicCode = dc.ValueKind == JsonValueKind.True;

            Dictionary<string, int>? counts = null;
            if (r.TryGetProperty("counts", out var cn) && cn.ValueKind == JsonValueKind.Object)
            {
                counts = new Dictionary<string, int>();
                foreach (var prop in cn.EnumerateObject())
                    if (prop.Value.ValueKind == JsonValueKind.Number)
                        counts[prop.Name] = prop.Value.GetInt32();
            }

            return new
            {
                status,
                engine = r.TryGetProperty("engine", out var en) ? en.GetString() : null,
                verdict = r.TryGetProperty("verdict", out var v) ? v.GetString() : null,
                score = r.TryGetProperty("score", out var sc) && sc.ValueKind == JsonValueKind.Number
                    ? sc.GetInt32() : (int?)null,
                apiCount,
                dynamicCode,
                counts,
                signals,
                watchApis = watch,
                indicators,
                runtime = r.TryGetProperty("runtime", out var rt) && rt.ValueKind == JsonValueKind.Number
                    ? rt.GetDouble() : (double?)null,
                summary = r.TryGetProperty("summary", out var sm) ? sm.GetString() : null,
                error = r.TryGetProperty("error", out var er) ? er.GetString() : null,
                // 真实虚拟机跑出有害 -> 已写进样本库，客户端下次同步即拦截
                filed = r.TryGetProperty("filed", out var fd) && fd.ValueKind == JsonValueKind.True,
                vm = r.TryGetProperty("vm", out var vmEl) && vmEl.ValueKind == JsonValueKind.Object
                    ? new
                    {
                        image = vmEl.TryGetProperty("image", out var vi) ? vi.GetString() : null,
                        observation = vmEl.TryGetProperty("observation", out var vo) && vo.ValueKind == JsonValueKind.Number
                            ? vo.GetInt32() : (int?)null,
                    }
                    : null,
            };
        }
        catch
        {
            return new { status };
        }
    }

    /// <summary>把完整报告压成前端卡片能直接画的一小段。</summary>
    private static object? Summarize(string? report)
    {
        if (string.IsNullOrWhiteSpace(report)) return null;
        try
        {
            using var doc = JsonDocument.Parse(report);
            var r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Object) return null;
            if (r.TryGetProperty("error", out var err))
                return new { error = err.GetString() };

            var reasons = new List<string>();
            if (r.TryGetProperty("reasons", out var rs) && rs.ValueKind == JsonValueKind.Array)
                foreach (var x in rs.EnumerateArray().Take(5))
                    if (x.GetString() is { Length: > 0 } s) reasons.Add(s);

            var behavior = new List<string>();
            if (r.TryGetProperty("behavior", out var bh) && bh.ValueKind == JsonValueKind.Array)
                foreach (var x in bh.EnumerateArray().Take(6))
                {
                    var label = x.TryGetProperty("label", out var l) ? l.GetString() : null;
                    if (!string.IsNullOrWhiteSpace(label)) behavior.Add(label);
                }

            int? yara = null;
            if (r.TryGetProperty("yara", out var y) && y.ValueKind == JsonValueKind.Array)
                yara = y.GetArrayLength();

            string? fileType = r.TryGetProperty("fileType", out var ft) ? ft.GetString() : null;
            string? engine = r.TryGetProperty("engine", out var en) ? en.GetString() : null;
            double? entropy = r.TryGetProperty("fileEntropy", out var ep) && ep.ValueKind == JsonValueKind.Number
                ? ep.GetDouble() : null;

            bool? signed = null;
            bool? partial = null;
            bool? packed = null;
            string? packer = null;
            int? embedded = null;
            if (r.TryGetProperty("unpack", out var up) && up.ValueKind == JsonValueKind.Object)
            {
                packed = up.TryGetProperty("packed", out var pk) && pk.ValueKind == JsonValueKind.True;
                packer = up.TryGetProperty("packer", out var pn) ? pn.GetString() : null;
                if (up.TryGetProperty("embedded", out var emb) && emb.ValueKind == JsonValueKind.Array)
                    embedded = emb.GetArrayLength();
            }

            int? sections = null, imports = null;
            if (r.TryGetProperty("partial", out var pt)) partial = pt.ValueKind == JsonValueKind.True;
            if (r.TryGetProperty("pe", out var pe) && pe.ValueKind == JsonValueKind.Object)
            {
                if (pe.TryGetProperty("signed", out var sg)) signed = sg.ValueKind == JsonValueKind.True;
                if (pe.TryGetProperty("sections", out var sc) && sc.ValueKind == JsonValueKind.Array)
                    sections = sc.GetArrayLength();
                if (pe.TryGetProperty("imports", out var im) && im.ValueKind == JsonValueKind.Array)
                    imports = im.GetArrayLength();
            }

            return new
            {
                fileType,
                engine,
                entropy,
                signed,
                partial,
                sections,
                imports,
                packed,
                packer,
                embedded,
                yaraHits = yara,
                reasons = reasons.ToArray(),
                behavior = behavior.ToArray(),
            };
        }
        catch
        {
            return null;
        }
    }
}
