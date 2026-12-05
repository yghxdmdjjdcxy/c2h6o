using System.Security.Cryptography;
using System.Text.Json;

namespace C2H6O.Cloud;

/// <summary>
/// 网页端的样本通道，跟 /v1/samples 的区别是不用 API Key：
/// 登录用户走 Cookie 会话，没登录的匿名也能传，按 IP 限流。
/// 服务端边收边算哈希、边落盘，不限文件大小（只受磁盘水位约束），
/// 命中云端库立刻回判定，没见过的进优先队列，worker 分析完再回。
/// </summary>
public static class SampleApi
{
    /// <summary>低于这个剩余空间就不再收文件，避免把分析节点写满。</summary>
    private const long MinFreeBytes = 5L * 1024 * 1024 * 1024;

    /// <summary>超过这个大小只做头部解析 + 全量熵，避免 worker 把整个文件读进内存。</summary>
    private const long DeepScanLimit = 64L * 1024 * 1024;

    private static readonly Dictionary<string, (int Count, DateTime Reset)> Hits = new();
    private static readonly object Gate = new();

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

    public static void MapSampleApi(this WebApplication app)
    {
        // ---- 上传：原始字节直接进 body，边写盘边算 sha256，不限大小 ----
        async Task<IResult> Upload(HttpRequest request, Accounts acc, Storage db, Queue q, CloudConfig c, HttpContext ctx)
        {
            var who = await Session(acc, ctx);
            var anonymous = who is null;

            var limiterKey = anonymous ? "scan-ip:" + ClientIp(ctx) : "scan:" + who!.Id;
            if (!RateLimit(limiterKey, anonymous ? 30 : 120, TimeSpan.FromMinutes(10)))
                return Results.Json(new { error = "传得太频繁了，歇两分钟再来" }, statusCode: 429);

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

            var row = await db.LookupAsync(hex);
            var queued = false;
            long ahead = 0;

            if (row is null)
            {
                queued = await db.InsertPendingAsync(hex, total, anonymous ? "anon" : "console");
                if (queued)
                {
                    await q.EnqueueSampleAsync(hex, total);
                    ahead = await q.DepthAheadAsync(total);
                }

                row = await db.LookupAsync(hex);
            }
            else
            {
                await db.TouchAsync(hex);
            }

            return Results.Ok(new
            {
                ok = true,
                sha256 = hex,
                size = total,
                status = row?.Status ?? "queued",
                verdict = row?.Verdict,
                tier = row?.Tier,
                score = row?.Score,
                source = row?.Source,
                queued,
                anonymous,
                firstSeen = row?.FirstSeen,
                queuedAhead = ahead,
                etaSeconds = queued ? Eta(ahead, total) : 0,
                deepScan = total <= DeepScanLimit,
                summary = Summarize(row?.Report),
                reportUrl = row?.Report is null ? null : $"/v1/analysis/{hex}",
            });
        }

        // 登录态下的老路径保留，行为完全一致
        app.MapPost("/scan", Upload);
        app.MapPost("/account/scan", Upload);

        // ---- 轮询：worker 分析完这里就能拿到判定；哈希本身就是凭据，匿名可查 ----
        async Task<IResult> Poll(string sha, Storage db)
        {
            sha = (sha ?? "").Trim().ToLowerInvariant();
            if (sha.Length != 64 || !sha.All(Uri.IsHexDigit))
                return Results.Json(new { error = "哈希格式不对" }, statusCode: 400);

            var row = await db.LookupAsync(sha);
            if (row is null) return Results.Json(new { error = "没有这个样本" }, statusCode: 404);

            return Results.Ok(new
            {
                ok = true,
                sha256 = row.Sha256,
                size = row.Size,
                status = row.Status,
                verdict = row.Verdict,
                tier = row.Tier,
                score = row.Score,
                firstSeen = row.FirstSeen,
                lastSeen = row.LastSeen,
                summary = Summarize(row.Report),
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
