using System.Security.Cryptography;
using System.Text.Json;

namespace C2H6O.Cloud;

/// <summary>
/// 控制台的样本通道。跟 /v1/samples 的区别是鉴权：这里认登录会话，不认 API Key，
/// 所以网页端不用把 Key 摆到前端。服务端边收边算哈希，命中云端库立刻回判定，
/// 没见过的落盘入队，worker 分析完再回。
/// </summary>
public static class SampleApi
{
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

    public static void MapSampleApi(this WebApplication app)
    {
        // ---- 上传：原始字节直接进 body，边写盘边算 sha256 ----
        app.MapPost("/account/scan", async (HttpRequest request, Accounts acc, Storage db, Queue q, CloudConfig c, HttpContext ctx) =>
        {
            var who = await Session(acc, ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (!RateLimit("scan:" + who.Id, 40, TimeSpan.FromMinutes(10)))
                return Results.Json(new { error = "传得太频繁了，歇两分钟再来" }, statusCode: 429);

            var tmp = Path.Combine(c.DataDir, "samples", $".ui-{Guid.NewGuid():N}");
            var buf = new byte[81920];
            long total = 0;
            string hex;

            try
            {
                await using var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None);
                using var sha = SHA256.Create();
                int read;
                while ((read = await request.Body.ReadAsync(buf, ctx.RequestAborted)) > 0)
                {
                    total += read;
                    if (total > (long)c.MaxSampleMb * 1024 * 1024)
                    {
                        await fs.DisposeAsync();
                        TryDelete(tmp);
                        return Results.Json(new { error = $"文件超过 {c.MaxSampleMb} MB" }, statusCode: 413);
                    }

                    await fs.WriteAsync(buf.AsMemory(0, read), ctx.RequestAborted);
                    sha.TransformBlock(buf, 0, read, null, 0);
                }

                sha.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
                hex = Convert.ToHexString(sha.Hash!).ToLowerInvariant();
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

            var dir = Path.Combine(c.DataDir, "samples", hex[..2]);
            Directory.CreateDirectory(dir);
            var finalPath = Path.Combine(dir, hex + ".bin");
            if (File.Exists(finalPath)) TryDelete(tmp);
            else File.Move(tmp, finalPath);

            var row = await db.LookupAsync(hex);
            var queued = false;
            if (row is null)
            {
                queued = await db.InsertPendingAsync(hex, total, "console");
                if (queued) await q.EnqueueSampleAsync(hex);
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
                firstSeen = row?.FirstSeen,
                summary = Summarize(row?.Report),
                reportUrl = row?.Report is null ? null : $"/v1/analysis/{hex}",
            });
        });

        // ---- 轮询：worker 分析完这里就能拿到判定 ----
        app.MapGet("/account/scan/{sha}", async (string sha, Accounts acc, Storage db, HttpContext ctx) =>
        {
            var who = await Session(acc, ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);

            sha = (sha ?? "").Trim().ToLowerInvariant();
            if (sha.Length != 64 || !sha.All(Uri.IsHexDigit))
                return Results.Json(new { error = "哈希格式不对" }, statusCode: 400);

            var row = await db.LookupAsync(sha);
            if (row is null) return Results.Json(new { error = "没有这个样本" }, statusCode: 404);

            return Results.Ok(new
            {
                ok = true,
                sha256 = row.Sha256,
                status = row.Status,
                verdict = row.Verdict,
                tier = row.Tier,
                score = row.Score,
                firstSeen = row.FirstSeen,
                lastSeen = row.LastSeen,
                summary = Summarize(row.Report),
                reportUrl = row.Report is null ? null : $"/v1/analysis/{sha}",
            });
        });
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
            int? sections = null, imports = null;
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
                fileType, engine, entropy, signed, sections, imports,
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
