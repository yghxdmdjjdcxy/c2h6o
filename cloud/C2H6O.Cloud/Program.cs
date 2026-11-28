using System.Security.Cryptography;
using System.Text;
using C2H6O.Cloud;
using StackExchange.Redis;

var builder = WebApplication.CreateBuilder(args);

var cfg = CloudConfig.FromEnv();
// 支持逗号分隔的多令牌：轮换期新旧并存，旧令牌下线只需改 env 重启
var tokens = cfg.Token.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
builder.Services.AddSingleton(cfg);
builder.Services.AddSingleton<Storage>();
builder.Services.AddSingleton<Queue>();

builder.WebHost.ConfigureKestrel(o =>
{
    o.Limits.MaxRequestBodySize = (long)cfg.MaxSampleMb * 1024 * 1024;
});

var app = builder.Build();

var storage = app.Services.GetRequiredService<Storage>();
await storage.EnsureSchemaAsync();

// Bearer 鉴权：/healthz 之外一律要令牌，长度不同也走定长比较避免时序泄漏
app.Use(async (ctx, next) =>
{
    if (ctx.Request.Path.StartsWithSegments("/healthz"))
    {
        await next();
        return;
    }

    var header = ctx.Request.Headers.Authorization.ToString();
    var presented = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? header[7..].Trim() : "";
    var ok = tokens.Any(t =>
        t.Length == presented.Length &&
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(presented), Encoding.UTF8.GetBytes(t)));

    if (!ok)
    {
        ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
        await ctx.Response.WriteAsJsonAsync(new { error = "unauthorized" });
        return;
    }

    await next();
});

app.MapGet("/healthz", async (Storage db, Queue q) =>
{
    var dbOk = await db.PingAsync();
    var redisOk = await q.PingAsync();
    return Results.Json(new { ok = dbOk && redisOk, db = dbOk, redis = redisOk });
});

// 哈希查：客户端拿来问"这个文件你见过吗"
app.MapPost("/v1/lookup", async (LookupRequest req, Storage db) =>
{
    var sha = (req.Sha256 ?? "").Trim().ToLowerInvariant();
    if (sha.Length != 64 || !sha.All(Uri.IsHexDigit))
        return Results.BadRequest(new { error = "sha256 must be 64 hex chars" });

    var row = await db.LookupAsync(sha);
    if (row is null)
        return Results.Ok(new { known = false, sha256 = sha });

    await db.TouchAsync(sha);
    return Results.Ok(new
    {
        known = true,
        sha256 = row.Sha256,
        verdict = row.Verdict ?? "pending",
        tier = row.Tier,
        score = row.Score,
        source = row.Source,
        firstSeen = row.FirstSeen,
        lastSeen = row.LastSeen,
    });
});

// 样本提交：落盘后进 Redis 队列，worker 异步分析
app.MapPost("/v1/samples", async (HttpRequest request, Storage db, Queue q, CloudConfig c) =>
{
    var tmp = Path.Combine(c.DataDir, "samples", $".tmp-{Guid.NewGuid():N}");
    var buffer = new byte[81920];
    long total = 0;
    string hex;

    await using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
    using (var sha = SHA256.Create())
    {
        int read;
        while ((read = await request.Body.ReadAsync(buffer)) > 0)
        {
            total += read;
            if (total > (long)c.MaxSampleMb * 1024L * 1024L)
            {
                await fs.DisposeAsync();
                File.Delete(tmp);
                return Results.BadRequest(new { error = $"sample exceeds {c.MaxSampleMb} MB" });
            }

            await fs.WriteAsync(buffer.AsMemory(0, read));
            sha.TransformBlock(buffer, 0, read, null, 0);
        }

        sha.TransformFinalBlock(Array.Empty<byte>(), 0, 0);
        hex = Convert.ToHexString(sha.Hash!).ToLowerInvariant();
    }

    var dir = Path.Combine(c.DataDir, "samples", hex[..2]);
    Directory.CreateDirectory(dir);
    var finalPath = Path.Combine(dir, hex + ".bin");

    if (File.Exists(finalPath)) File.Delete(tmp);
    else File.Move(tmp, finalPath);

    var inserted = await db.InsertPendingAsync(hex, total, "agent");
    if (inserted) await q.EnqueueSampleAsync(hex);

    return Results.Accepted($"/v1/samples/{hex}", new { sha256 = hex, size = total, queued = inserted });
});

// 云病毒库清单：客户端拉 manifest，用内置公钥验签后再决定要不要更新
app.MapGet("/v1/rules/manifest", async (CloudConfig c) =>
{
    var manifestPath = Path.Combine(c.RulesDir, "manifest.json");
    var sigPath = Path.Combine(c.RulesDir, "manifest.json.sig");

    if (!File.Exists(manifestPath) || !File.Exists(sigPath))
        return Results.NotFound(new { error = "manifest not built yet" });

    var manifestText = await File.ReadAllTextAsync(manifestPath);
    var signature = Convert.FromBase64String((await File.ReadAllTextAsync(sigPath)).Trim());

    return Results.Json(new
    {
        keyId = "c2h6o-rules-v1",
        manifest = System.Text.Json.JsonDocument.Parse(manifestText).RootElement,
        signature = Convert.ToBase64String(signature),
    });
});

// 规则/模型分片下载：ETag 让客户端只拉变化的部分
app.MapGet("/v1/rules/{name}", async (string name, CloudConfig c, HttpContext ctx) =>
{
    if (!IsSafeName(name))
        return Results.BadRequest(new { error = "bad name" });

    var path = Path.Combine(c.RulesDir, name);
    if (!File.Exists(path)) return Results.NotFound(new { error = "not found" });

    var bytes = await File.ReadAllBytesAsync(path);
    var etag = $"\"{Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant()}\"";

    if (ctx.Request.Headers.IfNoneMatch.ToString() == etag)
        return Results.StatusCode(StatusCodes.Status304NotModified);

    ctx.Response.Headers.ETag = etag;
    return Results.File(bytes, "application/octet-stream", enableRangeProcessing: true);
});

app.Run();

static bool IsSafeName(string name) =>
    name.Length is > 0 and <= 128 &&
    name.All(ch => char.IsLetterOrDigit(ch) || ch is '.' or '-' or '_');
