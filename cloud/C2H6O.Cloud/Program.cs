using System.Security.Cryptography;
using System.Text.Json;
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
builder.Services.AddSingleton<Accounts>();
builder.Services.AddSingleton<IMailer, SmtpMailer>();
builder.Services.AddHostedService<MailInbox>();
builder.Services.AddHostedService<AbnormalRequestMonitor>();
builder.Services.AddSingleton<Captcha>();
builder.Services.AddSingleton<Billing>();
builder.Services.AddSingleton<GiveawayApi>();
builder.Services.AddSingleton<PayClient>();
builder.Services.AddSingleton<SecurityScanService>();
builder.Services.AddSingleton<AdminApi>();
builder.Services.AddSingleton<NoticeApi>();
builder.Services.AddSingleton<FeatureApi>();
builder.Services.AddSingleton<CodeMaintenanceApi>();
builder.Services.AddSingleton<QuickMaintenanceApi>();
builder.Services.AddSingleton<WorkshopApi>();
builder.Services.AddHostedService<WorkshopNotifier>();
builder.Services.AddSingleton<FalsePositiveApi>();
builder.Services.AddHostedService<FalsePositiveWorker>();
builder.Services.AddSingleton<UiStudioApi>();
builder.Services.AddHostedService<UiStudioBuildWorker>();
builder.Services.AddCors(o => o.AddPolicy("c2h6o-api", p => p
    // API 用 Bearer Key，不靠 Cookie；允许浏览器直接调用，预检不再被 401 挡掉
    .AllowAnyOrigin()
    .AllowAnyHeader()
    .AllowAnyMethod()
    .WithExposedHeaders("X-Request-Id", "Retry-After")));
builder.Services.AddSingleton<StatusStore>();
builder.Services.AddHostedService<StatusMonitor>();

builder.WebHost.ConfigureKestrel(o =>
{
    // 网页端样本不限大小，靠流式落盘 + 磁盘水位兜底；/v1 的 24MB 配额仍由端点自己判
    o.Limits.MaxRequestBodySize = null;
});

var app = builder.Build();

app.Use(async (ctx, next) =>
{
    ctx.Response.Headers["X-Request-Id"] = ctx.TraceIdentifier;
    await next();
});
app.UseCors("c2h6o-api");

app.Logger.LogInformation("MailInbox config: host={Host}, port={Port}, user={User}, configured={Configured}",
    cfg.ImapHost, cfg.ImapPort, cfg.ImapUser,
    !string.IsNullOrWhiteSpace(cfg.ImapHost) && !string.IsNullOrWhiteSpace(cfg.ImapUser) && !string.IsNullOrWhiteSpace(cfg.ImapPass));

var storage = app.Services.GetRequiredService<Storage>();
await storage.EnsureSchemaAsync();

var accounts = app.Services.GetRequiredService<Accounts>();
await accounts.EnsureSchemaAsync();

var billing = app.Services.GetRequiredService<Billing>();
await billing.EnsureSchemaAsync();

var giveawayApi = app.Services.GetRequiredService<GiveawayApi>();
await giveawayApi.EnsureSchemaAsync();

var adminApi = app.Services.GetRequiredService<AdminApi>();
await adminApi.EnsureSchemaAsync();

var falsePositiveApi = app.Services.GetRequiredService<FalsePositiveApi>();
await falsePositiveApi.EnsureSchemaAsync();

var noticeApi = app.Services.GetRequiredService<NoticeApi>();
await noticeApi.EnsureSchemaAsync();

var featureApi = app.Services.GetRequiredService<FeatureApi>();
await featureApi.EnsureSchemaAsync();

var quickMaintenanceApi = app.Services.GetRequiredService<QuickMaintenanceApi>();
await quickMaintenanceApi.EnsureSchemaAsync();

var workshopApi = app.Services.GetRequiredService<WorkshopApi>();
await workshopApi.EnsureSchemaAsync();

var statusStore = app.Services.GetRequiredService<StatusStore>();
await statusStore.EnsureSchemaAsync();

var uiStudio = app.Services.GetRequiredService<UiStudioApi>();
await uiStudio.EnsureSchemaAsync();

// 样本按危险等级镜像进自建云盘（Cloudreve）；没配就自动跳过
Cloudrive.StartMirror(storage.Ds, cfg.DataDir);

// 功能开关：关闭后拦截对应 API；官网核心页面与通知接口不在此列
FeatureApi.UseFeatureGuard(app);

// 鉴权：/healthz、/account/*、/captcha/*、/download/* 放行，其余 /v1 要令牌。
// 令牌分两类：内置令牌（客户端随程序走，全权限）+ 用户在开放平台申请的 API Key（带月配额）。
app.Use(async (ctx, next) =>
{
    var path = ctx.Request.Path;
    // 浏览器预检不带 Authorization；CORS 中间件已处理，这里再兜底放行
    if (HttpMethods.IsOptions(ctx.Request.Method))
    {
        await next();
        return;
    }
    if (path.StartsWithSegments("/healthz") || path.StartsWithSegments("/account")
        || path.StartsWithSegments("/scan")
        || path.StartsWithSegments("/admin")
        || path.StartsWithSegments("/feedback")
        || path.StartsWithSegments("/fp")
        || path.StartsWithSegments("/workshop")
        || path.StartsWithSegments("/studio")
        || path.StartsWithSegments("/status")
        || path.StartsWithSegments("/notice")
        || path.StartsWithSegments("/feature")
        || path.StartsWithSegments("/thanks")
        || path.StartsWithSegments("/captcha") || path.StartsWithSegments("/download"))
    {
        await next();
        return;
    }

    var header = ctx.Request.Headers.Authorization.ToString();
    var presented = header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase) ? header[7..].Trim() : "";

    // 1) 内置令牌：长度不同也走定长比较，避免时序泄漏
    var isInternal = presented.Length > 0 && tokens.Any(t =>
        t.Length == presented.Length &&
        CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(presented), Encoding.UTF8.GetBytes(t)));

    if (isInternal)
    {
        ctx.Items["role"] = "internal";
        await next();
        return;
    }

    // 2) 用户 API Key
    if (presented.Length > 0 && await accounts.FindKeyAsync(presented) is { } key)
    {
        var used = await accounts.MonthUsageAsync(key.AccountId);
        if (used >= key.Quota + key.Credits)
        {
            ctx.Response.StatusCode = StatusCodes.Status429TooManyRequests;
            await ctx.Response.WriteAsJsonAsync(new
            {
                error = "本月的调用额度用完了",
                used,
                quota = key.Quota,
                credits = key.Credits,
                hint = "下个月自动重置；也可以到控制台充值买额度包",
            });
            return;
        }

        ctx.Items["role"] = "user";
        ctx.Items["account"] = key.AccountId;
        ctx.Items["key"] = key.Id;
        ctx.Items["keyData"] = key;

        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            await next();
        }
        finally
        {
            sw.Stop();
            var status = ctx.Response.StatusCode;
            var endpoint = path.Value ?? "";
            // 扣减：只有真正跑完的诊断类 2xx 记 1 次，401/429 等不扣
            var cost = status is >= 200 and < 300 && endpoint != "/v1/whoami" ? 1 : 0;
            _ = accounts.LogUsageAsync(key.AccountId, key.Id, endpoint, status,
                (int)Math.Min(sw.ElapsedMilliseconds, int.MaxValue), cost, ctx.TraceIdentifier);
            _ = accounts.TouchKeyAsync(key.Id);
        }
        return;
    }

    ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
    ctx.Response.Headers.WWWAuthenticate = "Bearer";
    await ctx.Response.WriteAsJsonAsync(new
    {
        error = "unauthorized",
        hint = "请求头带 Authorization: Bearer <API Key>；Key 在开放平台控制台创建",
    });
});

app.MapAccountApi();
app.MapCaptchaApi();
falsePositiveApi.MapFalsePositiveApi(app);
app.MapSampleApi();
app.MapBillingApi();
GiveawayApi.MapGiveawayApi(app);
PayApi.MapPayApi(app);
AdminApi.MapAdminApi(app);
NoticeApi.MapNoticeApi(app);
FeatureApi.MapFeatureApi(app);
QuickMaintenanceApi.MapQuickMaintenanceApi(app);
CodeMaintenanceApi.MapCodeMaintenanceApi(app);
WorkshopApi.MapWorkshopApi(app);
StatusApi.MapStatusApi(app);
uiStudio.MapUiStudioApi(app);

app.MapGet("/healthz", async (Storage db, Queue q) =>
{
    var dbOk = await db.PingAsync();
    var redisOk = await q.PingAsync();
    return Results.Json(new { ok = dbOk && redisOk, db = dbOk, redis = redisOk });
});

// 哈希查：客户端拿来问"这个文件你见过吗"
app.MapPost("/v1/lookup", async (LookupRequest req, Storage db, CloudConfig c) =>
    await DoLookupAsync(req.Sha256, db, c));

// 浏览器/脚本都能直接 GET：/v1/lookup/<sha>
app.MapGet("/v1/lookup/{sha}", async (string sha, Storage db, CloudConfig c) =>
    await DoLookupAsync(sha, db, c));

// 验证 Key、看本 Key 的额度和剩余；不计费
app.MapGet("/v1/whoami", async (HttpContext ctx, Accounts acc) =>
{
    var role = ctx.Items["role"] as string;
    if (role == "internal")
        return Results.Ok(new { ok = true, role = "internal", key = (object?)null, used = 0L, remaining = (long?)null });

    if (ctx.Items["keyData"] is Accounts.KeyAuth key)
    {
        var used = await acc.MonthUsageAsync(key.AccountId);
        return Results.Ok(new
        {
            ok = true,
            role = "user",
            key = new { id = key.Id, prefix = key.Prefix, quota = key.Quota, credits = key.Credits },
            used,
            remaining = Math.Max(0, key.Quota + key.Credits - used),
        });
    }

    return Results.Json(new { error = "unauthorized", hint = "请带 Authorization: Bearer <API Key>" },
        statusCode: StatusCodes.Status401Unauthorized);
});

// 云端静态分析报告：客户端/控制台按 sha256 拉完整报告
app.MapGet("/v1/analysis/{sha}", async (string sha, Storage db) =>
{
    sha = (sha ?? "").Trim().ToLowerInvariant();
    if (!IsSha256(sha))
        return Results.BadRequest(new { error = "sha256 must be 64 hex chars" });

    var row = await db.LookupAsync(sha);
    if (row is null) return Results.NotFound(new { error = "unknown sample" });
    if (row.Report is null) return Results.NotFound(new { error = "not analyzed yet", status = row.Status });

    return Results.Text(row.Report, "application/json; charset=utf-8");
});

// 提交后的处理进度，客户端轮询用
app.MapGet("/v1/samples/{sha}", async (string sha, Storage db) =>
{
    sha = (sha ?? "").Trim().ToLowerInvariant();
    if (!IsSha256(sha))
        return Results.BadRequest(new { error = "sha256 must be 64 hex chars" });

    var row = await db.LookupAsync(sha);
    if (row is null) return Results.NotFound(new { error = "unknown sample" });

    return Results.Ok(new
    {
        sha256 = row.Sha256,
        status = row.Status,
        verdict = row.Verdict,
        tier = NormalizeTier(row.Tier, row.Verdict),
        score = row.Score,
        firstSeen = row.FirstSeen,
        lastSeen = row.LastSeen,
        reportUrl = row.Report is null ? null : $"/v1/analysis/{sha}",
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
    if (inserted) await q.EnqueueSampleAsync(hex, total);

    return Results.Accepted($"/v1/samples/{hex}", new { sha256 = hex, size = total, queued = inserted });
});

// 酒精之剑急救日志上传：只接收 ZIP，落盘到 /data/rescue；不执行包内任何内容
app.MapPost("/v1/rescue/report", async (HttpRequest request, CloudConfig c) =>
{
    const long maxBytes = 64L * 1024 * 1024;
    var dir = Path.Combine(c.DataDir, "rescue");
    Directory.CreateDirectory(dir);
    var id = Guid.NewGuid().ToString("N");
    var tmp = Path.Combine(dir, $".upload-{id}.part");
    long total = 0;
    try
    {
        await using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            var buf = new byte[81920];
            int read;
            while ((read = await request.Body.ReadAsync(buf)) > 0)
            {
                total += read;
                if (total > maxBytes)
                {
                    await fs.DisposeAsync();
                    try { File.Delete(tmp); } catch { }
                    return Results.BadRequest(new { error = "rescue report exceeds 64 MB" });
                }
                await fs.WriteAsync(buf.AsMemory(0, read));
            }
        }
        if (total == 0)
        {
            try { File.Delete(tmp); } catch { }
            return Results.BadRequest(new { error = "empty rescue report" });
        }

        var final = Path.Combine(dir, id + ".zip");
        File.Move(tmp, final);
        var meta = new
        {
            id,
            size = total,
            receivedAt = DateTime.UtcNow,
            version = request.Headers["X-C2H6O-Rescue-Version"].ToString(),
            host = request.Headers["X-C2H6O-Host"].ToString(),
            remote = Net.ClientIp(request.HttpContext)
        };
        await File.WriteAllTextAsync(Path.Combine(dir, id + ".json"),
            System.Text.Json.JsonSerializer.Serialize(meta));
        return Results.Accepted($"/v1/rescue/report/{id}", new { ok = true, id, size = total });
    }
    catch (Exception ex)
    {
        try { if (File.Exists(tmp)) File.Delete(tmp); } catch { }
        return Results.Problem("rescue upload failed: " + ex.Message, statusCode: 500);
    }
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

static string NormalizeTier(string? tier, string? verdict)
{
    // 早期数据把 tier 写成了 malicious；对外统一成客户端实际消费的四个动作档
    return tier switch
    {
        "block" or "malicious" => "block",
        "sandbox" or "suspicious" => "sandbox",
        "observe" => "observe",
        "clean" => "clean",
        _ => verdict switch
        {
            "malicious" => "block",
            "suspicious" => "sandbox",
            _ => "clean",
        },
    };
}

static async Task<IResult> DoLookupAsync(string? rawSha, Storage db, CloudConfig c)
{
    var sha = (rawSha ?? "").Trim().ToLowerInvariant();
    if (!IsSha256(sha))
        return Results.BadRequest(new
        {
            error = "sha256 must be 64 hex chars",
            hint = "传 64 位十六进制 SHA-256；大小写和首尾空格会先归一化",
        });

    var row = await db.LookupAsync(sha);
    if (row is null)
        return Results.Ok(new { known = false, sha256 = sha });

    await db.TouchAsync(sha);
    return Results.Ok(new
    {
        known = true,
        sha256 = row.Sha256,
        status = row.Status,
        verdict = row.Verdict ?? "pending",
        tier = NormalizeTier(row.Tier, row.Verdict),
        score = row.Score,
        source = row.Source,
        firstSeen = row.FirstSeen,
        lastSeen = row.LastSeen,
        analysis = BuildSummary(row.Report),
        reportUrl = row.Report is null ? null : $"{c.PublicUrl.TrimEnd('/')}/v1/analysis/{sha}",
    });
}

app.Run();


static bool IsSha256(string sha) => sha.Length == 64 && sha.All(Uri.IsHexDigit);

/// <summary>把完整报告压成客户端下判定时能顺带看的一小段摘要。</summary>
static object? BuildSummary(string? report)
{
    if (string.IsNullOrWhiteSpace(report)) return null;
    try
    {
        using var doc = JsonDocument.Parse(report);
        var r = doc.RootElement;
        if (r.ValueKind != JsonValueKind.Object) return null;
        if (r.TryGetProperty("error", out var err))
            return new { error = err.GetString() };

        var d = new Dictionary<string, object?>();
        foreach (var k in new[] { "fileType", "engine", "analyzedAt", "risk", "verdict", "tier", "score", "fileEntropy" })
        {
            if (!r.TryGetProperty(k, out var v)) continue;
            d[k] = v.ValueKind switch
            {
                JsonValueKind.String => v.GetString(),
                JsonValueKind.Number => v.GetDouble(),
                JsonValueKind.True => true,
                JsonValueKind.False => false,
                _ => v.ToString(),
            };
        }

        if (r.TryGetProperty("reasons", out var rs) && rs.ValueKind == JsonValueKind.Array)
            d["reasons"] = rs.EnumerateArray().Take(4).Select(x => x.GetString()).ToArray();

        if (r.TryGetProperty("behavior", out var bh) && bh.ValueKind == JsonValueKind.Array)
            d["behavior"] = bh.EnumerateArray().Take(6).Select(x => new
            {
                id = x.TryGetProperty("id", out var i) ? i.GetString() : null,
                label = x.TryGetProperty("label", out var l) ? l.GetString() : null,
            }).ToArray();

        if (r.TryGetProperty("yara", out var y) && y.ValueKind == JsonValueKind.Array)
            d["yaraHits"] = y.GetArrayLength();

        if (r.TryGetProperty("pe", out var pe) && pe.ValueKind == JsonValueKind.Object)
        {
            d["signed"] = pe.TryGetProperty("signed", out var sg) && sg.ValueKind == JsonValueKind.True;
            d["dotnet"] = pe.TryGetProperty("dotnet", out var dn) && dn.ValueKind == JsonValueKind.True;
            d["sections"] = pe.TryGetProperty("sections", out var sc) && sc.ValueKind == JsonValueKind.Array
                ? sc.GetArrayLength() : 0;
            if (pe.TryGetProperty("imports", out var im) && im.ValueKind == JsonValueKind.Array)
                d["imports"] = im.GetArrayLength();
        }

        return d;
    }
    catch
    {
        return null;
    }
}

static bool IsSafeName(string name) =>
    name.Length is > 0 and <= 128 &&
    name.All(ch => char.IsLetterOrDigit(ch) || ch is '.' or '-' or '_');
