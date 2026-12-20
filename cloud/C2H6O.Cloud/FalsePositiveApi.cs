using System.Security.Cryptography;
using System.Text.Json;
using Npgsql;

namespace C2H6O.Cloud;

/// <summary>
/// 公开的误报反馈：访客（网页或客户端）上传被误拦的样本原文件，
/// 服务端流式落盘并计算 SHA-256，样本进入云端静态分析 + 沙箱实际运行队列；
/// 后台 Worker 等沙箱给出结论后自动确认误报，必要时转人工审批。
/// 人工确认误报后会把哈希写入良好缓存（allowlist）。
/// </summary>
public sealed class FalsePositiveApi
{
    private const long MaxUploadBytes = 64L * 1024 * 1024;
    private const long MinFreeBytes = 5L * 1024 * 1024 * 1024;
    private const int MaxWaitSeconds = 360;

    private readonly Storage _storage;
    private readonly Queue _queue;
    private readonly CloudConfig _cfg;
    private readonly NpgsqlDataSource _ds;

    public FalsePositiveApi(Storage storage, Queue queue, CloudConfig cfg)
    {
        _storage = storage;
        _queue = queue;
        _cfg = cfg;
        _ds = storage.Ds;
    }

    public async Task EnsureSchemaAsync()
    {
        const string sql = """
            create table if not exists fp_reports (
                id                  bigserial   primary key,
                token               char(32)    not null unique,
                sha256              char(64)    not null,
                file_name           text        not null default '',
                file_size           bigint      not null default 0,
                source              text        not null default 'web',   -- web | app
                reason              text        not null default 'other',
                detail              text        not null default '',
                email               text,
                ip                  text,
                status              text        not null default 'submitted', -- submitted | analyzing | pending_review | done
                conclusion          text,                                   -- confirmed_fp | not_fp
                block_reason        text,
                threat_level        text,
                score               int,
                sample_status       text,
                sandbox_status      text,
                analysis_engine     text,
                analysis_note       text,
                admin_note          text,
                handled_by          text,
                handled_at          timestamptz,
                analysis_started_at timestamptz,
                analyzed_at         timestamptz,
                completed_at        timestamptz,
                created_at          timestamptz not null default now(),
                updated_at          timestamptz not null default now()
            );
            create index if not exists fp_reports_token_idx on fp_reports (token);
            create index if not exists fp_reports_status_idx on fp_reports (status, created_at desc);
            create index if not exists fp_reports_created_idx on fp_reports (created_at desc);
            create index if not exists fp_reports_ip_idx on fp_reports (ip, created_at desc);
            create index if not exists fp_reports_sha_idx on fp_reports (sha256);
            alter table fp_reports add column if not exists analysis_note text;
            alter table fp_reports add column if not exists block_reason text;
            alter table fp_reports add column if not exists threat_level text;
            alter table fp_reports add column if not exists score int;
            alter table fp_reports add column if not exists sample_status text;
            alter table fp_reports add column if not exists sandbox_status text;
            alter table fp_reports add column if not exists analysis_engine text;
            alter table fp_reports add column if not exists file_size bigint not null default 0;
            alter table fp_reports add column if not exists source text not null default 'web';
            alter table fp_reports add column if not exists analysis_started_at timestamptz;
            alter table fp_reports add column if not exists completed_at timestamptz;
            alter table fp_reports add column if not exists analyzed_at timestamptz;
            """;
        await using var cmd = _ds.CreateCommand(sql);
        await cmd.ExecuteNonQueryAsync();

        // 服务重启时把卡在「分析中」的旧工单放回队列；正常等待沙箱的工单会持续刷新 updated_at，不会被误重置
        await using var reset = _ds.CreateCommand(
            "update fp_reports set status = 'submitted', updated_at = now() where status = 'analyzing' and updated_at < now() - interval '90 seconds'");
        await reset.ExecuteNonQueryAsync();
    }

    public static string ReasonText(string? code) => (code ?? "").Trim().ToLowerInvariant() switch
    {
        "static" => "静态特征拦截",
        "behavior" => "行为拦截",
        "cloud" => "云端判定拦截",
        "quarantine" => "文件被隔离",
        "other" => "其它拦截",
        _ => "其它拦截",
    };

    public static bool ValidToken(string? token) =>
        token is { Length: 32 } && token.All(c => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'));

    private static string Clean(string? s, int max)
    {
        s = (s ?? "").Trim();
        return s.Length > max ? s[..max] : s;
    }

    private static string CleanFileName(string? name)
    {
        var s = (name ?? "").Trim().Replace('\\', '/');
        var slash = s.LastIndexOf('/');
        if (slash >= 0) s = s[(slash + 1)..];
        var chars = s.Where(ch => ch >= 32 && ch != 127).ToArray();
        s = new string(chars).Trim();
        if (s.Length > 200) s = s[..200];
        return s;
    }

    private static string ShortId(string token) => token[..8] + "..." + token[^4..];

    private static string CombineStatus(string? sampleStatus, string? sandboxStatus) =>
        (string.IsNullOrWhiteSpace(sampleStatus) ? "missing" : sampleStatus) + "/" +
        (string.IsNullOrWhiteSpace(sandboxStatus) ? "pending" : sandboxStatus);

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

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch { }
    }

    public void MapFalsePositiveApi(WebApplication app)
    {
        // 旧的纯文本哈希填写入口停用：误报只管真实上传的样本
        app.MapPost("/fp/api/submit", () =>
            Results.Json(new { error = "请上传被误拦的样本文件，不再支持只填写哈希" }, statusCode: 410));

        app.MapPost("/fp/api/submit-file", async (HttpRequest request, HttpContext ctx,
            string? fileName, string? reason, string? detail, string? email, string? source) =>
        {
            var ip = Net.ClientIp(ctx) ?? "?";
            var fname = CleanFileName(fileName);
            if (fname.Length == 0) fname = "sample.bin";

            var reasonCode = (reason ?? "other").Trim().ToLowerInvariant();
            if (reasonCode is not ("static" or "behavior" or "cloud" or "quarantine" or "other")) reasonCode = "other";
            var detailText = Clean(detail, 2000);
            var emailText = Clean(email, 200);
            if (emailText.Length > 0 && (emailText.Length < 5 || !emailText.Contains('@') || emailText.Contains(' ')))
                return Results.Json(new { error = "邮箱格式不对" }, statusCode: 400);
            var sourceCode = (source ?? "web").Trim().ToLowerInvariant() == "app" ? "app" : "web";

            // 限流：同一来源 10 分钟最多 8 条，24 小时最多 40 条（读 body 前就挡掉）
            await using (var chk = _ds.CreateCommand(
                """
                select count(*) filter (where created_at > now() - interval '10 minutes'),
                       count(*) filter (where created_at > now() - interval '24 hours')
                  from fp_reports where ip = $1
                """))
            {
                chk.Parameters.AddWithValue(ip);
                await using var rd = await chk.ExecuteReaderAsync();
                if (await rd.ReadAsync())
                {
                    var shortN = rd.GetInt64(0);
                    var dayN = rd.GetInt64(1);
                    if (shortN >= 8)
                        return Results.Json(new { error = "提交过于频繁，请十分钟后再试" }, statusCode: 429);
                    if (dayN >= 40)
                        return Results.Json(new { error = "今天提交的次数太多了，明天再来吧" }, statusCode: 429);
                }
            }

            if (request.ContentLength is > MaxUploadBytes)
                return Results.Json(new { error = "样本文件不能超过 64 MB" }, statusCode: 413);
            if (FreeBytes(_cfg.DataDir) < MinFreeBytes)
                return Results.Json(new { error = "分析节点的磁盘快满了，等会儿再试" }, statusCode: 507);

            var samplesDir = Path.Combine(_cfg.DataDir, "samples");
            Directory.CreateDirectory(samplesDir);
            var tmp = Path.Combine(samplesDir, $".fp-{Guid.NewGuid():N}");
            var buf = new byte[262144];
            long total = 0;
            string hex;

            try
            {
                await using (var fs = new FileStream(tmp, FileMode.CreateNew, FileAccess.Write, FileShare.None, 262144, true))
                using (var sha = SHA256.Create())
                {
                    int read;
                    while ((read = await request.Body.ReadAsync(buf, ctx.RequestAborted)) > 0)
                    {
                        total += read;
                        if (total > MaxUploadBytes)
                        {
                            await fs.DisposeAsync();
                            TryDelete(tmp);
                            return Results.Json(new { error = "样本文件不能超过 64 MB" }, statusCode: 413);
                        }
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
                return Results.Json(new { error = "样本文件是空的" }, statusCode: 400);
            }

            // 同一来源重复提交同一个文件：直接返回最近那份报告，避免重复排队
            await using (var dup = _ds.CreateCommand(
                """
                select token from fp_reports
                 where ip = $1 and sha256 = $2 and created_at > now() - interval '10 minutes'
                 order by created_at desc limit 1
                """))
            {
                dup.Parameters.AddWithValue(ip);
                dup.Parameters.AddWithValue(hex);
                var existing = await dup.ExecuteScalarAsync() as string;
                if (!string.IsNullOrWhiteSpace(existing))
                {
                    TryDelete(tmp);
                    return Results.Json(new
                    {
                        ok = true,
                        t = existing.Trim(),
                        existing = true,
                        sha256 = hex,
                        fileName = fname,
                        fileSize = total,
                        reportUrl = "/fp?t=" + existing.Trim(),
                    });
                }
            }

            var dir = Path.Combine(samplesDir, hex[..2]);
            Directory.CreateDirectory(dir);
            var finalPath = Path.Combine(dir, hex + ".bin");
            if (File.Exists(finalPath)) TryDelete(tmp);
            else File.Move(tmp, finalPath);

            // 样本进入云端分析：先静态分析，PE/脚本再由静态 worker 排进沙箱实际运行
            var allowed = await _storage.IsAllowedAsync(hex);
            var row = await _storage.LookupAsync(hex);
            if (allowed)
            {
                await _storage.InsertAllowedAsync(hex, total, "fp", fname, "fp upload allowlisted");
            }
            else if (row is null)
            {
                var inserted = await _storage.InsertPendingAsync(hex, total, "fp", fname);
                if (inserted) await _queue.EnqueueSampleAsync(hex, total);
            }
            else if (row.Status != "done")
            {
                await _storage.InsertPendingAsync(hex, total, "fp", fname);
                await _queue.EnqueueSampleAsync(hex, total);
            }
            else if (string.IsNullOrEmpty(row.SandboxStatus) || row.SandboxStatus == "queued")
            {
                // 静态结果已有但沙箱还没跑过：补排进沙箱队列
                await using (var sb = _ds.CreateCommand(
                    "update samples set sandbox_status='queued', sandbox_at=null where sha256=$1 and coalesce(sandbox_status,'') in ('','queued')"))
                {
                    sb.Parameters.AddWithValue(hex);
                    await sb.ExecuteNonQueryAsync();
                }
                await _queue.EnqueueSandboxAsync(hex, total);
            }
            else
            {
                await _storage.TouchAsync(hex);
            }

            var token = Convert.ToHexString(RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            long id;
            await using (var ins = _ds.CreateCommand(
                """
                insert into fp_reports
                    (token, sha256, file_name, file_size, source, reason, detail, email, ip, status, sample_status, analysis_note)
                values ($1,$2,$3,$4,$5,$6,$7,$8,$9,'submitted',$10,$11)
                returning id
                """))
            {
                ins.Parameters.AddWithValue(token);
                ins.Parameters.AddWithValue(hex);
                ins.Parameters.AddWithValue(fname);
                ins.Parameters.AddWithValue(total);
                ins.Parameters.AddWithValue(sourceCode);
                ins.Parameters.AddWithValue(reasonCode);
                ins.Parameters.AddWithValue(detailText);
                ins.Parameters.AddWithValue(emailText);
                ins.Parameters.AddWithValue(ip);
                ins.Parameters.AddWithValue(CombineStatus(row?.Status, row?.SandboxStatus));
                ins.Parameters.AddWithValue("样本已上传，等待云端静态分析与沙箱复核。");
                id = Convert.ToInt64(await ins.ExecuteScalarAsync());
            }

            return Results.Json(new
            {
                ok = true,
                t = token,
                id,
                sha256 = hex,
                fileName = fname,
                fileSize = total,
                reportUrl = "/fp?t=" + token,
            });
        });

        app.MapGet("/fp/api/report/{token}", async (string token) =>
        {
            token = (token ?? "").Trim().ToLowerInvariant();
            if (!ValidToken(token))
                return Results.Json(new { error = "报告编号无效" }, statusCode: 400);

            await using var cmd = _ds.CreateCommand(
                """
                select token, sha256, file_name, reason, detail, status, conclusion,
                       block_reason, threat_level, score, sample_status, analysis_note,
                       admin_note, handled_by, handled_at, analyzed_at, completed_at,
                       created_at, updated_at, file_size, source, sandbox_status, analysis_engine
                  from fp_reports where token = $1
                """);
            cmd.Parameters.AddWithValue(token);
            await using var rd = await cmd.ExecuteReaderAsync();
            if (!await rd.ReadAsync())
                return Results.Json(new { error = "找不到这份报告，请核对链接是否完整" }, statusCode: 404);

            var tk = rd.GetString(0).Trim();
            var reason = rd.GetString(3);
            return Results.Json(new
            {
                ok = true,
                report = new
                {
                    t = tk,
                    id = ShortId(tk),
                    sha256 = rd.GetString(1).Trim(),
                    fileName = rd.GetString(2),
                    reason,
                    reasonLabel = ReasonText(reason),
                    detail = rd.GetString(4),
                    status = rd.GetString(5),
                    conclusion = rd.IsDBNull(6) ? null : rd.GetString(6),
                    blockReason = rd.IsDBNull(7) ? null : rd.GetString(7),
                    threatLevel = rd.IsDBNull(8) ? null : rd.GetString(8),
                    score = rd.IsDBNull(9) ? (int?)null : rd.GetInt32(9),
                    sampleStatus = rd.IsDBNull(10) ? null : rd.GetString(10),
                    analysisNote = rd.IsDBNull(11) ? null : rd.GetString(11),
                    adminNote = rd.IsDBNull(12) ? null : rd.GetString(12),
                    handledBy = rd.IsDBNull(13) ? null : rd.GetString(13),
                    handledAt = rd.IsDBNull(14) ? (DateTime?)null : rd.GetDateTime(14),
                    analyzedAt = rd.IsDBNull(15) ? (DateTime?)null : rd.GetDateTime(15),
                    completedAt = rd.IsDBNull(16) ? (DateTime?)null : rd.GetDateTime(16),
                    createdAt = rd.GetDateTime(17),
                    updatedAt = rd.GetDateTime(18),
                    fileSize = rd.IsDBNull(19) ? 0L : rd.GetInt64(19),
                    source = rd.IsDBNull(20) ? "web" : rd.GetString(20),
                    sandboxStatus = rd.IsDBNull(21) ? null : rd.GetString(21),
                    analysisEngine = rd.IsDBNull(22) ? null : rd.GetString(22),
                }
            });
        });
    }

    // ---------------------------------------------------------------- 后台分析

    public async Task ProcessPendingAsync(CancellationToken ct)
    {
        await using (var stale = _ds.CreateCommand(
            "update fp_reports set status = 'submitted', updated_at = now() where status = 'analyzing' and updated_at < now() - interval '90 seconds'"))
            await stale.ExecuteNonQueryAsync(ct);

        var active = new List<(long Id, string Status)>();
        await using (var list = _ds.CreateCommand(
            "select id, status from fp_reports where status in ('submitted','analyzing') order by updated_at asc, created_at asc limit 10"))
        await using (var rd = await list.ExecuteReaderAsync(ct))
            while (await rd.ReadAsync(ct)) active.Add((rd.GetInt64(0), rd.GetString(1)));

        foreach (var (id, current) in active)
        {
            ct.ThrowIfCancellationRequested();
            if (current == "submitted")
            {
                int claimed;
                await using (var claim = _ds.CreateCommand(
                    """
                    update fp_reports
                       set status = 'analyzing', analysis_started_at = coalesce(analysis_started_at, now()),
                           analysis_note = coalesce(nullif(analysis_note, ''), '正在提交到云端分析队列…'),
                           updated_at = now()
                     where id = $1 and status = 'submitted'
                    """))
                {
                    claim.Parameters.AddWithValue(id);
                    claimed = await claim.ExecuteNonQueryAsync(ct);
                }
                if (claimed == 0) continue;
                await Task.Delay(350, ct);
            }

            try
            {
                await AnalyzeAsync(id, ct);
            }
            catch (Exception ex)
            {
                await using var fail = _ds.CreateCommand(
                    """
                    update fp_reports
                       set status = 'pending_review', conclusion = null, threat_level = coalesce(threat_level, '未知'),
                           analysis_note = $2, analyzed_at = now(), updated_at = now()
                     where id = $1 and status = 'analyzing'
                    """);
                fail.Parameters.AddWithValue(id);
                fail.Parameters.AddWithValue("云端分析暂时不可用，已转人工复核：" + ShortError(ex));
                await fail.ExecuteNonQueryAsync(ct);
            }
        }
    }

    private static string ShortError(Exception ex)
    {
        var s = ex.Message ?? "unknown";
        return s.Length > 120 ? s[..120] : s;
    }

    private async Task AnalyzeAsync(long id, CancellationToken ct)
    {
        string sha, reason;
        DateTime startedAt;
        await using (var cmd = _ds.CreateCommand(
            "select sha256, reason, coalesce(analysis_started_at, created_at) from fp_reports where id = $1"))
        {
            cmd.Parameters.AddWithValue(id);
            await using var rd = await cmd.ExecuteReaderAsync(ct);
            if (!await rd.ReadAsync(ct)) return;
            sha = rd.GetString(0).Trim();
            reason = rd.GetString(1);
            startedAt = rd.GetDateTime(2);
        }

        var allowed = await _storage.IsAllowedAsync(sha);
        var row = await _storage.LookupAsync(sha);
        var sampleStatus = row?.Status ?? "missing";
        var sbStatus = row?.SandboxStatus;
        var sbVerdict = SandboxVerdict(row?.SandboxReport);
        var sbEngine = SandboxEngine(row?.SandboxReport);
        var sbScore = SandboxScore(row?.SandboxReport);
        var verdict = EffectiveVerdict(row);
        var score = MaxScore(row?.Score, sbScore);
        var displaySbStatus = sbVerdict == "skip" ? "skip" : sbStatus;
        var combined = CombineStatus(sampleStatus, displaySbStatus);

        var sbTerminal = sbStatus is "done" or "skip" or "error" or "fail" or "n/a";
        var staticTerminal = sampleStatus is "done" or "error";

        // 样本还在静态分析或沙箱实际运行中：保持「分析中」，持续把真实阶段写给前台
        if (!allowed && !(staticTerminal && sbTerminal))
        {
            var waited = (DateTime.UtcNow - startedAt.ToUniversalTime()).TotalSeconds;
            if (waited > MaxWaitSeconds)
            {
                var timeoutThreat = verdict == "malicious" || sbVerdict == "malicious" ? "高风险"
                    : verdict == "suspicious" ? "可疑" : "未知";
                var timeoutReason = sbVerdict is "malicious" or "suspicious" && !string.IsNullOrWhiteSpace(ExtractSandboxReason(row?.SandboxReport, ""))
                    ? "沙箱行为：" + ExtractSandboxReason(row?.SandboxReport, "")
                    : ExtractBlockReason(row?.Report, ReasonText(reason));
                await FinishAsync(id, "pending_review", null,
                    "分析超时（已等待 " + (int)(waited / 60) + " 分钟），已转人工复核。",
                    combined, sbStatus is "running" or "queued" ? "timeout" : displaySbStatus,
                    sbEngine, score, timeoutThreat, timeoutReason, ct);
                return;
            }

            string waitNote;
            if (row is null) waitNote = "样本已上传，等待进入云端分析队列…";
            else if (sampleStatus != "done") waitNote = "样本已上传，正在云端静态分析…";
            else if (sbStatus is null or "queued") waitNote = "静态分析完成，样本已进入云端沙箱队列，等待实际运行…";
            else if (sbStatus == "running") waitNote = "云端沙箱正在实际运行样本，等待行为识别结论…";
            else waitNote = "云端正在分析样本…";

            await using var wait = _ds.CreateCommand(
                """
                update fp_reports
                   set sample_status = $2, sandbox_status = $3, analysis_engine = $4,
                       analysis_note = $5, updated_at = now()
                 where id = $1 and status = 'analyzing'
                """);
            wait.Parameters.AddWithValue(id);
            wait.Parameters.AddWithValue(combined);
            wait.Parameters.AddWithValue((object?)displaySbStatus ?? DBNull.Value);
            wait.Parameters.AddWithValue((object?)sbEngine ?? DBNull.Value);
            wait.Parameters.AddWithValue(waitNote);
            await wait.ExecuteNonQueryAsync(ct);
            return;
        }

        string threat;
        if (allowed || verdict == "clean") threat = "低风险";
        else if (verdict == "suspicious") threat = "可疑";
        else if (verdict == "malicious") threat = "高风险";
        else threat = "未知";

        var fallback = ReasonText(reason);
        var staticReason = ExtractBlockReason(row?.Report, "");
        var sandboxReason = ExtractSandboxReason(row?.SandboxReport, "");
        var blockReason = sbVerdict is "malicious" or "suspicious" && !string.IsNullOrWhiteSpace(sandboxReason)
            ? "沙箱行为：" + sandboxReason
            : !string.IsNullOrWhiteSpace(staticReason) ? staticReason : fallback;
        if (blockReason.Length > 180) blockReason = blockReason[..180];

        var sandboxFailed = sbStatus is "error" or "fail" || sbVerdict == "unknown";
        var sandboxSkipped = sbVerdict == "skip";
        var autoConfirm = allowed
            || (!sandboxFailed && row is not null && sampleStatus == "done" && verdict == "clean"
                && (sbStatus is "done" or "skip" or "n/a"));

        string status;
        string? conclusion;
        string note;
        if (autoConfirm)
        {
            status = "done";
            conclusion = "confirmed_fp";
            note = allowed
                ? "云端复核：该样本已在良好缓存中，自动确认误报。"
                : sandboxSkipped
                    ? "云端静态分析判定为干净（非沙箱可执行类型），自动确认误报。"
                    : "云端沙箱实际运行未发现恶意行为，自动确认误报。";
        }
        else
        {
            status = "pending_review";
            conclusion = null;
            if (sampleStatus == "missing")
                note = "云端样本记录缺失，已转人工复核。";
            else if (row is null || sampleStatus == "error")
                note = "云端静态分析失败，已转人工复核。";
            else if (sandboxFailed)
                note = "云端沙箱未能给出有效结论，已转人工复核。";
            else if (verdict == "malicious")
                note = sbVerdict == "malicious"
                    ? "云端沙箱实际运行判定为恶意" + (score.HasValue ? $"（行为分 {score.Value}）" : "") + "，与误报反馈不符，等待人工复核。"
                    : "云端静态分析判定为恶意，与误报反馈不符，等待人工复核。";
            else if (verdict == "suspicious")
                note = sbVerdict == "suspicious"
                    ? "云端沙箱判定为可疑" + (score.HasValue ? $"（行为分 {score.Value}）" : "") + "，等待人工复核。"
                    : "云端静态分析判定为可疑，等待人工复核。";
            else
                note = "云端分析已完成，等待人工复核。";
        }

        await FinishAsync(id, status, conclusion, note, combined, displaySbStatus, sbEngine,
            score, threat, blockReason, ct);
    }

    private async Task FinishAsync(long id, string status, string? conclusion, string note,
        string sampleStatus, string? sandboxStatus, string? analysisEngine,
        int? score, string threatLevel, string blockReason, CancellationToken ct)
    {
        await using var up = _ds.CreateCommand(
            """
            update fp_reports
               set status = $2, conclusion = $3, block_reason = $4, threat_level = $5,
                   score = $6, sample_status = $7, sandbox_status = $8, analysis_engine = $9,
                   analysis_note = $10, analyzed_at = now(), updated_at = now(),
                   completed_at = case when $2 = 'done' then now() else completed_at end
             where id = $1 and status = 'analyzing'
            """);
        up.Parameters.AddWithValue(id);
        up.Parameters.AddWithValue(status);
        up.Parameters.AddWithValue((object?)conclusion ?? DBNull.Value);
        up.Parameters.AddWithValue(blockReason);
        up.Parameters.AddWithValue(threatLevel);
        up.Parameters.AddWithValue((object?)score ?? DBNull.Value);
        up.Parameters.AddWithValue(sampleStatus);
        up.Parameters.AddWithValue((object?)sandboxStatus ?? DBNull.Value);
        up.Parameters.AddWithValue((object?)analysisEngine ?? DBNull.Value);
        up.Parameters.AddWithValue(note);
        await up.ExecuteNonQueryAsync(ct);
    }

    private static int? MaxScore(int? a, int? b)
    {
        if (!a.HasValue) return b;
        if (!b.HasValue) return a;
        return Math.Max(a.Value, b.Value);
    }

    private static string? EffectiveVerdict(Storage.SampleRow? row)
    {
        if (row is null) return null;
        var v = row.Verdict?.Trim().ToLowerInvariant();
        var sv = SandboxVerdict(row.SandboxReport);
        static int Rank(string? x) => x switch { "malicious" => 3, "suspicious" => 2, "clean" => 1, _ => 0 };
        return Rank(sv) > Rank(v) ? sv : v;
    }

    private static string? SandboxVerdict(string? report)
    {
        if (string.IsNullOrWhiteSpace(report)) return null;
        try
        {
            using var doc = JsonDocument.Parse(report);
            if (doc.RootElement.TryGetProperty("verdict", out var v) && v.ValueKind == JsonValueKind.String)
                return v.GetString()?.Trim().ToLowerInvariant();
        }
        catch { }
        return null;
    }

    private static string? SandboxEngine(string? report)
    {
        if (string.IsNullOrWhiteSpace(report)) return null;
        try
        {
            using var doc = JsonDocument.Parse(report);
            if (doc.RootElement.TryGetProperty("engine", out var e) && e.ValueKind == JsonValueKind.String)
            {
                var s = e.GetString()?.Trim();
                if (!string.IsNullOrEmpty(s)) return s.Length > 60 ? s[..60] : s;
            }
        }
        catch { }
        return null;
    }

    private static int? SandboxScore(string? report)
    {
        if (string.IsNullOrWhiteSpace(report)) return null;
        try
        {
            using var doc = JsonDocument.Parse(report);
            if (doc.RootElement.TryGetProperty("score", out var sc) && sc.ValueKind == JsonValueKind.Number &&
                sc.TryGetInt32(out var score))
                return score;
        }
        catch { }
        return null;
    }

    private static string ExtractSandboxReason(string? reportJson, string fallback)
    {
        if (string.IsNullOrWhiteSpace(reportJson)) return fallback;
        try
        {
            using var doc = JsonDocument.Parse(reportJson);
            var r = doc.RootElement;
            if (r.ValueKind != JsonValueKind.Object) return fallback;

            if (r.TryGetProperty("summary", out var sm) && sm.ValueKind == JsonValueKind.String)
            {
                var s = sm.GetString()?.Trim();
                if (!string.IsNullOrWhiteSpace(s)) return s;
            }
            if (r.TryGetProperty("signals", out var sig) && sig.ValueKind == JsonValueKind.Array)
            {
                var parts = new List<string>();
                foreach (var x in sig.EnumerateArray().Take(2))
                {
                    var s = x.ValueKind == JsonValueKind.String ? x.GetString()?.Trim() : null;
                    if (!string.IsNullOrWhiteSpace(s)) parts.Add(s);
                }
                if (parts.Count > 0) return string.Join("；", parts);
            }
            if (r.TryGetProperty("indicators", out var ind) && ind.ValueKind == JsonValueKind.Array)
            {
                foreach (var x in ind.EnumerateArray().Take(2))
                {
                    if (x.ValueKind == JsonValueKind.Object && x.TryGetProperty("name", out var nm) &&
                        nm.ValueKind == JsonValueKind.String && !string.IsNullOrWhiteSpace(nm.GetString()))
                        return nm.GetString()!.Trim();
                }
            }
            if (r.TryGetProperty("reasons", out var rs) && rs.ValueKind == JsonValueKind.Array)
            {
                foreach (var x in rs.EnumerateArray().Take(2))
                {
                    var s = x.ValueKind == JsonValueKind.String ? x.GetString()?.Trim() : null;
                    if (!string.IsNullOrWhiteSpace(s)) return s;
                }
            }
            if (r.TryGetProperty("error", out var er) && er.ValueKind == JsonValueKind.String)
            {
                var s = er.GetString()?.Trim();
                if (!string.IsNullOrWhiteSpace(s)) return s;
            }
        }
        catch { }
        return fallback;
    }

    private static string ExtractBlockReason(string? reportJson, string fallback)
    {
        if (!string.IsNullOrWhiteSpace(reportJson))
        {
            try
            {
                using var doc = JsonDocument.Parse(reportJson);
                var r = doc.RootElement;
                if (r.ValueKind == JsonValueKind.Object)
                {
                    if (r.TryGetProperty("reasons", out var rs) && rs.ValueKind == JsonValueKind.Array)
                        foreach (var x in rs.EnumerateArray())
                        {
                            var s = x.ValueKind == JsonValueKind.String ? x.GetString() : null;
                            if (!string.IsNullOrWhiteSpace(s)) return s.Trim();
                        }
                    if (r.TryGetProperty("summary", out var sm) && sm.ValueKind == JsonValueKind.String)
                    {
                        var s = sm.GetString();
                        if (!string.IsNullOrWhiteSpace(s)) return s.Trim();
                    }
                }
            }
            catch { }
        }
        return fallback;
    }
}

public sealed class FalsePositiveWorker : BackgroundService
{
    private readonly FalsePositiveApi _fp;
    private readonly ILogger<FalsePositiveWorker> _log;

    public FalsePositiveWorker(FalsePositiveApi fp, ILogger<FalsePositiveWorker> log)
    {
        _fp = fp;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await _fp.ProcessPendingAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "误报反馈分析队列处理失败");
            }

            try { await Task.Delay(1200, stoppingToken); }
            catch (OperationCanceledException) { break; }
        }
    }
}