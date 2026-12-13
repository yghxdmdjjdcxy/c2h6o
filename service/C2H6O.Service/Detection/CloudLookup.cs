using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text.Json;

namespace C2H6O.Service.Detection;

public sealed record CloudAnalysis(
    string FileType, double Risk, string[] Reasons, string[] Behavior, int YaraHits, string? ReportUrl);

public sealed record CloudVerdict(
    bool Known, string Verdict, string Tier, int Score, string Detail, CloudAnalysis? Analysis = null);

/// <summary>
/// 云端哈希库查询（IP + 证书指纹钉死）。
///
/// 三条硬约束：
/// 1. 任何异常（超时/401/5xx/证书不对）一律返回 null，调用方按"云端没意见"处理，
///    绝不能让云查失败改变本地判定 —— 断网时行为必须和没接云端一样。
/// 2. 证书只认指纹，不查系统 CA（自签证书换发时要同步改 CloudPinnedSha256 并发版）。
/// 3. 结果缓存 10 分钟（含 known=false），避免同一文件被反复问。
/// </summary>
public static class CloudLookup
{
    /// <summary>与服务器 /etc/c2h6o/tls/ip.crt 对应，改证书必须改这里。</summary>
    public const string CloudPinnedSha256 =
        "80382315C470B0BD21D7F77F580D35D0480FE0EB85168EC36A56140DC8F9CD2E";

    private static readonly ConcurrentDictionary<string, (CloudVerdict Value, DateTime At)> Cache = new();
    private static readonly TimeSpan CacheTtl = TimeSpan.FromMinutes(10);
    private const int CacheMax = 4096;

    private static volatile bool _enabled;
    private static string _base = "https://154.219.110.51";
    private static string _token = "";
    private static int _timeoutMs = 2500;
    private static HttpClient? _http;
    private static DateTime _lastOkAt = DateTime.MinValue;
    private static DateTime _lastFailAt = DateTime.MinValue;

    public static bool Enabled => _enabled;

    /// <summary>没查过时按"通"算，只要没有比最后一次成功更新的失败记录。</summary>
    public static bool Healthy => _enabled && _lastOkAt >= _lastFailAt;

    public static string HealthText
    {
        get
        {
            if (!_enabled) return "未启用";
            if (_lastOkAt == DateTime.MinValue && _lastFailAt == DateTime.MinValue) return "等待首次查询";
            return _lastOkAt >= _lastFailAt ? "已连通" : "最近一次查询失败";
        }
    }

    public static void Configure(bool enabled, string baseUrl, string token, int timeoutMs)
    {
        _base = string.IsNullOrWhiteSpace(baseUrl) ? "https://154.219.110.51" : baseUrl.TrimEnd('/');
        _token = token?.Trim() ?? "";
        _timeoutMs = Math.Clamp(timeoutMs <= 0 ? 2500 : timeoutMs, 500, 10000);
        _enabled = enabled && _token.Length > 0;
        if (_enabled) EnsureHttp();
        DriverClient.Log($"cloud lookup: {(_enabled ? "enabled" : "off")} base={_base} timeout={_timeoutMs}ms");
    }

    private static HttpClient EnsureHttp()
    {
        if (_http != null) return _http;
        lock (Cache)
        {
            if (_http != null) return _http;
            var handler = new HttpClientHandler
            {
                ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                    cert is not null &&
                    Convert.ToHexString(SHA256.HashData(cert.GetRawCertData()))
                           .Equals(CloudPinnedSha256, StringComparison.OrdinalIgnoreCase)
            };
            _http = new HttpClient(handler) { Timeout = Timeout.InfiniteTimeSpan };
            _http.DefaultRequestHeaders.UserAgent.ParseAdd("C2H6O-Service/1.0");
            return _http;
        }
    }

    /// <summary>查一个哈希；云端不可用或没这条记录都返回 null / Known=false。</summary>
    public static CloudVerdict? TryLookup(string? sha256)
    {
        if (!_enabled || sha256 is null || sha256.Length != 64) return null;
        string key = sha256.ToLowerInvariant();
        if (Cache.TryGetValue(key, out var hit) && DateTime.UtcNow - hit.At < CacheTtl)
            return hit.Value;

        CloudVerdict? result = null;
        try
        {
            using var cts = new CancellationTokenSource(_timeoutMs);
            var http = EnsureHttp();
            using var req = new HttpRequestMessage(HttpMethod.Post, _base + "/v1/lookup");
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
            req.Content = JsonContent.Create(new { sha256 = key });
            using var resp = http.Send(req, HttpCompletionOption.ResponseContentRead, cts.Token);
            if (!resp.IsSuccessStatusCode)
            {
                _lastFailAt = DateTime.UtcNow;
                DriverClient.Log($"cloud lookup http {resp.StatusCode} for {key}");
                return null; // 不缓存失败，下次还能再试
            }
            _lastOkAt = DateTime.UtcNow;

            string body = resp.Content.ReadAsStringAsync(cts.Token).GetAwaiter().GetResult();
            using var doc = JsonDocument.Parse(body);
            var root = doc.RootElement;
            bool known = root.TryGetProperty("known", out var kn) && kn.ValueKind == JsonValueKind.True;
            string verdict = Str(root, "verdict");
            string tier = Str(root, "tier");
            int score = root.TryGetProperty("score", out var sc) && sc.TryGetInt32(out var n) ? n : 0;
            CloudAnalysis? analysis = null;
            if (root.TryGetProperty("analysis", out var an) && an.ValueKind == JsonValueKind.Object)
            {
                double risk = an.TryGetProperty("risk", out var rk) && rk.TryGetDouble(out var rv) ? rv : 0;
                string[] reasons = an.TryGetProperty("reasons", out var rs) && rs.ValueKind == JsonValueKind.Array
                    ? rs.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToArray()
                    : Array.Empty<string>();
                string[] behavior = an.TryGetProperty("behavior", out var bh) && bh.ValueKind == JsonValueKind.Array
                    ? bh.EnumerateArray()
                        .Select(x => x.TryGetProperty("label", out var l) ? l.GetString() ?? "" : "")
                        .Where(x => x.Length > 0).ToArray()
                    : Array.Empty<string>();
                int yaraHits = an.TryGetProperty("yaraHits", out var yh) && yh.TryGetInt32(out var yv) ? yv : 0;
                analysis = new CloudAnalysis(Str(an, "fileType"), risk, reasons, behavior, yaraHits, Str(root, "reportUrl"));
            }

            string detail = known ? $"云端 {verdict}/{tier} {score}" : "云端未收录";
            if (analysis is { FileType.Length: > 0 })
                detail += $" · {analysis.FileType}";
            if (analysis is { Behavior.Length: > 0 })
                detail += " · " + string.Join("/", analysis.Behavior.Take(3));

            result = new CloudVerdict(known, verdict, tier, score, detail, analysis);
        }
        catch (Exception ex)
        {
            _lastFailAt = DateTime.UtcNow;
            DriverClient.Log($"cloud lookup failed for {key}: {ex.GetType().Name} {ex.Message}");
            return null;
        }

        if (Cache.Count > CacheMax) Cache.Clear();
        Cache[key] = (result, DateTime.UtcNow);
        return result;
    }

    /// <summary>
    /// 未知样本自动上云：上传原件 → 等 worker 静态分析 → 拉报告转成判定。
    /// 只用于"本地可疑但库里没有"的样本；失败一律 null，不改变本地结论。
    /// </summary>
    public static CloudVerdict? AnalyzeFile(string path, string sha256, int maxMb, int waitMs,
                                              Action<long, long>? progress = null)
    {
        if (!_enabled || string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
        string key = sha256.ToLowerInvariant();
        if (Cache.TryGetValue(key, out var hit) && hit.Value.Known && DateTime.UtcNow - hit.At < CacheTtl)
            return hit.Value;

        try
        {
            long size = new FileInfo(path).Length;
            if (size <= 0 || size > (long)Math.Clamp(maxMb, 1, 24) * 1024 * 1024) return null;

            var http = EnsureHttp();
            using var cts = new CancellationTokenSource(Math.Clamp(waitMs, 2000, 30000) + 6000);
            using (var fs = File.OpenRead(path))
            {
                var content = new UploadProgressContent(fs, size, progress);
                using var req = new HttpRequestMessage(HttpMethod.Post, _base + "/v1/samples") { Content = content };
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
                using var resp = http.Send(req, HttpCompletionOption.ResponseHeadersRead, cts.Token);
                if (!resp.IsSuccessStatusCode)
                {
                    DriverClient.Log($"cloud upload http {resp.StatusCode} for {key}");
                    return null;
                }
            }

            var until = DateTime.UtcNow.AddMilliseconds(Math.Clamp(waitMs, 2000, 30000));
            while (DateTime.UtcNow < until)
            {
                using (var req = new HttpRequestMessage(HttpMethod.Get, _base + "/v1/samples/" + key))
                {
                    req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
                    using var resp = http.Send(req, HttpCompletionOption.ResponseContentRead, cts.Token);
                    if (!resp.IsSuccessStatusCode) return null;
                    string body = resp.Content.ReadAsStringAsync(cts.Token).GetAwaiter().GetResult();
                    using var doc = JsonDocument.Parse(body);
                    string status = Str(doc.RootElement, "status");
                    if (status == "error") return null;
                    if (status == "done") break;
                }
                Thread.Sleep(400);
            }

            using (var req = new HttpRequestMessage(HttpMethod.Get, _base + "/v1/analysis/" + key))
            {
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
                using var resp = http.Send(req, HttpCompletionOption.ResponseContentRead, cts.Token);
                if (!resp.IsSuccessStatusCode) return null;
                string body = resp.Content.ReadAsStringAsync(cts.Token).GetAwaiter().GetResult();
                var parsed = ParseAnalysis(body);
                if (parsed is null) return null;
                if (Cache.Count > CacheMax) Cache.Clear();
                Cache[key] = (parsed, DateTime.UtcNow);
                return parsed;
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log($"cloud analyze failed for {key}: {ex.GetType().Name} {ex.Message}");
            return null;
        }
    }

    private static CloudVerdict? ParseAnalysis(string body)
    {
        using var doc = JsonDocument.Parse(body);
        var root = doc.RootElement;
        if (root.ValueKind != JsonValueKind.Object) return null;
        if (root.TryGetProperty("error", out _)) return null;

        string verdict = Str(root, "verdict");
        string tier = Str(root, "tier");
        int score = root.TryGetProperty("score", out var sc) && sc.TryGetInt32(out var n) ? n : 0;
        double risk = root.TryGetProperty("risk", out var rk) && rk.TryGetDouble(out var rv) ? rv : 0;
        string fileType = Str(root, "fileType");
        string[] reasons = root.TryGetProperty("reasons", out var rs) && rs.ValueKind == JsonValueKind.Array
            ? rs.EnumerateArray().Select(x => x.GetString() ?? "").Where(x => x.Length > 0).ToArray()
            : Array.Empty<string>();
        string[] behavior = root.TryGetProperty("behavior", out var bh) && bh.ValueKind == JsonValueKind.Array
            ? bh.EnumerateArray()
                .Select(x => x.ValueKind == JsonValueKind.String
                    ? x.GetString() ?? ""
                    : x.TryGetProperty("label", out var l) ? l.GetString() ?? "" : "")
                .Where(x => x.Length > 0).ToArray()
            : Array.Empty<string>();

        string detail = $"云端分析 {verdict}/{tier} {score}";
        if (fileType.Length > 0) detail += $" · {fileType}";
        if (behavior.Length > 0) detail += " · " + string.Join("/", behavior.Take(3));

        var analysis = new CloudAnalysis(fileType, risk, reasons, behavior,
            root.TryGetProperty("yara", out var y) && y.ValueKind == JsonValueKind.Array ? y.GetArrayLength() : 0,
            null);
        return new CloudVerdict(true, verdict, tier, score, detail, analysis);
    }

    private static string Str(JsonElement e, string key) =>
        e.TryGetProperty(key, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() ?? "" : "";

    /// <summary>
    /// 把上传字节数实时报给调用方（服务端写进待决项，控制台据此画进度）。
    /// 不额外缓冲：读多少写多少，读到的字节数就是已经交给 HttpClient 的字节数。
    /// </summary>
    private sealed class UploadProgressContent : HttpContent
    {
        private readonly Stream _src;
        private readonly long _total;
        private readonly Action<long, long>? _report;

        public UploadProgressContent(Stream src, long total, Action<long, long>? report)
        {
            _src = src;
            _total = total;
            _report = report;
            Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        }

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            var buffer = new byte[81920];
            long sent = 0;
            int read;
            while ((read = await _src.ReadAsync(buffer).ConfigureAwait(false)) > 0)
            {
                await stream.WriteAsync(buffer.AsMemory(0, read)).ConfigureAwait(false);
                sent += read;
                _report?.Invoke(sent, _total);
            }
        }

        protected override bool TryComputeLength(out long length)
        {
            length = _total;
            return _total > 0;
        }
    }
}
