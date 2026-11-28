// C2H6O 云查客户端（IP + 指纹钉死版）
// 直接放进 C2H6O.UI / service 引用；目标 net8.0-windows。
// 取舍：只认证书指纹，不认系统 CA —— 自签证书换发时改 CloudPinnedSha256 并随版本发布。

using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace C2H6O.Cloud.Client;

public sealed record LookupResult(
    bool Known,
    string Sha256,
    string Verdict,
    string Tier,
    int Score,
    string? Source,
    DateTimeOffset? FirstSeen,
    DateTimeOffset? LastSeen);

public sealed class CloudClient : IDisposable
{
    // 证书 SHA-256 指纹（大写、无冒号），对应 /etc/c2h6o/tls/ip.crt
    public const string CloudPinnedSha256 =
        "80382315C470B0BD21D7F77F580D35D0480FE0EB85168EC36A56140DC8F9CD2E";

    private readonly HttpClient _http;
    private readonly string _base;

    public CloudClient(string baseUrl, string token)
    {
        _base = baseUrl.TrimEnd('/');
        var handler = new HttpClientHandler
        {
            // 自签证书不走系统 CA，只比对指纹
            ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
                cert is not null &&
                Convert.ToHexString(SHA256.HashData(cert.GetRawCertData()))
                       .Equals(CloudPinnedSha256, StringComparison.OrdinalIgnoreCase)
        };
        _http = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(20) };
        _http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        _http.DefaultRequestHeaders.UserAgent.ParseAdd("C2H6O-Client/1.0");
    }

    /// <summary>按哈希问云端：未知样本返回 Known=false。</summary>
    public async Task<LookupResult> LookupAsync(string sha256, CancellationToken ct = default)
    {
        using var resp = await _http.PostAsJsonAsync($"{_base}/v1/lookup", new { sha256 }, ct);
        resp.EnsureSuccessStatusCode();
        var dto = await resp.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: ct);
        static string S(JsonElement e, string k) =>
            e.TryGetProperty(k, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString()! : "";
        return new LookupResult(
            dto.TryGetProperty("known", out var kn) && kn.ValueKind == JsonValueKind.True,
            S(dto, "sha256"),
            S(dto, "verdict"),
            S(dto, "tier"),
            dto.TryGetProperty("score", out var sc) && sc.TryGetInt32(out var n) ? n : 0,
            S(dto, "source") is { Length: > 0 } src ? src : null,
            dto.TryGetProperty("firstSeen", out var fs) && fs.ValueKind == JsonValueKind.String
                ? fs.GetDateTimeOffset() : null,
            dto.TryGetProperty("lastSeen", out var ls) && ls.ValueKind == JsonValueKind.String
                ? ls.GetDateTimeOffset() : null);
    }

    /// <summary>上传样本原文，返回服务端算出的 sha256（202 Accepted）。</summary>
    public async Task<string> UploadSampleAsync(byte[] content, CancellationToken ct = default)
    {
        using var body = new ByteArrayContent(content);
        body.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        using var resp = await _http.PostAsync($"{_base}/v1/samples", body, ct);
        resp.EnsureSuccessStatusCode();
        var dto = await resp.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: ct);
        return dto.TryGetProperty("sha256", out var v) ? v.GetString() ?? "" : "";
    }

    /// <summary>拉规则清单（含签名），调用方必须先验签再更新。</summary>
    public async Task<(string KeyId, string ManifestJson, string SignatureBase64)> RulesManifestAsync(
        CancellationToken ct = default)
    {
        using var resp = await _http.GetAsync($"{_base}/v1/rules/manifest", ct);
        resp.EnsureSuccessStatusCode();
        var dto = await resp.Content.ReadFromJsonAsync<JsonElement>(cancellationToken: ct);
        string keyId = dto.TryGetProperty("keyId", out var k) ? k.GetString() ?? "" : "";
        string manifest = dto.TryGetProperty("manifest", out var m) ? m.GetRawText() : "";
        string sig = dto.TryGetProperty("signature", out var s) ? s.GetString() ?? "" : "";
        return (keyId, manifest, sig);
    }

    /// <summary>下载单个规则分片；etag 相同返回 null（省流量）。</summary>
    public async Task<(byte[] Body, string? ETag)?> DownloadRuleAsync(
        string name, string? etag = null, CancellationToken ct = default)
    {
        using var req = new HttpRequestMessage(HttpMethod.Get, $"{_base}/v1/rules/{Uri.EscapeDataString(name)}");
        if (!string.IsNullOrEmpty(etag))
            req.Headers.IfNoneMatch.Add(new EntityTagHeaderValue(etag));
        using var resp = await _http.SendAsync(req, ct);
        if (resp.StatusCode == System.Net.HttpStatusCode.NotModified)
            return null;
        resp.EnsureSuccessStatusCode();
        var bytes = await resp.Content.ReadAsByteArrayAsync(ct);
        return (bytes, resp.Headers.ETag?.Tag);
    }

    public void Dispose() => _http.Dispose();
}
