using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace C2H6O.Cloud;

/// <summary>
/// 零启支付（0qpay）子平台 API 客户端。文档：https://pay.0qpz.com
/// 认证用两个头：X-Platform-Id + X-Api-Key，令牌只从环境变量来，不落库、不进仓库。
///
/// 三件事：下单拿 code_url（前端生成二维码）、按平台订单号查状态、拉回调验签用的公钥。
/// </summary>
public sealed class PayClient
{
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(20) };

    private static readonly object KeyLock = new();
    private static string? _cachedKeyId;
    private static string? _cachedPublicKey;
    private static DateTime _cachedAt = DateTime.MinValue;

    private readonly CloudConfig _cfg;

    public PayClient(CloudConfig cfg) => _cfg = cfg;

    public bool Enabled =>
        !string.IsNullOrWhiteSpace(_cfg.PayKey) && !string.IsNullOrWhiteSpace(_cfg.PayPlatformId);

    public sealed record CreateResult(bool Ok, string? Error, string? PlatformOrderNo, string? CodeUrl,
        string? RedirectUrl, string? Raw);

    public sealed record StatusResult(bool Ok, string? Error, string? Status, int? StatusCode, string? Raw);

    private string Base => string.IsNullOrWhiteSpace(_cfg.PayBaseUrl) ? "https://pay.0qpz.com" : _cfg.PayBaseUrl.TrimEnd('/');

    private HttpRequestMessage Req(HttpMethod method, string path, string? json = null)
    {
        var req = new HttpRequestMessage(method, Base + path);
        req.Headers.Add("X-Platform-Id", _cfg.PayPlatformId);
        req.Headers.Add("X-Api-Key", _cfg.PayKey);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (json is not null) req.Content = new StringContent(json, Encoding.UTF8, "application/json");
        return req;
    }

    /// <summary>下单。PC 端返回 code_url（扫码），微信内移动端返回 redirect_url。amount 单位：元。</summary>
    public async Task<CreateResult> CreateAsync(string merchantOrderNo, string title, int fen, string channel,
        string? attach, string? clientIp, string? device, bool mobile, string? returnUrl, CancellationToken ct = default)
    {
        if (!Enabled) return new CreateResult(false, "支付未配置（缺 X-Platform-Id / X-Api-Key）", null, null, null, null);
        if (channel is not ("wxpay" or "alipay"))
            return new CreateResult(false, "channel 只能是 wxpay 或 alipay", null, null, null, null);

        var payload = new Dictionary<string, object?>
        {
            ["product_title"] = title,
            ["merchant_order_no"] = merchantOrderNo,
            ["channel"] = channel,
            ["scene"] = "native",
            ["amount"] = Math.Round(fen / 100m, 2),
        };
        if (!string.IsNullOrWhiteSpace(attach)) payload["attach"] = attach;
        if (!string.IsNullOrWhiteSpace(clientIp)) payload["client_ip"] = clientIp;
        if (!string.IsNullOrWhiteSpace(device)) payload["device"] = device;
        if (mobile && channel == "wxpay")
        {
            payload["is_mobile"] = true;
            if (!string.IsNullOrWhiteSpace(returnUrl)) payload["return_url"] = returnUrl;
        }

        var json = JsonSerializer.Serialize(payload, Json.Web);
        var raw = await SendAsync(Req(HttpMethod.Post, "/api/v1/pay/create", json), ct);
        return ParseCreate(raw);
    }

    public static CreateResult ParseCreate(string raw)
    {
        try
        {
            using var doc = JsonDocument.Parse(raw);
            var root = doc.RootElement;
            var ok = root.TryGetProperty("success", out var s) && s.ValueKind == JsonValueKind.True;
            if (!ok)
            {
                var err = Text(root, "error", "message") ?? Text(root, "message") ?? raw;
                return new CreateResult(false, err, null, null, null, raw);
            }
            var data = root.GetProperty("data");
            return new CreateResult(true, null,
                Text(data, "platform_order_no"),
                Text(data, "code_url"),
                Text(data, "redirect_url"),
                raw);
        }
        catch (Exception ex)
        {
            return new CreateResult(false, "平台返回无法解析：" + ex.Message, null, null, null, raw);
        }
    }

    /// <summary>按平台订单号查支付状态。status: PENDING/PAID/FAILED/REFUNDED/CLOSED。</summary>
    public async Task<StatusResult> QueryAsync(string platformOrderNo, CancellationToken ct = default)
    {
        if (!Enabled) return new StatusResult(false, "支付未配置", null, null, null);
        var json = JsonSerializer.Serialize(new { platform_order_no = platformOrderNo }, Json.Web);
        var raw = await SendAsync(Req(HttpMethod.Post, "/api/v1/pay/query/status", json), ct);
        try
        {
            using var doc = JsonDocument.Parse(raw);
            var root = doc.RootElement;
            if (!(root.TryGetProperty("success", out var s) && s.ValueKind == JsonValueKind.True))
                return new StatusResult(false, Text(root, "error", "message") ?? raw, null, null, raw);
            var data = root.GetProperty("data");
            var status = Text(data, "status");
            int? code = data.TryGetProperty("status_code", out var sc) && sc.ValueKind == JsonValueKind.Number ? sc.GetInt32() : null;
            return new StatusResult(true, null, status, code, raw);
        }
        catch (Exception ex)
        {
            return new StatusResult(false, "平台返回无法解析：" + ex.Message, null, null, raw);
        }
    }

    /// <summary>拉回调公钥（公开接口，不需要鉴权）。按 key_id 缓存一小时，轮换后自动刷新。</summary>
    public async Task<(string? KeyId, string? PublicKey)> CallbackPublicKeyAsync(string? neededKeyId = null,
        CancellationToken ct = default)
    {
        lock (KeyLock)
        {
            if (_cachedPublicKey is not null && DateTime.UtcNow - _cachedAt < TimeSpan.FromHours(1)
                && (neededKeyId is null || neededKeyId == _cachedKeyId))
                return (_cachedKeyId, _cachedPublicKey);
        }

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, Base + "/api/v1/site/callback-public-key");
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
            var raw = await SendAsync(req, ct);
            using var doc = JsonDocument.Parse(raw);
            var data = doc.RootElement.TryGetProperty("data", out var d) ? d : doc.RootElement;
            var keyId = Text(data, "key_id");
            var pub = Text(data, "public_key");
            if (!string.IsNullOrWhiteSpace(pub))
            {
                lock (KeyLock)
                {
                    _cachedKeyId = keyId;
                    _cachedPublicKey = pub;
                    _cachedAt = DateTime.UtcNow;
                }
            }
            return (keyId, pub);
        }
        catch
        {
            return (null, null);
        }
    }

    private static async Task<string> SendAsync(HttpRequestMessage req, CancellationToken ct)
    {
        using var resp = await Http.SendAsync(req, ct);
        return await resp.Content.ReadAsStringAsync(ct);
    }

    private static string? Text(JsonElement el, params string[] path)
    {
        var cur = el;
        foreach (var p in path)
        {
            if (cur.ValueKind != JsonValueKind.Object) return null;
            if (cur.TryGetProperty(p, out var next)) return next.ValueKind switch
            {
                JsonValueKind.String => next.GetString(),
                JsonValueKind.Number => next.ToString(),
                JsonValueKind.Object => null,
                _ => null,
            };
            // 兼容大小写
            foreach (var prop in cur.EnumerateObject())
            {
                if (!prop.Name.Equals(p, StringComparison.OrdinalIgnoreCase)) continue;
                return prop.Value.ValueKind switch
                {
                    JsonValueKind.String => prop.Value.GetString(),
                    JsonValueKind.Number => prop.Value.ToString(),
                    _ => null,
                };
            }
            return null;
        }
        return null;
    }
}