using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace C2H6O.Cloud;

/// <summary>
/// 零启支付（0qpay）支付结果回调。
///
/// 回调地址是动态的：{回调网关}/{每单动态令牌}，所以路由必须通配（本文件注册了带 token 与不带 token 两条）。
///
/// 验签严格按文档：
///   platform_order_no|merchant_order_no|payment_method|amount(两位小数)|status|transaction_id|sign_nonce|attach|sign_timestamp
/// 用 API Key 做 HMAC-SHA256 取小写十六进制，与 sign 定长比较；再校验 sign_timestamp 与当前时间相差不超过 15 分钟。
/// 若回调带 sign_rsa（平台私钥签名），再按同一签名串做 RSA-SHA256 验签 —— 这条过了，即使 API Key 泄露也伪造不了回调。
///
/// 其余约束：一条订单只入账一次（orders.status 原子 UPDATE 当闸门）；额度只认订单表里的 credits；
/// 每次回调（含验签失败）追加一行到 /data/pay-callbacks.jsonl。
/// </summary>
public static class PayApi
{
    private const string SuccessText = "success";
    private const long MaxSkewSeconds = 900;   // 文档要求 15 分钟

    private static readonly object LogLock = new();

    public static void MapPayApi(this WebApplication app)
    {
        // 官方回调是 /notify/{动态令牌}；不带令牌的那条留给自测与手工补单
        app.MapPost("/account/billing/notify", (HttpContext ctx, Billing bill, CloudConfig cfg, PayClient pay) =>
            Handle(ctx, bill, cfg, pay, null));

        app.MapPost("/account/billing/notify/{token}", (HttpContext ctx, string token, Billing bill, CloudConfig cfg, PayClient pay) =>
            Handle(ctx, bill, cfg, pay, token));

        // 回调日志：/v1 前缀走 Bearer，只有拿内置令牌的人能看
        app.MapGet("/v1/pay/callbacks", (CloudConfig cfg) =>
        {
            var path = LogPath(cfg);
            if (!File.Exists(path)) return Results.Ok(Array.Empty<object>());
            var rows = new List<JsonNode?>();
            foreach (var line in File.ReadLines(path).TakeLast(50))
            {
                try { rows.Add(JsonNode.Parse(line)); } catch { /* 坏行跳过 */ }
            }
            rows.Reverse();
            return Results.Ok(rows);
        });
    }

    private static async Task<IResult> Handle(HttpContext ctx, Billing bill, CloudConfig cfg, PayClient pay, string? token)
    {
        string body;
        using (var reader = new StreamReader(ctx.Request.Body, Encoding.UTF8))
            body = await reader.ReadToEndAsync();

        var remote = RemoteIp(ctx);
        var cb = Callback.Parse(body);

        string note;
        string reply;
        var code = 200;
        var hmacOk = false;
        var rsaState = "absent";

        if (cb is null)
        {
            code = 400;
            reply = "bad payload";
            note = "回调体不是合法 JSON";
        }
        else
        {
            var signStr = cb.SignString();
            hmacOk = VerifyHmac(signStr, cb.Sign, cfg.PayKey);

            if (!hmacOk)
            {
                code = 401;
                reply = "invalid signature";
                note = "HMAC 验签失败，未入账";
            }
            else if (Math.Abs(DateTimeOffset.UtcNow.ToUnixTimeSeconds() - cb.SignTimestamp) > MaxSkewSeconds)
            {
                code = 401;
                reply = "expired";
                note = $"sign_timestamp 超时（偏差 {DateTimeOffset.UtcNow.ToUnixTimeSeconds() - cb.SignTimestamp} 秒）";
            }
            else
            {
                // 增强验签：带了 sign_rsa 就必须过
                if (!string.IsNullOrWhiteSpace(cb.SignRsa))
                {
                    var (keyId, pem) = await pay.CallbackPublicKeyAsync(cb.SignKeyId);
                    rsaState = VerifyRsa(signStr, cb.SignRsa, pem) switch
                    {
                        true => "ok",
                        false => "fail",
                        null => "no-key",
                    };
                    if (rsaState == "fail")
                    {
                        code = 401;
                        reply = "invalid rsa signature";
                        note = $"RSA 验签失败（key_id={cb.SignKeyId ?? keyId ?? "-"}）";
                        WriteLog(cfg, cb, token, remote, hmacOk, rsaState, note, body, code);
                        ctx.Response.Headers.CacheControl = "no-store";
                        return Results.Text(reply, "text/plain; charset=utf-8", statusCode: code);
                    }
                }

                if (!cb.IsPaid)
                {
                    note = $"非成功状态：{cb.Status}，未入账";
                    reply = SuccessText;
                }
                else if (string.IsNullOrWhiteSpace(cb.MerchantOrderNo))
                {
                    code = 400;
                    reply = "merchant_order_no missing";
                    note = "回调里没有 merchant_order_no";
                }
                else
                {
                    var paid = await bill.MarkPaidAsync(cb.MerchantOrderNo, "0qpay");
                    if (!string.IsNullOrWhiteSpace(cb.PlatformOrderNo))
                        await bill.SetPayInfoAsync(cb.MerchantOrderNo, cb.PlatformOrderNo, cb.PaymentMethod, null);

                    if (!paid.Ok)
                    {
                        reply = SuccessText;
                        note = $"订单 {cb.MerchantOrderNo} 无法入账（不存在或已取消），留人工处理";
                    }
                    else if (paid.Already)
                    {
                        reply = SuccessText;
                        note = $"重复回调：订单 {cb.MerchantOrderNo} 早已入账，未重复加额度";
                    }
                    else
                    {
                        reply = SuccessText;
                        note = $"入账成功：{cb.MerchantOrderNo}（{paid.Plan}）加 {paid.Credits:N0} 次";
                        if (cb.Amount is { } amt && Math.Abs(amt - paid.Fen / 100m) > 0.01m)
                            note += $"；金额不一致（回调 {amt:0.00} 元 / 订单 {paid.Fen / 100m:0.00} 元），请人工核对";
                    }
                }
            }
        }

        if (cb is not null)
            WriteLog(cfg, cb, token, remote, hmacOk, rsaState, note, body, code);
        else
            WriteRawLog(cfg, remote, token, note, body, code);

        ctx.Response.Headers.CacheControl = "no-store";
        return Results.Text(reply, "text/plain; charset=utf-8", statusCode: code);
    }

    // ---------- 验签 ----------

    private static bool VerifyHmac(string signStr, string? sign, string key)
    {
        if (string.IsNullOrWhiteSpace(key) || string.IsNullOrWhiteSpace(sign)) return false;
        var mac = HMACSHA256.HashData(Encoding.UTF8.GetBytes(key), Encoding.UTF8.GetBytes(signStr));
        var expected = Encoding.UTF8.GetBytes(Convert.ToHexString(mac).ToLowerInvariant());
        var actual = Encoding.UTF8.GetBytes(sign.Trim().ToLowerInvariant());
        return expected.Length == actual.Length && CryptographicOperations.FixedTimeEquals(expected, actual);
    }

    /// <summary>RSA-SHA256 验签。返回 null 表示没公钥可用（不阻断，只记 no-key）。</summary>
    private static bool? VerifyRsa(string signStr, string signBase64, string? publicKeyPem)
    {
        if (string.IsNullOrWhiteSpace(publicKeyPem)) return null;
        try
        {
            using var rsa = RSA.Create();
            var pem = publicKeyPem.Contains("BEGIN") ? publicKeyPem : WrapPem(publicKeyPem);
            rsa.ImportFromPem(pem);
            return rsa.VerifyData(Encoding.UTF8.GetBytes(signStr), Convert.FromBase64String(signBase64),
                HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch
        {
            return false;
        }
    }

    private static string WrapPem(string base64)
    {
        var sb = new StringBuilder("-----BEGIN PUBLIC KEY-----\n");
        for (var i = 0; i < base64.Length; i += 64)
            sb.AppendLine(base64.Substring(i, Math.Min(64, base64.Length - i)));
        sb.Append("-----END PUBLIC KEY-----");
        return sb.ToString();
    }

    // ---------- 回调报文 ----------

    private sealed class Callback
    {
        public string? PlatformOrderNo { get; init; }
        public string? MerchantOrderNo { get; init; }
        public string? PaymentMethod { get; init; }
        public decimal? Amount { get; init; }
        public string? Status { get; init; }
        public string? TransactionId { get; init; }
        public string? Attach { get; init; }
        public string? Sign { get; init; }
        public string? SignNonce { get; init; }
        public long SignTimestamp { get; init; }
        public string? SignRsa { get; init; }
        public string? SignKeyId { get; init; }

        public bool IsPaid => string.Equals(Status, "PAID", StringComparison.OrdinalIgnoreCase);

        /// <summary>文档规定的签名串。amount 固定两位小数，attach 为空补空串。</summary>
        public string SignString() => string.Join("|",
            PlatformOrderNo ?? "",
            MerchantOrderNo ?? "",
            PaymentMethod ?? "",
            (Amount ?? 0m).ToString("0.00", CultureInfo.InvariantCulture),
            Status ?? "",
            TransactionId ?? "",
            SignNonce ?? "",
            Attach ?? "",
            SignTimestamp.ToString(CultureInfo.InvariantCulture));

        public static Callback? Parse(string body)
        {
            try
            {
                using var doc = JsonDocument.Parse(body);
                if (doc.RootElement.ValueKind != JsonValueKind.Object) return null;
                var root = doc.RootElement;

                return new Callback
                {
                    PlatformOrderNo = Str(root, "platform_order_no"),
                    MerchantOrderNo = Str(root, "merchant_order_no"),
                    PaymentMethod = Str(root, "payment_method"),
                    Amount = Num(root, "amount"),
                    Status = Str(root, "status"),
                    TransactionId = Str(root, "transaction_id"),
                    Attach = Str(root, "attach"),
                    Sign = Str(root, "sign"),
                    SignNonce = Str(root, "sign_nonce"),
                    SignTimestamp = Long(root, "sign_timestamp"),
                    SignRsa = Str(root, "sign_rsa"),
                    SignKeyId = Str(root, "sign_key_id"),
                };
            }
            catch
            {
                return null;
            }
        }

        private static string? Str(JsonElement root, string name)
        {
            if (!root.TryGetProperty(name, out var v)) return null;
            return v.ValueKind switch
            {
                JsonValueKind.String => v.GetString(),
                JsonValueKind.Number => v.ToString(),
                _ => null,
            };
        }

        private static decimal? Num(JsonElement root, string name)
        {
            if (!root.TryGetProperty(name, out var v)) return null;
            if (v.ValueKind == JsonValueKind.Number) return v.GetDecimal();
            if (v.ValueKind == JsonValueKind.String &&
                decimal.TryParse(v.GetString(), NumberStyles.Number, CultureInfo.InvariantCulture, out var d)) return d;
            return null;
        }

        private static long Long(JsonElement root, string name)
        {
            if (!root.TryGetProperty(name, out var v)) return 0;
            if (v.ValueKind == JsonValueKind.Number) return v.GetInt64();
            if (v.ValueKind == JsonValueKind.String && long.TryParse(v.GetString(), out var l)) return l;
            return 0;
        }
    }

    // ---------- 日志 ----------

    private static string RemoteIp(HttpContext ctx)
    {
        var xff = ctx.Request.Headers["X-Forwarded-For"].ToString();
        if (!string.IsNullOrWhiteSpace(xff)) return xff.Split(',')[0].Trim();
        return ctx.Connection.RemoteIpAddress?.ToString() ?? "";
    }

    private static string LogPath(CloudConfig cfg) => Path.Combine(cfg.DataDir, "pay-callbacks.jsonl");

    private static void WriteLog(CloudConfig cfg, Callback cb, string? token, string remote, bool hmacOk,
        string rsa, string note, string body, int code)
    {
        Write(cfg, new
        {
            ts = DateTime.UtcNow.ToString("O"),
            remote,
            route = token is null ? "/account/billing/notify" : "/account/billing/notify/{token}",
            hmac = hmacOk,
            rsa,
            order = cb.MerchantOrderNo,
            platformOrder = cb.PlatformOrderNo,
            status = cb.Status,
            amount = cb.Amount,
            httpCode = code,
            note,
            body = body.Length > 8000 ? body[..8000] : body,
        });
    }

    private static void WriteRawLog(CloudConfig cfg, string remote, string? token, string note, string body, int code)
    {
        Write(cfg, new
        {
            ts = DateTime.UtcNow.ToString("O"),
            remote,
            route = token is null ? "/account/billing/notify" : "/account/billing/notify/{token}",
            hmac = false,
            rsa = "n/a",
            note,
            httpCode = code,
            body = body.Length > 8000 ? body[..8000] : body,
        });
    }

    private static void Write(CloudConfig cfg, object row)
    {
        try
        {
            var line = JsonSerializer.Serialize(row, Json.Web);
            lock (LogLock)
            {
                // 不带 BOM：jsonl 要能被 tail/grep/jq 直接读
                File.AppendAllText(LogPath(cfg), line + "\n", new UTF8Encoding(false));
            }
        }
        catch
        {
            // 日志失败不影响回调（平台会重试，重试走幂等）
        }
    }
}