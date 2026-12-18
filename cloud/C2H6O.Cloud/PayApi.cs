using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Text.RegularExpressions;

namespace C2H6O.Cloud;

/// <summary>
/// 支付回调。子平台在用户付款成功后 POST 到这里：JSON + HMAC-SHA256，每单带一个动态令牌。
///
/// 四条硬约束：
/// 1. 验签不过一律 401，不落账。平台文档没给全签名拼法，所以对几种常见拼法各试一遍，
///    命中哪一种会写进回调日志；跑通第一笔之后可以按日志收紧成单一拼法。
/// 2. 幂等：一张订单只加一次额度。靠 orders.status 的原子 UPDATE 挡重复回调。
/// 3. 额度只认我们自己订单表里的 credits，绝不采信回调带来的金额/数量。
/// 4. 任何一次回调都落盘到 /data/pay-callbacks.jsonl（含原始 body 与头部），便于事后对账。
/// </summary>
public static class PayApi
{
    private const string SuccessText = "success";

    private static readonly string[] SigHeaders =
        { "X-Signature", "X-Sign", "Sign", "Signature", "X-Pay-Sign", "X-Pay-Signature", "X-Hmac-Signature" };

    private static readonly string[] TokenHeaders =
        { "X-Token", "X-Pay-Token", "Token", "X-Nonce", "Nonce" };

    private static readonly string[] SignFields = { "sign", "signature", "sig", "sign_type" };

    private static readonly object LogLock = new();

    public static void MapPayApi(this WebApplication app)
    {
        // ---- 回调入口：匿名可达（nginx 已反代 /account/ 前缀），靠 HMAC 自证身份 ----
        app.MapPost("/account/billing/notify", async (HttpContext ctx, Billing bill, CloudConfig cfg) =>
        {
            string body;
            using (var reader = new StreamReader(ctx.Request.Body, Encoding.UTF8))
                body = await reader.ReadToEndAsync();

            var remote = RemoteIp(ctx);
            var token = TokenOf(ctx.Request, body);
            var sigs = SignaturesOf(ctx.Request, body);
            var (verified, how) = Verify(body, token, sigs, cfg.PayKey);

            var orderId = FindOrderId(body);
            var status = Field(body, "status") ?? Field(body, "trade_status") ?? Field(body, "result") ?? Field(body, "state");
            var amount = Field(body, "amount") ?? Field(body, "money") ?? Field(body, "total_fee") ?? Field(body, "price");

            string note;
            string reply;
            var code = 200;

            if (!verified)
            {
                code = 401;
                reply = "invalid signature";
                note = "验签失败，未入账";
            }
            else if (orderId is null)
            {
                code = 400;
                reply = "order not found";
                note = "回调里没找到本系统的订单号（CH-yyyyMMdd-XXXXXX）";
            }
            else if (!IsPaidStatus(status))
            {
                // 平台也会推失败/关闭态，这种只签收不发货
                note = $"非成功状态：{status ?? "空"}，未入账";
                reply = SuccessText;
            }
            else
            {
                var paid = await bill.MarkPaidAsync(orderId, "subplatform");
                if (!paid.Ok)
                {
                    code = 200;   // 订单不存在/已取消：回 success 免得平台无限重试
                    reply = SuccessText;
                    note = $"订单 {orderId} 无法入账（不存在或已取消）";
                }
                else if (paid.Already)
                {
                    reply = SuccessText;
                    note = $"重复回调：订单 {orderId} 早已入账，未重复加额度";
                }
                else
                {
                    reply = SuccessText;
                    note = $"入账成功：订单 {orderId}（{paid.Plan}）加 {paid.Credits:N0} 次";
                    if (TryAmount(amount, out var amt) && Math.Abs(amt - paid.Fen / 100m) > 0.01m)
                        note += $"；金额不一致（回调 {amt:0.00} 元 / 订单 {paid.Fen / 100m:0.00} 元），请人工核对";
                }
            }

            WriteLog(cfg, new
            {
                ts = DateTime.UtcNow.ToString("O"),
                remote,
                verified,
                how,
                orderId,
                status,
                amount,
                note,
                sigSeen = sigs.Count > 0,
                tokenSeen = !string.IsNullOrEmpty(token),
                headers = Headers(ctx),
                body = body.Length > 8000 ? body[..8000] : body,
            });

            ctx.Response.Headers.CacheControl = "no-store";
            return Results.Text(reply, "text/plain; charset=utf-8", statusCode: code);
        });

        // ---- 回调日志：/v1 前缀走 Bearer，只有拿内置令牌的人能看 ----
        app.MapGet("/v1/pay/callbacks", (CloudConfig cfg) =>
        {
            var path = LogPath(cfg);
            if (!File.Exists(path)) return Results.Ok(Array.Empty<object>());
            var lines = File.ReadLines(path).TakeLast(50).ToList();
            var rows = new List<JsonNode?>();
            foreach (var line in lines)
            {
                try { rows.Add(JsonNode.Parse(line)); } catch { /* 坏行跳过 */ }
            }
            rows.Reverse();
            return Results.Ok(rows);
        });
    }

    // ---------- 验签 ----------

    private static (bool Ok, string How) Verify(string body, string? token, List<string> sigs, string key)
    {
        if (string.IsNullOrWhiteSpace(key)) return (false, "未配置 C2H6O_PAY_KEY");
        if (sigs.Count == 0) return (false, "回调没带签名");

        var candidates = new List<(string How, string Msg)> { ("body", body) };

        if (!string.IsNullOrEmpty(token))
        {
            candidates.Add(("body+token", body + token));
            candidates.Add(("token+body", token + body));
        }

        var canon = Canonical(body);
        if (canon is not null)
        {
            candidates.Add(("canon", canon));
            if (!string.IsNullOrEmpty(token))
            {
                candidates.Add(("canon+token", canon + token));
                candidates.Add(("canon&token", canon + "&token=" + token));
            }
        }

        foreach (var (how, msg) in candidates)
        {
            var mac = HMACSHA256.HashData(Encoding.UTF8.GetBytes(key), Encoding.UTF8.GetBytes(msg));
            var forms = new (string Enc, string Val)[]
            {
                ("hex", Convert.ToHexString(mac).ToLowerInvariant()),
                ("HEX", Convert.ToHexString(mac)),
                ("b64", Convert.ToBase64String(mac)),
            };
            foreach (var (enc, val) in forms)
            {
                foreach (var s in sigs)
                {
                    var a = Encoding.UTF8.GetBytes(val);
                    var b = Encoding.UTF8.GetBytes(s);
                    if (a.Length == b.Length && CryptographicOperations.FixedTimeEquals(a, b))
                        return (true, $"{how}/{enc}");
                }
            }
        }

        return (false, "验签失败");
    }

    /// <summary>把 JSON 顶层标量按 key 排序拼成 k=v&amp;k=v（去掉 sign 类字段），这是国内平台最常见的一种拼法。</summary>
    private static string? Canonical(string body)
    {
        try
        {
            if (JsonNode.Parse(body) is not JsonObject obj) return null;
            var parts = new List<string>();
            foreach (var kv in obj.OrderBy(k => k.Key, StringComparer.Ordinal))
            {
                if (SignFields.Contains(kv.Key, StringComparer.OrdinalIgnoreCase)) continue;
                if (kv.Value is null) continue;
                if (kv.Value is JsonObject or JsonArray) continue;
                var v = kv.Value.ToString();
                if (string.IsNullOrEmpty(v)) continue;
                parts.Add($"{kv.Key}={v}");
            }
            return parts.Count == 0 ? null : string.Join("&", parts);
        }
        catch
        {
            return null;
        }
    }

    private static string? TokenOf(HttpRequest req, string body)
    {
        foreach (var h in TokenHeaders)
        {
            var v = req.Headers[h].ToString();
            if (!string.IsNullOrWhiteSpace(v)) return v.Trim();
        }
        return Field(body, "token") ?? Field(body, "nonce") ?? Field(body, "sign_nonce");
    }

    private static List<string> SignaturesOf(HttpRequest req, string body)
    {
        var list = new List<string>();
        foreach (var h in SigHeaders)
        {
            var v = req.Headers[h].ToString().Trim();
            if (v.Length > 0) list.Add(Normalize(v));
        }
        foreach (var f in SignFields)
        {
            var v = Field(body, f);
            if (!string.IsNullOrWhiteSpace(v)) list.Add(Normalize(v));
        }
        return list.Distinct().ToList();
    }

    /// <summary>有的平台写 "sha256=abc..."，有的带 "Bearer "，统一剥掉前缀。</summary>
    private static string Normalize(string v)
    {
        v = v.Trim();
        var i = v.IndexOf('=');
        if (i > 0 && i < 12 && !v.Contains(' ')) v = v[(i + 1)..].Trim();
        if (v.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase)) v = v[7..].Trim();
        return v;
    }

    // ---------- 报文取值 ----------

    private static string? FindOrderId(string body)
    {
        var m = Regex.Match(body, @"CH-\d{8}-[0-9A-Fa-f]{6}");
        return m.Success ? m.Value.ToUpperInvariant() : null;
    }

    private static string? Field(string body, string name)
    {
        var m = Regex.Match(body, "\"" + Regex.Escape(name) + "\"\\s*:\\s*\"([^\"]*)\"", RegexOptions.IgnoreCase);
        if (m.Success) return m.Groups[1].Value;
        m = Regex.Match(body, "\"" + Regex.Escape(name) + "\"\\s*:\\s*(-?[0-9]+(?:\\.[0-9]+)?)", RegexOptions.IgnoreCase);
        if (m.Success) return m.Groups[1].Value;
        m = Regex.Match(body, "(?:^|[?&])" + Regex.Escape(name) + "=([^&]*)", RegexOptions.IgnoreCase);
        return m.Success ? Uri.UnescapeDataString(m.Groups[1].Value) : null;
    }

    private static bool IsPaidStatus(string? status)
    {
        if (string.IsNullOrWhiteSpace(status)) return true;   // 只推成功态的平台很常见
        var s = status.Trim().ToLowerInvariant();
        if (s is "1" or "true" or "ok") return true;
        if (s is "0" or "false") return false;
        if (s.Contains("fail") || s.Contains("close") || s.Contains("cancel") || s.Contains("refund")
            || s.Contains("pending") || s.Contains("unpaid") || s.Contains("wait")) return false;
        return s.Contains("success") || s.Contains("paid") || s.Contains("finished") || s.Contains("complete");
    }

    private static bool TryAmount(string? text, out decimal amount)
    {
        amount = 0;
        return !string.IsNullOrWhiteSpace(text)
               && decimal.TryParse(text, System.Globalization.NumberStyles.Number,
                   System.Globalization.CultureInfo.InvariantCulture, out amount);
    }

    // ---------- 日志 ----------

    private static string RemoteIp(HttpContext ctx)
    {
        var xff = ctx.Request.Headers["X-Forwarded-For"].ToString();
        if (!string.IsNullOrWhiteSpace(xff))
            return xff.Split(',')[0].Trim();
        return ctx.Connection.RemoteIpAddress?.ToString() ?? "";
    }

    private static Dictionary<string, string> Headers(HttpContext ctx)
    {
        var keep = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var h in ctx.Request.Headers)
        {
            if (h.Key.Equals("Authorization", StringComparison.OrdinalIgnoreCase)) continue;
            var v = h.Value.ToString();
            if (v.Length > 400) v = v[..400];
            keep[h.Key] = v;
        }
        return keep;
    }

    private static string LogPath(CloudConfig cfg) => Path.Combine(cfg.DataDir, "pay-callbacks.jsonl");

    private static void WriteLog(CloudConfig cfg, object row)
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
            // 日志失败不能影响回调（平台会重试，重试仍然会走幂等）
        }
    }
}