using QRCoder;

namespace C2H6O.Cloud;

public sealed record OrderReq(string? Plan, string? Channel = null);
public sealed record RedeemReq(string? Code);
public sealed record IssueReq(long? Credits, string? Note);

/// <summary>额度相关的 HTTP 端点。支付回调入口先占位，接渠道时只需补验签。</summary>
public static class BillingApi
{
    private static async Task<Accounts.AccountRow?> Session(Accounts acc, HttpContext ctx)
    {
        var sid = ctx.Request.Cookies["c2h6o_sid"];
        return string.IsNullOrEmpty(sid) ? null : await acc.GetSessionAccountAsync(sid);
    }

    public static void MapBillingApi(this WebApplication app)
    {
        // ---- 余额 + 套餐 + 订单 ----
        app.MapGet("/account/billing", async (Billing bill, Accounts acc, PayClient pay, HttpContext ctx) =>
        {
            var who = await Session(acc, ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);

            var credits = await bill.CreditsAsync(who.Id);
            var orders = await bill.OrdersAsync(who.Id);
            var freeClaimed = await bill.HasFreeOrderThisWeekAsync(who.Id);
            return Results.Ok(new
            {
                ok = true,
                credits,
                freeClaimed,
                freeResetAt = Billing.NextWeekStart(),
                plans = Billing.Plans.Select(p => new { id = p.Id, name = p.Name, fen = p.Fen, credits = p.Credits, note = p.Note, free = p.Free }),
                orders = orders.Select(o => new
                {
                    id = o.Id, plan = o.Plan, fen = o.Fen, credits = o.Credits,
                    status = o.Status, channel = o.Channel,
                    createdAt = o.CreatedAt, paidAt = o.PaidAt,
                }),
                payEnabled = pay.Enabled,
            });
        });

        // ---- 下单：只落 pending，不发货 ----
        app.MapPost("/account/billing/order", async (OrderReq req, Billing bill, Accounts acc, PayClient pay, HttpContext ctx) =>
        {
            var who = await Session(acc, ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (string.IsNullOrWhiteSpace(req.Plan))
                return Results.Json(new { error = "没选套餐" }, statusCode: 400);

            var planId = req.Plan.Trim();
            var existing = await bill.PendingOrderAsync(who.Id, planId);
            if (existing is not null)
            {
                var info = await bill.OrderPayInfoAsync(who.Id, existing.Id);
                return Results.Ok(new
                {
                    ok = true,
                    orderId = existing.Id,
                    fen = existing.Fen,
                    credits = existing.Credits,
                    status = existing.Status,
                    reused = true,
                    payEnabled = pay.Enabled,
                    codeUrl = info?.CodeUrl,
                    qr = string.IsNullOrEmpty(info?.CodeUrl) ? null : "/account/billing/order/" + existing.Id + "/qr.png",
                    hint = "30 分钟内已有一张同档位订单，沿用这张，未重复下单。",
                });
            }

            var order = await bill.CreateOrderAsync(who.Id, planId);
            if (order is null)
            {
                var free = Billing.Plans.FirstOrDefault(p => p.Id == req.Plan.Trim());
                if (free is { Free: true })
                    return Results.Json(new { error = "这周的免费额度已经领过了，下周一零点刷新" }, statusCode: 409);
                return Results.Json(new { error = "没有这个套餐" }, statusCode: 400);
            }

            if (order.Fen == 0)
            {
                var left = await bill.CreditsAsync(who.Id);
                return Results.Ok(new
                {
                    ok = true,
                    orderId = order.Id,
                    fen = 0,
                    credits = order.Credits,
                    balance = left,
                    status = order.Status,
                    hint = $"{order.Credits:N0} 次已到账，当前余额 {left:N0} 次。",
                });
            }

            var channel = (req.Channel ?? "wxpay").Trim().ToLowerInvariant();
            if (channel is not ("wxpay" or "alipay")) channel = "wxpay";

            if (!pay.Enabled)
                return Results.Ok(new
                {
                    ok = true, orderId = order.Id, fen = order.Fen, credits = order.Credits,
                    status = order.Status, payEnabled = false,
                    hint = "支付通道还没配置好，先用兑换码入账，或者来信 fb。",
                });

            var ip = ctx.Request.Headers["X-Forwarded-For"].ToString().Split(',')[0].Trim();
            if (string.IsNullOrEmpty(ip)) ip = ctx.Connection.RemoteIpAddress?.ToString();
            var ua = ctx.Request.Headers.UserAgent.ToString();
            var inWechat = ua.Contains("MicroMessenger", StringComparison.OrdinalIgnoreCase);
            var planName = Billing.Plans.FirstOrDefault(p => p.Id == order.Plan)?.Name ?? order.Plan;
            var title = $"C2H6O 云端额度 · {planName}";

            var created = await pay.CreateAsync(order.Id, title, order.Fen, channel, attach: who.Id.ToString(),
                ip, inWechat ? "wechat" : "pc", mobile: inWechat,
                returnUrl: "https://c2h6o-antivirus.ccwu.cc/open", ct: ctx.RequestAborted);

            if (!created.Ok)
            {
                // 商户订单号在平台侧已存在（上一次下单成功但本地没记下）：把这张本地单作废，让用户重新点
                if (created.Error is not null && created.Error.Contains("已存在"))
                {
                    await bill.CancelOrderAsync(who.Id, order.Id);
                    return Results.Json(new { error = "这单在平台侧已存在，已作废，请重新点一次购买" }, statusCode: 409);
                }
                return Results.Json(new { error = "下单失败：" + created.Error }, statusCode: 502);
            }

            await bill.SetPayInfoAsync(order.Id, created.PlatformOrderNo, channel + "_native", created.CodeUrl);

            return Results.Ok(new
            {
                ok = true,
                orderId = order.Id,
                fen = order.Fen,
                credits = order.Credits,
                status = order.Status,
                payEnabled = true,
                channel,
                platformOrderNo = created.PlatformOrderNo,
                codeUrl = created.CodeUrl,
                redirectUrl = created.RedirectUrl,
                qr = "/account/billing/order/" + order.Id + "/qr.png",
                hint = created.RedirectUrl is not null ? "在微信里打开收银台完成支付。" : "扫码支付，付完自动到账。",
            });
        });

        // ---- 单张订单（继续支付时拿回二维码） ----
        app.MapGet("/account/billing/order/{id}", async (string id, Billing bill, Accounts acc, HttpContext ctx) =>
        {
            var who = await Session(acc, ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            var info = await bill.OrderPayInfoAsync(who.Id, id);
            if (info is null) return Results.Json(new { error = "没有这张订单" }, statusCode: 404);
            return Results.Ok(new
            {
                ok = true,
                orderId = info.Id,
                status = info.Status,
                fen = info.Fen,
                credits = info.Credits,
                codeUrl = info.CodeUrl,
                qr = string.IsNullOrEmpty(info.CodeUrl) ? null : "/account/billing/order/" + info.Id + "/qr.png",
            });
        });

        // ---- 主动对账：前端轮询用，回调没到也能自动补入账 ----
        app.MapPost("/account/billing/order/{id}/sync", async (string id, Billing bill, Accounts acc, PayClient pay, HttpContext ctx) =>
        {
            var who = await Session(acc, ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);

            var info = await bill.OrderPayInfoAsync(who.Id, id);
            if (info is null) return Results.Json(new { error = "没有这张订单" }, statusCode: 404);
            if (info.Status == "paid")
                return Results.Ok(new { ok = true, status = "PAID", credits = info.Credits, message = "已到账" });
            if (string.IsNullOrWhiteSpace(info.PlatformOrderNo))
                return Results.Ok(new { ok = true, status = info.Status, message = "还没在平台下单" });

            var st = await pay.QueryAsync(info.PlatformOrderNo, ctx.RequestAborted);
            if (!st.Ok) return Results.Json(new { error = "查询失败：" + st.Error }, statusCode: 502);

            if (string.Equals(st.Status, "PAID", StringComparison.OrdinalIgnoreCase))
            {
                var paid = await bill.MarkPaidAsync(id, "0qpay");
                if (paid.Ok)
                    return Results.Ok(new { ok = true, status = "PAID", credits = paid.Credits, message = "已到账" });
            }

            return Results.Ok(new { ok = true, status = st.Status, message = "还没付" });
        });

        // ---- 二维码：服务端直接出 PNG，不依赖外部图床 ----
        app.MapGet("/account/billing/order/{id}/qr.png", async (string id, Billing bill, Accounts acc, HttpContext ctx) =>
        {
            var who = await Session(acc, ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);

            var info = await bill.OrderPayInfoAsync(who.Id, id);
            if (info?.CodeUrl is null) return Results.NotFound();

            using var gen = new QRCodeGenerator();
            using var data = gen.CreateQrCode(info.CodeUrl, QRCodeGenerator.ECCLevel.Q);
            var png = new PngByteQRCode(data).GetGraphic(8);
            ctx.Response.Headers.CacheControl = "no-store";
            return Results.File(png, "image/png");
        });

        // ---- 取消未支付订单 ----
        app.MapPost("/account/billing/order/{id}/cancel", async (string id, Billing bill, Accounts acc, HttpContext ctx) =>
        {
            var who = await Session(acc, ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);

            var ok = await bill.CancelOrderAsync(who.Id, id);
            return ok ? Results.Ok(new { ok = true }) : Results.Json(new { error = "只有待支付的订单能取消" }, statusCode: 409);
        });

        // ---- 核销兑换码 ----
        app.MapPost("/account/billing/redeem", async (RedeemReq req, Billing bill, Accounts acc, HttpContext ctx) =>
        {
            var who = await Session(acc, ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (string.IsNullOrWhiteSpace(req.Code))
                return Results.Json(new { error = "先填兑换码" }, statusCode: 400);

            var (ok, error, credits) = await bill.RedeemAsync(who.Id, req.Code);
            return ok
                ? Results.Ok(new { ok = true, credits, message = "已到账" })
                : Results.Json(new { error }, statusCode: 400);
        });

        // ---- 发码：只有内置令牌能调（/v1 前缀走 Bearer 鉴权） ----
        app.MapPost("/v1/admin/redeem", async (IssueReq req, Billing bill) =>
        {
            var credits = req.Credits ?? 0;
            if (credits is < 1 or > 100_000_000)
                return Results.BadRequest(new { error = "credits 要在 1 到 1 亿之间" });

            var code = await bill.IssueCodeAsync(credits, req.Note);
            return Results.Ok(new { ok = true, code, credits });
        });
    }
}
