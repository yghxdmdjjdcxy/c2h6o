namespace C2H6O.Cloud;

public sealed record OrderReq(string? Plan);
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
        app.MapGet("/account/billing", async (Billing bill, Accounts acc, HttpContext ctx) =>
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
                payEnabled = false,
            });
        });

        // ---- 下单：只落 pending，不发货 ----
        app.MapPost("/account/billing/order", async (OrderReq req, Billing bill, Accounts acc, HttpContext ctx) =>
        {
            var who = await Session(acc, ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);
            if (string.IsNullOrWhiteSpace(req.Plan))
                return Results.Json(new { error = "没选套餐" }, statusCode: 400);

            var planId = req.Plan.Trim();
            var existing = await bill.PendingOrderAsync(who.Id, planId);
            if (existing is not null)
                return Results.Ok(new
                {
                    ok = true,
                    orderId = existing.Id,
                    fen = existing.Fen,
                    credits = existing.Credits,
                    status = existing.Status,
                    reused = true,
                    hint = "30 分钟内已有一张同档位订单，沿用这张，未重复下单。支付渠道还没接入，可先用兑换码入账。",
                });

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

            return Results.Ok(new
            {
                ok = true,
                orderId = order.Id,
                fen = order.Fen,
                credits = order.Credits,
                status = order.Status,
                hint = "在线支付还没接入。请用兑换码入账，或者联系我们人工处理这张订单。",
            });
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
