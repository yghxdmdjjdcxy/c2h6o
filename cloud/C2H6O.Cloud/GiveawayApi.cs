using System.Security.Cryptography;
using System.Text;
using Npgsql;
using NpgsqlTypes;

namespace C2H6O.Cloud;

public sealed record GiveawayReq(
    string? Title,
    string? Subtitle,
    long? Credits,
    DateTimeOffset? StartsAt,
    DateTimeOffset? EndsAt,
    bool? Enabled,
    string? Note);

public sealed record GiveawayClaimReq(string? Ticket);

/// <summary>
/// 限期额度放送：每个登录账号每场只能领一次，领取前必须过人机验证。
/// 活动由管理员在 /admin 随时新增、修改、上下线；到期后自动不可领。
/// 领取记录同时写 giveaway_claims（防重复）和 orders（账单可查），额度进账户钱包。
/// </summary>
public sealed class GiveawayApi
{
    private const string AdminCookie = "c2h6o_adm";
    private const long MaxCredits = 100_000_000;

    private readonly NpgsqlDataSource _ds;

    public GiveawayApi(Storage storage) => _ds = storage.Ds;

    private const string Schema = """
        create table if not exists giveaways (
            id          uuid        primary key default gen_random_uuid(),
            title       text        not null,
            subtitle    text,
            credits     bigint      not null check (credits > 0),
            starts_at   timestamptz not null default now(),
            ends_at     timestamptz not null,
            enabled     boolean     not null default true,
            note        text,
            created_by  text        not null default '',
            created_at  timestamptz not null default now(),
            updated_at  timestamptz not null default now()
        );
        create index if not exists giveaways_window_idx on giveaways (enabled, starts_at, ends_at);

        create table if not exists giveaway_claims (
            giveaway_id uuid        not null references giveaways(id) on delete cascade,
            account_id  uuid        not null references accounts(id) on delete cascade,
            order_id    text        not null,
            credits     bigint      not null,
            claimed_at  timestamptz not null default now(),
            primary key (giveaway_id, account_id)
        );
        create index if not exists giveaway_claims_account_idx on giveaway_claims (account_id, claimed_at desc);
        """;

    public async Task EnsureSchemaAsync()
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using (var cmd = conn.CreateCommand())
        {
            cmd.CommandText = Schema;
            await cmd.ExecuteNonQueryAsync();
        }

        // 第一次上线时种下「满月放送」；之后管理员怎么改、怎么下线都不会在重启时被覆盖。
        await using (var seed = conn.CreateCommand())
        {
            seed.CommandText = """
                insert into giveaways (title, subtitle, credits, starts_at, ends_at, enabled, note, created_by)
                select '满月放送',
                       '30 天，从一句口号到一条管线。这份 30,000 次的满月礼，给已经上路的你。',
                       30000,
                       '2026-12-25 00:00:00+08'::timestamptz,
                       '2027-01-08 23:59:59+08'::timestamptz,
                       true,
                       '上线满月 · 每个开放平台账号可领一次',
                       'system'
                where not exists (select 1 from giveaways);
                """;
            await seed.ExecuteNonQueryAsync();
        }
    }

    // ---------------------------------------------------------------- 后台鉴权

    private sealed record AdminRow(Guid Id, string Username, string Role);

    private static string Sha256Hex(string raw) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant();

    private async Task<AdminRow?> SessionAdminAsync(HttpContext ctx)
    {
        var sid = ctx.Request.Cookies[AdminCookie];
        if (string.IsNullOrEmpty(sid) || sid.Length != 64) return null;
        await using var cmd = _ds.CreateCommand(
            """
            select a.id, a.username, a.role
              from admin_sessions s join admins a on a.id = s.admin_id
             where s.sid = $1 and s.expires_at > now() and a.status = 'active'
            """);
        cmd.Parameters.AddWithValue(Sha256Hex(sid));
        await using var rd = await cmd.ExecuteReaderAsync();
        return await rd.ReadAsync() ? new AdminRow(rd.GetGuid(0), rd.GetString(1), rd.GetString(2)) : null;
    }

    private async Task AuditAsync(Guid adminId, string action, string? detail, HttpContext ctx)
    {
        try
        {
            await using var cmd = _ds.CreateCommand(
                "insert into admin_audit (admin_id, action, detail, ip) values ($1, $2, $3, $4)");
            cmd.Parameters.AddWithValue(adminId);
            cmd.Parameters.AddWithValue(action);
            cmd.Parameters.AddWithValue((object?)detail ?? DBNull.Value);
            cmd.Parameters.AddWithValue(Net.ClientIp(ctx));
            await cmd.ExecuteNonQueryAsync();
        }
        catch (NpgsqlException) { /* 审计失败不拖垮主流程 */ }
    }

    // ---------------------------------------------------------------- 工具

    private static string WindowStatus(DateTime startsAt, DateTime endsAt, DateTime now) =>
        now < startsAt ? "upcoming" : now > endsAt ? "ended" : "active";

    private static string Iso(DateTime dt) =>
        DateTime.SpecifyKind(dt, DateTimeKind.Utc).ToString("o");

    private static string? CleanText(string? raw, int max)
    {
        var s = (raw ?? "").Replace("\r\n", "\n").Replace('\r', '\n').Trim();
        if (s.Length == 0) return null;
        return s.Length > max ? s[..max] : s;
    }

    // ---------------------------------------------------------------- 用户接口

    public static void MapGiveawayApi(WebApplication app)
    {
        var self = app.Services.GetRequiredService<GiveawayApi>();
        var acc = app.Services.GetRequiredService<Accounts>();

        async Task<Accounts.AccountRow?> UserSession(HttpContext ctx)
        {
            var sid = ctx.Request.Cookies["c2h6o_sid"];
            return string.IsNullOrEmpty(sid) ? null : await acc.GetSessionAccountAsync(sid);
        }

        // ---- 当前放送 + 我的领取状态 ----
        app.MapGet("/account/giveaways", async (HttpContext ctx) =>
        {
            var who = await UserSession(ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);

            var now = DateTime.UtcNow;
            var items = new List<object>();
            await using (var cmd = self._ds.CreateCommand(
                """
                select g.id, g.title, g.subtitle, g.credits, g.starts_at, g.ends_at, g.note,
                       c.claimed_at, c.credits
                  from giveaways g
                  left join giveaway_claims c on c.giveaway_id = g.id and c.account_id = $1
                 where g.enabled = true
                 order by case when g.starts_at <= now() and g.ends_at >= now() then 0
                               when g.starts_at > now() then 1 else 2 end,
                          g.starts_at desc
                 limit 20
                """))
            {
                cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = who.Id });
                await using var rd = await cmd.ExecuteReaderAsync();
                while (await rd.ReadAsync())
                {
                    var startsAt = rd.GetDateTime(4);
                    var endsAt = rd.GetDateTime(5);
                    var claimed = !rd.IsDBNull(7);
                    items.Add(new
                    {
                        id = rd.GetGuid(0),
                        title = rd.GetString(1),
                        subtitle = rd.IsDBNull(2) ? null : rd.GetString(2),
                        credits = rd.GetInt64(3),
                        startsAt = Iso(startsAt),
                        endsAt = Iso(endsAt),
                        note = rd.IsDBNull(6) ? null : rd.GetString(6),
                        status = WindowStatus(startsAt, endsAt, now),
                        claimed,
                        claimedAt = claimed ? Iso(rd.GetDateTime(7)) : (string?)null,
                        claimedCredits = claimed ? rd.GetInt64(8) : (long?)null,
                    });
                }
            }

            long balance;
            await using (var bal = self._ds.CreateCommand(
                "select coalesce((select credits from wallet where account_id = $1), 0)"))
            {
                bal.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = who.Id });
                balance = await bal.ExecuteScalarAsync() is long l ? l : 0;
            }

            ctx.Response.Headers.CacheControl = "no-store";
            return Results.Ok(new { ok = true, serverNow = Iso(now), balance, items });
        });

        // ---- 领取：人机验证票据 + 每场每人一次 ----
        app.MapPost("/account/giveaways/{id:guid}/claim", async (Guid id, GiveawayClaimReq? req,
            Captcha captcha, HttpContext ctx) =>
        {
            var who = await UserSession(ctx);
            if (who is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);

            // 先做只读预检，避免已经领过/已结束还白白消耗一张验证票
            await using (var pre = self._ds.CreateCommand(
                """
                select g.title, g.credits, g.starts_at, g.ends_at, g.enabled,
                       exists(select 1 from giveaway_claims c where c.giveaway_id = g.id and c.account_id = $2)
                  from giveaways g where g.id = $1
                """))
            {
                pre.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
                pre.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = who.Id });
                await using var rd = await pre.ExecuteReaderAsync();
                if (!await rd.ReadAsync())
                    return Results.Json(new { error = "这场放送不存在" }, statusCode: 404);
                if (!rd.GetBoolean(4))
                    return Results.Json(new { error = "这场放送已经下线" }, statusCode: 409);
                if (rd.GetBoolean(5))
                    return Results.Json(new { error = "这场放送你已经领过了" }, statusCode: 409);
                var now = DateTime.UtcNow;
                if (now < rd.GetDateTime(2))
                    return Results.Json(new { error = "这场放送还没开始" }, statusCode: 409);
                if (now > rd.GetDateTime(3))
                    return Results.Json(new { error = "这场放送已经结束了" }, statusCode: 409);
            }

            if (!captcha.ConsumeTicket(req?.Ticket))
                return Results.Json(new { error = "人机验证没通过或已过期，请重新验证" }, statusCode: 403);

            var result = await self.ClaimAsync(who.Id, id);
            return result.State switch
            {
                "ok" => Results.Ok(new
                {
                    ok = true,
                    credits = result.Credits,
                    balance = result.Balance,
                    orderId = result.OrderId,
                    message = $"已到账 {result.Credits:N0} 次，当前余额 {result.Balance:N0} 次。",
                }),
                "already" => Results.Json(new { error = "这场放送你已经领过了" }, statusCode: 409),
                "notfound" => Results.Json(new { error = "这场放送不存在" }, statusCode: 404),
                "disabled" => Results.Json(new { error = "这场放送已经下线" }, statusCode: 409),
                "upcoming" => Results.Json(new { error = "这场放送还没开始" }, statusCode: 409),
                _ => Results.Json(new { error = "这场放送已经结束了" }, statusCode: 409),
            };
        });

        // ---------------------------------------------------------------- 后台接口

        // ---- 列表：含领取人数与已发额度 ----
        app.MapGet("/admin/api/giveaways", async (HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);

            var now = DateTime.UtcNow;
            var items = new List<object>();
            await using var cmd = self._ds.CreateCommand(
                """
                select g.id, g.title, g.subtitle, g.credits, g.starts_at, g.ends_at, g.enabled,
                       g.note, g.created_by, g.created_at, g.updated_at,
                       count(c.giveaway_id), coalesce(sum(c.credits), 0)
                  from giveaways g
                  left join giveaway_claims c on c.giveaway_id = g.id
                 group by g.id
                 order by g.created_at desc
                 limit 100
                """);
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
            {
                var startsAt = rd.GetDateTime(4);
                var endsAt = rd.GetDateTime(5);
                var enabled = rd.GetBoolean(6);
                items.Add(new
                {
                    id = rd.GetGuid(0),
                    title = rd.GetString(1),
                    subtitle = rd.IsDBNull(2) ? null : rd.GetString(2),
                    credits = rd.GetInt64(3),
                    startsAt = Iso(startsAt),
                    endsAt = Iso(endsAt),
                    enabled,
                    note = rd.IsDBNull(7) ? null : rd.GetString(7),
                    createdBy = rd.GetString(8),
                    createdAt = Iso(rd.GetDateTime(9)),
                    updatedAt = Iso(rd.GetDateTime(10)),
                    claims = rd.GetInt64(11),
                    distributed = rd.GetInt64(12),
                    status = enabled ? WindowStatus(startsAt, endsAt, now) : "disabled",
                });
            }
            ctx.Response.Headers.CacheControl = "no-store";
            return Results.Ok(new { ok = true, serverNow = Iso(now), items });
        });

        // ---- 新增一场放送 ----
        app.MapPost("/admin/api/giveaways", async (GiveawayReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);

            var title = CleanText(req.Title, 40);
            if (title is null) return Results.Json(new { error = "放送标题不能为空（最多 40 字）" }, statusCode: 400);
            var credits = req.Credits ?? 0;
            if (credits is < 1 or > MaxCredits)
                return Results.Json(new { error = "额度要在 1 到 1 亿次之间" }, statusCode: 400);
            var startsAt = (req.StartsAt ?? DateTimeOffset.UtcNow).UtcDateTime;
            if (req.EndsAt is null) return Results.Json(new { error = "请填写截止时间" }, statusCode: 400);
            var endsAt = req.EndsAt.Value.UtcDateTime;
            if (endsAt <= startsAt) return Results.Json(new { error = "截止时间必须晚于开始时间" }, statusCode: 400);

            var subtitle = CleanText(req.Subtitle, 200);
            var note = CleanText(req.Note, 300);
            var enabled = req.Enabled ?? true;

            Guid id;
            await using (var cmd = self._ds.CreateCommand(
                """
                insert into giveaways (title, subtitle, credits, starts_at, ends_at, enabled, note, created_by)
                values ($1, $2, $3, $4, $5, $6, $7, $8)
                returning id
                """))
            {
                cmd.Parameters.AddWithValue(title);
                cmd.Parameters.AddWithValue((object?)subtitle ?? DBNull.Value);
                cmd.Parameters.AddWithValue(credits);
                cmd.Parameters.AddWithValue(startsAt);
                cmd.Parameters.AddWithValue(endsAt);
                cmd.Parameters.AddWithValue(enabled);
                cmd.Parameters.AddWithValue((object?)note ?? DBNull.Value);
                cmd.Parameters.AddWithValue(me.Username);
                id = (Guid)(await cmd.ExecuteScalarAsync())!;
            }

            await self.AuditAsync(me.Id, "giveaway-create",
                $"{title} · {credits} 次 · {startsAt:O} ~ {endsAt:O} · enabled={enabled}", ctx);
            return Results.Ok(new { ok = true, id });
        });

        // ---- 修改：字段缺省表示不改；可只传 enabled 做快速上下线 ----
        app.MapPut("/admin/api/giveaways/{id:guid}", async (Guid id, GiveawayReq req, HttpContext ctx) =>
        {
            var me = await self.SessionAdminAsync(ctx);
            if (me is null) return Results.Json(new { error = "请先登录" }, statusCode: 401);

            string title;
            string? subtitle, note;
            long credits;
            DateTime startsAt, endsAt;
            bool enabled;

            await using (var get = self._ds.CreateCommand(
                """
                select title, subtitle, credits, starts_at, ends_at, enabled, note
                  from giveaways where id = $1
                """))
            {
                get.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
                await using var rd = await get.ExecuteReaderAsync();
                if (!await rd.ReadAsync())
                    return Results.Json(new { error = "这场放送不存在" }, statusCode: 404);
                title = rd.GetString(0);
                subtitle = rd.IsDBNull(1) ? null : rd.GetString(1);
                credits = rd.GetInt64(2);
                startsAt = rd.GetDateTime(3);
                endsAt = rd.GetDateTime(4);
                enabled = rd.GetBoolean(5);
                note = rd.IsDBNull(6) ? null : rd.GetString(6);
            }

            if (req.Title is not null)
            {
                title = CleanText(req.Title, 40) ?? "";
                if (title.Length == 0) return Results.Json(new { error = "放送标题不能为空（最多 40 字）" }, statusCode: 400);
            }
            if (req.Subtitle is not null) subtitle = CleanText(req.Subtitle, 200);
            if (req.Note is not null) note = CleanText(req.Note, 300);
            if (req.Credits is not null)
            {
                credits = req.Credits.Value;
                if (credits is < 1 or > MaxCredits)
                    return Results.Json(new { error = "额度要在 1 到 1 亿次之间" }, statusCode: 400);
            }
            if (req.StartsAt is not null) startsAt = req.StartsAt.Value.UtcDateTime;
            if (req.EndsAt is not null) endsAt = req.EndsAt.Value.UtcDateTime;
            if (endsAt <= startsAt) return Results.Json(new { error = "截止时间必须晚于开始时间" }, statusCode: 400);
            if (req.Enabled is not null) enabled = req.Enabled.Value;

            await using (var upd = self._ds.CreateCommand(
                """
                update giveaways
                   set title = $2, subtitle = $3, credits = $4, starts_at = $5, ends_at = $6,
                       enabled = $7, note = $8, updated_at = now()
                 where id = $1
                """))
            {
                upd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
                upd.Parameters.AddWithValue(title);
                upd.Parameters.AddWithValue((object?)subtitle ?? DBNull.Value);
                upd.Parameters.AddWithValue(credits);
                upd.Parameters.AddWithValue(startsAt);
                upd.Parameters.AddWithValue(endsAt);
                upd.Parameters.AddWithValue(enabled);
                upd.Parameters.AddWithValue((object?)note ?? DBNull.Value);
                await upd.ExecuteNonQueryAsync();
            }

            await self.AuditAsync(me.Id, "giveaway-update",
                $"{id} · {title} · {credits} 次 · {startsAt:O} ~ {endsAt:O} · enabled={enabled}", ctx);
            return Results.Ok(new { ok = true });
        });
    }

    // ---------------------------------------------------------------- 领取事务

    public sealed record ClaimResult(string State, long Credits, long Balance, string? OrderId);

    private async Task<ClaimResult> ClaimAsync(Guid accountId, Guid giveawayId)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var tx = await conn.BeginTransactionAsync();

        string title;
        long credits;
        DateTime startsAt, endsAt;
        bool enabled;

        await using (var pick = conn.CreateCommand())
        {
            pick.Transaction = tx;
            pick.CommandText = """
                select title, credits, starts_at, ends_at, enabled
                  from giveaways where id = $1 for update
                """;
            pick.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = giveawayId });
            await using var rd = await pick.ExecuteReaderAsync();
            if (!await rd.ReadAsync())
            {
                await tx.RollbackAsync();
                return new ClaimResult("notfound", 0, 0, null);
            }
            title = rd.GetString(0);
            credits = rd.GetInt64(1);
            startsAt = rd.GetDateTime(2);
            endsAt = rd.GetDateTime(3);
            enabled = rd.GetBoolean(4);
        }

        var now = DateTime.UtcNow;
        if (!enabled)
        {
            await tx.RollbackAsync();
            return new ClaimResult("disabled", 0, 0, null);
        }
        if (now < startsAt)
        {
            await tx.RollbackAsync();
            return new ClaimResult("upcoming", 0, 0, null);
        }
        if (now > endsAt)
        {
            await tx.RollbackAsync();
            return new ClaimResult("ended", 0, 0, null);
        }

        var orderId = $"GF-{now:yyyyMMdd}-{Guid.NewGuid().ToString("N")[..8].ToUpperInvariant()}";

        await using (var take = conn.CreateCommand())
        {
            take.Transaction = tx;
            take.CommandText = """
                insert into giveaway_claims (giveaway_id, account_id, order_id, credits)
                values ($1, $2, $3, $4)
                on conflict (giveaway_id, account_id) do nothing
                returning claimed_at
                """;
            take.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = giveawayId });
            take.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
            take.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = orderId });
            take.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = credits });
            if (await take.ExecuteScalarAsync() is null)
            {
                await tx.RollbackAsync();
                return new ClaimResult("already", 0, 0, null);
            }
        }

        // 写进订单表，额度页/后台订单里都能看到这笔 0 元入账。
        await using (var ord = conn.CreateCommand())
        {
            ord.Transaction = tx;
            ord.CommandText = """
                insert into orders (id, account_id, plan, fen, credits, status, channel, paid_at)
                values ($1, $2, 'giveaway', 0, $3, 'paid', $4, now())
                """;
            ord.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = orderId });
            ord.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
            ord.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = credits });
            ord.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = "放送 · " + title });
            await ord.ExecuteNonQueryAsync();
        }

        long balance;
        await using (var bump = conn.CreateCommand())
        {
            bump.Transaction = tx;
            bump.CommandText = """
                insert into wallet (account_id, credits) values ($1, $2)
                on conflict (account_id) do update
                    set credits = wallet.credits + excluded.credits, updated_at = now()
                returning credits
                """;
            bump.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
            bump.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = credits });
            balance = (long)(await bump.ExecuteScalarAsync())!;
        }

        await tx.CommitAsync();
        return new ClaimResult("ok", credits, balance, orderId);
    }
}