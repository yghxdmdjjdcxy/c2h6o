using Npgsql;
using NpgsqlTypes;

namespace C2H6O.Cloud;

/// <summary>
/// 额度与订单。额度是账户级的，跟 API Key 的月配额叠加使用：
/// 中间件判的是 本月已用 >= Key 月配额 + 账户余额。
///
/// 支付通道没有接入——那需要商户资质。所以现在只有两条路进额度：
/// 管理员发兑换码，或者（将来）支付回调把订单置为 paid。
/// 订单表和回调入口先留着，接支付宝/微信时只补一个验签函数。
/// </summary>
public sealed class Billing
{
    private readonly NpgsqlDataSource _ds;

    public Billing(Storage storage) => _ds = storage.Ds;

    public sealed record Plan(string Id, string Name, int Fen, long Credits, string Note, bool Free = false);

    /// <summary>回调入账结果。Already=true 表示这张单早就是 paid，属于重复回调，不该再加额度。</summary>
    public sealed record PaidResult(bool Ok, bool Already, long Credits, int Fen, string? Plan);
    public sealed record OrderRow(string Id, string Plan, int Fen, long Credits, string Status,
        string? Channel, DateTime CreatedAt, DateTime? PaidAt);

    public static readonly Plan[] Plans =
    {
        new("free",    "赛博善人", 0,      8_000, "每周领一次 · 云识别 + 云查杀合计 8000 次", true),
        new("starter",  "体验包", 900,   20_000,  "适合接进个人项目试水"),
        new("standard", "标准包", 3900,  120_000, "日常开发与小组内共用"),
        new("team",     "团队包", 19900, 800_000, "多 Key 分发、长期跑量"),
    };

    private const string Schema = """
        create table if not exists wallet (
            account_id uuid primary key references accounts(id) on delete cascade,
            credits    bigint      not null default 0,
            updated_at timestamptz not null default now()
        );

        create table if not exists orders (
            id         text        primary key,
            account_id uuid        not null references accounts(id) on delete cascade,
            plan       text        not null,
            fen        int         not null,
            credits    bigint      not null,
            status     text        not null default 'pending',
            channel    text,
            created_at timestamptz not null default now(),
            paid_at    timestamptz
        );
        create index if not exists orders_account_idx on orders (account_id, created_at desc);

        -- 免费套餐按自然周领，一周一份。period 存的是「这一周的周一」的北京日期，
        -- 唯一索引只约束 free+paid 的行，付费订单不受影响。
        alter table orders add column if not exists period text;
        drop index if exists orders_free_once_idx;
        create unique index if not exists orders_free_weekly_idx
            on orders (account_id, period) where plan = 'free' and status = 'paid';

        -- 改按周之前发过的 free 订单补上本周的键，免得同一周被重复领
        update orders
           set period = to_char(date_trunc('week', now() at time zone 'Asia/Shanghai'), 'YYYY-MM-DD')
         where plan = 'free' and status = 'paid' and period is null;

        -- 支付渠道侧的信息：平台订单号、渠道名、二维码内容（code_url）
        alter table orders add column if not exists platform_order_no text;
        alter table orders add column if not exists pay_channel text;
        alter table orders add column if not exists code_url text;

        create table if not exists redeem_codes (
            code       text        primary key,
            credits    bigint      not null,
            note       text,
            created_at timestamptz not null default now(),
            used_at    timestamptz,
            used_by    uuid        references accounts(id)
        );
        """;

    public async Task EnsureSchemaAsync()
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = Schema;
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task<long> CreditsAsync(Guid accountId)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "select coalesce((select credits from wallet where account_id = $1), 0)";
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        var v = await cmd.ExecuteScalarAsync();
        return v is long l ? l : 0;
    }

    public async Task<List<OrderRow>> OrdersAsync(Guid accountId, int limit = 20)
    {
        if (limit is < 1 or > 100) limit = 20;
        await using var conn = await _ds.OpenConnectionAsync();

        // 超过 30 分钟没付的 pending 直接标过期，界面不用再自己算
        await using (var sweep = conn.CreateCommand())
        {
            sweep.CommandText = """
                update orders set status = 'expired'
                where account_id = $1 and status = 'pending' and created_at < now() - interval '30 minutes'
                """;
            sweep.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
            await sweep.ExecuteNonQueryAsync();
        }

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select id, plan, fen, credits, status, channel, created_at, paid_at
            from orders where account_id = $1
            order by created_at desc limit $2
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = limit });

        var list = new List<OrderRow>();
        await using var r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync())
            list.Add(new OrderRow(r.GetString(0), r.GetString(1), r.GetInt32(2), r.GetInt64(3), r.GetString(4),
                r.IsDBNull(5) ? null : r.GetString(5), r.GetDateTime(6),
                r.IsDBNull(7) ? null : r.GetDateTime(7)));
        return list;
    }

    /// <summary>
    /// 免费套餐的周期键：这一周周一的北京日期。按北京时间切周，周一零点换新的一份。
    /// 中国没有夏令时，直接 UTC+8，省掉时区库。
    /// </summary>
    public static string WeekKey(DateTime? at = null)
    {
        var cn = (at ?? DateTime.UtcNow).AddHours(8);
        var dow = ((int)cn.DayOfWeek + 6) % 7;   // 周一 = 0
        return cn.Date.AddDays(-dow).ToString("yyyy-MM-dd");
    }

    /// <summary>下一次能领的时间：下周一零点（北京时间）。</summary>
    public static DateTime NextWeekStart(DateTime? at = null)
    {
        var cn = (at ?? DateTime.UtcNow).AddHours(8);
        var dow = ((int)cn.DayOfWeek + 6) % 7;
        return cn.Date.AddDays(7 - dow).AddHours(-8);   // 转回 UTC
    }

    /// <summary>同档位 30 分钟内已有一张未支付订单就复用它，避免用户连点刷出一屏废单。</summary>
    public async Task<OrderRow?> PendingOrderAsync(Guid accountId, string planId)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select id, plan, fen, credits, status, channel, created_at, paid_at
            from orders
            where account_id = $1 and plan = $2 and status = 'pending'
              and created_at >= now() - interval '30 minutes'
            order by created_at desc limit 1
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = planId });

        await using var r = await cmd.ExecuteReaderAsync();
        if (!await r.ReadAsync()) return null;
        return new OrderRow(r.GetString(0), r.GetString(1), r.GetInt32(2), r.GetInt64(3), r.GetString(4),
            r.IsDBNull(5) ? null : r.GetString(5), r.GetDateTime(6),
            r.IsDBNull(7) ? null : r.GetDateTime(7));
    }

    /// <summary>取消未支付订单。已支付/已过期的返回 false。</summary>
    public async Task<bool> CancelOrderAsync(Guid accountId, string orderId)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            update orders set status = 'cancelled'
            where account_id = $1 and id = $2 and status = 'pending'
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = orderId });
        return await cmd.ExecuteNonQueryAsync() > 0;
    }

    /// <summary>下单只产生一条 pending 记录，不动额度——钱没到之前不能先给货。
    /// 0 元套餐例外：没有支付这一步，直接置 paid 并把额度打进钱包，北京时间的自然周里只给一份。</summary>
    public async Task<OrderRow?> CreateOrderAsync(Guid accountId, string planId)
    {
        var plan = Plans.FirstOrDefault(p => p.Id == planId);
        if (plan is null) return null;

        var id = $"CH-{DateTime.UtcNow:yyyyMMdd}-{Random.Shared.Next(0x100000, 0xFFFFFF):X}";

        await using var conn = await _ds.OpenConnectionAsync();

        if (plan.Free)
        {
            var period = WeekKey();
            await using var tx = await conn.BeginTransactionAsync();

            await using var take = conn.CreateCommand();
            take.Transaction = tx;
            take.CommandText = """
                insert into orders (id, account_id, plan, fen, credits, status, channel, paid_at, period)
                values ($1, $2, $3, 0, $4, 'paid', 'free', now(), $5)
                """;
            take.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = id });
            take.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
            take.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = plan.Id });
            take.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = plan.Credits });
            take.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = period });
            try
            {
                await take.ExecuteNonQueryAsync();
            }
            catch (PostgresException ex) when (ex.SqlState == PostgresErrorCodes.UniqueViolation)
            {
                // 这一周已经领过了，索引挡下来的
                await tx.RollbackAsync();
                return null;
            }

            await using var bump = conn.CreateCommand();
            bump.Transaction = tx;
            bump.CommandText = """
                insert into wallet (account_id, credits) values ($1, $2)
                on conflict (account_id) do update
                    set credits = wallet.credits + excluded.credits, updated_at = now()
                """;
            bump.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
            bump.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = plan.Credits });
            await bump.ExecuteNonQueryAsync();

            await tx.CommitAsync();
            return new OrderRow(id, plan.Id, 0, plan.Credits, "paid", "free", DateTime.UtcNow, DateTime.UtcNow);
        }

        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            insert into orders (id, account_id, plan, fen, credits, status)
            values ($1, $2, $3, $4, $5, 'pending')
            returning created_at
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = id });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = plan.Id });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = plan.Fen });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = plan.Credits });
        var created = (DateTime)(await cmd.ExecuteScalarAsync())!;

        return new OrderRow(id, plan.Id, plan.Fen, plan.Credits, "pending", null, created, null);
    }

    /// <summary>这个账户本周（北京时间自然周）领过免费套餐没有。</summary>
    public async Task<bool> HasFreeOrderThisWeekAsync(Guid accountId)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select 1 from orders
            where account_id = $1 and plan = 'free' and status = 'paid' and period = $2
            limit 1
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = WeekKey() });
        return await cmd.ExecuteScalarAsync() is not null;
    }

    /// <summary>核销兑换码：同一个事务里标记已用 + 加额度，避免并发双花。</summary>
    public async Task<(bool Ok, string Error, long Credits)> RedeemAsync(Guid accountId, string rawCode)
    {
        var code = (rawCode ?? "").Trim().ToUpperInvariant();
        if (code.Length is < 8 or > 40) return (false, "兑换码格式不对", 0);

        await using var conn = await _ds.OpenConnectionAsync();
        await using var tx = await conn.BeginTransactionAsync();

        await using var pick = conn.CreateCommand();
        pick.Transaction = tx;
        pick.CommandText = """
            update redeem_codes set used_at = now(), used_by = $1
            where code = $2 and used_at is null
            returning credits
            """;
        pick.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        pick.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = code });
        var picked = await pick.ExecuteScalarAsync();
        if (picked is not long add)
        {
            await tx.RollbackAsync();
            return (false, "兑换码无效，或者已经被用过了", 0);
        }

        await using var bump = conn.CreateCommand();
        bump.Transaction = tx;
        bump.CommandText = """
            insert into wallet (account_id, credits) values ($1, $2)
            on conflict (account_id) do update
                set credits = wallet.credits + excluded.credits, updated_at = now()
            returning credits
            """;
        bump.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        bump.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = add });
        var total = (long)(await bump.ExecuteScalarAsync())!;

        await tx.CommitAsync();
        return (true, "", total);
    }

    /// <summary>
    /// 支付回调入账：同一事务里把订单置 paid + 钱包加额度。
    /// 用 status in ('pending','expired') 做原子闸门，重复回调第二次更新不到行 → Already。
    /// 额度只认订单行里的 credits，回调里带什么都不采信。
    /// </summary>
    public async Task<PaidResult> MarkPaidAsync(string orderId, string channel)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var tx = await conn.BeginTransactionAsync();

        Guid accountId;
        long credits;
        int fen;
        string plan;

        await using (var upd = conn.CreateCommand())
        {
            upd.Transaction = tx;
            upd.CommandText = """
                update orders set status = 'paid', paid_at = now(), channel = $2
                where id = $1 and status in ('pending', 'expired')
                returning account_id, credits, fen, plan
                """;
            upd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = orderId });
            upd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = channel });

            await using var r = await upd.ExecuteReaderAsync();
            if (!await r.ReadAsync())
            {
                await r.DisposeAsync();

                await using var q = conn.CreateCommand();
                q.Transaction = tx;
                q.CommandText = "select status, credits, fen, plan from orders where id = $1";
                q.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = orderId });

                string? st = null;
                long qCredits = 0;
                int qFen = 0;
                string? qPlan = null;
                await using (var qr = await q.ExecuteReaderAsync())
                {
                    if (await qr.ReadAsync())
                    {
                        st = qr.GetString(0);
                        qCredits = qr.GetInt64(1);
                        qFen = qr.GetInt32(2);
                        qPlan = qr.GetString(3);
                    }
                }

                await tx.RollbackAsync();
                if (st is null) return new PaidResult(false, false, 0, 0, null);
                if (st == "paid") return new PaidResult(true, true, qCredits, qFen, qPlan);
                return new PaidResult(false, false, 0, 0, null);   // cancelled 等状态：钱到了但不给货，留给人工
            }

            accountId = r.GetGuid(0);
            credits = r.GetInt64(1);
            fen = r.GetInt32(2);
            plan = r.GetString(3);
        }

        await using (var bump = conn.CreateCommand())
        {
            bump.Transaction = tx;
            bump.CommandText = """
                insert into wallet (account_id, credits) values ($1, $2)
                on conflict (account_id) do update
                    set credits = wallet.credits + excluded.credits, updated_at = now()
                """;
            bump.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
            bump.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = credits });
            await bump.ExecuteNonQueryAsync();
        }

        await tx.CommitAsync();
        return new PaidResult(true, false, credits, fen, plan);
    }

    /// <summary>把平台返回的订单号/渠道/二维码内容记到订单上，方便对账与补单。</summary>
    public async Task SetPayInfoAsync(string orderId, string? platformOrderNo, string? payChannel, string? codeUrl)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            update orders set
                platform_order_no = coalesce($2, platform_order_no),
                pay_channel       = coalesce($3, pay_channel),
                code_url          = coalesce($4, code_url)
            where id = $1
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = orderId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)platformOrderNo ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)payChannel ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)codeUrl ?? DBNull.Value });
        await cmd.ExecuteNonQueryAsync();
    }

    public sealed record OrderPayInfo(string Id, string Status, int Fen, long Credits, string? PlatformOrderNo, string? CodeUrl, string? PayChannel);

    /// <summary>取一张属于该账户的订单，带支付渠道字段。找不到返回 null。</summary>
    public async Task<OrderPayInfo?> OrderPayInfoAsync(Guid accountId, string orderId)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select id, status, fen, credits, platform_order_no, code_url, pay_channel
            from orders where id = $1 and account_id = $2
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = orderId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        await using var r = await cmd.ExecuteReaderAsync();
        if (!await r.ReadAsync()) return null;
        return new OrderPayInfo(r.GetString(0), r.GetString(1), r.GetInt32(2), r.GetInt64(3),
            r.IsDBNull(4) ? null : r.GetString(4), r.IsDBNull(5) ? null : r.GetString(5),
            r.IsDBNull(6) ? null : r.GetString(6));
    }

    /// <summary>生成兑换码，只有内置令牌能调。</summary>
    public async Task<string> IssueCodeAsync(long credits, string? note)
    {
        const string alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        var code = "C2H6O-" + string.Concat(Enumerable.Range(0, 4).Select(_ => alphabet[Random.Shared.Next(alphabet.Length)]))
                   + "-" + string.Concat(Enumerable.Range(0, 4).Select(_ => alphabet[Random.Shared.Next(alphabet.Length)]));

        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "insert into redeem_codes (code, credits, note) values ($1, $2, $3)";
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = code });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = credits });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)note ?? DBNull.Value });
        await cmd.ExecuteNonQueryAsync();
        return code;
    }
}
