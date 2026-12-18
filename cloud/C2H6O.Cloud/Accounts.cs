using System.Security.Cryptography;
using System.Text;
using Npgsql;
using NpgsqlTypes;

namespace C2H6O.Cloud;

/// <summary>
/// 开放平台的账号层：注册 / 邮箱验证 / 登录会话 / API Key。
/// 跟 samples 那套表放同一个库，但完全独立，删掉账号不影响样本库。
/// </summary>
public sealed class Accounts
{
    private readonly NpgsqlDataSource _ds;

    public Accounts(Storage storage) => _ds = storage.Ds;

    private const string Schema = """
        create table if not exists accounts (
            id             uuid primary key default gen_random_uuid(),
            email          text        not null,
            pass_hash      text        not null,
            display_name   text,
            status         text        not null default 'pending',
            created_at     timestamptz not null default now(),
            verified_at    timestamptz,
            last_login_at  timestamptz
        );
        create unique index if not exists accounts_email_idx on accounts (lower(email));

        create table if not exists email_tokens (
            token       char(64)    primary key,
            account_id  uuid        not null references accounts(id) on delete cascade,
            kind        text        not null,
            expires_at  timestamptz not null,
            used_at     timestamptz,
            created_at  timestamptz not null default now()
        );
        create index if not exists email_tokens_account_idx on email_tokens (account_id, kind);

        create table if not exists wallet (
            account_id uuid primary key references accounts(id) on delete cascade,
            credits    bigint      not null default 0,
            updated_at timestamptz not null default now()
        );

        create table if not exists api_keys (
            id            uuid primary key default gen_random_uuid(),
            account_id    uuid        not null references accounts(id) on delete cascade,
            name          text        not null,
            prefix        text        not null,
            key_hash      char(64)    not null unique,
            monthly_quota bigint      not null default 20000,
            created_at    timestamptz not null default now(),
            last_used_at  timestamptz,
            revoked_at    timestamptz
        );
        create index if not exists api_keys_account_idx on api_keys (account_id);

        create table if not exists sessions (
            sid         char(64)    primary key,
            account_id  uuid        not null references accounts(id) on delete cascade,
            expires_at  timestamptz not null,
            created_at  timestamptz not null default now(),
            ip          text,
            ua          text
        );
        create index if not exists sessions_account_idx on sessions (account_id);

        create table if not exists usage_log (
            id          bigserial primary key,
            account_id  uuid,
            key_id      uuid,
            endpoint    text        not null,
            status      int         not null,
            ts          timestamptz not null default now()
        );
        create index if not exists usage_account_ts_idx on usage_log (account_id, ts desc);
        alter table usage_log add column if not exists duration_ms int;
        alter table usage_log add column if not exists cost int;
        alter table usage_log add column if not exists request_id text;
        """;

    public async Task EnsureSchemaAsync()
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = Schema;
        await cmd.ExecuteNonQueryAsync();
    }

    // ---------------- 密码 ----------------

    private const int Pbkdf2Iterations = 120_000;

    public static string HashPassword(string password)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var key = Rfc2898DeriveBytes.Pbkdf2(password, salt, Pbkdf2Iterations, HashAlgorithmName.SHA256, 32);
        return $"pbkdf2-sha256${Pbkdf2Iterations}${Convert.ToBase64String(salt)}${Convert.ToBase64String(key)}";
    }

    public static bool VerifyPassword(string password, string stored)
    {
        var parts = stored.Split('$');
        if (parts.Length != 4 || parts[0] != "pbkdf2-sha256") return false;
        if (!int.TryParse(parts[1], out var iter) || iter is < 10_000 or > 2_000_000) return false;

        byte[] salt, expected;
        try
        {
            salt = Convert.FromBase64String(parts[2]);
            expected = Convert.FromBase64String(parts[3]);
        }
        catch
        {
            return false;
        }

        var actual = Rfc2898DeriveBytes.Pbkdf2(password, salt, iter, HashAlgorithmName.SHA256, expected.Length);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }

    // ---------------- 账号 ----------------

    public sealed record AccountRow(
        Guid Id, string Email, string PassHash, string? Name, string Status,
        DateTime CreatedAt, DateTime? VerifiedAt, DateTime? LastLoginAt);

    private static AccountRow ReadAccount(NpgsqlDataReader r) => new(
        r.GetGuid(0), r.GetString(1), r.GetString(2),
        r.IsDBNull(3) ? null : r.GetString(3),
        r.GetString(4),
        r.GetDateTime(5),
        r.IsDBNull(6) ? null : r.GetDateTime(6),
        r.IsDBNull(7) ? null : r.GetDateTime(7));

    public async Task<AccountRow?> GetByEmailAsync(string email)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select id, email, pass_hash, display_name, status, created_at, verified_at, last_login_at
            from accounts where lower(email) = lower($1) limit 1
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = email });

        await using var r = await cmd.ExecuteReaderAsync();
        return await r.ReadAsync() ? ReadAccount(r) : null;
    }

    public async Task<AccountRow?> GetByIdAsync(Guid id)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select id, email, pass_hash, display_name, status, created_at, verified_at, last_login_at
            from accounts where id = $1 limit 1
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });

        await using var r = await cmd.ExecuteReaderAsync();
        return await r.ReadAsync() ? ReadAccount(r) : null;
    }

    /// <summary>返回 null 表示邮箱已注册。</summary>
    public async Task<AccountRow?> CreateAsync(string email, string passHash, string? name)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            insert into accounts (email, pass_hash, display_name)
            values ($1, $2, $3)
            on conflict (lower(email)) do nothing
            returning id, email, pass_hash, display_name, status, created_at, verified_at, last_login_at
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = email });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = passHash });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)name ?? DBNull.Value });

        await using var r = await cmd.ExecuteReaderAsync();
        return await r.ReadAsync() ? ReadAccount(r) : null;
    }

    public async Task MarkVerifiedAsync(Guid id)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "update accounts set status = 'active', verified_at = now() where id = $1";
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task TouchLoginAsync(Guid id)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "update accounts set last_login_at = now() where id = $1";
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
        await cmd.ExecuteNonQueryAsync();
    }

    /// <summary>发信失败时回滚：只删还没验证的账号，别留个占着邮箱的死号。</summary>
    public async Task DeletePendingAsync(Guid id)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "delete from accounts where id = $1 and status = 'pending'";
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = id });
        await cmd.ExecuteNonQueryAsync();
    }

    // 入库的会话号 / 邮件令牌只存 SHA-256：库或备份被读走也拿不到能直接用的凭据。
    private static string HashToken(string raw) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant();

    // ---------------- 邮件令牌 ----------------

    public static string NewToken() => Convert.ToHexString(RandomNumberGenerator.GetBytes(32)).ToLowerInvariant();

    public async Task<string> IssueEmailTokenAsync(Guid accountId, string kind, TimeSpan ttl)
    {
        var token = NewToken();
        await using var conn = await _ds.OpenConnectionAsync();

        // 同一账号同类型的旧令牌先作废，避免点了旧链接还能用。
        // 两条语句分开执行：Npgsql 的预处理语句不接受一次多条 SQL。
        await using (var kill = conn.CreateCommand())
        {
            kill.CommandText = """
                update email_tokens set used_at = now()
                where account_id = $1 and kind = $2 and used_at is null
                """;
            kill.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
            kill.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = kind });
            await kill.ExecuteNonQueryAsync();
        }

        await using (var ins = conn.CreateCommand())
        {
            ins.CommandText = """
                insert into email_tokens (token, account_id, kind, expires_at)
                values ($1, $2, $3, now() + $4::interval)
                """;
            ins.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = HashToken(token) });
            ins.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
            ins.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = kind });
            ins.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Interval, Value = ttl });
            await ins.ExecuteNonQueryAsync();
        }

        return token;
    }

    /// <summary>校验并消费一次性令牌；无效/过期/已用返回 null。</summary>
    public async Task<Guid?> ConsumeEmailTokenAsync(string token, string kind)
    {
        if (token.Length != 64 || !token.All(Uri.IsHexDigit)) return null;

        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            update email_tokens set used_at = now()
            where token = $1 and kind = $2 and used_at is null and expires_at > now()
            returning account_id
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = HashToken(token) });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = kind });

        var v = await cmd.ExecuteScalarAsync();
        return v is Guid g ? g : null;
    }

    /// <summary>只看令牌有效不消费：用于渲染重置页，真正改密码时才消费。</summary>
    public async Task<Guid?> PeekEmailTokenAsync(string token, string kind)
    {
        if (token.Length != 64 || !token.All(Uri.IsHexDigit)) return null;

        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select account_id from email_tokens
            where token = $1 and kind = $2 and used_at is null and expires_at > now()
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = HashToken(token) });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = kind });

        var v = await cmd.ExecuteScalarAsync();
        return v is Guid g ? g : null;
    }

    // ---------------- 会话 ----------------

    public async Task<string> CreateSessionAsync(Guid accountId, string? ip, string? ua, TimeSpan ttl)
    {
        var sid = NewToken();
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            insert into sessions (sid, account_id, expires_at, ip, ua)
            values ($1, $2, now() + $3::interval, $4, $5)
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = HashToken(sid) });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Interval, Value = ttl });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)ip ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)(ua is { Length: > 300 } ? ua[..300] : ua) ?? DBNull.Value });
        await cmd.ExecuteNonQueryAsync();
        return sid;
    }

    public async Task<AccountRow?> GetSessionAccountAsync(string sid)
    {
        if (sid.Length != 64 || !sid.All(Uri.IsHexDigit)) return null;

        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select a.id, a.email, a.pass_hash, a.display_name, a.status, a.created_at, a.verified_at, a.last_login_at
            from sessions s join accounts a on a.id = s.account_id
            where s.sid = $1 and s.expires_at > now() and a.status = 'active'
            limit 1
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = HashToken(sid) });

        await using var r = await cmd.ExecuteReaderAsync();
        return await r.ReadAsync() ? ReadAccount(r) : null;
    }

    public async Task DeleteSessionAsync(string sid)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "delete from sessions where sid = $1";
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = HashToken(sid) });
        await cmd.ExecuteNonQueryAsync();
    }

    // ---------------- API Key ----------------

    public sealed record KeyRow(
        Guid Id, string Name, string Prefix, long Quota,
        DateTime CreatedAt, DateTime? LastUsedAt, DateTime? RevokedAt);

    public sealed record KeyAuth(Guid Id, Guid AccountId, string Prefix, long Quota, long Credits);

    private static string HashKey(string raw) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(raw))).ToLowerInvariant();

    /// <summary>返回（记录, 明文）。明文只在这一刻存在，之后库里只有哈希。</summary>
    public async Task<(KeyRow Row, string Plain)> CreateKeyAsync(Guid accountId, string name, long quota)
    {
        var plain = "c2h6o_sk_" + Convert.ToBase64String(RandomNumberGenerator.GetBytes(24))
            .Replace('+', 'a').Replace('/', 'b').Replace('=', 'c');
        var prefix = plain[..14];

        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            insert into api_keys (account_id, name, prefix, key_hash, monthly_quota)
            values ($1, $2, $3, $4, $5)
            returning id, name, prefix, monthly_quota, created_at, last_used_at, revoked_at
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = name });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = prefix });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = HashKey(plain) });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = quota });

        await using var r = await cmd.ExecuteReaderAsync();
        await r.ReadAsync();
        var row = new KeyRow(r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetInt64(3),
            r.GetDateTime(4), r.IsDBNull(5) ? null : r.GetDateTime(5), r.IsDBNull(6) ? null : r.GetDateTime(6));
        return (row, plain);
    }

    public async Task<List<KeyRow>> ListKeysAsync(Guid accountId)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select id, name, prefix, monthly_quota, created_at, last_used_at, revoked_at
            from api_keys where account_id = $1 order by created_at desc
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });

        var list = new List<KeyRow>();
        await using var r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync())
            list.Add(new KeyRow(r.GetGuid(0), r.GetString(1), r.GetString(2), r.GetInt64(3),
                r.GetDateTime(4), r.IsDBNull(5) ? null : r.GetDateTime(5), r.IsDBNull(6) ? null : r.GetDateTime(6)));
        return list;
    }

    public async Task<bool> RenameKeyAsync(Guid accountId, Guid keyId, string name)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            update api_keys set name = $3
            where id = $1 and account_id = $2 and revoked_at is null
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = keyId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = name });
        return await cmd.ExecuteNonQueryAsync() > 0;
    }

    /// <summary>退出其它设备：删掉除当前 sid 以外的所有会话。</summary>
    public async Task<int> DeleteOtherSessionsAsync(Guid accountId, string keepSid)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "delete from sessions where account_id = $1 and sid <> $2";
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = HashToken(keepSid) });
        return await cmd.ExecuteNonQueryAsync();
    }

    public async Task<bool> RevokeKeyAsync(Guid accountId, Guid keyId)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            update api_keys set revoked_at = now()
            where id = $1 and account_id = $2 and revoked_at is null
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = keyId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        return await cmd.ExecuteNonQueryAsync() > 0;
    }

    /// <summary>Bearer 里的用户密钥验真：查哈希、判吊销。</summary>
    public async Task<KeyAuth?> FindKeyAsync(string presented)
    {
        if (presented.Length is < 20 or > 128) return null;

        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select k.id, k.account_id, k.prefix, k.monthly_quota,
                   coalesce((select w.credits from wallet w where w.account_id = k.account_id), 0)
            from api_keys k join accounts a on a.id = k.account_id
            where k.key_hash = $1 and k.revoked_at is null and a.status = 'active'
            limit 1
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = HashKey(presented) });

        await using var r = await cmd.ExecuteReaderAsync();
        if (!await r.ReadAsync()) return null;
        return new KeyAuth(r.GetGuid(0), r.GetGuid(1), r.GetString(2), r.GetInt64(3), r.GetInt64(4));
    }

    public async Task TouchKeyAsync(Guid keyId)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "update api_keys set last_used_at = now() where id = $1";
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = keyId });
        await cmd.ExecuteNonQueryAsync();
    }

    // ---------------- 用量 ----------------

    public async Task LogUsageAsync(Guid? accountId, Guid? keyId, string endpoint, int status,
        int durationMs = 0, int cost = 0, string? requestId = null)
    {
        try
        {
            await using var conn = await _ds.OpenConnectionAsync();
            await using var cmd = conn.CreateCommand();
            cmd.CommandText = """
                insert into usage_log (account_id, key_id, endpoint, status, duration_ms, cost, request_id)
                values ($1, $2, $3, $4, $5, $6, $7)
                """;
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = (object?)accountId ?? DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = (object?)keyId ?? DBNull.Value });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = endpoint });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = status });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = durationMs });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = cost });
            cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)requestId ?? DBNull.Value });
            await cmd.ExecuteNonQueryAsync();
        }
        catch
        {
            // 记账失败不能把请求带崩
        }
    }

    /// <summary>本月已用次数，配额判定用。</summary>
    public async Task<long> MonthUsageAsync(Guid accountId)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select count(*) from usage_log
            where account_id = $1 and ts >= date_trunc('month', now())
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        var v = await cmd.ExecuteScalarAsync();
        return v is long l ? l : 0;
    }

    /// <summary>按天汇总，控制台画小柱状图用。</summary>
    public async Task<List<(DateTime Day, long Count)>> DailyUsageAsync(Guid accountId, int days)
    {
        if (days is < 1 or > 90) days = 14;

        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select date_trunc('day', ts)::date as d, count(*)
            from usage_log
            where account_id = $1 and ts >= now() - ($2 || ' days')::interval
            group by d order by d
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = days.ToString() });

        var list = new List<(DateTime, long)>();
        await using var r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync())
            list.Add((r.GetDateTime(0), r.GetInt64(1)));
        return list;
    }

    public sealed record Stats(long Today, long Month, long Ok, long Total);

    /// <summary>控制台顶部那排数字：今日、本月、成功/总数。</summary>
    public async Task<Stats> StatsAsync(Guid accountId, int days)
    {
        if (days is < 1 or > 90) days = 14;

        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select
              count(*) filter (where ts >= current_date)                          as today,
              count(*) filter (where ts >= date_trunc('month', now()))            as month,
              count(*) filter (where status < 400)                                as ok,
              count(*)
            from usage_log
            where account_id = $1 and ts >= now() - ($2 || ' days')::interval
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = days.ToString() });

        await using var r = await cmd.ExecuteReaderAsync();
        if (!await r.ReadAsync()) return new Stats(0, 0, 0, 0);
        return new Stats(r.GetInt64(0), r.GetInt64(1), r.GetInt64(2), r.GetInt64(3));
    }

    /// <summary>端点热度，控制台画分布用。</summary>
    public async Task<List<(string Endpoint, long Count)>> ByEndpointAsync(Guid accountId, int days)
    {
        if (days is < 1 or > 90) days = 14;

        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select endpoint, count(*) as n
            from usage_log
            where account_id = $1 and ts >= now() - ($2 || ' days')::interval
            group by endpoint order by n desc limit 10
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = days.ToString() });

        var list = new List<(string, long)>();
        await using var r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync()) list.Add((r.GetString(0), r.GetInt64(1)));
        return list;
    }

    public sealed record LogRow(DateTime Ts, string Endpoint, int Status, string? KeyPrefix,
        int? DurationMs, int? Cost, string? RequestId);

    public async Task<List<LogRow>> LogsAsync(Guid accountId, int limit, int offset,
        int? status = null, string? keyPrefix = null, int? days = null)
    {
        if (limit is < 1 or > 200) limit = 50;
        if (offset < 0) offset = 0;

        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select l.ts, l.endpoint, l.status, k.prefix, l.duration_ms, l.cost, l.request_id
            from usage_log l
            left join api_keys k on k.id = l.key_id
            where l.account_id = $1
              and ($4::int is null or l.status = $4)
              and ($5::text is null or k.prefix = $5)
              and ($6::int is null or l.ts >= now() - ($6 || ' days')::interval)
            order by l.ts desc
            limit $2 offset $3
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = limit });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = offset });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = (object?)status ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)keyPrefix ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = (object?)days ?? DBNull.Value });

        var list = new List<LogRow>();
        await using var r = await cmd.ExecuteReaderAsync();
        while (await r.ReadAsync())
            list.Add(new LogRow(r.GetDateTime(0), r.GetString(1), r.GetInt32(2),
                r.IsDBNull(3) ? null : r.GetString(3),
                r.IsDBNull(4) ? null : r.GetInt32(4),
                r.IsDBNull(5) ? null : r.GetInt32(5),
                r.IsDBNull(6) ? null : r.GetString(6)));
        return list;
    }

    public async Task<long> LogCountAsync(Guid accountId, int? status = null, string? keyPrefix = null, int? days = null)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select count(*)
            from usage_log l
            left join api_keys k on k.id = l.key_id
            where l.account_id = $1
              and ($2::int is null or l.status = $2)
              and ($3::text is null or k.prefix = $3)
              and ($4::int is null or l.ts >= now() - ($4 || ' days')::interval)
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = (object?)status ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)keyPrefix ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Integer, Value = (object?)days ?? DBNull.Value });
        var v = await cmd.ExecuteScalarAsync();
        return v is long l ? l : 0;
    }

    /// <summary>改密码：换哈希并把所有会话踢掉，别人手上的旧 Cookie 立刻失效。</summary>
    public async Task ChangePasswordAsync(Guid accountId, string newHash)
    {
        await using var conn = await _ds.OpenConnectionAsync();

        await using (var upd = conn.CreateCommand())
        {
            upd.CommandText = "update accounts set pass_hash = $1 where id = $2";
            upd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = newHash });
            upd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
            await upd.ExecuteNonQueryAsync();
        }

        await using (var kick = conn.CreateCommand())
        {
            kick.CommandText = "delete from sessions where account_id = $1";
            kick.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Uuid, Value = accountId });
            await kick.ExecuteNonQueryAsync();
        }
    }
}
