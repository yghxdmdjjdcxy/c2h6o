using Npgsql;
using NpgsqlTypes;

namespace C2H6O.Cloud;

/// <summary>Thin Postgres layer: schema bootstrap + the three queries the API needs.</summary>
public sealed class Storage : IAsyncDisposable
{
    private readonly NpgsqlDataSource _ds;

    private const string Schema = """
        create table if not exists samples (
            sha256      char(64) primary key,
            size        bigint      not null,
            status      text        not null default 'queued',
            verdict     text,
            tier        text,
            score       int,
            source      text,
            first_seen  timestamptz not null default now(),
            last_seen   timestamptz not null default now(),
            report      jsonb
        );
        alter table samples add column if not exists name text;
        alter table samples add column if not exists sandbox_status text;
        alter table samples add column if not exists sandbox_report jsonb;
        alter table samples add column if not exists sandbox_at timestamptz;
        create index if not exists samples_verdict_idx on samples (verdict);
        create index if not exists samples_status_idx  on samples (status);

        create table if not exists rule_catalog (
            name        text primary key,
            version     text        not null,
            sha256      char(64)    not null,
            size        bigint      not null,
            updated_at  timestamptz not null default now()
        );
        """;

    public Storage(CloudConfig cfg)
    {
        _ds = NpgsqlDataSource.Create(cfg.PgConn);
        DataDir = cfg.DataDir;
    }

    /// <summary>账号层复用同一个连接池，别为了几张表再开一个。</summary>
    internal NpgsqlDataSource Ds => _ds;

    /// <summary>样本与规则落盘根目录（C2H6O_DATA，默认 /data）。</summary>
    public string DataDir { get; }

    public async Task EnsureSchemaAsync()
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = Schema;
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task<bool> PingAsync()
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "select 1";
        return await cmd.ExecuteScalarAsync() is not null;
    }

    public sealed record SampleRow(
        string Sha256, string Status, string? Verdict, string? Tier, int? Score,
        string? Source, DateTime FirstSeen, DateTime LastSeen, string? Report, long Size,
        string? Name = null, string? SandboxStatus = null, string? SandboxReport = null);

    public async Task<SampleRow?> LookupAsync(string sha)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            select sha256, status, verdict, tier, score, source, first_seen, last_seen, report::text, size, name, sandbox_status, sandbox_report::text
            from samples where sha256 = $1
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = sha });

        await using var reader = await cmd.ExecuteReaderAsync();
        if (!await reader.ReadAsync()) return null;

        return new SampleRow(
            reader.GetString(0),
            reader.GetString(1),
            reader.IsDBNull(2) ? null : reader.GetString(2),
            reader.IsDBNull(3) ? null : reader.GetString(3),
            reader.IsDBNull(4) ? null : reader.GetInt32(4),
            reader.IsDBNull(5) ? null : reader.GetString(5),
            reader.GetDateTime(6),
            reader.GetDateTime(7),
            reader.IsDBNull(8) ? null : reader.GetString(8),
            reader.IsDBNull(9) ? 0L : reader.GetInt64(9),
            reader.IsDBNull(10) ? null : reader.GetString(10),
            reader.IsDBNull(11) ? null : reader.GetString(11),
            reader.IsDBNull(12) ? null : reader.GetString(12));
    }

    /// <summary>Returns false when the hash is already known (idempotent submit).</summary>
    public async Task<bool> InsertPendingAsync(string sha, long size, string source, string? name = null)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            insert into samples (sha256, size, status, source, name)
            values ($1, $2, 'queued', $3, $4)
            on conflict (sha256) do update set last_seen = now(),
                name = coalesce(nullif(excluded.name, ''), samples.name)
            returning (xmax = 0) as inserted
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = sha });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = size });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = source });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)name ?? DBNull.Value });

        var result = await cmd.ExecuteScalarAsync();
        return result is true;
    }

    /// <summary>官方构建等已知良性样本：入库即放行，不进沙箱。</summary>
    public async Task<bool> IsAllowedAsync(string sha)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "select 1 from allowlist where sha256 = $1";
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = sha });
        return await cmd.ExecuteScalarAsync() is not null;
    }

    /// <summary>按白名单直接落一条干净的终态记录。</summary>
    public async Task InsertAllowedAsync(string sha, long size, string source, string? name = null,
        string note = "")
    {
        var report = System.Text.Json.JsonSerializer.Serialize(new
        {
            engine = "allowlist",
            verdict = "clean",
            tier = "clean",
            score = 0,
            note,
            schema = "c2h6o.analysis/v1",
        });

        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = """
            insert into samples (sha256, size, status, source, name, verdict, tier, score,
                                 sandbox_status, report)
            values ($1, $2, 'done', $3, $4, 'clean', 'clean', 0, 'n/a', $5::jsonb)
            on conflict (sha256) do update
               set last_seen = now(),
                   name = coalesce(nullif(excluded.name, ''), samples.name),
                   verdict = 'clean', tier = 'clean', score = 0,
                   sandbox_status = 'n/a', report = excluded.report
            """;
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = sha });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Bigint, Value = size });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = source });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Text, Value = (object?)name ?? DBNull.Value });
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Jsonb, Value = report });
        await cmd.ExecuteNonQueryAsync();
    }

    public async Task TouchAsync(string sha)
    {
        await using var conn = await _ds.OpenConnectionAsync();
        await using var cmd = conn.CreateCommand();
        cmd.CommandText = "update samples set last_seen = now() where sha256 = $1";
        cmd.Parameters.Add(new NpgsqlParameter { NpgsqlDbType = NpgsqlDbType.Char, Value = sha });
        await cmd.ExecuteNonQueryAsync();
    }

    public async ValueTask DisposeAsync() => await _ds.DisposeAsync();
}
