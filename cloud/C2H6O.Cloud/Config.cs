using System.Text.Json;

namespace C2H6O.Cloud;

/// <summary>All runtime knobs come from env vars so the systemd unit can own them.</summary>
public sealed record CloudConfig(
    string PgConn,
    string RedisConn,
    string DataDir,
    string RulesDir,
    string Token,
    string BaseUrl,
    int MaxSampleMb)
{
    public static CloudConfig FromEnv()
    {
        static string E(string key, string fallback) =>
            Environment.GetEnvironmentVariable(key) is { Length: > 0 } v ? v : fallback;

        var cfg = new CloudConfig(
            E("C2H6O_PG", "Host=127.0.0.1;Port=5432;Database=c2h6o;Username=c2h6o;Password=c2h6o"),
            E("C2H6O_REDIS", "redis://127.0.0.1:6379/0"),
            E("C2H6O_DATA", "/data"),
            E("C2H6O_RULES", "/data/rules"),
            E("C2H6O_TOKEN", ""),
            E("C2H6O_BASE_URL", "http://127.0.0.1:8080"),
            int.TryParse(E("C2H6O_MAX_SAMPLE_MB", "24"), out var mb) ? mb : 24);

        if (string.IsNullOrWhiteSpace(cfg.Token))
            throw new InvalidOperationException("C2H6O_TOKEN 未设置：拒绝以无鉴权模式启动");

        foreach (var dir in new[] { cfg.DataDir, cfg.RulesDir, Path.Combine(cfg.DataDir, "samples") })
            Directory.CreateDirectory(dir);

        return cfg;
    }
}

public static class Json
{
    public static readonly JsonSerializerOptions Web = new(JsonSerializerDefaults.Web);
}

/// <summary>Rows we surface to clients; keep the wire shape small and stable.</summary>
public sealed record LookupRequest(string Sha256);
