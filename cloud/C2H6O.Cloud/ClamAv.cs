using System.Net.Sockets;
using System.Text;
using Npgsql;

namespace C2H6O.Cloud;

/// <summary>
/// ClamAV 本地守护进程状态（只读）。样本扫描在 Python worker 里通过 clamd 的
/// INSTREAM 协议完成，这里只负责给管理后台提供在线状态、病毒库版本和观察模式统计。
/// </summary>
public static class ClamAv
{
    public sealed record StatusInfo(
        bool Enabled,
        bool Online,
        string Mode,
        string? Version,
        string? DbVersion,
        string? DbDate,
        DateTime? DbUpdatedAt,
        int LatencyMs,
        string? Error,
        long Scanned,
        long Hit,
        long Errors);

    private static string SocketPath =>
        string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("C2H6O_CLAMAV_SOCKET"))
            ? "/var/run/clamav/clamd.ctl"
            : Environment.GetEnvironmentVariable("C2H6O_CLAMAV_SOCKET")!;

    private static bool Enabled
    {
        get
        {
            var v = (Environment.GetEnvironmentVariable("C2H6O_CLAMAV_ENABLED") ?? "1").Trim().ToLowerInvariant();
            return v is not ("0" or "false" or "off" or "no");
        }
    }

    public static async Task<StatusInfo> StatusAsync(NpgsqlDataSource ds)
    {
        long scanned = 0, hit = 0, errors = 0;
        try
        {
            await using var cmd = ds.CreateCommand("""
                select
                  count(*) filter (where report ? 'clamav')::bigint,
                  count(*) filter (where report->'clamav'->>'status' = 'hit')::bigint,
                  count(*) filter (where report->'clamav'->>'status' in ('error','offline'))::bigint
                from samples
                """);
            await using var rd = await cmd.ExecuteReaderAsync();
            if (await rd.ReadAsync())
            {
                scanned = rd.GetInt64(0);
                hit = rd.GetInt64(1);
                errors = rd.GetInt64(2);
            }
        }
        catch
        {
            // 统计失败不影响引擎自身状态展示
        }

        if (!Enabled)
            return new StatusInfo(false, false, "observe", null, null, null, null, 0,
                "已通过 C2H6O_CLAMAV_ENABLED 关闭", scanned, hit, errors);

        var sw = System.Diagnostics.Stopwatch.StartNew();
        try
        {
            var reply = await SocketCommandAsync("zVERSION", 2500);
            sw.Stop();
            var text = (reply ?? "").Replace("\0", "").Trim();
            if (!text.StartsWith("ClamAV ", StringComparison.Ordinal))
                return new StatusInfo(true, false, "observe", null, null, null, null,
                    (int)sw.ElapsedMilliseconds, "clamd 返回异常：" + Shorten(text), scanned, hit, errors);

            var rest = text[7..].Trim();
            var parts = rest.Split('/', 3);
            var version = parts.Length > 0 ? parts[0] : null;
            var dbVersion = parts.Length > 1 ? parts[1] : null;
            var dbDate = parts.Length > 2 ? parts[2] : null;

            return new StatusInfo(true, true, "observe", version, dbVersion, dbDate,
                DbUpdatedAt(), (int)sw.ElapsedMilliseconds, null, scanned, hit, errors);
        }
        catch (Exception ex)
        {
            sw.Stop();
            return new StatusInfo(true, false, "observe", null, null, null, DbUpdatedAt(),
                (int)sw.ElapsedMilliseconds, Shorten(ex.GetBaseException().Message), scanned, hit, errors);
        }
    }

    private static DateTime? DbUpdatedAt()
    {
        DateTime? latest = null;
        foreach (var p in new[]
                 {
                     "/var/lib/clamav/daily.cvd", "/var/lib/clamav/daily.cld",
                     "/var/lib/clamav/main.cvd", "/var/lib/clamav/main.cld",
                 })
        {
            try
            {
                if (!File.Exists(p)) continue;
                var t = File.GetLastWriteTimeUtc(p);
                if (latest is null || t > latest.Value) latest = t;
            }
            catch { }
        }
        return latest;
    }

    private static async Task<string?> SocketCommandAsync(string command, int timeoutMs)
    {
        using var cts = new CancellationTokenSource(timeoutMs);
        using var sock = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
        await sock.ConnectAsync(new UnixDomainSocketEndPoint(SocketPath), cts.Token);

        var req = Encoding.UTF8.GetBytes(command + "\0");
        await sock.SendAsync(req, SocketFlags.None, cts.Token);

        var buf = new byte[512];
        var sb = new StringBuilder();
        while (sb.Length < 4096)
        {
            var n = await sock.ReceiveAsync(buf, SocketFlags.None, cts.Token);
            if (n <= 0) break;
            for (var i = 0; i < n; i++)
            {
                if (buf[i] == 0) return sb.ToString();
                sb.Append((char)buf[i]);
            }
        }
        return sb.ToString();
    }

    private static string Shorten(string s) => s.Length <= 240 ? s : s[..240];
}
