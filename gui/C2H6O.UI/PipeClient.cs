using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace C2H6O.UI;

public sealed class PipeClient
{
    private const string DefaultPipeName = "C2H6OControl";

    private static string PipeName
    {
        get
        {
            var custom = Environment.GetEnvironmentVariable("C2H6O_PIPE_NAME");
            return string.IsNullOrWhiteSpace(custom) ? DefaultPipeName : custom!;
        }
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    // 0.5.4：改成重叠 I/O + 裸字节收发。
    // 旧写法 CreateFileW(flags=0) + FileStream(isAsync:false) 打开同步句柄，
    // 对端是 PipeOptions.Asynchronous，写进去的请求根本投递不到；
    // 服务端 8 秒超时收不到一行，控制台每分钟重连都石沉大海。
    // 实测：同步客户端 6 秒都收不到；异步客户端 0 毫秒送达。
    public Task<PipeResponse?> SendAsync(PipeRequest request, CancellationToken ct = default) =>
        SendAsync(request, 3, ct);

    /// <summary>timeoutSeconds：网络类命令（病毒库检查/下载）比本地查询慢得多，单独放宽。</summary>
    public async Task<PipeResponse?> SendAsync(PipeRequest request, int timeoutSeconds, CancellationToken ct = default)
    {
        try
        {
            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            connectCts.CancelAfter(TimeSpan.FromMilliseconds(1500));

            using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(connectCts.Token).ConfigureAwait(false);

            using var ioCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            ioCts.CancelAfter(TimeSpan.FromSeconds(Math.Max(1, timeoutSeconds)));

            var body = JsonSerializer.SerializeToUtf8Bytes(request, JsonOptions);
            var payload = new byte[body.Length + 1];
            Buffer.BlockCopy(body, 0, payload, 0, body.Length);
            payload[^1] = (byte)'\n';
            await pipe.WriteAsync(payload, ioCts.Token).ConfigureAwait(false);
            await pipe.FlushAsync(ioCts.Token).ConfigureAwait(false);

            string? line = await ReadLineAsync(pipe, ioCts.Token).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(line)) return null;
            return JsonSerializer.Deserialize<PipeResponse>(line, JsonOptions);
        }
        catch (OperationCanceledException)
        {
            Log($"pipe request failed: TimeoutException / no reply in {timeoutSeconds}s");
            return null;
        }
        catch (Exception ex)
        {
            Log("pipe request failed: " + ex.GetType().Name + " / " + ex.Message);
            return null;
        }
    }

    private static async Task<string?> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new byte[256 * 1024];
        int used = 0;
        while (used < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(used), ct).ConfigureAwait(false);
            if (n <= 0) break;
            used += n;
            int nl = Array.IndexOf(buffer, (byte)'\n', 0, used);
            if (nl >= 0) { used = nl; break; }
        }
        if (used <= 0) return null;
        // 老服务端 StreamWriter 会带 BOM，削掉再反序列化。
        return Encoding.UTF8.GetString(buffer, 0, used).TrimStart('\uFEFF').TrimEnd('\r');
    }

    private static void Log(string message)
    {
        try
        {
            string dir = @"C:\C2H6O\data";
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "ui.log"),
                $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {message}{Environment.NewLine}");
        }
        catch { }
    }

    public Task<PipeResponse?> GetStateAsync(CancellationToken ct = default) =>
        SendAsync(new PipeRequest { Cmd = "get_state" }, ct);

    public Task<PipeResponse?> DecideAsync(string id, string decision, CancellationToken ct = default) =>
        SendAsync(new PipeRequest { Cmd = "decide", Id = id, Decision = decision }, ct);

    /// <summary>判定在弹窗计时结束时已被服务端自动处理，或条目已被清理——这不是错误，刷新界面即可。</summary>
    public static bool IsResolvedRace(string? error) =>
        string.Equals(error, "item is not waiting for a decision", StringComparison.OrdinalIgnoreCase) ||
        string.Equals(error, "pending item not found", StringComparison.OrdinalIgnoreCase);
}
