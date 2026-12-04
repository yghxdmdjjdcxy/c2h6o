using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace C2H6O.UI;

public sealed class PipeClient
{
    private const string PipePath = @"\\.\pipe\C2H6OControl";

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    // 之前用 NamedPipeClientStream.Connect(timeout)。管道实例刚好全忙时，
    // .NET 会进 WaitNamedPipe 重试循环，timeout 形同虚设 —— 控制台会一直
    // 卡在"联系不上策略服务"的等待里，安装脚本也会挂在自检上不返回。
    // 这里直接用 CreateFileW：忙就是忙，立刻拿到 ERROR_PIPE_BUSY，
    // 超时由我们自己数，多的一个毫秒都不等。
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, uint share,
        IntPtr security, uint disposition, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool WaitNamedPipeW(string name, uint timeout);

    private const uint GENERIC_READ = 0x80000000;
    private const uint GENERIC_WRITE = 0x40000000;
    private const uint OPEN_EXISTING = 3;
    private const int ERROR_PIPE_BUSY = 231;

    private static SafeFileHandle OpenPipe(int timeoutMs)
    {
        var sw = Stopwatch.StartNew();
        while (true)
        {
            var h = CreateFileW(PipePath, GENERIC_READ | GENERIC_WRITE, 0, IntPtr.Zero,
                OPEN_EXISTING, 0, IntPtr.Zero);
            if (!h.IsInvalid) return h;

            int err = Marshal.GetLastWin32Error();
            if (err != ERROR_PIPE_BUSY)
                throw new IOException($"pipe open failed ({err})");

            int left = timeoutMs - (int)sw.ElapsedMilliseconds;
            if (left <= 0) throw new TimeoutException("all pipe instances are busy");
            WaitNamedPipeW(PipePath, (uint)Math.Min(left, 500));
        }
    }

    public Task<PipeResponse?> SendAsync(PipeRequest request, CancellationToken ct = default)
        => Task.Run(() => Send(request, ct), ct);

    private static PipeResponse? Send(PipeRequest request, CancellationToken ct)
    {
        try
        {
            using var handle = OpenPipe(1500);
            using var stream = new FileStream(handle, FileAccess.ReadWrite, 4096, isAsync: false);
            using var writer = new StreamWriter(stream, new UTF8Encoding(false), 4096, leaveOpen: true)
            {
                AutoFlush = true
            };
            writer.WriteLine(JsonSerializer.Serialize(request, JsonOptions));

            var readTask = Task.Run(() =>
            {
                using var reader = new StreamReader(stream, Encoding.UTF8, false, 4096, leaveOpen: true);
                return reader.ReadLine();
            }, ct);
            if (!readTask.Wait(3000, ct)) throw new TimeoutException("no reply in 3s");
            string? line = readTask.Result;
            if (string.IsNullOrWhiteSpace(line)) return null;
            return JsonSerializer.Deserialize<PipeResponse>(line, JsonOptions);
        }
        catch (Exception ex)
        {
            Log("pipe request failed: " + ex.GetType().Name + " / " + ex.Message);
            return null;
        }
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
}
