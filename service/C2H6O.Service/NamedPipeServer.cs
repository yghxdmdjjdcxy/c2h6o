using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;

namespace C2H6O.Service;

public sealed class NamedPipeServer : IDisposable
{
    public const string PipeName = @"\\.\pipe\C2H6OControl";

    /// <summary>
    /// 0.5.4：管道协议改成「裸字节 + 一行 JSON」，不再用 StreamReader/StreamWriter。
    /// 旧实现有三个坑，凑在一起会让控制台永远显示「联系不上策略服务」：
    /// 1) 实例用 0 字节缓冲创建，写入必须等对端先挂起读，一排队就整条连接卡死；
    /// 2) StreamReader.ReadLineAsync 在管道上会走同步兜底，取消令牌不生效，线程被占住；
    /// 3) StreamWriter 用 Encoding.UTF8 会先写 3 字节 BOM，客户端 JsonSerializer 直接解析失败。
    /// 现在：64KB 缓冲 + ReadAsync/WriteAsync + UTF8(no BOM)，超时靠 CancellationToken 真正生效。
    /// </summary>
    private const int BufferSize = 64 * 1024;

    private static string ShortName
    {
        get
        {
            var custom = Environment.GetEnvironmentVariable("C2H6O_PIPE_NAME");
            return string.IsNullOrWhiteSpace(custom) ? "C2H6OControl" : custom!;
        }
    }

    private readonly PolicyEngine _engine;
    private CancellationTokenSource _cts = new();
    private Task? _task;
    private int _failStreak;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull
    };

    public NamedPipeServer(PolicyEngine engine)
    {
        _engine = engine;
    }

    public void Start()
    {
        DriverClient.Log("control pipe listening");
        _task = Task.Run(() => LoopAsync(_cts.Token));
    }

    /// <summary>
    /// 重新监听。LoopAsync 里的异常是异步吞掉的，管道断了外面看不出来，
    /// 控制台只会一直显示"联系不上策略服务"。这里允许把它重建。
    /// </summary>
    public void Restart()
    {
        try { _cts.Cancel(); } catch (Exception) { }
        try { _task?.Wait(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        _cts = new CancellationTokenSource();
        Start();
    }

    private static PipeSecurity CreatePipeSecurity()
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(
            new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
            PipeAccessRights.ReadWrite | PipeAccessRights.Synchronize, AccessControlType.Allow));
        return security;
    }

    // 常驻 4 个 accept 实例，接上就交给 handler，accept 本身不等 handler。
    private const int AcceptWorkers = 4;

    private async Task LoopAsync(CancellationToken ct)
    {
        var workers = new Task[AcceptWorkers];
        for (int i = 0; i < AcceptWorkers; i++)
        {
            int id = i;
            workers[i] = Task.Run(() => AcceptWorkerAsync(id, ct), ct);
        }
        try { await Task.WhenAll(workers).ConfigureAwait(false); }
        catch (OperationCanceledException) { }
    }

    private async Task AcceptWorkerAsync(int workerId, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = NamedPipeServerStreamAcl.Create(
                    ShortName,
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    BufferSize,
                    BufferSize,
                    CreatePipeSecurity());

                await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
                if (_failStreak > 0)
                {
                    DriverClient.Log($"control pipe recovered after {_failStreak} failures");
                    _failStreak = 0;
                }
                DriverClient.Log($"control pipe client connected (w{workerId})");
                var client = pipe;
                pipe = null; // ownership moved to the handler
                _ = Task.Run(() => HandleClientAsync(client, ct), CancellationToken.None);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                if (_failStreak++ % 20 == 0)
                    DriverClient.Log($"pipe accept failed (w{workerId}): " + ex.Message);
                try { await Task.Delay(1000, ct).ConfigureAwait(false); }
                catch (OperationCanceledException) { break; }
            }
            finally
            {
                pipe?.Dispose();
            }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        // 读一行最多等 8 秒；GUI 的读超时是 3 秒，这里留足余量。
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            string? line = await ReadLineAsync(pipe, timeout.Token).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(line))
                return;

            PipeResponse response;
            var started = Environment.TickCount64;
            try
            {
                var req = JsonSerializer.Deserialize<PipeRequest>(line, JsonOptions);
                DriverClient.Log($"pipe request cmd={req?.Cmd ?? "(null)"}");
                response = req == null
                    ? new PipeResponse { Ok = false, Error = "empty request" }
                    : _engine.Handle(req);
                DriverClient.Log($"pipe request cmd={req?.Cmd} done in {Environment.TickCount64 - started}ms");
            }
            catch (Exception ex)
            {
                response = new PipeResponse { Ok = false, Error = "bad json: " + ex.Message };
            }

            var body = JsonSerializer.SerializeToUtf8Bytes(response, JsonOptions);
            var payload = new byte[body.Length + 1];
            Buffer.BlockCopy(body, 0, payload, 0, body.Length);
            payload[^1] = (byte)'\n';
            await pipe.WriteAsync(payload, timeout.Token).ConfigureAwait(false);
            await pipe.FlushAsync(timeout.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            DriverClient.Log("pipe client timed out waiting for a request line");
        }
        catch (Exception ex)
        {
            DriverClient.Log("pipe client failed: " + ex.Message);
        }
        finally
        {
            try { pipe.Dispose(); } catch { }
        }
    }

    private static async Task<string?> ReadLineAsync(Stream stream, CancellationToken ct)
    {
        var buffer = new byte[BufferSize];
        int used = 0;
        while (used < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(used), ct).ConfigureAwait(false);
            if (n <= 0) break;
            used += n;
            int nl = Array.IndexOf(buffer, (byte)'\n', 0, used);
            if (nl >= 0)
            {
                used = nl;
                break;
            }
        }
        if (used <= 0) return null;
        return Encoding.UTF8.GetString(buffer, 0, used).TrimStart('\uFEFF').TrimEnd('\r');
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _task?.Wait(2000); } catch { }
        _cts.Dispose();
    }
}
