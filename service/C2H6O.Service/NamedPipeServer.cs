using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

namespace C2H6O.Service;

public sealed class NamedPipeServer : IDisposable
{
    public const string PipeName = @"\\.\pipe\C2H6OControl";
    private readonly PolicyEngine _engine;
    private CancellationTokenSource _cts = new();
    private Task? _task;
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

    private int _failStreak;

    // 常驻 4 个 accept 实例。旧版是"接一个再建一个"：某个 handler 处理慢一点，
    // 这中间就没有空闲实例，客户端 CreateFile 立刻拿到 ERROR_PIPE_BUSY，
    // .NET 的 Connect 会一直等到下一个实例出现，等不到就挂死
    // （安装脚本卡在"配置防护策略"、退出码 -1 就是这么来的）。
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
                // MaxAllowedServerInstances：不设上限。旧版写死 10，只要有几个连接卡在
                // handler 里没释放，第 11 个 CreateNamedPipe 就报 ERROR_PIPE_BUSY，
                // 之后永久失败，整个服务就再也收不到 GUI 请求。
                pipe = NamedPipeServerStreamAcl.Create(
                    "C2H6OControl",
                    PipeDirection.InOut,
                    NamedPipeServerStream.MaxAllowedServerInstances,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    0,
                    0,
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
        // 以前这里用的是服务生命周期的 token，一旦客户端连上却不发数据，
        // 这个 handler 会一直挂着，pipe 永不释放 —— 泄漏 10 个实例就把
        // 整个服务锁死（日志里的 "所有的管道范例都在使用中"）。
        using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
        timeout.CancelAfter(TimeSpan.FromSeconds(8));
        try
        {
            using var reader = new StreamReader(pipe, System.Text.Encoding.UTF8, false, 4096, leaveOpen: true);
            using var writer = new StreamWriter(pipe, System.Text.Encoding.UTF8, 4096, leaveOpen: true) { AutoFlush = true };
            string? line = await reader.ReadLineAsync(timeout.Token).ConfigureAwait(false);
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

            await writer.WriteLineAsync(JsonSerializer.Serialize(response, JsonOptions)).ConfigureAwait(false);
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

    public void Dispose()
    {
        _cts.Cancel();
        try { _task?.Wait(2000); } catch { }
        _cts.Dispose();
    }
}
