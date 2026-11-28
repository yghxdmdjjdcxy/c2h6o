using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text.Json;

namespace C2H6O.Service;

public sealed class NamedPipeServer : IDisposable
{
    public const string PipeName = @"\\.\pipe\C2H6OControl";
    private readonly PolicyEngine _engine;
    private readonly CancellationTokenSource _cts = new();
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

    private async Task LoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            NamedPipeServerStream? pipe = null;
            try
            {
                pipe = NamedPipeServerStreamAcl.Create(
                    "C2H6OControl",
                    PipeDirection.InOut,
                    10,
                    PipeTransmissionMode.Byte,
                    PipeOptions.Asynchronous,
                    0,
                    0,
                    CreatePipeSecurity());

                await pipe.WaitForConnectionAsync(ct).ConfigureAwait(false);
                DriverClient.Log("control pipe client accepted");
                var client = pipe;
                _ = Task.Run(() => HandleClientAsync(client, ct), ct);
                pipe = null; // ownership moved to the handler
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                DriverClient.Log("pipe accept failed: " + ex.Message);
                await Task.Delay(250, ct).ConfigureAwait(false);
            }
            finally
            {
                pipe?.Dispose();
            }
        }
    }

    private async Task HandleClientAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        await using (pipe)
        {
            try
            {
                using var reader = new StreamReader(pipe, System.Text.Encoding.UTF8);
                using var writer = new StreamWriter(pipe, System.Text.Encoding.UTF8) { AutoFlush = true };
                string? line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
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
            catch (Exception ex)
            {
                DriverClient.Log("pipe client failed: " + ex.Message);
            }
        }
    }

    public void Dispose()
    {
        _cts.Cancel();
        try { _task?.Wait(2000); } catch { }
        _cts.Dispose();
    }
}
