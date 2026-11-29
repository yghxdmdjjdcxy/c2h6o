using System.IO;
using System.IO.Pipes;
using System.Text;
using System.Text.Json;

namespace C2H6O.UI;

public sealed class PipeClient
{
    private const string PipeName = "C2H6OControl";
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true
    };

    public async Task<PipeResponse?> SendAsync(PipeRequest request, CancellationToken ct = default)
    {
        try
        {
            using var pipe = new NamedPipeClientStream(".", PipeName, PipeDirection.InOut, PipeOptions.Asynchronous);
            await pipe.ConnectAsync(1000, ct).ConfigureAwait(false);
            using var writer = new StreamWriter(pipe, Encoding.UTF8) { AutoFlush = true };
            using var reader = new StreamReader(pipe, Encoding.UTF8);
            await writer.WriteLineAsync(JsonSerializer.Serialize(request, JsonOptions)).ConfigureAwait(false);
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(3));
            using var linked = CancellationTokenSource.CreateLinkedTokenSource(ct, timeout.Token);
            string? line = await reader.ReadLineAsync(linked.Token).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(line)) return null;
            return JsonSerializer.Deserialize<PipeResponse>(line, JsonOptions);
        }
        catch (Exception ex)
        {
            Log("pipe request failed: " + ex.Message);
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
