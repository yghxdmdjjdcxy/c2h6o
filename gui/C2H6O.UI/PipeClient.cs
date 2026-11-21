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
            await pipe.ConnectAsync(2000, ct).ConfigureAwait(false);
            using var writer = new StreamWriter(pipe, Encoding.UTF8) { AutoFlush = true };
            using var reader = new StreamReader(pipe, Encoding.UTF8);
            await writer.WriteLineAsync(JsonSerializer.Serialize(request, JsonOptions)).ConfigureAwait(false);
            string? line = await reader.ReadLineAsync(ct).ConfigureAwait(false);
            if (string.IsNullOrWhiteSpace(line)) return null;
            return JsonSerializer.Deserialize<PipeResponse>(line, JsonOptions);
        }
        catch
        {
            return null;
        }
    }

    public Task<PipeResponse?> GetStateAsync(CancellationToken ct = default) =>
        SendAsync(new PipeRequest { Cmd = "get_state" }, ct);

    public Task<PipeResponse?> DecideAsync(string id, string decision, CancellationToken ct = default) =>
        SendAsync(new PipeRequest { Cmd = "decide", Id = id, Decision = decision }, ct);
}
