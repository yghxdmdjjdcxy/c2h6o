using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Channels;

namespace C2H6O.Service.Behavior;

/// <summary>统一行为事件：ETW、进程看护与离线回放都写这一种格式，训练脚本也读它。</summary>
public sealed class BehaviorEvent
{
    [JsonPropertyName("seq")] public long Seq { get; set; }
    [JsonPropertyName("ts")] public DateTime Timestamp { get; set; } = DateTime.UtcNow;
    [JsonPropertyName("kind")] public string Kind { get; set; } = "unknown";
    [JsonPropertyName("pid")] public uint Pid { get; set; }
    [JsonPropertyName("ppid")] public uint Ppid { get; set; }
    [JsonPropertyName("parentImage")] public string ParentImage { get; set; } = "";
    [JsonPropertyName("image")] public string Image { get; set; } = "";
    [JsonPropertyName("commandLine")] public string CommandLine { get; set; } = "";
    [JsonPropertyName("target")] public string Target { get; set; } = "";
    [JsonPropertyName("detail")] public string Detail { get; set; } = "";
    [JsonPropertyName("remoteIp")] public string RemoteIp { get; set; } = "";
    [JsonPropertyName("remotePort")] public int RemotePort { get; set; }
    [JsonPropertyName("source")] public string Source { get; set; } = "etw";
}

/// <summary>行为原始事件异步落盘：ETW 线程不能做磁盘 IO，队列满时丢弃并计数。</summary>
public sealed class BehaviorEventWriter : IDisposable
{
    private readonly string _dir;
    private readonly Channel<BehaviorEvent> _channel;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _loop;
    private long _written;
    private long _dropped;

    public long Written => Interlocked.Read(ref _written);
    public long Dropped => Interlocked.Read(ref _dropped);

    public BehaviorEventWriter(string dir)
    {
        _dir = dir;
        Directory.CreateDirectory(dir);
        _channel = Channel.CreateBounded<BehaviorEvent>(new BoundedChannelOptions(20000)
        {
            SingleReader = true,
            SingleWriter = false,
            FullMode = BoundedChannelFullMode.DropWrite,
        });
        _loop = Task.Run(LoopAsync);
    }

    public void Write(BehaviorEvent ev)
    {
        if (!_channel.Writer.TryWrite(ev))
            Interlocked.Increment(ref _dropped);
    }

    private async Task LoopAsync()
    {
        var batch = new List<BehaviorEvent>(256);
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                while (batch.Count < 256)
                {
                    if (_channel.Reader.TryRead(out var ev)) { batch.Add(ev); continue; }
                    break;
                }
                if (batch.Count == 0)
                {
                    try
                    {
                        if (!await _channel.Reader.WaitToReadAsync(_cts.Token).ConfigureAwait(false)) break;
                    }
                    catch (OperationCanceledException) { break; }
                    continue;
                }
                Flush(batch);
                batch.Clear();
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log("behavior event writer stopped: " + ex.Message);
        }
        finally
        {
            while (_channel.Reader.TryRead(out var ev)) batch.Add(ev);
            if (batch.Count > 0) Flush(batch);
        }
    }

    private void Flush(List<BehaviorEvent> batch)
    {
        try
        {
            // 按天分文件；同一批次里跨天时按事件日期分开写。
            foreach (var group in batch.GroupBy(e => e.Timestamp.ToLocalTime().ToString("yyyyMMdd")))
            {
                string path = Path.Combine(_dir, $"behavior-events-{group.Key}.jsonl");
                using var fs = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite);
                using var sw = new StreamWriter(fs);
                foreach (var ev in group)
                {
                    sw.WriteLine(JsonSerializer.Serialize(ev, BehaviorJson.Options));
                    Interlocked.Increment(ref _written);
                }
            }
        }
        catch (Exception ex)
        {
            Interlocked.Add(ref _dropped, batch.Count);
            DriverClient.Log("behavior event flush failed: " + ex.Message);
        }
    }

    public void Dispose()
    {
        _channel.Writer.TryComplete();
        _cts.Cancel();
        try { _loop.Wait(TimeSpan.FromSeconds(3)); } catch (Exception) { }
        _cts.Dispose();
    }
}

public static class BehaviorJson
{
    public static readonly JsonSerializerOptions Options = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private static readonly object Gate = new();

    public static void AppendLine(string path, object row)
    {
        try
        {
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            lock (Gate)
                File.AppendAllText(path, JsonSerializer.Serialize(row, Options) + Environment.NewLine);
        }
        catch (Exception ex)
        {
            DriverClient.Log("behavior json append failed: " + ex.Message);
        }
    }
}