using System.Text;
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
                using var fs = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite);
                var sb = new StringBuilder();
                foreach (var ev in group)
                {
                    sb.Append(JsonSerializer.Serialize(ev, BehaviorJson.Options)).Append('\n');
                    Interlocked.Increment(ref _written);
                }
                BehaviorJson.AppendDurable(fs, sb.ToString());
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

    /// <summary>
    /// 追加写入并 FlushFileBuffers：断电后已返回的事件仍尽量落盘。
    /// 如果上次断电留下了半截行（没有换行结尾），先补一个换行再写，
    /// 这样后续行不会和损坏的残行粘在一起；读取端跳过无法解析的行即可。
    /// </summary>
    public static void AppendDurable(FileStream fs, string text)
    {
        lock (Gate)
        {
            // FileMode.Append 只允许纯写，Seek(-1)/ReadByte 会抛
            // "Unable seek backward ... opened in Append mode"；这里用 ReadWrite 打开并自行定位到末尾。
            fs.Seek(0, SeekOrigin.End);
            if (fs.Length > 0)
            {
                fs.Seek(-1, SeekOrigin.End);
                int last = fs.ReadByte();
                fs.Seek(0, SeekOrigin.End);
                if (last != '\n' && last != '\r') fs.WriteByte((byte)'\n');
            }
            var bytes = Encoding.UTF8.GetBytes(text);
            fs.Write(bytes, 0, bytes.Length);
            fs.Flush(flushToDisk: true);
        }
    }

    public static void AppendLine(string path, object row)
    {
        try
        {
            string? dir = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            lock (Gate)
            {
                using var fs = new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite);
                AppendDurable(fs, JsonSerializer.Serialize(row, Options) + "\n");
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log("behavior json append failed: " + ex.Message);
        }
    }
}
