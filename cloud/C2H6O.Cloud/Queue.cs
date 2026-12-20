using StackExchange.Redis;

namespace C2H6O.Cloud;

/// <summary>
/// Redis 干两件事：把待分析样本排进有序队列（score 就是文件大小，小的先出），
/// 以及保留旧的 List 队列做兼容（老版本 worker 还能继续取）。
/// </summary>
public sealed class Queue : IAsyncDisposable
{
    /// <summary>旧队列，worker 兼容期还会看一眼。</summary>
    public const string LegacyQueue = "c2h6o:samples";

    /// <summary>优先队列：ZSET，score = 字节数，取最小的那个先分析。</summary>
    public const string PriorityQueue = "c2h6o:samples:pri";

    /// <summary>云端沙箱优先队列：和静态 worker 排的是同一条队列。</summary>
    public const string SandboxQueue = "c2h6o:sandbox:pri";

    private readonly ConnectionMultiplexer _mux;

    public Queue(CloudConfig cfg)
    {
        _mux = ConnectionMultiplexer.Connect(cfg.RedisConn);
    }

    public IDatabase Db => _mux.GetDatabase();

    public Task EnqueueSampleAsync(string sha256, long size = 0) =>
        Db.SortedSetAddAsync(PriorityQueue, sha256, size);

    public Task EnqueueSandboxAsync(string sha256, long size = 0) =>
        Db.SortedSetAddAsync(SandboxQueue, sha256, size);

    /// <summary>队列里比这个文件还小的有几个——也就是它前面排着多少。</summary>
    public Task<long> DepthAheadAsync(long size) =>
        Db.SortedSetLengthAsync(PriorityQueue, double.NegativeInfinity, Math.Max(0, size - 1));

    /// <summary>整个队列的积压量。</summary>
    public Task<long> DepthAsync() =>
        Db.SortedSetLengthAsync(PriorityQueue);

    public async Task<bool> PingAsync()
    {
        try
        {
            return (await Db.PingAsync()).TotalMilliseconds >= 0;
        }
        catch
        {
            return false;
        }
    }

    public async ValueTask DisposeAsync()
    {
        await _mux.DisposeAsync();
    }
}
