using StackExchange.Redis;

namespace C2H6O.Cloud;

/// <summary>Redis 只干一件事：把待分析样本的哈希排进队列，worker 用 BRPOP 取。</summary>
public sealed class Queue : IAsyncDisposable
{
    public const string SampleQueue = "c2h6o:samples";

    private readonly ConnectionMultiplexer _mux;

    public Queue(CloudConfig cfg)
    {
        _mux = ConnectionMultiplexer.Connect(cfg.RedisConn);
    }

    public IDatabase Db => _mux.GetDatabase();

    public Task EnqueueSampleAsync(string sha256) =>
        Db.ListLeftPushAsync(SampleQueue, sha256);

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
