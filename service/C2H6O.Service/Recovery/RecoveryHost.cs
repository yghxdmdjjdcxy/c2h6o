namespace C2H6O.Service.Recovery;

/// <summary>
/// 回滚的总闸。开关在配置里（图形界面「文件回滚」），关掉之后服务不再建快照，
/// 也不提供恢复入口——用户要的"能关"就是真关，不是隐藏按钮。
///
/// 快照在服务启动时后台创建一次，不阻塞策略引擎；失败只记状态，不影响开机。
/// </summary>
public static class RecoveryHost
{
    private static readonly object Gate = new();
    private static volatile string _status = "未初始化";
    private static volatile bool _enabled;
    private static bool _startedOnce;
    private static string _dataRoot = "";

    public static bool Enabled => _enabled;
    public static string Status => _status;

    public static void Apply(bool enabled, bool snapshotOnStart, int keep, string dataRoot)
    {
        lock (Gate)
        {
            _enabled = enabled;
            _dataRoot = dataRoot;
            if (!enabled)
            {
                _status = "已关闭";
                return;
            }

            if (!snapshotOnStart)
            {
                _status = "已开启（启动时不建快照）";
                return;
            }

            if (_startedOnce) return;
            _startedOnce = true;
            _status = "正在创建启动快照";
        }

        var root = _dataRoot;
        Task.Run(() =>
        {
            try
            {
                var record = Create(keep, "服务启动自动快照", root);
                _status = $"已就绪 · 最近快照 {record.CreatedAt:MM-dd HH:mm}";
            }
            catch (Exception ex)
            {
                _status = "快照失败：" + ex.Message;
                System.Diagnostics.Trace.WriteLine("recovery snapshot failed: " + ex);
            }
        });
    }

    /// <summary>手动重新开启：允许再建一次快照，而不是沿用进程内的"已建过"标记。</summary>
    public static void Reenable(bool snapshotOnStart, int keep, string dataRoot)
    {
        lock (Gate) { _startedOnce = false; }
        Apply(true, snapshotOnStart, keep, dataRoot);
    }

    public static SnapshotRecord Create(int keep, string reason, string dataRoot)
    {
        var store = new SnapshotStore(dataRoot);
        var provider = new VssSnapshotProvider(store, "C:", Math.Clamp(keep, 1, 10));
        return provider.Create(reason);
    }

    public static IReadOnlyList<SnapshotRecord> List(string dataRoot) => new SnapshotStore(dataRoot).Load();
}
