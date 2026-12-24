namespace C2H6O.Service.Recovery;

/// <summary>
/// 回滚的总闸。开关在配置里（图形界面「文件回滚」），关掉之后服务不再建快照，
/// 也不提供恢复入口——用户要的"能关"就是真关，不是隐藏按钮。
///
/// 快照在服务启动时后台创建一次，不阻塞策略引擎；VSS 不可用时自动降级为文件快照
/// （只复制桌面/文档/图片/下载等用户内容目录），避免因为系统 COM 组件损坏整条链路失效。
/// </summary>
public static class RecoveryHost
{
    private static readonly object Gate = new();
    private static volatile string _status = "未初始化";
    private static volatile bool _enabled;
    private static bool _startedOnce;
    private static bool _creating;
    private static string _dataRoot = "";

    public static bool Enabled => _enabled;
    public static string Status => _status;
    public static bool Creating => _creating;

    public static void Apply(bool enabled, bool snapshotOnStart, int keep, string dataRoot)
    {
        bool shouldStart = false;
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

            if (!_startedOnce)
            {
                _startedOnce = true;
                shouldStart = true;
            }
        }

        if (shouldStart) RequestSnapshot(keep, "服务启动自动快照", dataRoot);
    }

    /// <summary>手动重新开启：允许再建一次快照，而不是沿用进程内的"已建过"标记。</summary>
    public static void Reenable(bool snapshotOnStart, int keep, string dataRoot)
    {
        lock (Gate) { _startedOnce = false; }
        Apply(true, snapshotOnStart, keep, dataRoot);
    }

    /// <summary>后台请求一次快照。重复点击不会叠加创建任务。</summary>
    public static bool RequestSnapshot(int keep, string reason, string dataRoot)
    {
        lock (Gate)
        {
            if (!_enabled) return false;
            if (_creating) return false;
            _creating = true;
            _status = "正在创建启动快照";
        }

        var root = dataRoot;
        Task.Run(() =>
        {
            try
            {
                var record = Create(keep, reason, root);
                _status = _enabled ? Describe(record) : "已关闭";
                System.Diagnostics.Trace.WriteLine($"recovery snapshot ready: {record.Id} kind={record.Kind} files={record.FileCount}");
            }
            catch (Exception ex)
            {
                _status = "快照失败：" + ex.Message;
                System.Diagnostics.Trace.WriteLine("recovery snapshot failed: " + ex);
            }
            finally
            {
                lock (Gate) { _creating = false; }
            }
        });
        return true;
    }

    /// <summary>优先 VSS；失败自动降级为文件快照。</summary>
    public static SnapshotRecord Create(int keep, string reason, string dataRoot, IReadOnlyList<string>? roots = null)
    {
        var store = new SnapshotStore(dataRoot);
        string vssError;
        try
        {
            return new VssSnapshotProvider(store, "C:", keep).Create(reason);
        }
        catch (Exception ex)
        {
            vssError = ex.Message;
        }

        try
        {
            var record = new FileSnapshotProvider(store, keep, (done, total, current) =>
            {
                if (_enabled) _status = $"正在创建文件快照 {done}/{total}";
            }).Create(reason, roots, vssError);
            return record;
        }
        catch (Exception fileEx)
        {
            throw new SnapshotException($"卷影快照不可用（{vssError}）；文件快照也失败（{fileEx.Message}）", fileEx);
        }
    }

    public static string Describe(SnapshotRecord record)
    {
        string kind = string.Equals(record.Kind, "files", StringComparison.OrdinalIgnoreCase) ? "文件快照" : "VSS 快照";
        string fallback = string.Equals(record.Kind, "files", StringComparison.OrdinalIgnoreCase) &&
                          !string.IsNullOrWhiteSpace(record.FallbackReason)
            ? "（VSS 不可用，已自动降级）"
            : "";
        string count = record.FileCount > 0
            ? $" · {record.FileCount} 个文件 / {record.TotalBytes / 1024.0 / 1024.0:F1} MB{(record.Truncated ? "（已截断）" : "")}"
            : "";
        return $"已就绪 · 最近快照 {record.CreatedAt:MM-dd HH:mm} · {kind}{fallback}{count}";
    }

    public static IReadOnlyList<SnapshotRecord> List(string dataRoot) =>
        new SnapshotStore(dataRoot).Load().OrderByDescending(x => x.CreatedAt).ToList();

    public static SnapshotRecord? Latest(string dataRoot) => List(dataRoot).FirstOrDefault();

    /// <summary>按最近一次快照生成恢复预演，不写任何文件。</summary>
    public static bool TryBuildLatestPlan(
        string dataRoot,
        out SnapshotRecord? snapshot,
        out RestorePlan? plan,
        out string error)
    {
        snapshot = Latest(dataRoot);
        plan = null;
        error = "";
        if (snapshot is null)
        {
            error = "还没有可用快照，请先点“立即建快照”或重启策略服务。";
            return false;
        }
        if (string.IsNullOrWhiteSpace(snapshot.DeviceObject) || !Directory.Exists(snapshot.DeviceObject))
        {
            error = "最近一次快照的内容已不可访问（可能已被系统清理），请重新建快照。";
            return false;
        }

        var fs = new PhysicalRecoveryFileSystem();
        var options = new RestoreOptions();
        var targets = RestorePlanner.TargetsFromSnapshot(snapshot, fs);
        if (targets.Count == 0)
        {
            error = "快照里没有可恢复的用户文件（只备份桌面、文档、图片、下载等目录，且跳过可执行文件）。";
            return false;
        }

        plan = RestorePlanner.Build(snapshot, targets, options, fs);
        return true;
    }

    /// <summary>执行最近一次快照的恢复：覆盖前留反悔包，写完校验哈希。</summary>
    public static bool TryRestoreLatest(
        string dataRoot,
        out SnapshotRecord? snapshot,
        out RestorePlan? plan,
        out RestoreReport? report,
        out string error)
    {
        report = null;
        bool built = TryBuildLatestPlan(dataRoot, out snapshot, out plan, out error);
        if (!built || plan is null) return false;
        if (plan.RestoreCount == 0)
        {
            error = "";
            return true;
        }
        var fs = new PhysicalRecoveryFileSystem();
        report = new RestoreExecutor(fs).Execute(plan, dataRoot, apply: true);
        if (report.Failed > 0)
            error = $"{report.Failed} 个文件恢复失败，详情见恢复结果。";
        return true;
    }
}
