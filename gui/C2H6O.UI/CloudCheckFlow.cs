using System.Windows;
using System.Windows.Threading;

namespace C2H6O.UI;

/// <summary>
/// 可疑文件的三段式呈现，全部由服务端状态驱动：
///   1. analyzing 且没在上传            → 沙箱复核进度窗
///   2. analyzing 且出现“上传样本”      → 云端递交进度窗（按服务端上报的字节数画）
///   3. 跑完落到 unknown + CanDecide    → 沙箱没给出结论
/// 判定被别处处理掉（离开待决列表）时，三扇窗一起收。
/// </summary>
public static class CloudCheckFlow
{
    private sealed class Stage
    {
        public bool Deep;
    }

    private static readonly Dictionary<string, Stage> _stages = new(StringComparer.OrdinalIgnoreCase);
    private static readonly Dictionary<string, int> _analyzingPolls = new(StringComparer.OrdinalIgnoreCase);
    private static readonly HashSet<string> _scanShown = new(StringComparer.OrdinalIgnoreCase);
    private static SuspiciousScanWindow? _scan;
    private static string? _scanId;
    private static UploadWindow? _upload;
    private static string? _uploadId;
    private static DeepCheckWindow? _deep;
    private static bool _demo;

    /// <summary>这一项已经由“沙箱没给出结论”接管，主窗不再另弹决策框。</summary>
    public static bool Owns(string id) => _stages.TryGetValue(id, out var st) && st.Deep;

    public static void Observe(IReadOnlyList<PendingDto> pending, Window owner, Action? openQuarantine = null)
    {
        if (_demo) return;

        var live = new HashSet<string>(pending.Select(p => p.Id), StringComparer.OrdinalIgnoreCase);
        foreach (var gone in _stages.Keys.Where(k => !live.Contains(k)).ToList())
        {
            _stages.Remove(gone);
            _analyzingPolls.Remove(gone);
            if (Same(_scanId, gone)) CloseScan();
            if (Same(_uploadId, gone)) CloseUpload();
        }

        foreach (var item in pending)
        {
            _stages.TryGetValue(item.Id, out var stage);
            bool analyzing = string.Equals(item.Status, "analyzing", StringComparison.OrdinalIgnoreCase);
            bool uploading = analyzing && item.Reasons.Any(r => r.Contains("上传样本", StringComparison.OrdinalIgnoreCase));

            if (analyzing)
            {
                _analyzingPolls.TryGetValue(item.Id, out int polls);
                _analyzingPolls[item.Id] = polls + 1;

                if (uploading)
                {
                    // 上传阶段：沙箱窗让位给递交窗
                    _stages.TryAdd(item.Id, new Stage());
                    if (Same(_scanId, item.Id)) CloseScan();

                    if (_upload == null)
                    {
                        var w = new UploadWindow(item.FileName, item.Path, item.Sha256, item.UploadTotal) { Owner = owner };
                        _upload = w;
                        _uploadId = item.Id;
                        w.Closed += (_, _) =>
                        {
                            if (ReferenceEquals(_upload, w)) _upload = null;
                            if (Same(_uploadId, item.Id)) _uploadId = null;
                        };
                        w.Update(item.UploadBytes, item.UploadTotal);
                        w.Show();
                    }
                    else if (Same(_uploadId, item.Id))
                    {
                        _upload.Update(item.UploadBytes, item.UploadTotal);
                    }
                    continue;
                }

                // 连着两轮都还在 analyzing 才值得打断：毫秒级就能判完的文件不该闪一下窗
                if (stage == null && _scan == null && _upload == null && polls >= 2 && _scanShown.Add(item.Id))
                {
                    _stages[item.Id] = new Stage();
                    _scanId = item.Id;
                    var w = new SuspiciousScanWindow(item.FileName, item.Path, item.Sha256) { Owner = owner };
                    _scan = w;
                    w.Closed += (_, _) =>
                    {
                        if (ReferenceEquals(_scan, w)) _scan = null;
                        if (Same(_scanId, item.Id)) _scanId = null;
                    };
                    w.Show();
                }
                continue;
            }

            // 跑完了却没定性：沙箱分落在中间区、云端也没收录
            bool inconclusive = stage != null && !stage.Deep
                                && string.Equals(item.Status, "unknown", StringComparison.OrdinalIgnoreCase)
                                && item.CanDecide;

            if (inconclusive)
            {
                stage!.Deep = true;

                bool uploaded = item.Reasons.Any(r =>
                    r.Contains("上传样本", StringComparison.OrdinalIgnoreCase) ||
                    r.Contains("云端分析", StringComparison.OrdinalIgnoreCase));

                // 先把新窗显示出来再关掉旧的：关闭最后一个窗口会触发 OnLastWindowClose
                var win = new DeepCheckWindow(item.FileName, item.Path, item.Sha256, uploaded,
                    $"行为分 {item.Score} / 100 · 未达阻断线，也没到放行线", openQuarantine)
                {
                    Owner = owner
                };
                _deep = win;
                win.Closed += (_, _) => { if (ReferenceEquals(_deep, win)) _deep = null; };
                win.Show();

                CloseScan();
                CloseUpload();
                continue;
            }

            // 判定已有结果（放行/阻断）或事件被撤：进度窗不该继续挂着
            if (stage != null && !stage.Deep)
            {
                _stages.Remove(item.Id);
                _analyzingPolls.Remove(item.Id);
                CloseScan();
                CloseUpload();
            }
        }
    }

    private static bool Same(string? a, string b) => a != null && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private static void CloseScan()
    {
        var w = _scan;
        _scan = null;
        _scanId = null;
        w?.Close();
    }

    private static void CloseUpload()
    {
        var w = _upload;
        _upload = null;
        _uploadId = null;
        w?.Close();
    }

    /// <summary>走查：沙箱进度 → 云端上传 → 沙箱没给出结论。</summary>
    public static void Demo()
    {
        _demo = true;
        const string file = "OICPP-1.6.0-beta2_Setup.exe";
        const string path = @"C:\Users\ADMIN\Downloads\OICPP-1.6.0-beta2_Setup.exe";
        const string sha = "9f2c1d7a4b6e80c3f5a91d2e7b40c6f8a3d95e1b7c2f4a08d6e3b9c51f7a2d40";
        const long size = 8_808_448;

        var scan = new SuspiciousScanWindow(file, path, sha, TimeSpan.FromSeconds(1.8));
        scan.Show();

        var toUpload = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2.1) };
        toUpload.Tick += (_, _) =>
        {
            toUpload.Stop();

            var up = new UploadWindow(file, path, sha, size);
            up.Update(0, size);
            up.Show();
            scan.Close();

            long sent = 0;
            var tick = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(110) };
            tick.Tick += (_, _) =>
            {
                sent += size / 26;
                bool done = sent >= size;
                if (done) sent = size;
                up.Update(sent, size);
                if (!done) return;

                tick.Stop();
                var toDeep = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1.4) };
                toDeep.Tick += (_, _) =>
                {
                    toDeep.Stop();
                    new DeepCheckWindow(file, path, sha, uploaded: true,
                        verdictText: "行为分 26 / 100 · 未达阻断线，也没到放行线").Show();
                    up.Close();
                };
                toDeep.Start();
            };
            tick.Start();
        };
        toUpload.Start();
    }
}
