using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;
using System.Threading.Tasks;

namespace C2H6O.UI;

public partial class MainWindow : Window
{
    private readonly PipeClient _pipe = new();
    private readonly ScreenGuard _screenGuard;
    private readonly DispatcherTimer _timer;
    private bool _refreshing;
    private bool _promptOpen;
    private bool _settingsLoaded;
    private DateTime _lastToggleAt = DateTime.MinValue;
    private StateDto? _lastState;
    private readonly HashSet<string> _alerted = new(StringComparer.OrdinalIgnoreCase);
    private ThreatAlertWindow? _alertWindow;

    // 弹窗节流：同一种事不能每轮轮询都提醒一次，否则用户会条件反射地关掉它。
    private readonly Dictionary<string, DateTime> _lastPopup = new();
    private ProtectionAlertWindow? _protectionWindow;
    private NoticeWindow? _noticeWindow;
    private int _offlineStreak;

    // 扫描/病毒库的“上次已知状态”，用来识别状态切换而不是每帧都当成新事件
    private bool _scanTracked;
    private string _scanSeenKey = "";
    private string _defsNotifiedVersion = "";
    private string _defsStaleDay = "";

    public MainWindow()
    {
        InitializeComponent();
        _screenGuard = new ScreenGuard(_pipe);
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        Loaded += async (_, _) =>
        {
            SelectPage("home");
            if (Onboarding.ShouldShow())
            {
                var onboarding = new OnboardingWindow(Onboarding.FindRescuePath()) { Owner = this };
                onboarding.ShowDialog();
            }
            await RefreshAsync();
            _timer.Start();
            _screenGuard.Start();
        };
        StateChanged += (_, _) =>
            RootBorder.Margin = WindowState == WindowState.Maximized ? new Thickness(7) : new Thickness(0);
        Closed += (_, _) => _timer.Stop();
    }

    private async Task RefreshAsync()
    {
        if (_refreshing) return;
        _refreshing = true;
        try
        {
            var stateTask = _pipe.GetStateAsync();
            var finished = await Task.WhenAny((Task)stateTask, Task.Delay(TimeSpan.FromSeconds(5)));
            if (!ReferenceEquals(finished, stateTask))
            {
                ApplyOffline();
                return;
            }
            var resp = await stateTask;
            if (resp?.State == null)
            {
                ApplyOffline();
                return;
            }
            _lastState = resp.State;
            ApplyState(resp.State);
            MaybeAlert(resp.State);
        }
        catch
        {
            ApplyOffline();
        }
        finally
        {
            _refreshing = false;
        }
    }

    private void ApplyOffline()
    {
        var diag = ServiceDiagnostics.Collect();

        HeroTitle.Text = "联系不上策略服务";
        HeroSubtitle.Text = diag.Summary + "\n没有状态可读，防护处于 fail-open：拦不住，也不记录。";
        HeroShield.Fill = Bad();
        HeroEngineText.Text = "引擎 未运行";
        HeroServiceText.Text = "服务 离线";
        RailEngineText.Text = "未运行";
        RailEngineText.Foreground = Dim();
        RailServiceText.Text = "离线";
        RailServiceText.Foreground = Bad();
        HeroServiceText.Foreground = Bad();
        ModePillText.Text = "服务离线";
        ModePillText.Foreground = Bad();
        ModePill.Background = BadSoft();
        VerdictSubtitle.Text = "策略服务未连接";
        QuarantineSubtitle.Text = "策略服务未连接，读不到隔离区";
        EngineChipText.Text = "未运行";
        EngineChipText.Foreground = Dim();
        EngineChip.Background = Panel2();
        EventEmpty.Text = "策略服务未连接，读不到事件。\n\n—— 诊断 ——\n" + diag.Detail;
        EventEmpty.Visibility = Visibility.Visible;
        ScanPhaseText.Text = "策略服务未连接";
        SetRing(0);
        ScanPercentText.Text = "—";
        HeroScoreText.Text = "—";
        HeroScoreText.Foreground = Bad();
        HeroScoreLabel.Text = "/ 100";
        ProtectionLine.Text = "读不到防护能力明细";
        ProtectionLine.Foreground = Dim();

        _offlineStreak++;
        if (_offlineStreak >= 3) MaybeOfflineAlert(diag);
    }

    /// <summary>连不上服务本身就该是模态：这段时间里没有任何东西在拦执行。</summary>
    private void MaybeOfflineAlert(ServiceDiagnostics.Result diag)
    {
        if (_protectionWindow != null) return;
        if (!CanPopup("service-offline", TimeSpan.FromMinutes(30))) return;
        MarkPopup("service-offline");

        var issue = new ProtectionIssue
        {
            Label = "策略服务没有响应",
            Detail = string.IsNullOrWhiteSpace(diag.Summary) ? "管道 \\\\.\\pipe\\C2H6OControl 连不上" : diag.Summary,
            Critical = true
        };

        _protectionWindow = new ProtectionAlertWindow(
            "防护已停止",
            "控制台连不上策略服务。在它回来之前，看护和处置都不生效：程序照常启动，事件也不记录。",
            new[] { issue },
            "重新连接",
            () => { _lastToggleAt = DateTime.MinValue; _ = RefreshAsync(); },
            "稍后提醒",
            "C2H6O · 连续 3 次读取失败 · " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"))
        { Owner = this };
        _protectionWindow.Closed += (_, _) => _protectionWindow = null;
        ShowMain();
        _protectionWindow.Show();
    }

    /// <summary>
    /// 实时防护自动命中（不是用户点出来的）才弹告警，每条事件只弹一次。
    /// 用户自己点了“阻止”的不再通知，否则等于把人刚做完的决定复述一遍。
    /// </summary>
    private void MaybeAlert(StateDto s)
    {
        if (_alertWindow != null) return;

        foreach (var item in s.Pending)
        {
            if (!string.Equals(item.Status, "blocked", StringComparison.OrdinalIgnoreCase)) continue;
            if (!string.IsNullOrWhiteSpace(item.Decision)) continue;
            if (_alerted.Contains(item.Id)) continue;

            var q = s.Quarantine.FirstOrDefault(x => string.Equals(x.Id, item.Id, StringComparison.OrdinalIgnoreCase));
            if (q == null) continue;   // 没真正隔离就先不打扰

            if (_alerted.Count > 400) _alerted.Clear();
            _alerted.Add(item.Id);

            // 隔离区路径和原路径相同 = 文件被占用、移动失败，只能等重启收尾
            var rebootRequired = string.Equals(q.QuarantinePath, q.OriginalPath, StringComparison.OrdinalIgnoreCase);
            _alertWindow = new ThreatAlertWindow(item, q, rebootRequired) { Owner = this };
            _alertWindow.Closed += (_, _) => _alertWindow = null;
            _alertWindow.Show();
            break;
        }
    }

    /// <summary>
    /// 扫描结束给一条结果通知。一秒一轮的轮询会漏掉短扫描的“正在扫描”阶段，
    /// 所以判据用 FinishedText 的变化，而不是 Active 的下降沿。
    /// </summary>
    private void TrackScan(ScanDto? scan)
    {
        if (scan == null) return;
        string key = $"{scan.StartedText}|{scan.FinishedText}|{scan.Total}|{scan.Phase}";

        if (!_scanTracked)
        {
            _scanTracked = true;
            if (scan.HasRun && !scan.Active) _scanSeenKey = key;
            return;
        }
        if (scan.Active || !scan.HasRun) return;
        if (string.Equals(key, _scanSeenKey, StringComparison.Ordinal)) return;

        _scanSeenKey = key;
        ShowScanToast(scan);
    }

    private void ShowScanToast(ScanDto scan)
    {
        bool failed = scan.Phase.StartsWith("failed", StringComparison.OrdinalIgnoreCase);
        bool empty = scan.Phase.StartsWith("empty", StringComparison.OrdinalIgnoreCase);

        if (failed)
        {
            ToastService.Show(ToastKind.Warning, "扫描中断了",
                $"{scan.Root} · {scan.Phase} · 只看到 {scan.Index} / {scan.Total} 个文件，后面的没扫。",
                "重新扫描", () => RepeatScan(scan.Root), 12, "scan");
            return;
        }

        if (empty)
        {
            ToastService.Show(ToastKind.Info, "扫描范围为空",
                $"{scan.Root} 下面没有可扫描的文件。", null, null, 6, "scan");
            return;
        }

        string suffix = $"共 {scan.Total} 个文件 · 用时 {scan.ElapsedSeconds:F0}s";

        if (scan.Malicious > 0)
        {
            ToastService.Show(ToastKind.Error, $"扫描完成：{scan.Malicious} 个恶意文件",
                $"{suffix} · 可疑 {scan.Suspicious}。命中记录在扫描页，可直接处置。",
                "查看命中", () => { ShowMain(); SelectNav("scan"); }, 14, "scan");
            return;
        }

        if (scan.Suspicious > 0)
        {
            ToastService.Show(ToastKind.Warning, $"扫描完成：{scan.Suspicious} 个文件可疑",
                $"{suffix} · 没有确认的恶意文件，可疑项需要人工看一眼。",
                "查看命中", () => { ShowMain(); SelectNav("scan"); }, 12, "scan");
            return;
        }

        ToastService.Show(ToastKind.Success, "扫描完成，未发现威胁",
            $"{suffix} · 全部干净{(scan.CacheSkipped > 0 ? $"（跳过已知良好 {scan.CacheSkipped} 个）" : "")}。",
            null, null, 6, "scan");
    }

    private async void RepeatScan(string root)
    {
        var resp = string.IsNullOrWhiteSpace(root)
            ? await _pipe.SendAsync(new PipeRequest { Cmd = "scan_defaults" })
            : await _pipe.SendAsync(new PipeRequest { Cmd = "scan_path", Path = root });
        if (resp?.Ok == false)
            ToastService.Show(ToastKind.Error, "扫描没能启动", resp.Error ?? "策略服务拒绝了这次请求。", null, null, 8, "scan");
        await RefreshAsync();
    }

    /// <summary>病毒库相关的两类提示：有新版可装、库太旧该查。都按版本/日期去重。</summary>
    private void TrackDefs(DefsDto? d)
    {
        if (d == null) return;

        if (d.UpdateAvailable && !string.IsNullOrWhiteSpace(d.LatestVersion) &&
            !string.Equals(d.LatestVersion, _defsNotifiedVersion, StringComparison.OrdinalIgnoreCase))
        {
            _defsNotifiedVersion = d.LatestVersion;
            string current = string.IsNullOrWhiteSpace(d.Version) ? "未安装" : d.Version;
            ToastService.Show(ToastKind.Info, "有新的病毒库",
                $"服务器上是 {d.LatestVersion}，本机是 {current}。",
                "立即更新", () => { _ = InstallDefsAsync(); }, 14, "defs-update");
        }

        if (DateTime.TryParse(d.Generated, out var generated))
        {
            int days = (int)(DateTime.Now.Date - generated.Date).TotalDays;
            if (days < 7) return;

            string today = DateTime.Now.ToString("yyyy-MM-dd");
            if (string.Equals(_defsStaleDay, today, StringComparison.Ordinal)) return;
            _defsStaleDay = today;

            ToastService.Show(ToastKind.Warning, $"病毒库已经 {days} 天没更新",
                "过期特征库抓不到新样本，建议现在向服务器核对一次。",
                "检查更新", () => { _ = CheckDefsAsync(); }, 12, "defs-stale");
        }
    }

    /// <summary>
    /// 只有“关键链路真的没了”才用模态：看护进程停了、扫描引擎没加载。
    /// 沙箱没装、云查没开这类降级在首页写清楚就够了，不值得打断用户。
    /// </summary>
    private void MaybeProtectionAlert(StateDto s)
    {
        if (_protectionWindow != null) return;

        var issues = new List<ProtectionIssue>();
        bool watchdogDown = false;

        foreach (var item in s.Protection?.Items ?? new List<CapabilityDto>())
        {
            if (item.Ok) continue;
            if (string.Equals(item.Key, "watchdog", StringComparison.OrdinalIgnoreCase))
            {
                watchdogDown = true;
                issues.Add(new ProtectionIssue
                {
                    Label = "用户态进程看护已停止",
                    Detail = item.Detail,
                    Critical = true
                });
            }
            else if (string.Equals(item.Key, "engine", StringComparison.OrdinalIgnoreCase))
            {
                issues.Add(new ProtectionIssue
                {
                    Label = "本地扫描引擎没有加载",
                    Detail = item.Detail,
                    Critical = true
                });
            }
        }

        if (issues.Count == 0) return;
        if (!CanPopup("protection-gap", TimeSpan.FromHours(6))) return;
        MarkPopup("protection-gap");

        string headline = watchdogDown ? "实时防护已经停摆" : "防护能力缺了一块";
        string body = watchdogDown
            ? "看护进程不在就没有事件源：新程序启动不会被发现，自然也不会被拦。"
            : "扫描引擎没加载，所有判定都会退化成“不知道”，门禁只能放行。";

        _protectionWindow = new ProtectionAlertWindow(headline, body, issues, "打开策略页",
            () => { ShowMain(); SelectNav("policy"); }, "稍后提醒",
            $"C2H6O · 防护能力 {s.Protection?.Score ?? 0}/100 · {DateTime.Now:yyyy-MM-dd HH:mm:ss}")
        { Owner = this };
        _protectionWindow.Closed += (_, _) => _protectionWindow = null;
        ShowMain();
        _protectionWindow.Show();
    }

    private bool CanPopup(string key, TimeSpan gap) =>
        !_lastPopup.TryGetValue(key, out var last) || DateTime.Now - last > gap;

    private void MarkPopup(string key) => _lastPopup[key] = DateTime.Now;

    private void ShowMain()
    {
        if (WindowState == WindowState.Minimized) WindowState = WindowState.Normal;
        if (!IsVisible) Show();
        Activate();
    }

    private void ShowNotice(NoticeKind kind, string headline, string body, string? detail = null,
        string? primaryText = null, Action? onPrimary = null)
    {
        if (_noticeWindow != null)
        {
            _noticeWindow.Close();
            _noticeWindow = null;
        }

        var notice = new NoticeWindow(kind, headline, body, detail, primaryText, onPrimary) { Owner = this };
        _noticeWindow = notice;
        notice.Closed += (_, _) =>
        {
            if (ReferenceEquals(_noticeWindow, notice)) _noticeWindow = null;
        };
        ShowMain();
        notice.Show();
    }

    /// <summary>隔离区 / 告警里的「误报上报」：把样本原文件上传到云端沙箱实际运行复核。</summary>
    private void ReportFp_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button button || button.CommandParameter is not string id) return;
        var item = _lastState?.Quarantine.FirstOrDefault(x => x.Id == id);
        if (item is null) return;
        new FalsePositiveWindow(item) { Owner = this }.ShowDialog();
    }

    /// <summary>用户判定误报后把隔离文件放回去。成功给通知，失败必须说清楚卡在哪一步。</summary>
    private async void Restore_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button button || button.CommandParameter is not string id) return;

        var item = _lastState?.Quarantine.FirstOrDefault(x => x.Id == id);
        string name = item?.FileName ?? "这个文件";

        var confirm = MessageBox.Show(this,
            $"把 {name} 放回原位置，并把这个哈希写进允许清单？\n\n" +
            "如果它确实是误报，这是对的；如果它真的有问题，之后不会再因为同一个哈希拦它。",
            "恢复隔离文件", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "restore_quarantine", Id = id }, 15);
        if (resp?.Ok == true)
        {
            ToastService.Show(ToastKind.Success, "已恢复文件",
                $"{name} 已回到 {item?.OriginalPath}，哈希已加入允许清单。", null, null, 7, "restore");
        }
        else
        {
            ShowNotice(NoticeKind.Error, "没能恢复这个文件",
                $"{name} 仍然留在隔离区。",
                resp?.Error ?? "策略服务没有响应，可以稍后再试一次。",
                "打开隔离区", () => OpenFolder(@"C:\C2H6O\quarantine"));
        }
        await RefreshAsync();
    }

    private void ApplyState(StateDto s)
    {        _offlineStreak = 0;
        ModePillText.Text = s.Mode == "block" ? "block 模式" : "audit 模式";
        ModePillText.Foreground = s.Mode == "block" ? Accent() : Warn();
        ModePill.Background = s.Mode == "block" ? AccentSoft() : WarnSoft();
        VersionText.Text = "v" + s.Version;

        // 防护能力按六条链路的真实可用性算分，"服务在线"不再等于满分
        var prot = s.Protection;
        int score = prot?.Score ?? 0;
        if (prot != null && prot.Items.Count > 0)
        {
            HeroScoreText.Text = score.ToString();
            HeroScoreText.Foreground = score >= 90 ? Accent() : score >= 70 ? Warn() : Bad();
            HeroScoreLabel.Text = $"/ 100 · {prot.Grade}";
            ProtectionLine.Text = string.Join("   ", prot.Items.Select(i => $"{i.Mark} {i.Label}"));
            ProtectionLine.ToolTip = string.Join("\n", prot.Items.Select(i => $"{i.Mark} {i.Label}（{i.Weight}）：{i.Detail}"));
            ProtectionLine.Foreground = score >= 90 ? Accent() : score >= 70 ? Warn() : Bad();
        }
        else
        {
            HeroScoreText.Text = "—";
            HeroScoreLabel.Text = "/ 100";
            ProtectionLine.Text = "";
        }

        if (s.Mode == "block")
        {
            if (score >= 90)
            {
                HeroTitle.Text = "此设备已受保护";
                HeroSubtitle.Text = "看护在跑：未知程序一启动就会被判定，恶意进程当场终止，文件移入隔离区。";
                HeroShield.Fill = Accent();
            }
            else
            {
                HeroTitle.Text = $"防护能力 {score} / 100";
                HeroSubtitle.Text = (prot?.Summary ?? "状态未知") + "。看护在跑，缺的那几条链路界面不会替它遮。";
                HeroShield.Fill = score >= 70 ? Warn() : Bad();
            }
        }
        else
        {
            HeroTitle.Text = "防护在观察模式";
            HeroSubtitle.Text = score > 0
                ? $"只记录不处置（能力 {score}/100），切到 block 模式才会终止进程。"
                : "只记录不处置，切到 block 模式才会终止进程。";
            HeroShield.Fill = Warn();
        }

        HeroEngineText.Text = "引擎 用户态";
        HeroEngineText.Foreground = Accent();
        HeroServiceText.Text = "服务 在线";
        RailEngineText.Text = "用户态";
        RailEngineText.Foreground = Accent();
        RailServiceText.Text = "在线";
        RailServiceText.Foreground = Accent();
        RailVersionText.Text = "v" + s.Version;
        HeroServiceText.Foreground = Accent();

        // 判定页列出所有仍可处置的条目：实时门禁拦截（analysing/unknown）和扫描命中（scan_*）。
        // 扫描命中由 DecideScanFinding 同步处置，不再依赖已结束的等待者；已完成条目 CanDecide=false 自动移出。
        var waiting = s.Pending.Where(x => x.CanDecide).ToList();
        int gateWaiting = waiting.Count(x => !x.Status.StartsWith("scan_", StringComparison.OrdinalIgnoreCase));
        int scanWaiting = waiting.Count - gateWaiting;

        StatEvents.Text = s.Stats.TotalEvents.ToString("N0");
        StatBlocked.Text = s.Stats.BlockedEvents.ToString("N0");
        StatPending.Text = waiting.Count.ToString();
        NavVerdictCount.Text = waiting.Count.ToString();
        HomeEventHint.Text = s.Recent.Count == 0 ? "事件会实时出现在这里" : $"最近 {s.Recent.Count} 条";

        EventList.ItemsSource = s.Recent;
        EventEmpty.Visibility = s.Recent.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        VerdictSubtitle.Text = waiting.Count == 0
            ? "当前没有需要人工裁决的文件"
            : gateWaiting > 0 && scanWaiting > 0
                ? $"{gateWaiting} 个实时拦截等待裁决（超时 {s.PromptTimeoutSeconds} 秒后默认阻止） · {scanWaiting} 个扫描命中等待处置"
                : gateWaiting > 0
                    ? $"{gateWaiting} 个文件等待裁决 · 超时 {s.PromptTimeoutSeconds} 秒后默认阻止"
                    : $"{scanWaiting} 个扫描命中等待处置 · 选择“阻止”会移入隔离区";
        PendingList.ItemsSource = waiting;
        EmptyPending.Visibility = waiting.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        QuarantineSubtitle.Text = s.Quarantine.Count == 0
            ? "样本已移出原路径"
            : $"{s.Quarantine.Count} 个样本 · C:\\C2H6O\\quarantine";
        QuarantineList.ItemsSource = s.Quarantine;
        EmptyQuarantine.Visibility = s.Quarantine.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        EngineChipText.Text = "运行中";
        EngineChipText.Foreground = Accent();
        EngineChip.Background = AccentSoft();

        AboutText.Text =
            $"版本 {s.Version}（C2H6O.UI）\n" +
            "策略服务 C2H6OAgent（LocalSystem）· 纯用户态，不加载内核驱动\n" +
            "控制管道 \\\\.\\pipe\\C2H6OControl · 数据目录 C:\\C2H6O\n" +
            $"内置引擎 {s.SignatureVersion} · Defender {(s.DefenderAvailable ? "可用" : "不可用")}";

        if (!_settingsLoaded)
        {
            TimeoutBox.Text = s.PromptTimeoutSeconds.ToString();
            _settingsLoaded = true;
        }

        ApplyScan(s.Scan);
        ApplyModels(s);
        ApplyDefs(s);
        SyncToggles(s);
        TrackScan(s.Scan);
        TrackDefs(s.Defs);
        MaybeProtectionAlert(s);

        // 可疑文件的两段式呈现：analyzing 显示扫描进度，跑完没结论转「需要进一步检查」
        CloudCheckFlow.Observe(s.Pending, this, () => SelectNav("quarantine"));

        if (!_promptOpen)
        {
            var pending = s.Pending.FirstOrDefault(x => x.CanDecide && x.Decision != "observe" && !x.Status.StartsWith("scan_", StringComparison.Ordinal) && !CloudCheckFlow.Owns(x.Id));
            if (pending != null)
            {
                _promptOpen = true;
                var dialog = new DecisionDialog(pending, s.PromptTimeoutSeconds, _pipe) { Owner = this };
                dialog.Closed += async (_, _) =>
                {
                    _promptOpen = false;
                    await RefreshAsync();
                };
                dialog.Show();
            }
        }
    }

    private void ApplyScan(ScanDto? scan)
    {
        if (scan == null || !scan.HasRun)
        {
            ScanPhaseText.Text = "选择一种扫描方式";
            ScanFileText.Text = "尚未开始";
            ScanDetailText.Text = "点右上角开始一次快速查杀，或只扫一个文件。";
            ScanIndexText.Text = "0 / 0";
            ScanMaliciousText.Text = "0";
            ScanSuspiciousText.Text = "0";
            ScanRuleText.Text = "0";
            ScanMlText.Text = "0";
            ScanCacheText.Text = "0";
            ScanElapsedText.Text = "—";
            SetRing(0);
            ScanPercentText.Text = "0%";
            ScanFindings.ItemsSource = null;
            ScanEmpty.Visibility = Visibility.Visible;
            return;
        }

        bool failed = scan.Phase.StartsWith("failed", StringComparison.OrdinalIgnoreCase);
        bool empty = scan.Phase.StartsWith("empty", StringComparison.OrdinalIgnoreCase);
        ScanPhaseText.Text = scan.Active ? "正在扫描" : failed ? "扫描中断" : empty ? "扫描范围为空" : "扫描完成";
        ScanPercentText.Text = scan.Percent + "%";
        SetRing(scan.Percent);
        ScanIndexText.Text = scan.CountText;
        ScanMaliciousText.Text = scan.Malicious.ToString();
        ScanSuspiciousText.Text = scan.Suspicious.ToString();
        ScanRuleText.Text = scan.RuleHitFiles.ToString();
        ScanMlText.Text = scan.MlFlagged.ToString();
        ScanCacheText.Text = scan.CacheSkipped.ToString();
        ScanElapsedText.Text = scan.ElapsedSeconds.ToString("F0") + "s";

        ScanFileText.Text = string.IsNullOrEmpty(scan.CurrentName)
            ? (scan.Active ? "正在枚举文件…" : string.IsNullOrEmpty(scan.Root) ? "扫描" : scan.Root)
            : scan.CurrentName;
        ScanDetailText.Text = scan.Active
            ? scan.CurrentPath
            : failed || empty
                ? "中断：" + scan.Phase
                : $"{scan.Root} · 干净 {scan.Clean} · 可疑 {scan.Suspicious} · 恶意 {scan.Malicious} · 失败 {scan.Failed}";

        ScanFindings.ItemsSource = scan.Findings;
        ScanEmpty.Visibility = scan.Findings.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ScanFindingsHint.Text = scan.Findings.Count == 0
            ? "只有可疑和恶意会列在这里"
            : $"最近 {scan.Findings.Count} 条命中";
    }

    private void ApplyModels(StateDto s)
    {
        MlToggle.IsChecked = s.MlEnabled;
        string source = s.MlWeightsFromDisk ? "磁盘权重" : "内置手调权重";
        MlCaption.Text = string.IsNullOrEmpty(s.MlModel)
            ? "基线模型，等待策略服务加载"
            : $"{s.MlModel} · {s.MlFeatureCount} 维特征 · {source} · 阈值 65";
        RuleChipText.Text = s.RuleCount == 0 ? "未加载" : $"{s.RuleCount} 条";
        RuleChip.Background = s.RuleCount == 0 ? BadSoft() : AccentSoft();
        RuleChipText.Foreground = s.RuleCount == 0 ? Bad() : Accent();
        CacheChipText.Text = $"{s.GoodCacheCount} 个";
        CacheChip.Background = s.GoodCacheCount == 0 ? Panel2() : AccentSoft();
        CacheChipText.Foreground = s.GoodCacheCount == 0 ? Dim() : Accent();
        RuleCaption.Text = s.RuleCount == 0
            ? @"规则目录为空，检查 C:\C2H6O\rules"
            : $"YARA 子集 · {s.RuleVersion} · 命中即计入扫描结论";
        if (RollbackCaption != null && !string.IsNullOrWhiteSpace(s.RollbackStatus))
            RollbackCaption.Text = s.RollbackStatus;
        if (RecoveryStatusText != null)
            RecoveryStatusText.Text = string.IsNullOrWhiteSpace(s.RollbackStatus)
                ? (s.RollbackEnabled ? "等待服务状态" : "已关闭")
                : s.RollbackStatus;
        bool canUseRecovery = !_recoveryBusy && s.RollbackEnabled;
        if (RecoverySnapshotBtn != null) RecoverySnapshotBtn.IsEnabled = canUseRecovery;
        if (RecoveryPlanBtn != null) RecoveryPlanBtn.IsEnabled = canUseRecovery;
        if (RecoveryApplyBtn != null) RecoveryApplyBtn.IsEnabled = canUseRecovery;
        if (RecoveryUndoBtn != null) RecoveryUndoBtn.IsEnabled = canUseRecovery;
    }

    private void ApplyDefs(StateDto s)
    {
        var d = s.Defs ?? new DefsDto();
        if (DefsVersionText == null) return;
        string ver = string.IsNullOrWhiteSpace(d.Version) ? "未安装" : d.Version;
        DefsVersionText.Text = $"{ver} · {d.Hashes} 个哈希 / {d.Patterns} 条特征 / {d.Rules} 条规则";
        var parts = new List<string>();
        if (!string.IsNullOrWhiteSpace(d.Message)) parts.Add(d.Message);
        if (!string.IsNullOrWhiteSpace(d.InstalledAt)) parts.Add("安装于 " + d.InstalledAt);
        if (d.UpdateAvailable) parts.Add("服务器上有 " + d.LatestVersion);
        if (!string.IsNullOrWhiteSpace(d.LastCheck)) parts.Add("上次检查 " + d.LastCheck);
        DefsCaption.Text = parts.Count == 0 ? "尚未检查更新" : string.Join(" · ", parts);
        if (DefsInstallBtn != null) DefsInstallBtn.IsEnabled = !_defsBusy;
        if (DefsCheckBtn != null) DefsCheckBtn.IsEnabled = !_defsBusy;
    }

    private bool _defsBusy;
    private bool _recoveryBusy;

    private async void DefsCheck_Click(object sender, RoutedEventArgs e) => await CheckDefsAsync();

    private async Task CheckDefsAsync()
    {
        if (_defsBusy) return;
        _defsBusy = true;
        if (DefsCaption != null) DefsCaption.Text = "正在向服务器核对版本…";
        if (DefsCheckBtn != null) DefsCheckBtn.IsEnabled = false;
        try
        {
            var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "defs_check" }, 60);
            if (resp?.State != null) ApplyState(resp.State);

            // 有新版本时，ApplyState → TrackDefs 已经弹过“有新的病毒库”，这里不再叠一条
            bool hasUpdate = resp?.State?.Defs?.UpdateAvailable == true;
            if (resp?.Ok == false)
                ToastService.Show(ToastKind.Error, "检查更新失败", resp.Error ?? "策略服务没有给出原因。", null, null, 8, "defs-check");
            else if (!hasUpdate)
                ToastService.Show(ToastKind.Success, "病毒库已是最新",
                    $"本机 {resp?.State?.Defs?.Version ?? "—"}，服务器上没有更高的版本。", null, null, 6, "defs-check");
        }
        finally
        {
            _defsBusy = false;
            await RefreshAsync();
        }
    }

    private async void DefsInstall_Click(object sender, RoutedEventArgs e)
    {
        if (MessageBox.Show(this, "下载并安装最新病毒库？安装过程会替换本机特征库，扫描服务不停。",
                "病毒库更新", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes) return;
        await InstallDefsAsync();
    }

    /// <summary>下载安装走同一条路：按钮、通知里的“立即更新”都调它，避免两份行为。</summary>
    private async Task InstallDefsAsync()
    {
        if (_defsBusy) return;
        _defsBusy = true;
        if (DefsCaption != null) DefsCaption.Text = "下载中，完成后会自动热加载…";
        if (DefsInstallBtn != null) DefsInstallBtn.IsEnabled = false;
        try
        {
            var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "defs_install" }, 120);
            if (resp?.State != null) ApplyState(resp.State);

            if (resp?.Ok == true)
                ToastService.Show(ToastKind.Success, "病毒库已更新",
                    $"现在是 {resp.State?.Defs?.Version ?? "新版本"}，已热加载，不用重启。", null, null, 7, "defs-install");
            else
                ToastService.Show(ToastKind.Error, "病毒库更新没有完成",
                    resp?.Error ?? resp?.Message ?? "策略服务没有返回结果。", null, null, 10, "defs-install");
        }
        finally
        {
            _defsBusy = false;
            await RefreshAsync();
        }
    }

    private void SyncToggles(StateDto s)
    {
        if ((DateTime.UtcNow - _lastToggleAt).TotalSeconds < 3) return;
        ModeToggle.IsChecked = s.Mode == "block";
        SandboxToggle.IsChecked = s.AutoSandbox;
        PreScanToggle.IsChecked = s.PreScanWithDefender;
        if (MlToggle != null) MlToggle.IsChecked = s.MlEnabled;
        if (RollbackToggle != null) RollbackToggle.IsChecked = s.RollbackEnabled;
    }

    /// <summary>进度环用几何路径绘制，按百分比给出精确弧长。</summary>
    private void SetRing(double percent)
    {
        if (double.IsNaN(percent) || percent <= 0.4)
        {
            ScanRing.Data = null;
            return;
        }
        const double size = 140;
        const double stroke = 8;
        double radius = (size - stroke) / 2;
        double cx = size / 2, cy = size / 2;
        double sweep = Math.Min(359.9, percent * 3.6);
        double endX = cx + radius * Math.Sin(sweep * Math.PI / 180);
        double endY = cy - radius * Math.Cos(sweep * Math.PI / 180);
        var figure = new PathFigure
        {
            StartPoint = new Point(cx, cy - radius),
            IsClosed = false,
            IsFilled = false
        };
        figure.Segments.Add(new ArcSegment
        {
            Point = new Point(endX, endY),
            Size = new Size(radius, radius),
            SweepDirection = SweepDirection.Clockwise,
            IsLargeArc = sweep > 180,
            IsStroked = true
        });
        var geometry = new PathGeometry();
        geometry.Figures.Add(figure);
        ScanRing.Data = geometry;
        ScanRing.Width = size;
        ScanRing.Height = size;
    }

    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not ToggleButton clicked || clicked.Tag is not string tag) return;
        foreach (var nav in new[] { NavHome, NavScan, NavVerdict, NavQuarantine, NavHistory, NavPolicy, NavTools })
            nav.IsChecked = ReferenceEquals(nav, clicked);
        SelectPage(tag);
    }

    private void SelectPage(string tag)
    {
        PageHome.Visibility = tag == "home" ? Visibility.Visible : Visibility.Collapsed;
        PageScan.Visibility = tag == "scan" ? Visibility.Visible : Visibility.Collapsed;
        PageVerdict.Visibility = tag == "verdict" ? Visibility.Visible : Visibility.Collapsed;
        PageQuarantine.Visibility = tag == "quarantine" ? Visibility.Visible : Visibility.Collapsed;
        PageHistory.Visibility = tag == "history" ? Visibility.Visible : Visibility.Collapsed;
        PagePolicy.Visibility = tag == "policy" ? Visibility.Visible : Visibility.Collapsed;
        PageTools.Visibility = tag == "tools" ? Visibility.Visible : Visibility.Collapsed;

        if (tag == "history") _ = LoadHistoryAsync();
    }

    /// <summary>
    /// 历史只读：查询、展示，不落文件也不给导出入口。
    /// </summary>
    private async Task LoadHistoryAsync()
    {
        string filter = HistorySearch.Text.Trim();
        HistoryCountText.Text = "查询中…";
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "history_query", Value = filter }, 15);
        if (resp?.History is null)
        {
            HistoryList.ItemsSource = null;
            HistoryEmpty.Text = resp?.Error is { Length: > 0 } err ? "查询失败：" + err : "策略服务没有响应，历史读不到。";
            HistoryEmpty.Visibility = Visibility.Visible;
            HistoryCountText.Text = "";
            return;
        }

        HistoryList.ItemsSource = resp.History;
        HistoryEmpty.Text = filter.Length > 0 ? "没有匹配的记录。" : "还没有记录。";
        HistoryEmpty.Visibility = resp.History.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        HistoryCountText.Text = filter.Length > 0
            ? $"{resp.History.Count} 条匹配 · 只在本机"
            : $"最近 {resp.History.Count} 条 · 只在本机，可查不可导出";
    }

    private void HistoryQuery_Click(object sender, RoutedEventArgs e) => _ = LoadHistoryAsync();

    private void HistorySearch_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter) _ = LoadHistoryAsync();
    }

    private void HistorySearch_TextChanged(object sender, TextChangedEventArgs e)
    {
        HistorySearchHint.Visibility = HistorySearch.Text.Length == 0 ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Min_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void Max_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private async void Refresh_Click(object sender, RoutedEventArgs e)
    {
        _lastToggleAt = DateTime.MinValue;
        await RefreshAsync();
    }

    private async void ScanAll_Click(object sender, RoutedEventArgs e)
    {
        SelectNav("scan");
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "scan_defaults" });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "查杀启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        await RefreshAsync();
    }

    private async void ScanDirectory_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFolderDialog
        {
            Title = "选择要查杀的目录（会递归扫描子目录）",
            Multiselect = false,
        };
        if (dialog.ShowDialog(this) != true) return;
        SelectNav("scan");
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "scan_path", Path = dialog.FolderName });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "扫描启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        await RefreshAsync();
    }

    private async void ScanFull_Click(object sender, RoutedEventArgs e)
    {
        var result = MessageBox.Show(this, "全盘扫描会遍历所有本地固定磁盘，可能持续较长时间，是否开始？",
            "全盘查杀", MessageBoxButton.YesNo, MessageBoxImage.Question);
        if (result != MessageBoxResult.Yes) return;
        SelectNav("scan");
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "scan_full" });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "扫描启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        await RefreshAsync();
    }

    private async void ScanFile_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new OpenFileDialog
        {
            Title = "选择要查杀的文件",
            Filter = "可执行文件|*.exe;*.dll;*.scr;*.com;*.pif;*.bat;*.ps1;*.vbs;*.js|所有文件|*.*"
        };
        if (dialog.ShowDialog(this) != true) return;
        SelectNav("scan");
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "scan_path", Path = dialog.FileName });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "扫描启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        await RefreshAsync();
    }

    private void SelectNav(string tag)
    {
        NavHome.IsChecked = tag == "home";
        NavScan.IsChecked = tag == "scan";
        NavVerdict.IsChecked = tag == "verdict";
        NavQuarantine.IsChecked = tag == "quarantine";
        NavPolicy.IsChecked = tag == "policy";
        NavTools.IsChecked = tag == "tools";
        SelectPage(tag);
    }

    private async void Clean_Click(object sender, RoutedEventArgs e)
    {
        var result = MessageBox.Show(this, "将删除 Defender 已确认的隔离样本，是否继续？", "一键消毒",
            MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (result != MessageBoxResult.Yes) return;
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "clean_quarantine" });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "消毒启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        await RefreshAsync();
    }

    private async void Rescan_Click(object sender, RoutedEventArgs e)
    {
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "scan_quarantine" });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "扫描启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        await RefreshAsync();
    }

    private async void Toggle_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not ToggleButton t || t.Tag is not string tag) return;
        _lastToggleAt = DateTime.UtcNow;
        PipeResponse? resp;
        if (tag == "mode")
        {
            resp = await _pipe.SendAsync(new PipeRequest { Cmd = "set_mode", Mode = t.IsChecked == true ? "block" : "audit" });
        }
        else
        {
            string setting = tag switch
            {
                "sandbox" => "auto_sandbox",
                "prescan" => "prescan_defender",
                "ml" => "ml_enabled",
                "rollback" => "rollback",
                _ => "prescan_defender"
            };
            resp = await _pipe.SendAsync(new PipeRequest
            {
                Cmd = "set_setting",
                Setting = setting,
                Value = t.IsChecked == true ? "true" : "false"
            });
        }
        if (resp?.Ok == false)
        {
            MessageBox.Show(this, resp.Error ?? "设置失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
            _lastToggleAt = DateTime.MinValue;
        }
        await RefreshAsync();
    }

    private async void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        if (!int.TryParse(TimeoutBox.Text, out int timeout) || timeout < 5 || timeout > 600)
        {
            SettingsStatus.Text = "请输入 5–600 之间的秒数";
            SettingsStatus.Foreground = Bad();
            return;
        }
        var resp = await _pipe.SendAsync(new PipeRequest
        {
            Cmd = "set_setting",
            Setting = "prompt_timeout",
            Value = timeout.ToString()
        });
        if (resp?.Ok == false)
        {
            SettingsStatus.Text = resp.Error ?? "设置失败";
            SettingsStatus.Foreground = Bad();
        }
        else
        {
            SettingsStatus.Text = "已保存";
            SettingsStatus.Foreground = Accent();
        }
    }

    private async void Block_Click(object sender, RoutedEventArgs e) => await Decide(sender, "block");
    private async void AllowOnce_Click(object sender, RoutedEventArgs e) => await Decide(sender, "allow_once");
    private async void AllowAlways_Click(object sender, RoutedEventArgs e) => await Decide(sender, "allow_always");
    private async void Observe_Click(object sender, RoutedEventArgs e) => await Decide(sender, "observe");

    private async Task Decide(object sender, string decision)
    {
        if (sender is not Button b || b.CommandParameter is not string id) return;
        if (decision == "allow_always")
        {
            var confirm = MessageBox.Show(this,
                "始终允许会按当前 SHA-256 放行该文件，文件内容变化后重新判定。确定继续？",
                "确认放行", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (confirm != MessageBoxResult.Yes) return;
        }
        var resp = await _pipe.DecideAsync(id, decision);
        if (resp?.Ok == false && !PipeClient.IsResolvedRace(resp.Error))
            MessageBox.Show(this, resp.Error ?? "操作失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        await RefreshAsync();
    }

    private void ExportLogs_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new SaveFileDialog
        {
            Title = "导出日志",
            FileName = $"c2h6o-log-{DateTime.Now:yyyyMMdd-HHmm}.txt",
            Filter = "文本文件|*.txt|日志文件|*.log"
        };
        if (dialog.ShowDialog(this) != true) return;

        var sb = new System.Text.StringBuilder();
        sb.AppendLine("C2H6O 运行日志");
        sb.AppendLine($"导出时间 {DateTime.Now:yyyy-MM-dd HH:mm:ss}");
        if (_lastState != null)
            sb.AppendLine($"版本 {_lastState.Version} · 模式 {_lastState.Mode} · 用户态引擎 · 签名 {_lastState.SignatureVersion}");
        sb.AppendLine(new string('-', 72));
        foreach (var ev in _lastState?.Recent ?? new List<RecentDto>())
            sb.AppendLine($"[{ev.Time:yyyy-MM-dd HH:mm:ss}] | {(ev.Blocked ? "BLOCK" : "INFO ")} | {ev.Kind} | {ev.Subject} | {ev.Path}");
        try
        {
            System.IO.File.WriteAllText(dialog.FileName, sb.ToString(), System.Text.Encoding.UTF8);
            MessageBox.Show(this, "已导出到 " + dialog.FileName, "C2H6O", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "导出失败：" + ex.Message, "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OpenQuarantineDir_Click(object sender, RoutedEventArgs e) => OpenFolder(@"C:\C2H6O\quarantine");

    private void OpenDataDir_Click(object sender, RoutedEventArgs e) => OpenFolder(@"C:\C2H6O\data");

    private void SetRecoveryBusy(bool busy, string? message = null)
    {
        _recoveryBusy = busy;
        bool enabled = !_recoveryBusy && (_lastState?.RollbackEnabled ?? true);
        if (RecoverySnapshotBtn != null) RecoverySnapshotBtn.IsEnabled = enabled;
        if (RecoveryPlanBtn != null) RecoveryPlanBtn.IsEnabled = enabled;
        if (RecoveryApplyBtn != null) RecoveryApplyBtn.IsEnabled = enabled;
        if (RecoveryUndoBtn != null) RecoveryUndoBtn.IsEnabled = enabled;
        if (message != null && RecoveryResultText != null)
        {
            RecoveryResultText.Text = message;
            RecoveryResultText.Visibility = Visibility.Visible;
        }
    }

    private void ShowRecoveryResponse(PipeResponse? resp)
    {
        if (resp?.State != null) ApplyState(resp.State);
        string text = resp?.Recovery?.Detail ?? "";
        if (string.IsNullOrWhiteSpace(text))
            text = resp?.Error ?? resp?.Message ?? "策略服务没有返回恢复结果，稍后再试。";
        RecoveryResultText.Text = text.TrimEnd();
        RecoveryResultText.Visibility = Visibility.Visible;
    }

    private async void RecoverySnapshot_Click(object sender, RoutedEventArgs e)
    {
        if (_recoveryBusy) return;
        SetRecoveryBusy(true, "正在请求创建快照，后台完成后上方状态会自动刷新…");
        try
        {
            var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "recovery_snapshot_now" }, 15);
            if (resp?.State != null) ApplyState(resp.State);
            if (resp?.Ok == true)
            {
                RecoveryResultText.Text = resp.Message ?? "已开始创建快照";
                RecoveryResultText.Visibility = Visibility.Visible;
            }
            else
            {
                RecoveryResultText.Text = resp?.Error ?? "策略服务没有响应，稍后再试。";
                RecoveryResultText.Visibility = Visibility.Visible;
            }
        }
        finally
        {
            SetRecoveryBusy(false);
            await RefreshAsync();
        }
    }

    private async void RecoveryPlan_Click(object sender, RoutedEventArgs e)
    {
        if (_recoveryBusy) return;
        SetRecoveryBusy(true, "正在对照最近快照生成预演清单（不会写磁盘）…");
        try
        {
            var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "recovery_plan" }, 300);
            ShowRecoveryResponse(resp);
        }
        finally
        {
            SetRecoveryBusy(false);
            await RefreshAsync();
        }
    }

    private async void RecoveryApply_Click(object sender, RoutedEventArgs e)
    {
        if (_recoveryBusy) return;
        var confirm = MessageBox.Show(this,
            "从最近一次快照恢复用户文件？\n\n" +
            "只会写回桌面、文档、图片、下载等目录里的非可执行文件；内容不同的文件会按快照覆盖，覆盖前把当前内容放进反悔包，恢复后可以撤销。",
            "执行文件回滚", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        SetRecoveryBusy(true, "正在按快照恢复文件，请稍候…");
        try
        {
            var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "recovery_restore" }, 300);
            ShowRecoveryResponse(resp);
            if (resp?.Ok == true)
                ToastService.Show(ToastKind.Success, "文件回滚完成",
                    resp.Recovery?.Summary ?? "已按最近快照恢复文件。", null, null, 7, "recovery");
        }
        finally
        {
            SetRecoveryBusy(false);
            await RefreshAsync();
        }
    }

    private async void RecoveryUndo_Click(object sender, RoutedEventArgs e)
    {
        if (_recoveryBusy) return;
        var confirm = MessageBox.Show(this,
            "撤销最近一次文件回滚？\n\n会把恢复前保存的反悔包写回原位，等于退回到执行恢复之前的状态。",
            "撤销文件回滚", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (confirm != MessageBoxResult.Yes) return;

        SetRecoveryBusy(true, "正在写回反悔包…");
        try
        {
            var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "recovery_undo" }, 180);
            ShowRecoveryResponse(resp);
        }
        finally
        {
            SetRecoveryBusy(false);
            await RefreshAsync();
        }
    }

    private void OpenServiceLog_Click(object sender, RoutedEventArgs e)
    {
        string path = @"C:\C2H6O\data\service.log";
        if (!System.IO.File.Exists(path))
        {
            MessageBox.Show(this, "还没有 service.log，策略服务可能尚未运行过。", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        try { Process.Start("notepad.exe", path); }
        catch (Exception ex)
        {
            MessageBox.Show(this, "打开失败：" + ex.Message, "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void OpenFolder(string path)
    {
        try
        {
            System.IO.Directory.CreateDirectory(path);
            Process.Start("explorer.exe", path);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "打开失败：" + ex.Message, "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private Brush Accent() => (Brush)FindResource("AccentBrush");
    private Brush AccentSoft() => (Brush)FindResource("AccentSoftBrush");
    private Brush Dim() => (Brush)FindResource("DimBrush");
    private Brush Panel2() => (Brush)FindResource("Panel2Brush");
    private Brush Warn() => (Brush)FindResource("WarnBrush");
    private Brush WarnSoft() => (Brush)FindResource("WarnSoftBrush");
    private Brush Bad() => (Brush)FindResource("BadBrush");
    private Brush BadSoft() => (Brush)FindResource("BadSoftBrush");
}
