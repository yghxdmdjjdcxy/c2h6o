using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;

namespace C2H6O.UI;

public partial class MainWindow : Window
{
    private readonly PipeClient _pipe = new();
    private readonly DispatcherTimer _timer;
    private bool _refreshing;
    private bool _promptOpen;
    private bool _settingsLoaded;
    private DateTime _lastToggleAt = DateTime.MinValue;
    private StateDto? _lastState;

    public MainWindow()
    {
        InitializeComponent();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        Loaded += async (_, _) =>
        {
            SelectPage("scan");
            await RefreshAsync();
            _timer.Start();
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
            var resp = await _pipe.GetStateAsync();
            if (resp?.State == null)
            {
                ApplyOffline();
                return;
            }
            _lastState = resp.State;
            ApplyState(resp.State);
        }
        finally
        {
            _refreshing = false;
        }
    }

    private void ApplyOffline()
    {
        InterceptSubtitle.Text = "策略服务未连接，防护处于 fail-open 状态";
        VerdictSubtitle.Text = "策略服务未连接";
        QuarantineSubtitle.Text = "策略服务未连接，无法读取隔离区";
        RailStatusDot.Fill = Faint();
        ModePillText.Text = "服务离线";
        ModePillText.Foreground = Bad();
        ModePill.Background = BadSoft();
        DriverChipText.Text = "未知";
        DriverChipText.Foreground = Dim();
        DriverChip.Background = Panel2();
        SbState.Text = "—";
        ScanDetail.Text = "策略服务未连接，无法查杀";
        ScanLiveText.Text = "离线";
        ScanLiveChip.Background = BadSoft();
        ScanLiveText.Foreground = Bad();
        ScanEmpty.Text = "策略服务未连接，读不到扫描结果。";
        ScanFindings.ItemsSource = null;
        ScanEmpty.Visibility = Visibility.Visible;
        MlCaption.Text = "策略服务未连接，模型状态未知";
        RuleChipText.Text = "未知";
        EventEmpty.Text = "策略服务未连接，无法读取事件。";
        EventEmpty.Visibility = Visibility.Visible;
    }

    private void ApplyState(StateDto s)
    {
        ModePillText.Text = s.Mode == "block" ? "block 模式" : "audit 模式";
        ModePillText.Foreground = s.Mode == "block" ? Accent() : Warn();
        ModePill.Background = s.Mode == "block" ? AccentSoft() : WarnSoft();
        VersionText.Text = "v" + s.Version;

        RailStatusDot.Fill = s.DriverConnected ? (Brush)FindResource("GoodBrush") : Bad();
        RailStatusDot.ToolTip = s.DriverConnected ? "驱动已连接" : "策略服务在线，驱动未连接";



        StatEvents.Text = s.Stats.TotalEvents.ToString("N0");
        StatBlocked.Text = s.Stats.BlockedEvents.ToString("N0");
        StatPending.Text = s.Pending.Count.ToString();
        InterceptSubtitle.Text = s.DriverConnected
            ? $"事件端口在线 · {s.Mode} 模式 · 已阻断 {s.Stats.BlockedEvents:N0}"
            : "策略服务在线，但驱动没有连上事件端口";

        EventList.ItemsSource = s.Recent;
        EventEmpty.Visibility = s.Recent.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        SbState.Text = s.AutoSandbox ? "开" : "关";
        SbState.Foreground = s.AutoSandbox ? Accent() : Warn();
        SbRuns.Text = s.Stats.SandboxRuns.ToString("N0");
        SbBox.Text = string.IsNullOrEmpty(s.SandboxBox) ? "C2H6O_Analysis" : s.SandboxBox;

        VerdictCount.Text = s.Pending.Count.ToString();
        VerdictSubtitle.Text = s.Pending.Count == 0
            ? "当前没有需要人工裁决的文件"
            : $"{s.Pending.Count} 个文件等待裁决 · 超时 {s.PromptTimeoutSeconds} 秒后默认阻止";
        PendingList.ItemsSource = s.Pending;
        EmptyPending.Visibility = s.Pending.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        QuarantineSubtitle.Text = s.Quarantine.Count == 0
            ? "样本已移出原路径"
            : $"{s.Quarantine.Count} 个样本 · 位于 C:\\C2H6O\\quarantine";
        QuarantineList.ItemsSource = s.Quarantine;
        EmptyQuarantine.Visibility = s.Quarantine.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        DriverChipText.Text = s.DriverConnected ? "已连接" : "未连接";
        DriverChipText.Foreground = s.DriverConnected ? Accent() : Bad();
        DriverChip.Background = s.DriverConnected ? AccentSoft() : BadSoft();

        AboutText.Text =
            $"版本 {s.Version}（C2H6O.UI）\n" +
            "策略服务 C2H6OAgent（LocalSystem）· 驱动服务 C2H6O（FSFilter, Altitude 321000）\n" +
            "控制管道 \\\\.\\pipe\\C2H6OControl · 数据目录 C:\\C2H6O\n" +
            $"内置引擎 {s.SignatureVersion} · Defender {(s.DefenderAvailable ? "可用" : "不可用")}";

        if (!_settingsLoaded)
        {
            TimeoutBox.Text = s.PromptTimeoutSeconds.ToString();
            _settingsLoaded = true;
        }
        ApplyScan(s.Scan);
        ApplyModels(s);
        SyncToggles(s);

        if (!_promptOpen)
        {
            var pending = s.Pending.FirstOrDefault(x => x.CanDecide && x.Decision != "observe");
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

    private void ApplyScan(ScanDto scan)
    {
        if (scan == null) return;
        bool failed = scan.Phase.StartsWith("failed", StringComparison.OrdinalIgnoreCase);
        ScanLiveText.Text = scan.Active ? "进行中" : failed ? "已中断" : scan.HasRun ? "已完成" : "待命";
        ScanLiveChip.Background = scan.Active ? AccentSoft() : failed ? BadSoft() : Panel2();
        ScanLiveText.Foreground = scan.Active ? Accent() : failed ? Bad() : Dim();

        ScanPercentBig.Text = scan.Percent + "%";
        ScanIndexBig.Text = scan.CountText;
        UpdateRing(scan.Percent);
        ScanMaliciousText.Text = scan.Malicious.ToString();
        ScanSuspiciousText.Text = scan.Suspicious.ToString();
        ScanRuleHitText.Text = (scan.RuleHitFiles + scan.MlFlagged).ToString();
        ScanMlText.Text = "其中模型 " + scan.MlFlagged;
        ScanMaliciousHint.Text = scan.Active ? "扫描中…" : $"已完成 {scan.FinishedText}";
        ScanSuspiciousHint.Text = $"干净 {scan.Clean} · 失败 {scan.Failed}";
        ScanEngineHint.Text = $"用时 {scan.ElapsedSeconds:F0}s · 规则命中文件 {scan.RuleHitFiles}";

        if (scan.HasRun)
        {
            ScanDetail.Text = scan.Active
                ? $"正在查杀 · {scan.CurrentName} · {scan.CountText}"
                : $"上次查杀 {scan.Root} · {scan.CountText}";
            ScanListHeader.Text = $"命中 · 最近 {scan.Findings.Count} 条";
        }
        else
        {
            ScanDetail.Text = "还没有扫描记录";
            ScanListHeader.Text = "命中";
        }

        ScanFindings.ItemsSource = scan.Findings;
        ScanEmpty.Visibility = scan.Findings.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ScanEmpty.Text = scan.HasRun
            ? (scan.Active ? "正在扫描，命中会实时出现在这里。" : "这次扫描没有发现可疑或恶意文件。")
            : "还没有扫描记录。点右上角「快速查杀」扫 Desktop / Downloads / Temp。";
    }

    private void UpdateRing(int percent)
    {
        const double radius = 73;
        var center = new Point(78, 78);
        double sweep = Math.Max(0.4, Math.Min(360, percent * 3.6));
        double radians = (sweep - 90) * Math.PI / 180;
        var end = new Point(center.X + radius * Math.Cos(radians), center.Y + radius * Math.Sin(radians));
        var figure = new PathFigure { StartPoint = new Point(center.X, center.Y - radius) };
        figure.Segments.Add(new ArcSegment(end, new Size(radius, radius), 0, sweep > 180, SweepDirection.Clockwise, true));
        var geometry = new PathGeometry();
        geometry.Figures.Add(figure);
        ScanRingArc.Data = geometry;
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
        RuleCaption.Text = s.RuleCount == 0
            ? @"规则目录为空，检查 C:\C2H6O\rules"
            : $"YARA 子集 · {s.RuleVersion} · 命中即计入扫描结论";
    }

    private void SyncToggles(StateDto s)
    {
        if ((DateTime.UtcNow - _lastToggleAt).TotalSeconds < 3) return;
        ModeToggle.IsChecked = s.Mode == "block";
        SandboxToggle.IsChecked = s.AutoSandbox;
        PreScanToggle.IsChecked = s.PreScanWithDefender;
        if (MlToggle != null) MlToggle.IsChecked = s.MlEnabled;
    }

    private void Step_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not ToggleButton clicked || clicked.Tag is not string tag) return;
        foreach (var step in new[] { RailScan, RailIntercept, RailSandbox, RailVerdict, RailQuarantine, RailPolicy, RailTools })
            step.IsChecked = ReferenceEquals(step, clicked);
        SelectPage(tag);
    }

    private void SelectPage(string tag)
    {
        PageScan.Visibility = tag == "scan" ? Visibility.Visible : Visibility.Collapsed;
        PageIntercept.Visibility = tag == "intercept" ? Visibility.Visible : Visibility.Collapsed;
        PageSandbox.Visibility = tag == "sandbox" ? Visibility.Visible : Visibility.Collapsed;
        PageVerdict.Visibility = tag == "verdict" ? Visibility.Visible : Visibility.Collapsed;
        PageQuarantine.Visibility = tag == "quarantine" ? Visibility.Visible : Visibility.Collapsed;
        PagePolicy.Visibility = tag == "policy" ? Visibility.Visible : Visibility.Collapsed;
        PageTools.Visibility = tag == "tools" ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Min_Click(object sender, RoutedEventArgs e) => WindowState = WindowState.Minimized;

    private void Max_Click(object sender, RoutedEventArgs e) =>
        WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private async void ScanAll_Click(object sender, RoutedEventArgs e)
    {
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "scan_defaults" });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "查杀启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        else
            MessageBox.Show(this, "已开始查杀 Desktop / Downloads / Temp 下的可执行文件。", "C2H6O",
                MessageBoxButton.OK, MessageBoxImage.Information);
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
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "scan_path", Path = dialog.FileName });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "扫描启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        await RefreshAsync();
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
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "操作失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        await RefreshAsync();
    }

    private async void ExportLogs_Click(object sender, RoutedEventArgs e)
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
        {
            sb.AppendLine($"版本 {_lastState.Version} · 模式 {_lastState.Mode} · 驱动 {(_lastState.DriverConnected ? "已连接" : "未连接")} · 签名 {_lastState.SignatureVersion}");
        }
        sb.AppendLine(new string('-', 72));
        foreach (var ev in _lastState?.Recent ?? new List<RecentDto>())
        {
            sb.AppendLine($"[{ev.Time:yyyy-MM-dd HH:mm:ss}] | {(ev.Blocked ? "BLOCK" : "INFO ")} | {ev.Kind} | {ev.Subject} | {ev.Path}");
        }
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
    private Brush Faint() => (Brush)FindResource("FaintBrush");
    private Brush Panel2() => (Brush)FindResource("Panel2Brush");
    private Brush Warn() => (Brush)FindResource("WarnBrush");
    private Brush WarnSoft() => (Brush)FindResource("WarnSoftBrush");
    private Brush Bad() => (Brush)FindResource("BadBrush");
    private Brush BadSoft() => (Brush)FindResource("BadSoftBrush");
}
