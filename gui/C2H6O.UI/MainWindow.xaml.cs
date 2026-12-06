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
    private readonly ScreenGuard _screenGuard;
    private readonly DispatcherTimer _timer;
    private bool _refreshing;
    private bool _promptOpen;
    private bool _settingsLoaded;
    private DateTime _lastToggleAt = DateTime.MinValue;
    private StateDto? _lastState;

    public MainWindow()
    {
        InitializeComponent();
        _screenGuard = new ScreenGuard(_pipe);
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        Loaded += async (_, _) =>
        {
            SelectPage("home");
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
    }

    private void ApplyState(StateDto s)
    {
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
                HeroSubtitle.Text = "执行门禁已开启，未知程序在启动前会被拦下，可疑文件先进沙箱。";
                HeroShield.Fill = Accent();
            }
            else
            {
                HeroTitle.Text = $"防护能力 {score} / 100";
                HeroSubtitle.Text = (prot?.Summary ?? "状态未知") + "。门禁开着，但缺的那条链路不会被界面糊过去。";
                HeroShield.Fill = score >= 70 ? Warn() : Bad();
            }
        }
        else
        {
            HeroTitle.Text = "防护在观察模式";
            HeroSubtitle.Text = score > 0
                ? $"门禁只记录不拦截（能力 {score}/100），切到 block 模式才会真正阻断。"
                : "门禁只记录不拦截，切到 block 模式才会真正阻断。";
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

        StatEvents.Text = s.Stats.TotalEvents.ToString("N0");
        StatBlocked.Text = s.Stats.BlockedEvents.ToString("N0");
        StatPending.Text = s.Pending.Count.ToString();
        NavVerdictCount.Text = s.Pending.Count.ToString();
        HomeEventHint.Text = s.Recent.Count == 0 ? "事件会实时出现在这里" : $"最近 {s.Recent.Count} 条";

        EventList.ItemsSource = s.Recent;
        EventEmpty.Visibility = s.Recent.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        VerdictSubtitle.Text = s.Pending.Count == 0
            ? "当前没有需要人工裁决的文件"
            : $"{s.Pending.Count} 个文件等待裁决 · 超时 {s.PromptTimeoutSeconds} 秒后默认阻止";
        PendingList.ItemsSource = s.Pending;
        EmptyPending.Visibility = s.Pending.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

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

        if (!_promptOpen)
        {
            var pending = s.Pending.FirstOrDefault(x => x.CanDecide && x.Decision != "observe" && !x.Status.StartsWith("scan_", StringComparison.Ordinal));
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

    private async void DefsCheck_Click(object sender, RoutedEventArgs e)
    {
        _defsBusy = true;
        if (DefsCaption != null) DefsCaption.Text = "正在向服务器核对版本…";
        if (DefsCheckBtn != null) DefsCheckBtn.IsEnabled = false;
        try
        {
            var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "defs_check" }, 60);
            if (resp?.State != null) ApplyState(resp.State);
            if (resp?.Ok == false)
                MessageBox.Show(this, resp.Error ?? "检查失败", "病毒库", MessageBoxButton.OK, MessageBoxImage.Warning);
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
        _defsBusy = true;
        if (DefsCaption != null) DefsCaption.Text = "下载中，完成后会自动热加载…";
        if (DefsInstallBtn != null) DefsInstallBtn.IsEnabled = false;
        try
        {
            var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "defs_install" }, 90);
            if (resp?.State != null) ApplyState(resp.State);
            if (resp?.Ok == false)
                MessageBox.Show(this, resp.Error ?? resp.Message ?? "更新失败", "病毒库", MessageBoxButton.OK, MessageBoxImage.Warning);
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
        foreach (var nav in new[] { NavHome, NavScan, NavVerdict, NavQuarantine, NavPolicy, NavTools })
            nav.IsChecked = ReferenceEquals(nav, clicked);
        SelectPage(tag);
    }

    private void SelectPage(string tag)
    {
        PageHome.Visibility = tag == "home" ? Visibility.Visible : Visibility.Collapsed;
        PageScan.Visibility = tag == "scan" ? Visibility.Visible : Visibility.Collapsed;
        PageVerdict.Visibility = tag == "verdict" ? Visibility.Visible : Visibility.Collapsed;
        PageQuarantine.Visibility = tag == "quarantine" ? Visibility.Visible : Visibility.Collapsed;
        PagePolicy.Visibility = tag == "policy" ? Visibility.Visible : Visibility.Collapsed;
        PageTools.Visibility = tag == "tools" ? Visibility.Visible : Visibility.Collapsed;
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
        if (resp?.Ok == false)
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
