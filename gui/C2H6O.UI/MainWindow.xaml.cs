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
            SelectNav("home");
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
        HeroTitle.Text = "策略服务未连接";
        HeroTitle.Foreground = Bad();
        HeroSubtitle.Text = "C2H6OAgent 没有响应命名管道，防护处于 fail-open 状态";
        SetShield(BadSoft(), Bad(), false);
        PillDriverText.Text = "驱动 未知";
        PillDriverText.Foreground = Dim();
        PillDriver.Background = Panel2();
        ModePillText.Text = "服务离线";
        ModePillText.Foreground = Bad();
        ModePill.Background = BadSoft();
        DriverChipText.Text = "未知";
        DriverChipText.Foreground = Dim();
        DriverChip.Background = Panel2();
        ScanSubtitle.Text = "策略服务离线";
        LogEmpty.Text = "策略服务未连接，无法读取事件。";
        LogEmpty.Visibility = Visibility.Visible;
    }

    private void ApplyState(StateDto s)
    {
        bool healthy = s.DriverConnected;
        HeroTitle.Text = healthy ? "此设备已受防护" : "防护未完全就绪";
        HeroTitle.Foreground = healthy ? Ink() : Warn();
        HeroSubtitle.Text = healthy
            ? "驱动事件端口在线，未知程序会在启动前被拦下"
            : "策略服务在线，但驱动没有连上事件端口";
        SetShield(healthy ? AccentSoft() : WarnSoft(), healthy ? Accent() : Warn(), healthy);

        PillDriverText.Text = s.DriverConnected ? "驱动 已连接" : "驱动 未连接";
        PillDriverText.Foreground = s.DriverConnected ? Accent() : Bad();
        PillDriver.Background = s.DriverConnected ? AccentSoft() : BadSoft();
        PillEngineText.Text = s.DefenderAvailable ? "Defender 可用" : "Defender 不可用";
        PillEngineText.Foreground = s.DefenderAvailable ? Ink() : Warn();
        PillSigText.Text = string.IsNullOrEmpty(s.SignatureVersion) ? "签名 —" : "签名 " + s.SignatureVersion;

        ModePillText.Text = s.Mode == "block" ? "block 模式" : "audit 模式";
        ModePillText.Foreground = s.Mode == "block" ? Accent() : Warn();
        ModePill.Background = s.Mode == "block" ? AccentSoft() : WarnSoft();

        StatEvents.Text = s.Stats.TotalEvents.ToString("N0");
        StatBlocked.Text = s.Stats.BlockedEvents.ToString("N0");
        StatPending.Text = s.Stats.PendingCount.ToString();
        StatQuarantine.Text = s.Stats.QuarantineCount.ToString();

        var lines = new List<string>();
        foreach (var ev in s.Recent)
        {
            string flag = ev.Blocked ? "BLOCK" : "INFO ";
            string path = ev.Path.Length > 64 ? "…" + ev.Path.Substring(ev.Path.Length - 63) : ev.Path;
            lines.Add($"[{ev.Time:HH:mm:ss}] | {flag} | {ev.Kind,-12} | {ev.Subject} | {path}");
        }
        LogList.ItemsSource = lines;
        LogEmpty.Visibility = lines.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        PendingSummary.Text = s.Pending.Count == 0 ? "" : $"{s.Pending.Count} 个文件等待处理";
        PendingList.ItemsSource = s.Pending;
        EmptyPending.Visibility = s.Pending.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        QuarantineSummary.Text = s.Quarantine.Count == 0 ? "" : $"{s.Quarantine.Count} 个样本";
        QuarantineList.ItemsSource = s.Quarantine;
        EmptyQuarantine.Visibility = s.Quarantine.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        ScanSubtitle.Text = $"{s.Pending.Count} 个待裁决 · {s.Quarantine.Count} 个已隔离 · 模式 {s.Mode}";

        DriverChipText.Text = s.DriverConnected ? "已连接" : "未连接";
        DriverChipText.Foreground = s.DriverConnected ? Accent() : Bad();
        DriverChip.Background = s.DriverConnected ? AccentSoft() : BadSoft();

        AboutText.Text =
            $"版本 {s.Version}（C2H6O.UI）\n" +
            "策略服务 C2H6OAgent（LocalSystem）· 驱动服务 C2H6O（FSFilter, Altitude 321000）\n" +
            "控制管道 \\\\.\\pipe\\C2H6OControl · 数据目录 C:\\C2H6O";

        if (!_settingsLoaded)
        {
            TimeoutBox.Text = s.PromptTimeoutSeconds.ToString();
            _settingsLoaded = true;
        }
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

    private void SyncToggles(StateDto s)
    {
        if ((DateTime.UtcNow - _lastToggleAt).TotalSeconds < 3) return;
        ModeToggle.IsChecked = s.Mode == "block";
        SandboxToggle.IsChecked = s.AutoSandbox;
        PreScanToggle.IsChecked = s.PreScanWithDefender;
    }

    private void SetShield(Brush fill, Brush stroke, bool showCheck = true)
    {
        ShieldFill.Fill = fill;
        ShieldStroke.Stroke = stroke;
        ShieldCheck.Stroke = stroke;
        ShieldCheck.Visibility = showCheck ? Visibility.Visible : Visibility.Collapsed;
    }

    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button b && b.Tag is string tag) SelectNav(tag);
    }

    private void SelectNav(string tag)
    {
        PageHome.Visibility = tag == "home" ? Visibility.Visible : Visibility.Collapsed;
        PageScan.Visibility = tag == "scan" ? Visibility.Visible : Visibility.Collapsed;
        PageProtection.Visibility = tag == "protection" ? Visibility.Visible : Visibility.Collapsed;
        PageTools.Visibility = tag == "tools" ? Visibility.Visible : Visibility.Collapsed;
        PageSettings.Visibility = tag == "settings" ? Visibility.Visible : Visibility.Collapsed;

        foreach (var btn in new[] { NavHome, NavScan, NavProtection, NavTools, NavSettings })
        {
            bool selected = (btn.Tag as string) == tag;
            btn.Background = selected ? AccentSoft() : Brushes.Transparent;
            btn.Foreground = selected ? Accent() : Faint();
        }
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
            string setting = tag == "sandbox" ? "auto_sandbox" : "prescan_defender";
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
        sb.AppendLine("C2H6O Security 运行日志");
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
    private Brush Ink() => (Brush)FindResource("InkBrush");
    private Brush Dim() => (Brush)FindResource("DimBrush");
    private Brush Faint() => (Brush)FindResource("FaintBrush");
    private Brush Panel2() => (Brush)FindResource("Panel2Brush");
    private Brush Warn() => (Brush)FindResource("WarnBrush");
    private Brush WarnSoft() => (Brush)FindResource("WarnSoftBrush");
    private Brush Bad() => (Brush)FindResource("BadBrush");
    private Brush BadSoft() => (Brush)FindResource("BadSoftBrush");
}
