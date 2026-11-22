using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace C2H6O.UI;

public partial class MainWindow : Window
{
    private readonly PipeClient _pipe = new();
    private readonly DispatcherTimer _timer;
    private bool _refreshing;
    private bool _promptOpen;
    private bool _settingsLoaded;
    private StateDto? _lastState;

    public MainWindow()
    {
        InitializeComponent();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += async (_, _) => await RefreshAsync();
        Loaded += async (_, _) =>
        {
            SelectNav("dashboard");
            await RefreshAsync();
            _timer.Start();
        };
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
                DriverStatusText.Text = "策略服务未连接";
                DriverStatusText.Foreground = (Brush)FindResource("BadBrush");
                TopStatusText.Text = "服务离线";
                TopStatusText.Foreground = (Brush)FindResource("BadBrush");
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

    private void ApplyState(StateDto s)
    {
        DriverStatusText.Text = s.DriverConnected ? "已连接" : "未连接";
        DriverStatusText.Foreground = (Brush)FindResource(s.DriverConnected ? "AccentBrush" : "BadBrush");
        VersionText.Text = "v" + s.Version;

        TopStatusText.Text = s.Mode == "block" ? "block 模式" : "audit 模式";
        TopStatusText.Foreground = (Brush)FindResource(s.Mode == "block" ? "AccentBrush" : "WarnBrush");

        CardDriver.Text = s.DriverConnected ? "在线" : "离线";
        CardMode.Text = s.Mode;
        CardEvents.Text = s.Stats.TotalEvents.ToString("N0");
        CardBlocked.Text = s.Stats.BlockedEvents.ToString("N0");
        CardPending.Text = s.Stats.PendingCount.ToString();
        CardQuarantine.Text = s.Stats.QuarantineCount.ToString();
        CardSandboxRuns.Text = s.Stats.SandboxRuns.ToString();

        string engine = s.DefenderAvailable ? "Windows Defender 可用" : "Windows Defender 不可用";
        EngineStatusText.Text = $"{engine} · 内置引擎 {s.SignatureVersion}";
        EngineStatusText.Foreground = (Brush)FindResource(s.DefenderAvailable ? "AccentBrush" : "WarnBrush");

        RecentList.ItemsSource = s.Recent;
        PendingList.ItemsSource = s.Pending;
        EmptyPending.Visibility = s.Pending.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        QuarantineList.ItemsSource = s.Quarantine;
        if (!_settingsLoaded)
        {
            SyncSettings(s);
            _settingsLoaded = true;
        }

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

    private void Nav_Click(object sender, RoutedEventArgs e)
    {
        if (sender is Button b && b.Tag is string tag) SelectNav(tag);
    }

    private void SelectNav(string tag)
    {
        DashboardPanel.Visibility = tag == "dashboard" ? Visibility.Visible : Visibility.Collapsed;
        PendingPanel.Visibility = tag == "pending" ? Visibility.Visible : Visibility.Collapsed;
        QuarantinePanel.Visibility = tag == "quarantine" ? Visibility.Visible : Visibility.Collapsed;
        SettingsPanel.Visibility = tag == "settings" ? Visibility.Visible : Visibility.Collapsed;

        PageTitle.Text = tag switch
        {
            "pending" => "待处理",
            "quarantine" => "隔离区",
            "settings" => "设置",
            _ => "总览"
        };
        PageSubtitle.Text = tag switch
        {
            "pending" => "未知文件 · 沙箱行为 · 人工裁决",
            "quarantine" => "危险样本已移出原路径",
            "settings" => "模式、沙箱与超时策略",
            _ => "文件执行门禁 · 自动沙箱 · 行为判定"
        };

        foreach (var btn in new[] { NavDashboard, NavPending, NavQuarantine, NavSettings })
        {
            bool selected = (btn.Tag as string) == tag;
            btn.Background = selected ? (Brush)FindResource("PanelBrush") : Brushes.Transparent;
            btn.Foreground = selected ? (Brush)FindResource("AccentBrush") : (Brush)FindResource("DimBrush");
        }
    }

    private async void Refresh_Click(object sender, RoutedEventArgs e) => await RefreshAsync();

    private async void ScanAll_Click(object sender, RoutedEventArgs e)
    {
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "scan_defaults" });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "查杀启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        else
            MessageBox.Show(this, "已开始查杀 Desktop / Downloads / Temp 下的可执行文件。", "C2H6O",
                MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private async void Clean_Click(object sender, RoutedEventArgs e)
    {
        var result = MessageBox.Show(this, "将删除 Defender 已确认的隔离样本，是否继续？", "一键消毒",
            MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (result != MessageBoxResult.Yes) return;
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "clean_quarantine" });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "消毒启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    private async void ScanQuarantine_Click(object sender, RoutedEventArgs e)
    {
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "scan_quarantine" });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "扫描启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    private async void CleanQuarantine_Click(object sender, RoutedEventArgs e)
    {
        var result = MessageBox.Show(this, "彻底删除隔离区中 Defender 判定为威胁的样本？", "彻底清除",
            MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (result != MessageBoxResult.Yes) return;
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "clean_quarantine" });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "清除启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
    }

    private async void SelectFileScan_Click(object sender, RoutedEventArgs e)
    {
        var dialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "选择要查杀的文件",
            Filter = "可执行文件|*.exe;*.dll;*.scr;*.com;*.pif;*.bat;*.ps1;*.vbs;*.js|所有文件|*.*"
        };
        if (dialog.ShowDialog(this) != true) return;
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "scan_path", Path = dialog.FileName });
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "扫描启动失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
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
            var result = MessageBox.Show(this,
                "始终允许会按当前 SHA-256 放行该文件，文件内容变化后重新判定。确定继续？",
                "确认放行", MessageBoxButton.YesNo, MessageBoxImage.Warning);
            if (result != MessageBoxResult.Yes) return;
        }
        var resp = await _pipe.DecideAsync(id, decision);
        if (resp?.Ok == false)
            MessageBox.Show(this, resp.Error ?? "操作失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        await RefreshAsync();
    }

    private async void SaveSettings_Click(object sender, RoutedEventArgs e)
    {
        if (ModeCombo.SelectedItem is not ComboBoxItem modeItem) return;
        string mode = modeItem.Tag as string ?? "audit";
        var modeResp = await _pipe.SendAsync(new PipeRequest { Cmd = "set_mode", Mode = mode });
        if (modeResp?.Ok == false)
        {
            SettingsStatus.Text = modeResp.Error ?? "模式设置失败";
            SettingsStatus.Foreground = (Brush)FindResource("BadBrush");
            return;
        }

        var autoResp = await _pipe.SendAsync(new PipeRequest
        {
            Cmd = "set_setting",
            Setting = "auto_sandbox",
            Value = AutoSandboxCheck.IsChecked == true ? "true" : "false"
        });
        var preScanResp = await _pipe.SendAsync(new PipeRequest
        {
            Cmd = "set_setting",
            Setting = "prescan_defender",
            Value = PreScanCheck.IsChecked == true ? "true" : "false"
        });
        int timeout;
        if (!int.TryParse(TimeoutBox.Text, out timeout)) timeout = 30;
        var timeoutResp = await _pipe.SendAsync(new PipeRequest
        {
            Cmd = "set_setting",
            Setting = "prompt_timeout",
            Value = timeout.ToString()
        });

        if (autoResp?.Ok == false || preScanResp?.Ok == false || timeoutResp?.Ok == false)
        {
            SettingsStatus.Text = autoResp?.Error ?? preScanResp?.Error ?? timeoutResp?.Error ?? "设置失败";
            SettingsStatus.Foreground = (Brush)FindResource("BadBrush");
        }
        else
        {
            SettingsStatus.Text = "已保存";
            SettingsStatus.Foreground = (Brush)FindResource("AccentBrush");
        }
        await RefreshAsync();
    }

    public void SyncSettings(StateDto s)
    {
        foreach (ComboBoxItem item in ModeCombo.Items)
        {
            if ((item.Tag as string) == s.Mode)
            {
                ModeCombo.SelectedItem = item;
                break;
            }
        }
        AutoSandboxCheck.IsChecked = s.AutoSandbox;
        PreScanCheck.IsChecked = s.PreScanWithDefender;
        TimeoutBox.Text = s.PromptTimeoutSeconds.ToString();
    }
}
