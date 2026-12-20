using System.Diagnostics;
using System.Text;
using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

namespace C2H6O.UI;

/// <summary>
/// 实时防护命中后的告警窗口：不是“要不要放行”的决策框，而是“已经处理完了”的结果通知。
/// 决策仍然走 DecisionDialog；这里只回答三件事——拦了什么、现在在哪、要不要重启。
/// </summary>
public partial class ThreatAlertWindow : Window
{
    private readonly PendingDto _item;
    private readonly QuarantineDto? _quarantine;
    private readonly bool _rebootRequired;
    private bool _expanded;

    public ThreatAlertWindow(PendingDto item, QuarantineDto? quarantine, bool rebootRequired,
        bool expandDetails = false, string? stateOverride = null, string? subOverride = null)
    {
        InitializeComponent();
        _item = item;
        _quarantine = quarantine;
        _rebootRequired = rebootRequired;
        _expanded = expandDetails;
        if (quarantine is not null && !string.IsNullOrWhiteSpace(quarantine.QuarantinePath) &&
            System.IO.File.Exists(quarantine.QuarantinePath))
        {
            FpButton.Visibility = Visibility.Visible;
            FpButton.ToolTip = "把隔离样本上传到云端沙箱实际运行复核误报";
        }

        var threat = ThreatName(item, out string detectorSource);
        bool ownNaming = !string.IsNullOrWhiteSpace(item.ThreatName) &&
                         !string.Equals(item.ThreatSource, "Defender", StringComparison.OrdinalIgnoreCase);
        var detector = DetectorName(item, detectorSource);
        var file = string.IsNullOrWhiteSpace(item.FileName) ? "(未知文件名)" : item.FileName;

        ThreatNameText.Text = threat;
        PathText.Text = string.IsNullOrWhiteSpace(item.Path) ? "—" : item.Path;
        ProcessText.Text = string.IsNullOrWhiteSpace(item.ProcessName) ? "未关联进程" : item.ProcessName;
        DetectorText.Text = detector;
        StateText.Text = stateOverride ?? (rebootRequired
            ? "待重启清除 · 进程已终止"
            : "已移入隔离区 · 进程已终止");

        if (rebootRequired)
        {
            HeadlineText.Text = "需要重启";
            SubText.Text = $"重启后会把 {file} 从磁盘清除。在此之前，它已经被看护进程终止，不会再启动，你不需要立即重启。";
            PrimaryButton.Content = "立即重启";
            SecondaryButton.Content = "稍后处理";
            BadgeCircle.Background = (Brush)FindResource("AlertAmber");
            BadgeGlyph.Text = "\uE7BA";
            FolderGlyph.Foreground = (Brush)FindResource("AlertAmber");
        }
        else
        {
            HeadlineText.Text = "已拦截并隔离";
            SubText.Text = subOverride ?? $"已把 {file} 移入隔离区，并阻断它被再次执行。无需重启。";
            PrimaryButton.Content = "查看隔离区";
            SecondaryButton.Content = "关闭";
        }

        if (_expanded)
        {
            DetailPanel.Visibility = Visibility.Visible;
            ToggleText.Text = "隐藏详细信息";
            ToggleChevron.Text = "\uE70E";
        }

        ScopeText.Text = ownNaming ? $"实时防护 · {detector} · 命名 v1" : $"实时防护 · {detector}";
        FooterText.Text = $"{ShortId(item.Id)} · {item.CreatedAt:yyyy-MM-dd HH:mm:ss}";
        OpenedAt = DateTime.Now;
    }

    public DateTime OpenedAt { get; }
    public string EventId => _item.Id;

    private static string ShortId(string id) =>
        string.IsNullOrWhiteSpace(id) ? "event" : (id.Length > 8 ? id[..8] : id);

    /// <summary>
    /// 威胁名只报引擎真给出来的东西，没有就直说没有。
    /// 以前这里会兜底拼一个 Heur/C2H6O.Gen!92——那是自造签名名，
    /// 用户拿它去搜、去比对、去上报都查不到，等于给一个不存在的结论。
    /// 顺序：Defender 检出名 → 内置签名/哈希库/特征串 → 规则 ID → 启发式（明说无签名字样）。
    /// </summary>
    private static string ThreatName(PendingDto item, out string detectorSource)
    {
        // 服务端已经按命名规则 v1 定了名字，界面照抄就行
        if (!string.IsNullOrWhiteSpace(item.ThreatName))
        {
            detectorSource = string.IsNullOrWhiteSpace(item.ThreatSource) ? "C2H6O 命名" : item.ThreatSource;
            return item.ThreatName;
        }

        var (name, source) = ParseDetector(item.DefenderResult);
        if (!string.IsNullOrWhiteSpace(name))
        {
            detectorSource = source;
            return name;
        }

        if (item.RuleHits.Count > 0)
        {
            detectorSource = "规则";
            return "规则 " + item.RuleHits[0];
        }

        detectorSource = "启发式";
        int score = Math.Max(item.Confidence, item.Score);
        return score > 0
            ? $"启发式判定 · 无签名字样（评分 {score}）"
            : "启发式判定 · 无签名字样";
    }

    private static readonly string[] ProviderOrder = { "defender", "signature", "hash", "pattern", "rule" };

    /// <summary>
    /// 扫描摘要的格式是 "provider:verdict(score) detail; provider:..."。
    /// 只取检测器真正给出的名字，clean/unavailable/file_missing 这类状态跳过。
    /// </summary>
    private static (string Name, string Source) ParseDetector(string summary)
    {
        if (string.IsNullOrWhiteSpace(summary)) return ("", "");

        var found = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var part in summary.Split("; ", StringSplitOptions.RemoveEmptyEntries))
        {
            int colon = part.IndexOf(':');
            int paren = part.IndexOf(')');
            if (colon <= 0 || paren <= colon) continue;

            string provider = part[..colon].Trim();
            string detail = part[(paren + 1)..].Trim();
            if (detail.Length == 0) continue;
            if (detail is "clean" or "unsupported" or "unavailable" or "file_missing" or "timeout" or "error") continue;

            // rule 的 detail 是 "RULEID (severity) 说明"，名字只取规则 ID
            if (provider.Equals("rule", StringComparison.OrdinalIgnoreCase))
            {
                int sp = detail.IndexOf(" (", StringComparison.Ordinal);
                if (sp > 0) detail = detail[..sp];
            }

            if (detail.Length > 72) detail = detail[..72];
            found.TryAdd(provider, detail);
        }

        foreach (var provider in ProviderOrder)
        {
            if (!found.TryGetValue(provider, out var name)) continue;
            string source = provider switch
            {
                "defender" => "Defender",
                "signature" => "内置签名",
                "hash" => "哈希库",
                "pattern" => "特征串",
                _ => "规则"
            };
            return (name, source);
        }
        return ("", "");
    }

    private static string DetectorName(PendingDto item, string source)
    {
        if (source.Length > 0) return "文件防护 · " + source;
        if (item.MlScore > 0) return "文件防护 · ML 模型";
        return "文件防护 · 进程看护";
    }

    private void Root_MouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left) DragMove();
    }

    private void Toggle_Click(object sender, RoutedEventArgs e)
    {
        _expanded = !_expanded;
        DetailPanel.Visibility = _expanded ? Visibility.Visible : Visibility.Collapsed;
        ToggleText.Text = _expanded ? "隐藏详细信息" : "显示详细信息";
        ToggleChevron.Text = _expanded ? "\uE70E" : "\uE70D";
    }

    private void Primary_Click(object sender, RoutedEventArgs e)
    {
        if (_rebootRequired)
        {
            var answer = MessageBox.Show(this,
                "会在 30 秒后重启，请先保存未保存的工作。确定现在重启？",
                "C2H6O 实时防护", MessageBoxButton.YesNo, MessageBoxImage.Question);
            if (answer != MessageBoxResult.Yes) return;
            try
            {
                Process.Start(new ProcessStartInfo("shutdown", "/r /t 30 /c \"C2H6O：完成隔离区收尾\"")
                { CreateNoWindow = true, UseShellExecute = false });
            }
            catch (Exception ex)
            {
                MessageBox.Show(this, "发起重启失败：" + ex.Message, "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
            }
            Close();
            return;
        }

        try
        {
            Process.Start(new ProcessStartInfo("explorer.exe", @"C:\C2H6O\quarantine") { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, "打开隔离区失败：" + ex.Message, "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        Close();
    }

    private void Copy_Click(object sender, RoutedEventArgs e)
    {
        var sb = new StringBuilder()
            .AppendLine($"事件 {_item.Id}")
            .AppendLine($"时间 {_item.CreatedAt:yyyy-MM-dd HH:mm:ss}")
            .AppendLine($"威胁 {ThreatNameText.Text}")
            .AppendLine($"文件 {_item.Path}")
            .AppendLine($"SHA-256 {_item.Sha256}")
            .AppendLine($"进程 {(string.IsNullOrWhiteSpace(_item.ProcessName) ? "—" : _item.ProcessName)}")
            .AppendLine($"检测 {DetectorText.Text}")
            .AppendLine($"状态 {StateText.Text}");
        try
        {
            Clipboard.SetText(sb.ToString());
            ToggleText.Text = "已复制";
        }
        catch
        {
            // 剪贴板被别的进程占用时静默失败，不弹第二个框打断用户。
        }
    }

    private void Fp_Click(object sender, RoutedEventArgs e)
    {
        if (_quarantine is null) return;
        new FalsePositiveWindow(_quarantine) { Owner = this }.ShowDialog();
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
