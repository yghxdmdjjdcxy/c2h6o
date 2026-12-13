using System.Windows;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Threading;

namespace C2H6O.UI;

/// <summary>
/// 「嗯…需要进一步检查」。
/// 只有服务端真的跑完一轮、又没给出确定结论时才会出现（见 CloudCheckFlow），
/// 所以这里不写“正在分析”，只说明现状和下一步；文件在这期间保持阻止。
/// </summary>
public partial class DeepCheckWindow : Window
{
    private readonly DispatcherTimer _timer;
    private readonly string _hash;
    private readonly Action? _openQuarantine;
    private int _seconds = 23;

    public DeepCheckWindow(string fileName, string path, string sha,
                           bool uploaded, string verdictText, Action? openQuarantine = null)
    {
        InitializeComponent();
        _hash = sha ?? "";
        _openQuarantine = openQuarantine;

        MorePopup.PlacementTarget = MoreBtn;

        BodyText.Inlines.Clear();
        if (uploaded)
        {
            BodyText.Inlines.Add(new Run("「"));
            BodyText.Inlines.Add(new Run(fileName) { FontWeight = FontWeights.SemiBold });
            BodyText.Inlines.Add(new Run("」在沙箱里跑完了，行为分落在中间区。文件已经递交云端，结果出来前保持阻止。"));
        }
        else
        {
            BodyText.Inlines.Add(new Run("「"));
            BodyText.Inlines.Add(new Run(fileName) { FontWeight = FontWeights.SemiBold });
            BodyText.Inlines.Add(new Run("」在沙箱里跑完了，行为分落在中间区。云端查询没开启，或文件超出上传上限，需要人工看一眼；确认之前保持阻止。"));
        }

        PathDetail.Text = "位置  " + (string.IsNullOrWhiteSpace(path) ? "（未知）" : path);
        HashDetail.Text = "SHA-256  " + (string.IsNullOrWhiteSpace(sha) ? "（未知）" : sha);
        VerdictDetail.Text = "本地判定  " + (string.IsNullOrWhiteSpace(verdictText) ? "行为分未达阻断线，也没到放行线" : verdictText);
        CloudDetail.Text = uploaded
            ? "云端状态  已递交 · 排队分析"
            : "云端状态  未递交";

        UpdateCountdown();
        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) =>
        {
            _seconds--;
            if (_seconds <= 0)
            {
                _timer.Stop();
                Close();
                return;
            }
            UpdateCountdown();
        };
        _timer.Start();
        Closed += (_, _) => _timer.Stop();
    }

    private void UpdateCountdown() => CloseCountdown.Content = $"关闭 ({_seconds})";

    private void More_Click(object sender, RoutedEventArgs e) => MorePopup.IsOpen = true;

    private void OpenQuarantine_Click(object sender, RoutedEventArgs e)
    {
        MorePopup.IsOpen = false;
        _openQuarantine?.Invoke();
    }

    private void CopyHash_Click(object sender, RoutedEventArgs e)
    {
        MorePopup.IsOpen = false;
        if (string.IsNullOrWhiteSpace(_hash)) return;
        try { Clipboard.SetText(_hash); } catch { /* 剪贴板被别的进程占着就算了 */ }
    }

    private void Details_Click(object sender, RoutedEventArgs e)
    {
        bool show = DetailsPanel.Visibility != Visibility.Visible;
        DetailsPanel.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        DetailsToggle.Content = show ? "收起详细信息 ⌃" : "查看详细信息 ⌄";
        MorePopup.IsOpen = false;
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private void Root_MouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left) DragMove();
    }
}
