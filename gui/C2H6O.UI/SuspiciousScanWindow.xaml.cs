using System.Windows;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media.Animation;

namespace C2H6O.UI;

/// <summary>
/// 「检测到可疑文件 · 正在扫描」。
/// 只负责把一个正在进行的沙箱/云端复核画出来，不自己下结论：
/// 窗口什么时候关、后面接不接「需要进一步检查」，由 CloudCheckFlow 根据服务端状态决定。
/// </summary>
public partial class SuspiciousScanWindow : Window
{
    private readonly TimeSpan _duration;

    public SuspiciousScanWindow(string fileName, string path, string sha, TimeSpan? duration = null)
    {
        InitializeComponent();
        _duration = duration ?? TimeSpan.FromSeconds(18);

        FileText.Inlines.Clear();
        FileText.Inlines.Add(new Run("「"));
        FileText.Inlines.Add(new Run(fileName) { FontWeight = FontWeights.SemiBold });
        FileText.Inlines.Add(new Run("」已拦下。先在沙箱里跑一遍行为，再决定放不放。"));

        PathDetail.Text = "位置  " + (string.IsNullOrWhiteSpace(path) ? "（未知）" : path);
        HashDetail.Text = "SHA-256  " + (string.IsNullOrWhiteSpace(sha) ? "（未知）" : sha);
        StageDetail.Text = "阶段  本地判定 → 沙箱行为复核 → 云端查询";

        Loaded += (_, _) => StartBar();
    }

    private void StartBar()
    {
        double target = Track.ActualWidth;
        if (target <= 0) target = 430;

        var anim = new DoubleAnimation
        {
            From = 0,
            To = target,
            Duration = new Duration(_duration),
            EasingFunction = new QuadraticEase { EasingMode = EasingMode.EaseInOut }
        };
        BarFill.BeginAnimation(FrameworkElement.WidthProperty, anim);
    }

    private void Details_Click(object sender, RoutedEventArgs e)
    {
        bool show = DetailsPanel.Visibility != Visibility.Visible;
        DetailsPanel.Visibility = show ? Visibility.Visible : Visibility.Collapsed;
        DetailsToggle.Content = show ? "收起详细信息 ⌃" : "查看详细信息 ⌄";
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();

    private void Root_MouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left) DragMove();
    }
}
