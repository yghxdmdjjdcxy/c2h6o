using System.Windows;
using System.Windows.Documents;
using System.Windows.Input;
using System.Windows.Media;

namespace C2H6O.UI;

/// <summary>
/// 「正在送往云端」。
/// 进度来自服务端上报的已发送字节数（PendingItem.UploadBytes/UploadTotal），
/// 没有字节数就明说不知道，不按时间猜百分比。
/// </summary>
public partial class UploadWindow : Window
{
    private double _ratio;
    private long _sent;
    private long _total;

    public UploadWindow(string fileName, string path, string sha, long sizeBytes)
    {
        InitializeComponent();

        FileText.Inlines.Clear();
        FileText.Inlines.Add(new Run("「"));
        FileText.Inlines.Add(new Run(fileName) { FontWeight = FontWeights.SemiBold });
        FileText.Inlines.Add(new Run(sizeBytes > 0 ? $"」{Size(sizeBytes)}，正在上传到云端实验室。" : "」，正在上传到云端实验室。"));

        PathDetail.Text = "位置  " + (string.IsNullOrWhiteSpace(path) ? "（未知）" : path);
        HashDetail.Text = "SHA-256  " + (string.IsNullOrWhiteSpace(sha) ? "（未知）" : sha);

        Loaded += (_, _) => ApplyBar();
    }

    public void Update(long sent, long total)
    {
        _sent = sent;
        _total = total;

        if (total <= 0)
        {
            UploadText.Text = sent > 0 ? $"已上传 {Size(sent)}" : "等待服务端上报大小";
            PercentText.Text = "—";
            ApplyBar();
            return;
        }

        _ratio = Math.Clamp((double)sent / total, 0, 1);
        UploadText.Text = $"已上传 {Size(sent)} / {Size(total)}";
        PercentText.Text = $"{_ratio * 100:0}%";
        PhaseText.Text = _ratio >= 1 ? "上传完成，云端排队中…" : "上传中…";
        BarFill.Background = (Brush)FindResource(_ratio >= 1 ? "Good" : "Accent");
        ApplyBar();
    }

    private void ApplyBar()
    {
        if (Track.ActualWidth <= 0) return;
        BarFill.Width = Math.Max(0, Track.ActualWidth * _ratio);
    }

    private void Track_SizeChanged(object sender, SizeChangedEventArgs e) => ApplyBar();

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

    private static string Size(long bytes)
    {
        if (bytes >= 1024L * 1024 * 1024) return $"{bytes / 1024.0 / 1024 / 1024:0.0} GB";
        if (bytes >= 1024L * 1024) return $"{bytes / 1024.0 / 1024:0.00} MB";
        if (bytes >= 1024) return $"{bytes / 1024.0:0.0} KB";
        return $"{bytes} B";
    }
}
