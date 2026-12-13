using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

namespace C2H6O.UI;

public enum NoticeKind
{
    Error,
    Warning,
    Info
}

/// <summary>
/// 一次性结果的模态框：动作失败了、做不成了，需要把原因和下一步讲清楚。
/// 只承担“说明 + 一个主操作”，不做决策（决策是 DecisionDialog 的事）。
/// </summary>
public partial class NoticeWindow : Window
{
    private readonly Action? _onPrimary;

    public NoticeWindow(NoticeKind kind, string headline, string body,
        string? detail = null, string? primaryText = null, Action? onPrimary = null,
        string? secondaryText = null)
    {
        InitializeComponent();
        _onPrimary = onPrimary;

        HeadlineText.Text = headline;
        BodyText.Text = body;
        BodyText.Visibility = string.IsNullOrWhiteSpace(body) ? Visibility.Collapsed : Visibility.Visible;

        if (!string.IsNullOrWhiteSpace(detail))
        {
            DetailText.Text = detail;
            DetailPanel.Visibility = Visibility.Visible;
        }

        if (!string.IsNullOrWhiteSpace(primaryText))
        {
            PrimaryButton.Content = primaryText;
            PrimaryButton.Visibility = Visibility.Visible;
        }

        SecondaryButton.Content = string.IsNullOrWhiteSpace(secondaryText) ? "关闭" : secondaryText;
        ApplyKind(kind);
    }

    private void ApplyKind(NoticeKind kind)
    {
        (string bg, string fg, string glyph) = kind switch
        {
            NoticeKind.Error => ("#FDECEA", "#D6453D", "\uE783"),
            NoticeKind.Warning => ("#FDF4E2", "#C98A16", "\uE7BA"),
            _ => ("#EAF1FE", "#2F6BEA", "\uE946")
        };
        IconBox.Background = Hex(bg);
        IconGlyph.Foreground = Hex(fg);
        IconGlyph.Text = glyph;
    }

    private static Brush Hex(string value) =>
        new SolidColorBrush((Color)ColorConverter.ConvertFromString(value));

    private void Root_MouseDown(object sender, MouseButtonEventArgs e)
    {
        if (e.ChangedButton == MouseButton.Left) DragMove();
    }

    private void Primary_Click(object sender, RoutedEventArgs e)
    {
        Close();
        _onPrimary?.Invoke();
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
