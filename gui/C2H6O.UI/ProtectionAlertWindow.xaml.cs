using System.Windows;
using System.Windows.Input;
using System.Windows.Media;

namespace C2H6O.UI;

/// <summary>一条真实的防护缺口：说清楚哪条链路断了、断了会漏什么。</summary>
public sealed class ProtectionIssue
{
    public string Label { get; init; } = "";
    public string Detail { get; init; } = "";
    public bool Critical { get; init; } = true;

    public Brush Dot => new SolidColorBrush((Color)ColorConverter.ConvertFromString(Critical ? "#D6453D" : "#C98A16"));
}

/// <summary>
/// 高危模态：防护真的失效了才出现。它不是状态提示，是“现在这台机器没人看着”这件事本身。
/// </summary>
public partial class ProtectionAlertWindow : Window
{
    private readonly Action? _onPrimary;

    public ProtectionAlertWindow(string headline, string body, IEnumerable<ProtectionIssue> issues,
        string primaryText, Action? onPrimary = null, string? secondaryText = null, string? footer = null)
    {
        InitializeComponent();
        _onPrimary = onPrimary;

        HeadlineText.Text = headline;
        BodyText.Text = body;
        BodyText.Visibility = string.IsNullOrWhiteSpace(body) ? Visibility.Collapsed : Visibility.Visible;

        var list = issues.ToList();
        IssueList.ItemsSource = list;
        if (list.Count == 0)
        {
            ScopeText.Text = "防护状态";
        }

        PrimaryButton.Content = primaryText;
        SecondaryButton.Content = string.IsNullOrWhiteSpace(secondaryText) ? "稍后提醒" : secondaryText;
        FooterText.Text = footer ?? $"C2H6O · 检测于 {DateTime.Now:yyyy-MM-dd HH:mm:ss}";

        bool allCritical = list.Count == 0 || list.All(x => x.Critical);
        if (allCritical)
        {
            IconBox.Background = Hex("#FDECEA");
            IconGlyph.Foreground = Hex("#D6453D");
            IconGlyph.Text = "\uE72E";
        }
        else
        {
            IconBox.Background = Hex("#FDF4E2");
            IconGlyph.Foreground = Hex("#C98A16");
            IconGlyph.Text = "\uE7BA";
        }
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
