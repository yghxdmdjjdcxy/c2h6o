using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Media.Animation;
using System.Windows.Threading;

namespace C2H6O.UI;

public enum ToastKind
{
    Info,
    Success,
    Warning,
    Error
}

/// <summary>一条右下角通知的完整描述。Key 用于去重，同一个 Key 不叠第二条。</summary>
public sealed class ToastSpec
{
    public ToastKind Kind { get; init; } = ToastKind.Info;
    public string Title { get; init; } = "";
    public string Message { get; init; } = "";
    public string? ActionText { get; init; }
    public Action? OnAction { get; init; }
    public int Seconds { get; init; } = 7;
    public string? Key { get; init; }
}

/// <summary>
/// 不打断操作的结果通知：贴屏幕右下角，竖着堆叠，到点自己收。
/// 和改文件、改策略这类需要人拍板的动作区分开——那些走模态。
/// </summary>
public partial class ToastWindow : Window
{
    private readonly DispatcherTimer _timer;
    private bool _hovering;
    private bool _closing;

    public ToastWindow(ToastSpec spec)
    {
        InitializeComponent();
        Spec = spec;

        Title = spec.Title;
        TitleText.Text = spec.Title;
        MessageText.Text = spec.Message;
        MessageText.Visibility = string.IsNullOrWhiteSpace(spec.Message) ? Visibility.Collapsed : Visibility.Visible;

        ApplyKind(spec.Kind);

        if (!string.IsNullOrWhiteSpace(spec.ActionText))
        {
            ActionButton.Content = spec.ActionText;
            ActionRow.Visibility = Visibility.Visible;
        }

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(Math.Max(3, spec.Seconds)) };
        _timer.Tick += (_, _) =>
        {
            if (_hovering) return;
            _timer.Stop();
            Dismiss();
        };
        Loaded += (_, _) => PlayIn();
    }

    public ToastSpec Spec { get; }
    public bool IsClosing => _closing;

    private void ApplyKind(ToastKind kind)
    {
        (string bg, string fg, string glyph) = kind switch
        {
            ToastKind.Success => ("#E8F6F0", "#24A06A", "\uE73E"),
            ToastKind.Warning => ("#FDF4E2", "#C98A16", "\uE7BA"),
            ToastKind.Error => ("#FDECEA", "#D6453D", "\uE783"),
            _ => ("#EAF1FE", "#2F6BEA", "\uE946")
        };
        IconBox.Background = Hex(bg);
        IconGlyph.Foreground = Hex(fg);
        IconGlyph.Text = glyph;
    }

    private static Brush Hex(string value) =>
        new SolidColorBrush((Color)ColorConverter.ConvertFromString(value));

    /// <summary>
    /// 淡入只做在卡片上，不动 Window.Opacity。
    /// 分层窗口的窗口级透明度由 DWM 合成，动画一旦没跑完，窗口就真的全透明——
    /// 窗口还在、枚举得到、点不到，但屏幕上什么都没有。
    /// </summary>
    private void PlayIn()
    {
        var ease = new CubicEase { EasingMode = EasingMode.EaseOut };
        RootBorder.Opacity = 0;
        Slide.X = 26;
        RootBorder.BeginAnimation(UIElement.OpacityProperty,
            new DoubleAnimation(0, 1, TimeSpan.FromMilliseconds(170)));
        Slide.BeginAnimation(TranslateTransform.XProperty,
            new DoubleAnimation(26, 0, TimeSpan.FromMilliseconds(220)) { EasingFunction = ease });
        _timer.Start();
    }

    public void Dismiss()
    {
        if (_closing) return;
        _closing = true;
        _timer.Stop();
        var fade = new DoubleAnimation(RootBorder.Opacity, 0, TimeSpan.FromMilliseconds(130));
        fade.Completed += (_, _) => Close();
        RootBorder.BeginAnimation(UIElement.OpacityProperty, fade);
    }

    private void Root_MouseEnter(object sender, MouseEventArgs e)
    {
        _hovering = true;
        CloseButton.Opacity = 1;
        _timer.Stop();
    }

    private void Root_MouseLeave(object sender, MouseEventArgs e)
    {
        _hovering = false;
        CloseButton.Opacity = 0;
        _timer.Start();
    }

    private void Root_Click(object sender, MouseButtonEventArgs e)
    {
        if (FindAncestor<Button>(e.OriginalSource as DependencyObject) != null) return;
        if (Spec.OnAction != null)
        {
            Dismiss();
            Spec.OnAction();
            return;
        }
        Dismiss();
    }

    private void Action_Click(object sender, RoutedEventArgs e)
    {
        Dismiss();
        Spec.OnAction?.Invoke();
    }

    private void Close_Click(object sender, RoutedEventArgs e) => Dismiss();

    private static T? FindAncestor<T>(DependencyObject? node) where T : DependencyObject
    {
        while (node != null)
        {
            if (node is T match) return match;
            node = node is Visual or System.Windows.Media.Media3D.Visual3D
                ? VisualTreeHelper.GetParent(node)
                : LogicalTreeHelper.GetParent(node);
        }
        return null;
    }
}
