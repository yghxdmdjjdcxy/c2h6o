using System.Windows;

namespace C2H6O.UI;

/// <summary>
/// 右下角通知的堆放与定位。每条通知一个透明小窗，从下往上排，关掉一条后剩下的自动补位。
/// 没做成一个宿主大窗口，是因为宿主窗口会吃掉点击、并且很难只让其中一条渐隐。
/// </summary>
public static class ToastService
{
    private const double Gap = 10;
    private const double Edge = 16;
    private const int MaxVisible = 4;

    private static readonly List<ToastWindow> Live = new();

    public static void Show(ToastSpec spec)
    {
        var app = Application.Current;
        if (app == null) return;
        if (!app.Dispatcher.CheckAccess())
        {
            app.Dispatcher.BeginInvoke(new Action(() => Show(spec)));
            return;
        }

        if (!string.IsNullOrWhiteSpace(spec.Key) &&
            Live.Any(w => !w.IsClosing &&
                          string.Equals(w.Spec.Key, spec.Key, StringComparison.OrdinalIgnoreCase)))
            return;

        var toast = new ToastWindow(spec);
        Live.Add(toast);
        toast.Closed += (_, _) =>
        {
            Live.Remove(toast);
            Relayout();
        };
        toast.Show();
        toast.UpdateLayout();

        var active = Live.Where(w => !w.IsClosing).ToList();
        if (active.Count > MaxVisible)
            foreach (var old in active.Take(active.Count - MaxVisible))
            {
                old.Dismiss();
                Live.Remove(old);
            }

        Relayout();
    }

    public static void Show(ToastKind kind, string title, string message,
        string? actionText = null, Action? onAction = null, int seconds = 7, string? key = null) =>
        Show(new ToastSpec
        {
            Kind = kind,
            Title = title,
            Message = message,
            ActionText = actionText,
            OnAction = onAction,
            Seconds = seconds,
            Key = key
        });

    public static void DismissAll()
    {
        foreach (var toast in Live.ToList())
        {
            toast.Dismiss();
            Live.Remove(toast);
        }
    }

    private static void Relayout()
    {
        var area = SystemParameters.WorkArea;
        double y = area.Bottom - Edge;
        for (int i = Live.Count - 1; i >= 0; i--)
        {
            var toast = Live[i];
            if (toast.IsClosing) continue;
            double height = toast.ActualHeight > 0 ? toast.ActualHeight : 90;
            double width = toast.ActualWidth > 0 ? toast.ActualWidth : toast.Width;
            y -= height;
            toast.Left = Math.Round(area.Right - width - Edge);
            toast.Top = Math.Round(y);
            y -= Gap;
        }
    }
}
