using System.Windows;
using System.Windows.Threading;

namespace C2H6O.UI;

public partial class DecisionDialog : Window
{
    private readonly PendingDto _item;
    private readonly PipeClient _pipe;
    private readonly DispatcherTimer _timer;
    private int _seconds;
    private bool _sent;

    public DecisionDialog(PendingDto item, int timeoutSeconds, PipeClient pipe)
    {
        InitializeComponent();
        _item = item;
        _pipe = pipe;
        _seconds = Math.Max(5, timeoutSeconds);
        FileNameText.Text = item.FileName;
        PathText.Text = item.Path;
        HashText.Text = "SHA-256  " + item.Sha256;
        ScoreText.Text = $"行为分 {item.Score} / 100 · {item.Status}";
        ReasonList.ItemsSource = item.Reasons.Count > 0 ? item.Reasons : new List<string> { "暂无行为摘要" };
        SandboxOutputText.Text = string.IsNullOrWhiteSpace(item.SandboxOutput) ? "（无）" : item.SandboxOutput;
        UpdateCountdown();

        _timer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
        _timer.Tick += (_, _) =>
        {
            _seconds--;
            UpdateCountdown();
            if (_seconds <= 0)
            {
                _timer.Stop();
                Close();
            }
        };
        _timer.Start();
        Closed += (_, _) => _timer.Stop();
    }

    private void UpdateCountdown()
    {
        CountdownText.Text = $"{_seconds} 秒后默认阻止";
    }

    private async Task SendAsync(string decision)
    {
        if (_sent) return;
        _sent = true;
        _timer.Stop();
        var resp = await _pipe.DecideAsync(_item.Id, decision);
        if (resp?.Ok == false && !PipeClient.IsResolvedRace(resp.Error))
            MessageBox.Show(this, resp.Error ?? "操作失败", "C2H6O", MessageBoxButton.OK, MessageBoxImage.Warning);
        Close();
    }

    private async void Block_Click(object sender, RoutedEventArgs e) => await SendAsync("block");
    private async void AllowOnce_Click(object sender, RoutedEventArgs e) => await SendAsync("allow_once");
    private async void AllowAlways_Click(object sender, RoutedEventArgs e)
    {
        var result = MessageBox.Show(this,
            "始终允许会按当前 SHA-256 放行该文件。文件内容变化后会重新判定。确定继续？",
            "确认放行", MessageBoxButton.YesNo, MessageBoxImage.Warning);
        if (result == MessageBoxResult.Yes) await SendAsync("allow_always");
    }
    private async void Observe_Click(object sender, RoutedEventArgs e) => await SendAsync("observe");
}
