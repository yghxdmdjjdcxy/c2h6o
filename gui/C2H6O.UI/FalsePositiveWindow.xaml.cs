using System.Diagnostics;
using System.IO;
using System.Windows;
using System.Windows.Controls;

namespace C2H6O.UI;

public partial class FalsePositiveWindow : Window
{
    private readonly QuarantineDto _item;
    private readonly string _filePath;
    private readonly long _fileSize;
    private CancellationTokenSource? _cts;
    private bool _busy;
    private string? _reportUrl;

    public FalsePositiveWindow(QuarantineDto item)
    {
        InitializeComponent();
        _item = item;
        _filePath = item.QuarantinePath ?? "";
        FileNameText.Text = string.IsNullOrWhiteSpace(item.FileName) ? "样本文件" : item.FileName;
        FilePathText.Text = string.IsNullOrWhiteSpace(_filePath) ? "隔离区路径未知" : _filePath;
        FileShaText.Text = string.IsNullOrWhiteSpace(item.Sha256) ? "SHA-256：上传后由云端计算" : "SHA-256：" + item.Sha256;

        var exists = !string.IsNullOrWhiteSpace(_filePath) && File.Exists(_filePath);
        if (exists)
        {
            _fileSize = new FileInfo(_filePath).Length;
            FileMetaText.Text = FormatSize(_fileSize) + " · 上传后由云端沙箱实际运行复核";
        }
        else
        {
            FileMetaText.Text = "找不到隔离样本文件";
            ShowError("隔离区里找不到这个样本原文件，可能已被恢复或清理，无法提交。");
            SubmitButton.IsEnabled = false;
        }

        ReasonBox.SelectedIndex = 3; // 文件被隔离
        if (exists && _fileSize > FalsePositiveClient.MaxUploadBytes)
        {
            ShowError("样本文件超过 64 MB，无法通过误报通道上传。");
            SubmitButton.IsEnabled = false;
        }
    }

    private static string FormatSize(long n)
    {
        if (n < 1024) return n + " B";
        if (n < 1024 * 1024) return (n / 1024.0).ToString("0.0") + " KB";
        return (n / 1024.0 / 1024.0).ToString("0.00") + " MB";
    }

    private void ShowError(string msg)
    {
        ErrorText.Text = msg;
        ErrorPanel.Visibility = Visibility.Visible;
    }

    private void HideError()
    {
        ErrorPanel.Visibility = Visibility.Collapsed;
        ErrorText.Text = "";
    }

    private string SelectedReason()
    {
        if (ReasonBox.SelectedItem is ComboBoxItem { Tag: string tag }) return tag;
        return "quarantine";
    }

    private async void Submit_Click(object sender, RoutedEventArgs e)
    {
        if (_busy) return;
        HideError();
        var email = EmailBox.Text.Trim();
        if (email.Length > 0 && (email.Length < 5 || !email.Contains('@') || email.Contains(' ') || email.IndexOf('@') < 1))
        {
            ShowError("邮箱格式不对，可以留空或填写正确的邮箱。");
            EmailBox.Focus();
            return;
        }

        _busy = true;
        SubmitButton.IsEnabled = false;
        SubmitButton.Content = "上传中…";
        CancelButton.Content = "取消上传";
        ProgressPanel.Visibility = Visibility.Visible;
        UploadBar.Value = 0;
        ProgressText.Text = "准备上传…";
        _cts = new CancellationTokenSource();

        var progress = new Progress<(long Sent, long Total)>(p =>
        {
            if (!_busy || p.Total <= 0) return;
            var pct = Math.Min(100, p.Sent * 100.0 / p.Total);
            UploadBar.Value = pct;
            ProgressText.Text = $"上传中 {pct:0}% · {FormatSize(p.Sent)} / {FormatSize(p.Total)}";
            SubmitButton.Content = $"上传中 {pct:0}%";
        });

        var detail = DetailBox.Text.Trim();
        var reason = SelectedReason();
        var fileName = string.IsNullOrWhiteSpace(_item.FileName) ? Path.GetFileName(_filePath) : _item.FileName;

        var result = await FalsePositiveClient.SubmitAsync(
            _filePath, fileName, reason, detail, email, progress, _cts.Token);

        _busy = false;
        _cts?.Dispose();
        _cts = null;
        CancelButton.Content = "关闭";

        if (!result.Ok)
        {
            ProgressPanel.Visibility = Visibility.Collapsed;
            SubmitButton.IsEnabled = true;
            SubmitButton.Content = "重新上传";
            ShowError(result.Error ?? "上传失败，请稍后再试。");
            return;
        }

        UploadBar.Value = 100;
        ProgressText.Text = result.Existing ? "该文件最近已提交过，已复用最近的报告。" : "上传完成，样本已进入云端静态分析与沙箱队列。";
        SuccessTitle.Text = result.Existing ? "该文件最近已提交过" : "上传完成并已进入云端分析";
        SuccessMeta.Text = $"SHA-256：{result.Sha256 ?? _item.Sha256}\n云端分析完成后，报告页会自动更新结论；确认误报后会加入良好缓存。";
        _reportUrl = FalsePositiveClient.PublicBaseUrl + (result.ReportUrl ?? ("/fp?t=" + result.Token));
        SuccessLink.Text = _reportUrl;
        SuccessPanel.Visibility = Visibility.Visible;
        SubmitButton.Visibility = Visibility.Collapsed;
        ReasonBox.IsEnabled = false;
        DetailBox.IsEnabled = false;
        EmailBox.IsEnabled = false;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        if (_busy)
        {
            _cts?.Cancel();
            return;
        }
        Close();
    }

    private void OpenReport_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_reportUrl)) return;
        try
        {
            Process.Start(new ProcessStartInfo(_reportUrl) { UseShellExecute = true });
        }
        catch (Exception ex)
        {
            ShowError("打开浏览器失败：" + ex.Message);
        }
    }

    private void CopyReport_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(_reportUrl)) return;
        try
        {
            Clipboard.SetText(_reportUrl);
            SuccessTitle.Text = "报告链接已复制";
        }
        catch
        {
            // 剪贴板被占用时不打断流程
        }
    }
}