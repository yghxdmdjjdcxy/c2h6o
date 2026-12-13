using System.Diagnostics;
using System.IO;
using System.Windows;

namespace C2H6O.UI;

public partial class OnboardingWindow : Window
{
    private readonly string _rescuePath;
    private bool _confirmed;

    public OnboardingWindow(string rescuePath)
    {
        InitializeComponent();
        _rescuePath = rescuePath;
        PathText.Text = rescuePath;
        PathHint.Visibility = File.Exists(rescuePath) ? Visibility.Collapsed : Visibility.Visible;
        OpenFolderButton.IsEnabled = File.Exists(rescuePath);
    }

    private void ReadCheck_Changed(object sender, RoutedEventArgs e)
    {
        EnterButton.IsEnabled = ReadCheck.IsChecked == true;
    }

    private void OpenFolder_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = "explorer.exe",
                Arguments = $"/select,\"{_rescuePath}\"",
                UseShellExecute = true
            });
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "打开文件夹失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void Enter_Click(object sender, RoutedEventArgs e)
    {
        if (ReadCheck.IsChecked != true) return;
        _confirmed = true;
        Onboarding.MarkSeen();
        Close();
    }

    private void Window_Closing(object sender, System.ComponentModel.CancelEventArgs e)
    {
        if (!_confirmed) e.Cancel = true;
    }
}

internal static class Onboarding
{
    private static string MarkerPath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "C2H6O", "onboarding-v1.txt");

    public static bool ShouldShow()
    {
        try { return !File.Exists(MarkerPath); }
        catch { return true; }
    }

    public static string FindRescuePath()
    {
        var desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        var path = Path.Combine(desktop, "酒精之剑.exe");
        if (File.Exists(path)) return path;

        var app = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "rescue", "酒精之剑.exe"));
        return File.Exists(app) ? app : path;
    }

    public static void MarkSeen()
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(MarkerPath)!);
            File.WriteAllText(MarkerPath, DateTime.Now.ToString("O"));
        }
        catch { }
    }
}
