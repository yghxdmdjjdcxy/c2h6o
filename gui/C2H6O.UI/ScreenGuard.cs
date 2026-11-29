using System.IO;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Threading;

namespace C2H6O.UI;

/// <summary>
/// 运行后看护：盯着用户桌面上的全屏置顶窗口。
/// 命中伪造蓝屏/锁屏文案，或"全屏+置顶+无签名+刚启动"的可疑程序时，
/// 直接通过服务（SYSTEM 权限）终止进程。服务跑在 session 0 看不到桌面，
/// 所以这一层必须放在 GUI 进程里。
/// </summary>
public sealed class ScreenGuard
{
    private readonly PipeClient _pipe;
    private readonly DispatcherTimer _timer;
    private readonly Dictionary<uint, DateTime> _handled = new();
    private bool _busy;

    private static readonly string[] LockerText =
    {
        "windows update", "your computer is not working", "reinstall the system",
        "stop: null", "stop 0x", "recovery", "your files have been encrypted",
        "this computer has been locked", "system is locked"
    };

    private static readonly string[] GenericWords =
    {
        "windows", "update", "security", "recovery", "error", "warning",
        "stop", "system", "locked", "virus", "alert"
    };

    private static readonly HashSet<string> SkipNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "explorer", "dwm", "SearchHost", "ShellExperienceHost", "StartMenuExperienceHost",
        "TextInputHost", "C2H6O.UI", "C2H6O.Service"
    };

    public ScreenGuard(PipeClient pipe)
    {
        _pipe = pipe;
        _timer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(1400) };
        _timer.Tick += async (_, _) => await CheckAsync();
    }

    public void Start() => _timer.Start();

    public void Stop() => _timer.Stop();

    private async Task CheckAsync()
    {
        if (_busy) return;
        _busy = true;
        try
        {
            var candidates = new List<(uint Pid, string Title, bool Fullscreen, bool Topmost)>();
            EnumWindows((h, _) =>
            {
                if (!IsWindowVisible(h) || IsIconic(h)) return true;
                uint pid;
                GetWindowThreadProcessId(h, out pid);
                if (pid == 0 || pid == (uint)Environment.ProcessId) return true;

                int ex = GetWindowLong(h, GWL_EXSTYLE);
                bool topmost = (ex & WS_EX_TOPMOST) != 0;

                RECT rect;
                if (!GetWindowRect(h, out rect)) return true;
                var mon = MonitorFromWindow(h, MONITOR_DEFAULTTONEAREST);
                var mi = new MONITORINFO { cbSize = Marshal.SizeOf<MONITORINFO>() };
                bool fullscreen = GetMonitorInfo(mon, ref mi) &&
                                  Math.Abs(rect.Left - mi.rcMonitor.Left) <= 2 &&
                                  Math.Abs(rect.Top - mi.rcMonitor.Top) <= 2 &&
                                  Math.Abs(rect.Right - mi.rcMonitor.Right) <= 2 &&
                                  Math.Abs(rect.Bottom - mi.rcMonitor.Bottom) <= 2;

                var sb = new StringBuilder(512);
                GetWindowText(h, sb, sb.Capacity);
                string title = sb.ToString().Trim();
                if (title.Length == 0) return true;

                candidates.Add((pid, title, fullscreen, topmost));
                return true;
            }, IntPtr.Zero);

            foreach (var c in candidates)
            {
                if (_handled.TryGetValue(c.Pid, out var seenAt) &&
                    (DateTime.Now - seenAt).TotalMinutes < 15) continue;
                if (_handled.Count > 512)
                    foreach (var stale in _handled.Where(kv => (DateTime.Now - kv.Value).TotalMinutes > 15)
                                 .Select(kv => kv.Key).ToList())
                        _handled.Remove(stale);
                string name;
                DateTime started;
                try
                {
                    var p = Process.GetProcessById((int)c.Pid);
                    name = p.ProcessName;
                    started = p.StartTime;
                }
                catch { continue; }
                if (SkipNames.Contains(name)) continue;

                bool lockerText = LockerText.Any(t => c.Title.Contains(t, StringComparison.OrdinalIgnoreCase));
                if (lockerText && (c.Fullscreen || c.Topmost))
                {
                    await ActAsync(c.Pid, name, "fake-locker:" + c.Title);
                    continue;
                }

                // 通用兜底：全屏 + 置顶 + 刚启动。标题像系统告警，或镜像落在
                // Temp/Downloads 这种投放目录，且没有签名 → 终止。
                if (!c.Fullscreen || !c.Topmost || (DateTime.Now - started).TotalMinutes > 10)
                    continue;

                bool suspiciousTitle =
                    GenericWords.Any(w => c.Title.Contains(w, StringComparison.OrdinalIgnoreCase));
                var inspect = await _pipe.SendAsync(new PipeRequest { Cmd = "inspect_pid", Pid = (int)c.Pid });
                if (inspect?.Signed != false) continue;

                string image = inspect.ProcessPath ?? "";
                bool dropPath = image.Contains(@"\Temp\", StringComparison.OrdinalIgnoreCase) ||
                                image.Contains(@"\Downloads\", StringComparison.OrdinalIgnoreCase) ||
                                image.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase);
                if (suspiciousTitle || dropPath)
                {
                    await ActAsync(c.Pid, name, "fullscreen-unsigned:" + c.Title);
                }
            }
        }
        catch (Exception ex)
        {
            Log("screen guard failed: " + ex.Message);
        }
        finally
        {
            _busy = false;
        }
    }

    private async Task ActAsync(uint pid, string name, string reason)
    {
        _handled[pid] = DateTime.Now;
        Log($"watchdog hit pid={pid} name={name} reason={reason}");
        var resp = await _pipe.SendAsync(new PipeRequest { Cmd = "kill_pid", Pid = (int)pid, Note = reason });
        if (resp is null || resp.Ok == false)
        {
            try { Process.GetProcessById((int)pid).Kill(); }
            catch (Exception ex) { Log("fallback kill failed: " + ex.Message); }
        }
    }

    private void Log(string message)
    {
        try
        {
            string dir = @"C:\C2H6O\data";
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "ui.log"),
                $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {message}{Environment.NewLine}");
        }
        catch { }
    }

    private const int GWL_EXSTYLE = -20;
    private const int WS_EX_TOPMOST = 0x00000008;
    private const uint MONITOR_DEFAULTTONEAREST = 0x00000002;

    private delegate bool EnumWindowsProc(IntPtr hWnd, IntPtr lParam);

    [StructLayout(LayoutKind.Sequential)]
    private struct RECT { public int Left, Top, Right, Bottom; }

    [StructLayout(LayoutKind.Sequential)]
    private struct MONITORINFO
    {
        public int cbSize;
        public RECT rcMonitor;
        public RECT rcWork;
        public uint dwFlags;
    }

    [DllImport("user32.dll")] private static extern bool EnumWindows(EnumWindowsProc cb, IntPtr lParam);
    [DllImport("user32.dll")] private static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] private static extern bool GetWindowRect(IntPtr hWnd, out RECT rect);
    [DllImport("user32.dll")] private static extern int GetWindowLong(IntPtr hWnd, int index);
    [DllImport("user32.dll")] private static extern uint GetWindowThreadProcessId(IntPtr hWnd, out uint pid);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)] private static extern int GetWindowText(IntPtr hWnd, StringBuilder sb, int max);
    [DllImport("user32.dll")] private static extern IntPtr MonitorFromWindow(IntPtr hWnd, uint flags);
    [DllImport("user32.dll")] private static extern bool GetMonitorInfo(IntPtr hMonitor, ref MONITORINFO info);
}
