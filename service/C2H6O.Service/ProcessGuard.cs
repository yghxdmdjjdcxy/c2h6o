using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace C2H6O.Service;

/// <summary>Minimal process helpers for the user-mode watchdog (kill + image path).</summary>
public static class ProcessGuard
{
    private const uint PROCESS_TERMINATE = 0x0001;
    private const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint access, bool inherit, uint pid);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool TerminateProcess(IntPtr handle, uint exitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool QueryFullProcessImageNameW(IntPtr handle, uint flags,
        StringBuilder buffer, ref uint size);

    public static string ImagePath(uint pid)
    {
        IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero) return "";
        try
        {
            var sb = new StringBuilder(1024);
            uint size = (uint)sb.Capacity;
            return QueryFullProcessImageNameW(h, 0, sb, ref size) ? sb.ToString() : "";
        }
        finally { CloseHandle(h); }
    }

    public static bool Kill(uint pid, string reason)
    {
        if (pid <= 4) return false;
        IntPtr h = OpenProcess(PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
        if (h == IntPtr.Zero)
        {
            DriverClient.Log($"watchdog: cannot open pid {pid} ({Marshal.GetLastWin32Error()})");
            return false;
        }
        try
        {
            bool ok = TerminateProcess(h, 0xE06D7363);
            DriverClient.Log($"watchdog: kill pid {pid} ok={ok} reason={reason}");
            if (ok) EventLog.Watch("watchdog-kill", $"pid={pid} {reason}");
            return ok;
        }
        finally { CloseHandle(h); }
    }
}
