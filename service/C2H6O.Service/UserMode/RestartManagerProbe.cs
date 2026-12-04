using System.Runtime.InteropServices;
using System.Text;

namespace C2H6O.Service.UserMode;

/// <summary>
/// 用 Restart Manager 查"谁打开着这个文件"。
/// 这是系统自带的用户态接口（就是"文件正在使用中"弹窗背后的机制），
/// 不需要驱动，但只能拿到当前仍持有句柄的进程，属于尽力而为的归因。
/// </summary>
public static class RestartManagerProbe
{
    private const int ErrorSuccess = 0;
    private const int ErrorMoreData = 234;
    private const int MaxAppName = 256;
    private const int MaxServiceName = 64;

    public static IReadOnlyList<int> QueryOpeners(string path)
    {
        var result = new List<int>();
        if (!OperatingSystem.IsWindows() || string.IsNullOrWhiteSpace(path)) return result;

        var key = new StringBuilder(33);
        int error = RmStartSession(out uint session, 0, key);
        if (error != ErrorSuccess) return result;

        try
        {
            string[] resources = { path };
            error = RmRegisterResources(session, (uint)resources.Length, resources, 0, null, 0, null);
            if (error != ErrorSuccess) return result;

            uint needed = 0;
            uint count = 0;
            uint rebootReasons = 0;
            error = RmGetList(session, out needed, ref count, null, ref rebootReasons);
            if (error != ErrorMoreData && error != ErrorSuccess) return result;

            if (needed == 0) return result;
            var infos = new RmProcessInfo[needed];
            count = needed;
            error = RmGetList(session, out needed, ref count, infos, ref rebootReasons);
            if (error != ErrorSuccess) return result;

            for (int i = 0; i < count; i++)
            {
                int pid = (int)infos[i].Process.dwProcessId;
                if (pid > 4 && !result.Contains(pid)) result.Add(pid);
            }

            return result;
        }
        finally
        {
            RmEndSession(session);
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct RmUniqueProcess
    {
        public uint dwProcessId;
        public long ProcessStartTime;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct RmProcessInfo
    {
        public RmUniqueProcess Process;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = MaxAppName)]
        public string strAppName;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = MaxServiceName)]
        public string strServiceShortName;

        public int ApplicationType;
        public uint AppStatus;
        public uint TSSessionId;

        [MarshalAs(UnmanagedType.Bool)]
        public bool bRestartable;
    }

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmStartSession(out uint pSessionHandle, int dwSessionFlags, StringBuilder strSessionKey);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmEndSession(uint pSessionHandle);

    [DllImport("rstrtmgr.dll", CharSet = CharSet.Unicode)]
    private static extern int RmRegisterResources(
        uint pSessionHandle, uint nFiles, string[] rgsFilenames,
        uint nApplications, string[] rgApplications,
        uint nServices, string[] rgsServiceNames);

    [DllImport("rstrtmgr.dll")]
    private static extern int RmGetList(
        uint dwSessionHandle, out uint pnProcInfoNeeded, ref uint pnProcInfo,
        [In, Out] RmProcessInfo[] rgAffectedApps, ref uint lpdwRebootReasons);
}
