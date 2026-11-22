using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;

namespace C2H6O.Service;

/// <summary>
/// A Windows service lives in session 0 and cannot show a desktop. Sandboxie
/// still has to run inside the signed-in user's session, so service-initiated
/// sandbox commands are launched with the active console user's token.
/// </summary>
public static class InteractiveProcessRunner
{
    public sealed record Result(int ExitCode, bool TimedOut, string Error)
    {
        public bool Ok => !TimedOut && ExitCode == 0 && Error.Length == 0;
    }

    public static bool ServiceMode => !Environment.UserInteractive;

    public static string? GetActiveUserProfile()
    {
        if (Environment.UserInteractive) return Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

        IntPtr token = IntPtr.Zero;
        try
        {
            if (!TryOpenActiveUserToken(out token, out _, out string profile)) return null;
            return profile;
        }
        finally
        {
            if (token != IntPtr.Zero) Native.CloseHandle(token);
        }
    }

    public static Result Run(string executable, string arguments, int timeoutMs, CancellationToken ct)
    {
        if (!ServiceMode)
        {
            return new Result(-1, false, "interactive runner called from an interactive process");
        }

        IntPtr token = IntPtr.Zero;
        IntPtr env = IntPtr.Zero;
        IntPtr process = IntPtr.Zero;
        IntPtr thread = IntPtr.Zero;
        try
        {
            if (!TryOpenActiveUserToken(out token, out _, out _))
                return new Result(-1, false, "no active console user session");

            EnablePrivilege("SeAssignPrimaryTokenPrivilege");
            EnablePrivilege("SeIncreaseQuotaPrivilege");
            EnablePrivilege("SeTcbPrivilege");

            bool hasEnv = Native.CreateEnvironmentBlock(out env, token, false);
            var si = new StartupInfo
            {
                cb = Marshal.SizeOf<StartupInfo>(),
                lpDesktop = @"winsta0\default"
            };
            var pi = new ProcessInformation();
            string commandLine = "\"" + executable + "\" " + arguments;
            uint flags = hasEnv ? Native.CreateUnicodeEnvironment : 0u;

            if (!Native.CreateProcessAsUser(
                    token, null, commandLine,
                    IntPtr.Zero, IntPtr.Zero, false, flags, env,
                    Path.GetDirectoryName(executable), ref si, out pi))
            {
                int error = Marshal.GetLastWin32Error();
                return new Result(-1, false,
                    $"CreateProcessAsUser failed ({error}: {new Win32Exception(error).Message})");
            }

            process = pi.hProcess;
            thread = pi.hThread;
            var deadline = Environment.TickCount64 + Math.Max(1000, timeoutMs);
            bool timedOut = false;
            while (true)
            {
                if (ct.IsCancellationRequested)
                {
                    Native.TerminateProcess(process, 0xFFFFFFFF);
                    timedOut = true;
                    break;
                }
                uint wait = Native.WaitForSingleObject(process, 250);
                if (wait == Native.WaitObject0) break;
                if (wait == Native.WaitFailed)
                {
                    int error = Marshal.GetLastWin32Error();
                    return new Result(-1, false, $"WaitForSingleObject failed ({error})");
                }
                if (wait == Native.WaitTimeout && Environment.TickCount64 >= deadline)
                {
                    Native.TerminateProcess(process, 0xFFFFFFFF);
                    timedOut = true;
                    break;
                }
            }

            uint exitCode = 0;
            Native.GetExitCodeProcess(process, out exitCode);
            return new Result((int)exitCode, timedOut, "");
        }
        catch (Exception ex)
        {
            return new Result(-1, false, ex.Message);
        }
        finally
        {
            if (thread != IntPtr.Zero) Native.CloseHandle(thread);
            if (process != IntPtr.Zero) Native.CloseHandle(process);
            if (env != IntPtr.Zero) Native.DestroyEnvironmentBlock(env);
            if (token != IntPtr.Zero) Native.CloseHandle(token);
        }
    }

    private static bool TryOpenActiveUserToken(out IntPtr token, out uint sessionId, out string profile)
    {
        token = IntPtr.Zero;
        sessionId = Native.WTSGetActiveConsoleSessionId();
        profile = "";
        if (sessionId == 0xFFFFFFFF) return false;
        if (!Native.WTSQueryUserToken(sessionId, out token)) return false;

        var sb = new StringBuilder(1024);
        uint size = 1024;
        if (!Native.GetUserProfileDirectory(token, sb, ref size))
        {
            Native.CloseHandle(token);
            token = IntPtr.Zero;
            return false;
        }
        profile = sb.ToString();
        return true;
    }

    private static void EnablePrivilege(string name)
    {
        IntPtr token = IntPtr.Zero;
        try
        {
            if (!Native.OpenProcessToken(Native.GetCurrentProcess(),
                    Native.TokenAdjustPrivileges | Native.TokenQuery, out token))
                return;

            if (!Native.LookupPrivilegeValue(null, name, out Luid luid)) return;
            var tp = new TokenPrivileges
            {
                PrivilegeCount = 1,
                Luid = luid,
                Attributes = Native.SE_PRIVILEGE_ENABLED
            };
            Native.AdjustTokenPrivileges(token, false, ref tp, 0, IntPtr.Zero, IntPtr.Zero);
        }
        finally
        {
            if (token != IntPtr.Zero) Native.CloseHandle(token);
        }
    }

    private static class Native
    {
        internal const uint TokenAdjustPrivileges = 0x0020;
        internal const uint TokenQuery = 0x0008;
        internal const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        internal const uint CreateUnicodeEnvironment = 0x00000400;
        internal const uint WaitObject0 = 0x00000000;
        internal const uint WaitTimeout = 0x00000102;
        internal const uint WaitFailed = 0xFFFFFFFF;

        [DllImport("kernel32.dll")]
        internal static extern uint WTSGetActiveConsoleSessionId();

        [DllImport("wtsapi32.dll", SetLastError = true)]
        internal static extern bool WTSQueryUserToken(uint sessionId, out IntPtr token);

        [DllImport("userenv.dll", SetLastError = true)]
        internal static extern bool CreateEnvironmentBlock(out IntPtr environment, IntPtr token, bool inherit);

        [DllImport("userenv.dll", SetLastError = true)]
        internal static extern bool DestroyEnvironmentBlock(IntPtr environment);

        [DllImport("userenv.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool GetUserProfileDirectory(IntPtr token, StringBuilder profile, ref uint size);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool CreateProcessAsUser(
            IntPtr token, string? applicationName, string commandLine,
            IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles,
            uint creationFlags, IntPtr environment, string? currentDirectory,
            ref StartupInfo startupInfo, out ProcessInformation processInformation);

        [DllImport("kernel32.dll")]
        internal static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool OpenProcessToken(IntPtr process, uint desiredAccess, out IntPtr token);

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        internal static extern bool LookupPrivilegeValue(string? system, string name, out Luid luid);

        [DllImport("advapi32.dll", SetLastError = true)]
        internal static extern bool AdjustTokenPrivileges(
            IntPtr token, bool disableAll, ref TokenPrivileges newState,
            uint bufferLength, IntPtr previousState, IntPtr returnLength);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool GetExitCodeProcess(IntPtr process, out uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool TerminateProcess(IntPtr process, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        internal static extern bool CloseHandle(IntPtr handle);
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Luid
    {
        public uint LowPart;
        public int HighPart;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct TokenPrivileges
    {
        public uint PrivilegeCount;
        public Luid Luid;
        public uint Attributes;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct StartupInfo
    {
        public int cb;
        public string? lpReserved;
        public string? lpDesktop;
        public string? lpTitle;
        public int dwX;
        public int dwY;
        public int dwSizeX;
        public int dwSizeY;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct ProcessInformation
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public uint dwProcessId;
        public uint dwThreadId;
    }
}
