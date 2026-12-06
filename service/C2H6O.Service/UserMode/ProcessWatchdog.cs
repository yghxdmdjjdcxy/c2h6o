using System.Runtime.InteropServices;
using System.Text;

namespace C2H6O.Service.UserMode;

/// <summary>
/// 没有内核驱动时的保底眼线：每 320ms 拍一次 Toolhelp32 进程快照，比对 PID 差集，
/// 把新出现的进程交给策略引擎。它看到的是"已经跑起来"的进程，所以只能事后阻断
/// （发现即杀），不能像驱动回调那样在执行前拦下。这一点必须在 UI 上说清楚。
/// </summary>
public sealed class ProcessWatchdog : IDisposable
{
    private const uint TH32CS_SNAPPROCESS = 0x00000002;
    private const int MaxPath = 1024;

    private readonly Action<uint, string> _onStart;
    private readonly HashSet<uint> _seen = new();
    private readonly object _gate = new();
    private CancellationTokenSource? _cts;
    private Task? _loop;
    private volatile bool _running;
    private long _ticks;

    public ProcessWatchdog(Action<uint, string> onStart)
    {
        _onStart = onStart;
    }

    public bool Running => _running;
    public long Ticks => Interlocked.Read(ref _ticks);

    public void Start()
    {
        lock (_gate)
        {
            if (_loop != null) return;
            _cts = new CancellationTokenSource();
            var token = _cts.Token;
            _loop = Task.Run(() => Loop(token));
        }
    }

    public void Stop()
    {
        lock (_gate)
        {
            _cts?.Cancel();
            _loop = null;
            _running = false;
        }
    }

    private async Task Loop(CancellationToken token)
    {
        // 第一轮只填基线，不回报，否则会把开机以来所有进程当成"新启动"
        if (TrySnapshot(out var baseline))
        {
            foreach (var pid in baseline) _seen.Add(pid);
        }
        DriverClient.Log($"watchdog: baseline pids={_seen.Count}");
        _running = true;

        while (!token.IsCancellationRequested)
        {
            try
            {
                await Task.Delay(320, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                break;
            }

            if (!TrySnapshot(out var now)) continue;
            Interlocked.Increment(ref _ticks);

            foreach (var pid in now)
            {
                if (_seen.Contains(pid)) continue;
                _seen.Add(pid);
                string path = ProcessGuard.ImagePath(pid);
                try
                {
                    _onStart(pid, path);
                }
                catch (Exception ex)
                {
                    DriverClient.Log($"watchdog: handler failed pid={pid} {ex.Message}");
                }
            }

            // 进程退出后把 PID 从集合里摘掉，PID 复用时才不会漏
            if (_seen.Count > now.Count)
            {
                var alive = new HashSet<uint>(now);
                _seen.RemoveWhere(p => !alive.Contains(p));
            }
        }
        _running = false;
    }

    private static bool TrySnapshot(out HashSet<uint> pids)
    {
        pids = new HashSet<uint>();
        IntPtr snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if (snap == IntPtr.Zero || snap == new IntPtr(-1)) return false;

        try
        {
            var entry = new PROCESSENTRY32W();
            entry.dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>();
            if (!Process32FirstW(snap, ref entry)) return false;
            do
            {
                if (entry.th32ProcessID > 4) pids.Add(entry.th32ProcessID);
                entry.dwSize = (uint)Marshal.SizeOf<PROCESSENTRY32W>();
            } while (Process32NextW(snap, ref entry));
            return true;
        }
        finally
        {
            CloseHandle(snap);
        }
    }

    public void Dispose() => Stop();

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct PROCESSENTRY32W
    {
        public uint dwSize;
        public uint cntUsage;
        public uint th32ProcessID;
        public IntPtr th32DefaultHeapID;
        public uint th32ModuleID;
        public uint cntThreads;
        public uint th32ParentProcessID;
        public int pcPriClassBase;
        public uint dwFlags;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)]
        public string szExeFile;
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateToolhelp32Snapshot(uint flags, uint processId);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32FirstW(IntPtr snapshot, ref PROCESSENTRY32W entry);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool Process32NextW(IntPtr snapshot, ref PROCESSENTRY32W entry);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);
}
