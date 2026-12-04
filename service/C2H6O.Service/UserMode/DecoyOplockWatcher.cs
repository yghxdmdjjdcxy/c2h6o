using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;

namespace C2H6O.Service.UserMode;

/// <summary>诱饵文件被"碰"到的一次记录。</summary>
public sealed record DecoyTouch(
    string Path,
    DateTimeOffset At,
    int? ProcessId,
    string ProcessName,
    string Detail,
    bool ContentRestored);

/// <summary>
/// 诱饵文件 + 独占 oplock 的监视器。
///
/// 原理：对一个文件请求 level-1 独占 oplock 后，任何其他进程想以写方式打开它，
/// 内核都会先把 oplock 打断再放行——此时我们的重叠调用完成，**在对方真正写入之前**。
/// 这是纯用户态能做到的、最接近"写前钩子"的东西，不需要驱动，也不需要签名。
///
/// 实现要点（踩过的坑，别改回去）：
///   * 句柄必须带 FILE_FLAG_OVERLAPPED，否则 DeviceIoControl 立刻返回"已授予"，
///     表现为每 200ms 一条假告警；
///   * 只请求 GENERIC_READ + FILE_SHARE_ALL，不靠"占着写句柄"这种副作用挡人，
///     否则对方收到的是 Access Denied（下面第一版就是这么错的）；
///   * 归因要过滤自身 PID，否则永远显示"我们自己碰的"。
///
/// 局限（必须如实写进产品说明）：
///   * 只能保护持有 oplock 的文件，所以只放诱饵和少量高价值文件；
///   * 对方被延迟、不会被永久阻止，真正的阻断靠随后处置；
///   * 网络盘 / FAT 卷可能不支持 oplock，会明确报 unsupported。
/// </summary>
public sealed class DecoyOplockWatcher : IDisposable
{
    private const uint GenericRead = 0x80000000;
    private const uint FileShareAll = 0x00000001 | 0x00000002 | 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileAttributeNormal = 0x80;
    private const uint FileFlagOverlapped = 0x40000000;

    private readonly object _gate = new();
    private readonly List<SafeFileHandle> _handles = new();
    private readonly Dictionary<string, byte[]> _pristine = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<Thread> _threads = new();
    private volatile bool _stopping;
    private int _touchCount;

    public event Action<DecoyTouch>? Touched;
    public event Action<string>? Diagnostic;

    public IReadOnlyList<string> Decoys { get; private set; } = Array.Empty<string>();
    public int TouchCount => _touchCount;

    private static readonly string[] DecoyNames =
    {
        "工资表-2026.xlsx",
        "客户合同扫描件.pdf",
        "财务对账单.xlsx",
        "项目预算-终版.xlsx",
        "员工花名册.xlsx",
        "发票汇总-11月.xlsx"
    };

    /// <summary>在每个目录里放诱饵并登记原始内容，尚未开始监视。</summary>
    public IReadOnlyList<string> CreateDecoys(IEnumerable<string> roots, int perRoot = 3)
    {
        var created = new List<string>();
        foreach (string root in roots)
        {
            if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root)) continue;
            for (int i = 0; i < perRoot; i++)
            {
                string name = DecoyNames[(created.Count + i) % DecoyNames.Length];
                string path = Path.Combine(root, name);
                if (File.Exists(path)) path = Path.Combine(root, $"~{name}");

                try
                {
                    byte[] content = new byte[4096 + Random.Shared.Next(4096)];
                    Random.Shared.NextBytes(content);
                    File.WriteAllBytes(path, content);
                    File.SetAttributes(path, FileAttributes.Hidden | FileAttributes.System);
                    File.SetLastWriteTime(path, DateTime.Now.AddDays(-Random.Shared.Next(1, 30)));
                    _pristine[path] = content;
                    created.Add(path);
                }
                catch (Exception ex)
                {
                    Diagnostic?.Invoke($"创建诱饵失败 {path}: {ex.Message}");
                }
            }
        }

        Decoys = created;
        return created;
    }

    public void Start()
    {
        foreach (string decoy in Decoys)
        {
            var thread = new Thread(() => WatchLoop(decoy))
            {
                IsBackground = true,
                Name = "c2h6o-decoy"
            };
            _threads.Add(thread);
            thread.Start();
        }
    }

    private void WatchLoop(string path)
    {
        byte[] pristine = _pristine[path];

        while (!_stopping)
        {
            SafeFileHandle? handle = null;
            IntPtr evt = IntPtr.Zero;
            IntPtr overlapped = IntPtr.Zero;
            try
            {
                handle = CreateFileW(
                    path, GenericRead, FileShareAll,
                    IntPtr.Zero, OpenExisting,
                    FileAttributeNormal | FileFlagOverlapped, IntPtr.Zero);

                if (handle.IsInvalid)
                {
                    Diagnostic?.Invoke($"打开诱饵失败 {path}: {Marshal.GetLastWin32Error()}");
                    handle = null;
                    Thread.Sleep(2000);
                    continue;
                }

                lock (_gate) _handles.Add(handle);

                evt = CreateEvent(IntPtr.Zero, true, false, null);
                var native = new NativeOverlapped { EventHandle = evt };
                overlapped = Marshal.AllocHGlobal(Marshal.SizeOf<NativeOverlapped>());
                Marshal.StructureToPtr(native, overlapped, false);

                bool issued = DeviceIoControl(
                    handle, Native.FsctlRequestOplockLevel1,
                    IntPtr.Zero, 0, IntPtr.Zero, 0, out _, overlapped);
                int issueError = issued ? 0 : Marshal.GetLastWin32Error();

                bool broke;
                if (issued)
                {
                    broke = true;
                }
                else if (issueError == Native.ErrorInvalidFunction)
                {
                    Diagnostic?.Invoke($"该卷不支持 oplock，诱饵保护在这台机器上不可用: {path}");
                    return;
                }
                else if (issueError == Native.ErrorIoPending)
                {
                    broke = false;
                    while (!_stopping)
                    {
                        if (WaitForSingleObject(evt, 250) == Native.WaitObject0)
                        {
                            broke = true;
                            break;
                        }
                    }
                    if (_stopping) return;
                    GetOverlappedResult(handle, overlapped, out _, false);
                }
                else
                {
                    Diagnostic?.Invoke($"请求 oplock 失败 {path}: {issueError}");
                    Thread.Sleep(2000);
                    continue;
                }

                if (!broke) continue;

                // 先释放句柄：对方被挂起的 CreateFile 只有在我们放行之后才会真正落地，
                // 这时候再去查"谁打开着它"才有意义。
                CloseQuietly(handle, evt, overlapped);
                handle = null;
                evt = IntPtr.Zero;
                overlapped = IntPtr.Zero;

                string processName = "";
                int? pidValue = null;
                for (int attempt = 0; attempt < 6 && pidValue is null; attempt++)
                {
                    var openers = RestartManagerProbe.QueryOpeners(path)
                        .Where(pid => pid != Environment.ProcessId)
                        .ToList();
                    if (openers.Count > 0)
                    {
                        pidValue = openers[0];
                        try { processName = System.Diagnostics.Process.GetProcessById(pidValue.Value).ProcessName; }
                        catch { processName = ""; }
                        break;
                    }
                    Thread.Sleep(150);
                }

                bool restored = TryRestore(path, pristine);
                Interlocked.Increment(ref _touchCount);

                Touched?.Invoke(new DecoyTouch(
                    path,
                    DateTimeOffset.Now,
                    pidValue,
                    processName,
                    pidValue is null ? "诱饵被打开（未能归因到进程）" : $"诱饵被进程 {pidValue} 打开",
                    restored));

                Thread.Sleep(1500);
            }
            catch (Exception ex)
            {
                Diagnostic?.Invoke($"诱饵线程异常 {path}: {ex.Message}");
                Thread.Sleep(2000);
            }
            finally
            {
                if (handle is not null) CloseQuietly(handle, evt, overlapped);
            }
        }
    }

    private void CloseQuietly(SafeFileHandle handle, IntPtr evt, IntPtr overlapped)
    {
        lock (_gate) _handles.Remove(handle);

        if (overlapped != IntPtr.Zero)
        {
            try { CancelIoEx(handle, overlapped); } catch { }
        }
        try { handle.Dispose(); } catch { }
        if (overlapped != IntPtr.Zero) Marshal.FreeHGlobal(overlapped);
        if (evt != IntPtr.Zero) CloseHandle(evt);
    }

    private static bool TryRestore(string path, byte[] pristine)
    {
        try
        {
            // 必须显式放开共享模式：此刻对方可能已经持有该文件的写句柄，
            // File.WriteAllBytes 默认的 FileShare.Read 会被共享检查直接拒绝。
            using (var stream = new FileStream(path, FileMode.Create, FileAccess.Write,
                       FileShare.ReadWrite | FileShare.Delete))
            {
                stream.Write(pristine, 0, pristine.Length);
            }
            File.SetAttributes(path, FileAttributes.Hidden | FileAttributes.System);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        _stopping = true;
        lock (_gate)
        {
            foreach (var handle in _handles)
            {
                try { handle.Dispose(); } catch { }
            }
            _handles.Clear();
        }

        foreach (var thread in _threads)
        {
            thread.Join(2000);
        }
        _threads.Clear();
    }

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern SafeFileHandle CreateFileW(
        string fileName, uint desiredAccess, uint shareMode, IntPtr securityAttributes,
        uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DeviceIoControl(
        SafeFileHandle device, uint ioControlCode,
        IntPtr inBuffer, int inBufferSize,
        IntPtr outBuffer, int outBufferSize,
        out int bytesReturned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetOverlappedResult(
        SafeFileHandle handle, IntPtr overlapped, out int bytesTransferred, bool wait);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CancelIoEx(SafeFileHandle handle, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr CreateEvent(IntPtr attributes, bool manualReset, bool initialState, string? name);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool CloseHandle(IntPtr handle);

    private static class Native
    {
        // CTL_CODE(FILE_DEVICE_FILE_SYSTEM=9, 1, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)
        public const uint FsctlRequestOplockLevel1 = 0x00090004;
        public const int ErrorInvalidFunction = 1;
        public const int ErrorIoPending = 997;
        public const uint WaitObject0 = 0;
    }
}
