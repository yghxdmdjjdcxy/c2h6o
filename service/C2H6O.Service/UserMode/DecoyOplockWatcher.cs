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
/// 内核都会先把 oplock 打断再放行——我们的阻塞调用此刻返回，**在对方写之前**。
/// 这是纯用户态能做到的、最接近"写前钩子"的东西，不需要任何驱动和签名。
///
/// 局限（必须如实写进产品说明）：
///   * 只能保护我们持有 oplock 的文件，所以只能放在诱饵和少量高价值文件上；
///   * 对方会被延迟而不会被永久阻止，真正的阻断靠随后杀进程；
///   * 网络盘 / FAT 卷可能不支持 oplock，会明确报 unsupported。
/// </summary>
public sealed class DecoyOplockWatcher : IDisposable
{
    private const uint GenericRead = 0x80000000;
    private const uint GenericWrite = 0x40000000;
    private const uint FileShareAll = 0x00000001 | 0x00000002 | 0x00000004;
    private const uint OpenExisting = 3;
    private const uint FileAttributeNormal = 0x80;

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

    /// <summary>在每个目录里放诱饵并登记其原始内容，尚未开始监视。</summary>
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
            using SafeFileHandle handle = CreateFileW(
                path, GenericRead | GenericWrite, FileShareAll,
                IntPtr.Zero, OpenExisting, FileAttributeNormal, IntPtr.Zero);

            if (handle.IsInvalid)
            {
                int openError = Marshal.GetLastWin32Error();
                Diagnostic?.Invoke($"打开诱饵失败 {path}: {openError}");
                Thread.Sleep(2000);
                continue;
            }

            lock (_gate) _handles.Add(handle);

            bool granted = DeviceIoControl(
                handle, Native.FsctlRequestOplockLevel1,
                IntPtr.Zero, 0, IntPtr.Zero, 0, out _, IntPtr.Zero);
            int error = Marshal.GetLastWin32Error();

            lock (_gate) _handles.Remove(handle);

            if (_stopping) return;

            if (!granted && error == Native.ErrorInvalidFunction)
            {
                Diagnostic?.Invoke($"该卷不支持 oplock，诱饵保护降级为普通监视: {path}");
                return;
            }

            // 拿到 oplock 之后这个调用会一直阻塞，返回即意味着被别人打断。
            var openers = RestartManagerProbe.QueryOpeners(path);
            string processName = "";
            int? pid = null;
            if (openers.Count > 0)
            {
                pid = openers[0];
                try { processName = System.Diagnostics.Process.GetProcessById(pid.Value).ProcessName; }
                catch { processName = ""; }
            }

            bool restored = TryRestore(path, pristine);
            Interlocked.Increment(ref _touchCount);

            Touched?.Invoke(new DecoyTouch(
                path,
                DateTimeOffset.Now,
                pid,
                processName,
                pid is null ? "诱饵被打开（未能归因到进程）" : $"诱饵被进程 {pid} 打开",
                restored));

            Thread.Sleep(1500);
        }
    }

    private static bool TryRestore(string path, byte[] pristine)
    {
        try
        {
            File.WriteAllBytes(path, pristine);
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
            thread.Join(1500);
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

    private static class Native
    {
        // CTL_CODE(FILE_DEVICE_FILE_SYSTEM=9, 1, METHOD_BUFFERED=0, FILE_ANY_ACCESS=0)
        public const uint FsctlRequestOplockLevel1 = 0x00090004;
        public const int ErrorInvalidFunction = 1;
    }
}
