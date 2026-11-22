using System.Runtime.InteropServices;
using System.Text;

namespace C2H6O.Service;

public sealed class DriverClient : IDisposable
{
    private const string PortName = @"\C2H6OEventPort";
    private const int MessageBufferSize = 16 + C2H6OProtocol.EventSize;
    private readonly object _gate = new();
    private IntPtr _port = IntPtr.Zero;
    private CancellationTokenSource? _cts;
    private Task? _receiveTask;
    private long _requestId;
    private volatile bool _connected;

    public event Action<C2H6OEventNative>? EventReceived;
    public event Action<bool>? ConnectionChanged;

    public bool Connected => _connected;

    public void Start()
    {
        lock (_gate)
        {
            if (_receiveTask != null) return;
            _cts = new CancellationTokenSource();
            _receiveTask = Task.Run(() => ReceiveLoop(_cts.Token));
        }
    }

    public void Stop()
    {
        lock (_gate)
        {
            _cts?.Cancel();
            if (_port != IntPtr.Zero)
            {
                NativeMethods.CloseHandle(_port);
                _port = IntPtr.Zero;
            }
            _receiveTask = null;
            _connected = false;
        }
    }

    private bool Connect()
    {
        IntPtr port = IntPtr.Zero;
        int hr = NativeMethods.FilterConnectCommunicationPort(
            PortName, 0, IntPtr.Zero, 0, IntPtr.Zero, out port);
        if (hr != 0)
        {
            Log($"FilterConnectCommunicationPort failed hr=0x{hr:X8}");
            return false;
        }
        _port = port;
        _connected = true;
        ConnectionChanged?.Invoke(true);
        Log("driver event port connected");
        return true;
    }

    private void Disconnect()
    {
        if (_port != IntPtr.Zero)
        {
            NativeMethods.CloseHandle(_port);
            _port = IntPtr.Zero;
        }
        if (_connected)
        {
            _connected = false;
            ConnectionChanged?.Invoke(false);
            Log("driver event port disconnected");
        }
    }

    private async Task ReceiveLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            if (!_connected || _port == IntPtr.Zero)
            {
                Disconnect();
                if (!Connect())
                {
                    await Task.Delay(2000, ct).ConfigureAwait(false);
                    continue;
                }
            }

            IntPtr buffer = IntPtr.Zero;
            IntPtr overlapped = IntPtr.Zero;
            IntPtr hEvent = IntPtr.Zero;
            try
            {
                buffer = Marshal.AllocHGlobal(MessageBufferSize);
                overlapped = Marshal.AllocHGlobal(32);
                hEvent = NativeMethods.CreateEvent(IntPtr.Zero, true, false, null);
                if (hEvent == IntPtr.Zero)
                {
                    await Task.Delay(1000, ct).ConfigureAwait(false);
                    continue;
                }

                var ov = new OverlappedNative { hEvent = hEvent };
                Marshal.StructureToPtr(ov, overlapped, false);

                int hr = NativeMethods.FilterGetMessage(_port, buffer, (uint)MessageBufferSize, overlapped);
                if (hr == NativeMethods.ErrorIoPending)
                {
                    uint wait = NativeMethods.WaitForSingleObject(hEvent, 1000);
                    if (wait != 0)
                    {
                        NativeMethods.CancelIoEx(_port, overlapped);
                        NativeMethods.WaitForSingleObject(hEvent, 1000);
                        continue;
                    }
                }
                else if (hr != 0)
                {
                    Log($"FilterGetMessage failed hr=0x{hr:X8}");
                    Disconnect();
                    await Task.Delay(1500, ct).ConfigureAwait(false);
                    continue;
                }

                var header = Marshal.PtrToStructure<FilterMessageHeader>(buffer);
                if (header.ReplyLength >= MessageBufferSize)
                {
                    var ev = Marshal.PtrToStructure<C2H6OEventNative>(IntPtr.Add(buffer, 16));
                    if (ev.magic == C2H6OProtocol.EventMagic &&
                        ev.version == C2H6OProtocol.EventVersion &&
                        ev.size_bytes == C2H6OProtocol.EventSize)
                    {
                        try { EventReceived?.Invoke(ev); }
                        catch (Exception ex) { Log($"event handler failed: {ex.Message}"); }
                    }
                }
            }
            catch (Exception ex)
            {
                Log($"receive loop error: {ex.Message}");
                Disconnect();
                await Task.Delay(1500, ct).ConfigureAwait(false);
            }
            finally
            {
                if (hEvent != IntPtr.Zero) NativeMethods.CloseHandle(hEvent);
                if (buffer != IntPtr.Zero) Marshal.FreeHGlobal(buffer);
                if (overlapped != IntPtr.Zero) Marshal.FreeHGlobal(overlapped);
            }
        }
    }

    public bool SendControl(uint command, string path = "", uint mode = 0, uint ttlSeconds = 0,
        byte[]? sha256 = null)
    {
        if (!_connected || _port == IntPtr.Zero) return false;

        var msg = new C2H6OControlNative
        {
            magic = C2H6OProtocol.ControlMagic,
            version = C2H6OProtocol.ControlVersion,
            size_bytes = C2H6OProtocol.ControlSize,
            command = command,
            mode = mode,
            request_id = (ulong)Interlocked.Increment(ref _requestId),
            ttl_seconds = ttlSeconds,
            reserved = 0,
            path = new byte[520],
            sha256 = new byte[32]
        };

        var pathBytes = Encoding.UTF8.GetBytes(path ?? "");
        Array.Copy(pathBytes, msg.path, Math.Min(pathBytes.Length, msg.path.Length - 1));
        if (sha256 != null)
        {
            Array.Copy(sha256, msg.sha256, Math.Min(sha256.Length, msg.sha256.Length));
        }

        IntPtr buffer = Marshal.AllocHGlobal(Marshal.SizeOf<C2H6OControlNative>());
        try
        {
            Marshal.StructureToPtr(msg, buffer, false);
            int hr = NativeMethods.FilterSendMessage(
                _port, buffer, (uint)Marshal.SizeOf<C2H6OControlNative>(),
                IntPtr.Zero, 0, out _);
            if (hr != 0)
            {
                Log($"FilterSendMessage cmd={command} failed hr=0x{hr:X8}");
                return false;
            }
            return true;
        }
        finally
        {
            Marshal.FreeHGlobal(buffer);
        }
    }

    public void Dispose() => Stop();

    internal static void Log(string message)
    {
        try
        {
            string dir = @"C:\C2H6O\data";
            Directory.CreateDirectory(dir);
            File.AppendAllText(Path.Combine(dir, "service.log"),
                $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {message}{Environment.NewLine}");
        }
        catch { }
    }
}

[StructLayout(LayoutKind.Sequential)]
internal struct OverlappedNative
{
    public IntPtr Internal;
    public IntPtr InternalHigh;
    public uint Offset;
    public uint OffsetHigh;
    public IntPtr hEvent;
}
