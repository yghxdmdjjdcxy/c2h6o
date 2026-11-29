using System.Runtime.InteropServices;

namespace C2H6O.Service;

/// <summary>Polls the disk filter's counters so blocked raw writes show up in the console.</summary>
public static class DiskGuardClient
{
    private const uint GENERIC_READ = 0x80000000;
    private const uint FILE_SHARE_READ = 1, FILE_SHARE_WRITE = 2;
    private const uint OPEN_EXISTING = 3;
    private const uint IOCTL_STATS = 0x00222004; // CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801, METHOD_BUFFERED, FILE_ANY_ACCESS)

    [StructLayout(LayoutKind.Sequential)]
    public struct Stats
    {
        public long Blocked;
        public long Allowed;
        public uint Attached;
        public uint LastPid;
        public uint LastIoControl;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr CreateFileW(string name, uint access, uint share,
        IntPtr security, uint creation, uint flags, IntPtr template);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool DeviceIoControl(IntPtr handle, uint code,
        IntPtr inBuffer, uint inSize, IntPtr outBuffer, uint outSize,
        out uint returned, IntPtr overlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr handle);

    public static Stats? Query()
    {
        IntPtr h = CreateFileW(@"\\.\C2H6ODiskGuard", GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) return null;
        try
        {
            var buffer = Marshal.AllocHGlobal(Marshal.SizeOf<Stats>());
            try
            {
                uint returned = 0;
                if (!DeviceIoControl(h, IOCTL_STATS, IntPtr.Zero, 0, buffer,
                        (uint)Marshal.SizeOf<Stats>(), out returned, IntPtr.Zero))
                    return null;
                return Marshal.PtrToStructure<Stats>(buffer);
            }
            finally { Marshal.FreeHGlobal(buffer); }
        }
        finally { CloseHandle(h); }
    }
}
