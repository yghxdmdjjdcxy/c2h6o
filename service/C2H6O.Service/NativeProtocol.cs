using System.Runtime.InteropServices;
using System.Text;

namespace C2H6O.Service;

public static class C2H6OProtocol
{
    public const uint EventMagic = 0x43324836u;
    public const uint ControlMagic = 0x43324837u;
    public const ushort EventVersion = 2;
    public const ushort EventSize = 912;
    public const ushort ControlVersion = 1;
    public const ushort ControlSize = 584;
    public const uint FlagFileCreate = 0x00000010u;
    public const uint FlagFileSetInfo = 0x00000020u;
    public const uint FlagFileRename = 0x00000040u;
    public const uint FlagFileExecute = 0x00000080u;
    public const uint FlagFileBlocked = 0x00000100u;
    public const uint ModeAudit = 0;
    public const uint ModeBlock = 1;

    public const uint ControlPing = 1;
    public const uint ControlSetMode = 2;
    public const uint ControlAllowPath = 3;
    public const uint ControlDenyPath = 4;
    public const uint ControlRevokePath = 5;
    public const uint ControlClear = 6;

    public static string Decode(byte[] bytes)
    {
        if (bytes == null || bytes.Length == 0)
            return "";
        int end = Array.IndexOf(bytes, (byte)0);
        if (end < 0)
            end = bytes.Length;
        return Encoding.UTF8.GetString(bytes, 0, end);
    }
}

[StructLayout(LayoutKind.Sequential, Pack = 8)]
public struct C2H6OEventNative
{
    public uint magic;
    public ushort version;
    public ushort size_bytes;
    public uint kind;
    public uint flags;
    public ulong seq;
    public ulong timestamp_100ns;
    public uint pid;
    public uint ppid;

    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 64)]
    public byte[] subject;

    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 520)]
    public byte[] @object;

    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 256)]
    public byte[] command_line_digest;

    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
    public byte[] command_line_hash;

    public string SubjectText => C2H6OProtocol.Decode(subject);
    public string ObjectText => C2H6OProtocol.Decode(@object);
}

[StructLayout(LayoutKind.Sequential, Pack = 8)]
public struct C2H6OControlNative
{
    public uint magic;
    public ushort version;
    public ushort size_bytes;
    public uint command;
    public uint mode;
    public ulong request_id;
    public uint ttl_seconds;
    public uint reserved;

    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 520)]
    public byte[] path;

    [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
    public byte[] sha256;
}

[StructLayout(LayoutKind.Sequential)]
public struct FilterMessageHeader
{
    public uint MessageId;
    public uint ReplyLength;
    public ulong Reserved;
}

public static class NativeMethods
{
    public const int ErrorIoPending = unchecked((int)0x800703E5);
    public const int ErrorFileNotFound = unchecked((int)0x80070002);
    public const int ErrorPathNotFound = unchecked((int)0x80070003);
    public const int ErrorAccessDenied = unchecked((int)0x80070005);
    public const int ErrorInvalidHandle = unchecked((int)0x80070006);
    public const int ErrorOperationAborted = unchecked((int)0x800703E3);

    [DllImport("fltlib.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int FilterConnectCommunicationPort(
        string lpPortName, uint dwOptions, IntPtr lpContext, uint dwSizeOfContext,
        IntPtr lpConnectionContext, out IntPtr hPort);

    [DllImport("fltlib.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int FilterGetMessage(
        IntPtr hPort, IntPtr lpMessageBuffer, uint dwMessageBufferSize, IntPtr lpOverlapped);

    [DllImport("fltlib.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    public static extern int FilterSendMessage(
        IntPtr hPort, IntPtr lpInBuffer, uint dwInBufferSize,
        IntPtr lpOutBuffer, uint dwOutBufferSize, out uint lpBytesReturned);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern IntPtr CreateEvent(IntPtr lpEventAttributes, bool bManualReset,
        bool bInitialState, string? lpName);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern uint WaitForSingleObject(IntPtr hHandle, uint dwMilliseconds);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool GetOverlappedResult(IntPtr hFile, IntPtr lpOverlapped,
        out uint lpNumberOfBytesTransferred, bool bWait);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CancelIoEx(IntPtr hFile, IntPtr lpOverlapped);

    [DllImport("kernel32.dll", SetLastError = true)]
    public static extern bool CloseHandle(IntPtr hObject);
}
