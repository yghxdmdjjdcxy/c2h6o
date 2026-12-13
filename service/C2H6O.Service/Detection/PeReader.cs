using System.Text;

namespace C2H6O.Service.Detection;

/// <summary>
/// Minimal PE reader used by the scoring model. It only needs structural
/// facts (sections, entropy, overlay) and a byte-level API string census,
/// so it stays cheap enough to run inline with the scanner.
/// </summary>
public sealed class PeFeatures
{
    public bool IsPe { get; set; }
    public int FileSize { get; set; }
    public int SectionCount { get; set; }
    public int ExecutableSections { get; set; }
    public int WritableExecutableSections { get; set; }
    public double FileEntropy { get; set; }
    public double MaxSectionEntropy { get; set; }
    public double OverlayRatio { get; set; }
    public bool PackerMarker { get; set; }
    public string PackerName { get; set; } = "";
    public int ApiStringHits { get; set; }
    public bool HasDebugDirectory { get; set; }
    public int LinkerYear { get; set; }
    public ushort Machine { get; set; }
    public bool EntryPointZero { get; set; }
    public bool EntryOutsideSection { get; set; }
    public bool SizeOfImageZero { get; set; }
    public bool TimestampZero { get; set; }
}

public static class PeReader
{
    private static readonly string[] ApiStrings =
    {
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread", "NtUnmapViewOfSection",
        "SetThreadContext", "ResumeThread", "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "GetAsyncKeyState", "CryptEncrypt", "FindFirstFileExW", "MoveFileExW", "ShellExecuteExW"
    };

    private static readonly string[] PackerStrings =
    {
        "UPX!", "UPX0", "UPX1", ".aspack", ".adata", ".themida", ".vmp0", "MPRESS", "PECompact", ".petite"
    };

    private static readonly byte[][] ApiPatterns = ApiStrings.Select(Encoding.ASCII.GetBytes).ToArray();
    private static readonly byte[][] PackerPatterns = PackerStrings.Select(Encoding.ASCII.GetBytes).ToArray();

    private static readonly int[] PeMagic = { 0x10b, 0x20b };

    public static PeFeatures Read(string path)
    {
        try
        {
            var content = ScanContent.Load(path, computeHash: false);
            return Read(content.Bytes, content.Length);
        }
        catch { return new PeFeatures(); }
    }

    public static PeFeatures Read(byte[] data, long fileSize)
    {
        var f = new PeFeatures { FileSize = (int)Math.Min(fileSize, int.MaxValue) };
        try
        {
            if (data.Length < 64) return f;
            f.FileEntropy = Entropy(data, 0, data.Length);
            if (data[0] != 'M' || data[1] != 'Z') return f;
            int lfanew = BitConverter.ToInt32(data, 0x3C);
            if (lfanew <= 0 || lfanew > data.Length - 24) return f;
            if (data[lfanew] != 'P' || data[lfanew + 1] != 'E' || data[lfanew + 2] != 0 || data[lfanew + 3] != 0)
                return f;

            f.IsPe = true;
            int apiHits = 0;
            foreach (var api in ApiPatterns)
                if (data.AsSpan().IndexOf(api) >= 0) apiHits++;
            f.ApiStringHits = apiHits;
            for (int i = 0; i < PackerPatterns.Length; i++)
            {
                if (IndexOfIgnoreCase(data, PackerPatterns[i]) >= 0)
                {
                    f.PackerMarker = true;
                    f.PackerName = PackerStrings[i];
                }
            }

            int coff = lfanew + 4;
            f.Machine = BitConverter.ToUInt16(data, coff);
            f.SectionCount = BitConverter.ToUInt16(data, coff + 2);
            uint timestamp = BitConverter.ToUInt32(data, coff + 4);
            f.TimestampZero = timestamp == 0;
            int optSize = BitConverter.ToUInt16(data, coff + 16);
            f.LinkerYear = 1900 + (int)((timestamp >> 9) & 0x7F);

            int opt = lfanew + 24;
            if (opt + 2 > data.Length) return f;
            int magic = BitConverter.ToUInt16(data, opt);
            if (Array.IndexOf(PeMagic, magic) < 0) return f;
            uint entryPoint = opt + 20 <= data.Length ? BitConverter.ToUInt32(data, opt + 16) : 0;
            uint sizeOfImage = opt + 60 <= data.Length ? BitConverter.ToUInt32(data, opt + 56) : 0;
            f.EntryPointZero = entryPoint == 0;
            f.SizeOfImageZero = sizeOfImage == 0;
            int sizeOfHeaders = opt + 60 + 4 <= data.Length ? BitConverter.ToInt32(data, opt + 60) : 0;
            int dataDirCount = opt + 92 + 4 <= data.Length && magic == 0x10b ? BitConverter.ToInt32(data, opt + 92) : 0;
            int dataDirOffset = opt + 96;
            if (magic == 0x20b && opt + 108 + 4 <= data.Length)
            {
                dataDirCount = BitConverter.ToInt32(data, opt + 108);
                dataDirOffset = opt + 112;
            }
            if (dataDirCount > 6 && dataDirOffset + 7 * 8 <= data.Length)
                f.HasDebugDirectory = BitConverter.ToInt32(data, dataDirOffset + 6 * 8) != 0;

            int secTable = opt + optSize;
            long maxRawEnd = sizeOfHeaders;
            bool entryInside = false;
            for (int i = 0; i < Math.Min(f.SectionCount, 96); i++)
            {
                int s = secTable + i * 40;
                if (s + 40 > data.Length) break;
                int rawSize = BitConverter.ToInt32(data, s + 16);
                int rawPtr = BitConverter.ToInt32(data, s + 20);
                uint virtualSize = BitConverter.ToUInt32(data, s + 8);
                uint virtualAddress = BitConverter.ToUInt32(data, s + 12);
                uint characteristics = BitConverter.ToUInt32(data, s + 36);
                uint span = Math.Max(virtualSize, (uint)Math.Max(0, rawSize));
                if (entryPoint >= virtualAddress && entryPoint < virtualAddress + span) entryInside = true;
                string name = Encoding.ASCII.GetString(data, s, 8).TrimEnd('\0');

                bool exec = (characteristics & 0x20000000) != 0;
                bool write = (characteristics & 0x80000000) != 0;
                if (exec) f.ExecutableSections++;
                if (exec && write) f.WritableExecutableSections++;

                if (rawSize > 0 && rawPtr > 0 && rawPtr < data.Length)
                {
                    int len = Math.Min(rawSize, data.Length - rawPtr);
                    double e = Entropy(data, rawPtr, len);
                    if (e > f.MaxSectionEntropy) f.MaxSectionEntropy = e;
                    maxRawEnd = Math.Max(maxRawEnd, (long)rawPtr + rawSize);
                }
                foreach (var p in PackerStrings)
                {
                    if (name.Contains(p, StringComparison.OrdinalIgnoreCase))
                    {
                        f.PackerMarker = true;
                        f.PackerName = name;
                    }
                }
            }

            f.EntryOutsideSection = entryPoint != 0 && !entryInside;
            if (f.FileSize > 0 && maxRawEnd < fileSize)
                f.OverlayRatio = Math.Min(1.0, (fileSize - maxRawEnd) / (double)fileSize);

        }
        catch
        {
            // A locked or partially readable file yields whatever was parsed so far.
        }
        return f;
    }

    private static int IndexOfIgnoreCase(ReadOnlySpan<byte> data, ReadOnlySpan<byte> pattern)
    {
        if (pattern.Length == 0 || pattern.Length > data.Length) return -1;
        byte first = pattern[0];
        byte lower = first is >= 65 and <= 90 ? (byte)(first + 32) : first;
        byte upper = first is >= 97 and <= 122 ? (byte)(first - 32) : first;
        int offset = 0;
        while (offset <= data.Length - pattern.Length)
        {
            int found = data[offset..].IndexOfAny(lower, upper);
            if (found < 0) return -1;
            int start = offset + found;
            bool match = true;
            for (int j = 1; j < pattern.Length; j++)
            {
                byte a = data[start + j], b = pattern[j];
                if (a is >= 65 and <= 90) a += 32;
                if (b is >= 65 and <= 90) b += 32;
                if (a != b) { match = false; break; }
            }
            if (match) return start;
            offset = start + 1;
        }
        return -1;
    }

    public static double Entropy(byte[] data, int offset, int length)
    {
        if (length <= 0) return 0;
        int len = Math.Min(length, 4 * 1024 * 1024);
        var counts = new int[256];
        for (int i = 0; i < len; i++) counts[data[offset + i]]++;
        double e = 0;
        for (int i = 0; i < 256; i++)
        {
            if (counts[i] == 0) continue;
            double p = counts[i] / (double)len;
            e -= p * Math.Log2(p);
        }
        return e;
    }
}
