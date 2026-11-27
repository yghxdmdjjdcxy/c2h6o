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

    private static readonly int[] PeMagic = { 0x10b, 0x20b };

    public static PeFeatures Read(string path)
    {
        var f = new PeFeatures();
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            int size = (int)Math.Min(fs.Length, 32L * 1024 * 1024);
            f.FileSize = (int)fs.Length;
            byte[] data = new byte[size];
            int read = 0;
            while (read < size)
            {
                int chunk = fs.Read(data, read, size - read);
                if (chunk <= 0) break;
                read += chunk;
            }
            if (read < 64) return f;
            data = read == size ? data : data[..read];

            f.FileEntropy = Entropy(data, 0, data.Length);
            string raw = Encoding.Latin1.GetString(data);
            int apiHits = 0;
            foreach (var api in ApiStrings)
                if (raw.Contains(api, StringComparison.Ordinal)) apiHits++;
            f.ApiStringHits = apiHits;
            foreach (var p in PackerStrings)
            {
                if (raw.Contains(p, StringComparison.OrdinalIgnoreCase))
                {
                    f.PackerMarker = true;
                    f.PackerName = p;
                }
            }

            if (data[0] != 'M' || data[1] != 'Z') return f;
            int lfanew = BitConverter.ToInt32(data, 0x3C);
            if (lfanew <= 0 || lfanew + 24 > data.Length) return f;
            if (data[lfanew] != 'P' || data[lfanew + 1] != 'E' || data[lfanew + 2] != 0 || data[lfanew + 3] != 0)
                return f;

            f.IsPe = true;

            int coff = lfanew + 4;
            f.SectionCount = BitConverter.ToUInt16(data, coff + 2);
            int optSize = BitConverter.ToUInt16(data, coff + 16);
            f.LinkerYear = 1900 + (int)((BitConverter.ToUInt32(data, coff + 4) >> 9) & 0x7F);

            int opt = lfanew + 24;
            if (opt + 2 > data.Length) return f;
            int magic = BitConverter.ToUInt16(data, opt);
            if (Array.IndexOf(PeMagic, magic) < 0) return f;
            int sizeOfHeaders = opt + 60 + 4 <= data.Length ? BitConverter.ToInt32(data, opt + 60) : 0;
            int dataDirCount = opt + 92 + 4 <= data.Length ? BitConverter.ToInt32(data, opt + 92) : 0;
            if (magic == 0x20b && opt + 108 + 4 <= data.Length) dataDirCount = BitConverter.ToInt32(data, opt + 108);
            if (dataDirCount > 0 && magic == 0x20b && opt + 112 <= data.Length)
                f.HasDebugDirectory = BitConverter.ToInt32(data, opt + 112 + 6 * 8) != 0;

            int secTable = opt + optSize;
            long maxRawEnd = sizeOfHeaders;
            for (int i = 0; i < Math.Min(f.SectionCount, 96); i++)
            {
                int s = secTable + i * 40;
                if (s + 40 > data.Length) break;
                int rawSize = BitConverter.ToInt32(data, s + 16);
                int rawPtr = BitConverter.ToInt32(data, s + 20);
                uint characteristics = BitConverter.ToUInt32(data, s + 36);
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

            if (f.FileSize > 0 && maxRawEnd < f.FileSize)
                f.OverlayRatio = Math.Min(1.0, (f.FileSize - maxRawEnd) / (double)f.FileSize);

        }
        catch
        {
            // A locked or partially readable file yields whatever was parsed so far.
        }
        return f;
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
