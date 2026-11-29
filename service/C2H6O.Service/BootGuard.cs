using System.Text;
using System.Text.Json;

namespace C2H6O.Service;

/// <summary>
/// MBR/GPT 完整性看护。minifilter 看不到物理磁盘的裸写，而且引导区代码在
/// Windows 启动前就执行了，进程门禁和屏幕看护都管不到；这一层只能在启动后
/// 比对引导扇区，发现被改就报警（可选自动回写 MBR 引导代码）。
/// </EOF>
public static class BootGuard
{
    public sealed class DiskBaseline
    {
        public int Index { get; set; }
        public string Mbr { get; set; } = "";
        public string Gpt { get; set; } = "";
        public long CapturedAt { get; set; }
    }

    private const string BaselinePath = @"C:\C2H6O\data\boot-baseline.json";
    private static readonly object Gate = new();
    private static Timer? _timer;
    private static Action<string, string>? _report;
    private static bool _restore;

    public static void Start(Action<string, string> report, int intervalMinutes, bool restoreMbr)
    {
        _report = report;
        _restore = restoreMbr;
        int minutes = Math.Clamp(intervalMinutes, 1, 120);
        _timer = new Timer(_ => Check(), null, TimeSpan.FromSeconds(60), TimeSpan.FromMinutes(minutes));
        DriverClient.Log("boot guard started");
    }

    public static void Check()
    {
        lock (Gate)
        {
            try
            {
                var baseline = Load();
                bool firstRun = baseline.Count == 0;
                var seen = new HashSet<int>();

                for (int i = 0; i < 8; i++)
                {
                    var mbr = ReadSector(i, 0);
                    if (mbr is null) continue;
                    seen.Add(i);
                    var gpt = ReadSector(i, 512) ?? Array.Empty<byte>();

                    if (!baseline.TryGetValue(i, out var known))
                    {
                        baseline[i] = new DiskBaseline
                        {
                            Index = i,
                            Mbr = Convert.ToBase64String(mbr),
                            Gpt = gpt.Length >= 512 ? Convert.ToBase64String(gpt) : "",
                            CapturedAt = DateTimeOffset.UtcNow.ToUnixTimeSeconds()
                        };
                        DriverClient.Log($"boot guard: baseline captured for PhysicalDrive{i}");
                        continue;
                    }

                    var oldMbr = Convert.FromBase64String(known.Mbr);
                    if (oldMbr.Length != 512 || mbr.Length != 512) continue;

                    bool ptChanged = !Same(oldMbr, mbr, 446, 64);
                    bool bootChanged = !Same(oldMbr, mbr, 0, 446);
                    bool sigChanged = !Same(oldMbr, mbr, 510, 2);
                    bool gptChanged = false;
                    if (gpt.Length >= 512 && known.Gpt.Length > 0)
                    {
                        var oldGpt = Convert.FromBase64String(known.Gpt);
                        gptChanged = oldGpt.Length >= 512 && !Same(oldGpt, gpt, 0, 512);
                    }

                    if (!ptChanged && !bootChanged && !sigChanged && !gptChanged) continue;

                    var sb = new StringBuilder($"PhysicalDrive{i}:");
                    if (ptChanged) sb.Append(" 分区表被改;");
                    if (bootChanged) sb.Append(" MBR 引导代码被改;");
                    if (sigChanged) sb.Append(" 引导扇区签名异常;");
                    if (gptChanged) sb.Append(" GPT 头被改;");

                    EventLog.Watch("boot-integrity", sb.ToString());
                    _report?.Invoke($"PhysicalDrive{i}", sb.ToString());

                    // 只回写 0..511 的引导扇区，且分区表没动，才认为安全。
                    if (_restore && bootChanged && !ptChanged && !sigChanged)
                    {
                        bool ok = WriteSector(i, 0, oldMbr);
                        EventLog.Watch("boot-restore", $"PhysicalDrive{i} restored={ok}");
                        _report?.Invoke($"PhysicalDrive{i}", $"MBR 引导代码已回写: {ok}");
                    }
                }

                if (firstRun)
                {
                    Save(baseline);
                    DriverClient.Log("boot guard: baseline file created");
                }
                else
                {
                    Save(baseline);
                }
            }
            catch (Exception ex)
            {
                DriverClient.Log($"boot guard check failed: {ex.Message}");
            }
        }
    }

    private static bool Same(byte[] a, byte[] b, int offset, int length)
    {
        if (a.Length < offset + length || b.Length < offset + length) return false;
        for (int i = 0; i < length; i++)
            if (a[offset + i] != b[offset + i]) return false;
        return true;
    }

    private static Dictionary<int, DiskBaseline> Load()
    {
        try
        {
            if (!File.Exists(BaselinePath)) return new();
            string json = File.ReadAllText(BaselinePath);
            var list = JsonSerializer.Deserialize<List<DiskBaseline>>(json) ?? new();
            return list.Where(d => d.Index >= 0 && d.Index < 8 && d.Mbr.Length > 0)
                       .ToDictionary(d => d.Index, d => d);
        }
        catch { return new(); }
    }

    private static void Save(Dictionary<int, DiskBaseline> baseline)
    {
        try
        {
            Directory.CreateDirectory(Path.GetDirectoryName(BaselinePath)!);
            File.WriteAllText(BaselinePath,
                JsonSerializer.Serialize(baseline.Values.OrderBy(d => d.Index).ToList(),
                    new JsonSerializerOptions { WriteIndented = true }));
        }
        catch (Exception ex) { DriverClient.Log("boot guard save failed: " + ex.Message); }
    }

    private static byte[]? ReadSector(int disk, long offset)
    {
        try
        {
            using var fs = new FileStream($@"\\.\PhysicalDrive{disk}", FileMode.Open,
                FileAccess.Read, FileShare.ReadWrite, 512, FileOptions.None);
            fs.Seek(offset, SeekOrigin.Begin);
            var buf = new byte[512];
            int read = fs.Read(buf, 0, buf.Length);
            if (read < 512) return null;
            return buf;
        }
        catch { return null; }
    }

    private static bool WriteSector(int disk, long offset, byte[] data)
    {
        try
        {
            using var fs = new FileStream($@"\\.\PhysicalDrive{disk}", FileMode.Open,
                FileAccess.Write, FileShare.ReadWrite, 512, FileOptions.None);
            fs.Seek(offset, SeekOrigin.Begin);
            fs.Write(data, 0, data.Length);
            fs.Flush();
            return true;
        }
        catch (Exception ex)
        {
            DriverClient.Log($"boot guard write failed: {ex.Message}");
            return false;
        }
    }
}
