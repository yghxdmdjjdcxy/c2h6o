using System.Text;
using System.Text.Json;

namespace C2H6O.Service;

/// <summary>一条本地命中记录。名字是 ThreatNaming v1 生成的，和告警窗里看到的是同一个。</summary>
public sealed class HistoryEntry
{
    public DateTime Time { get; set; } = DateTime.Now;
    public string ThreatName { get; set; } = "";
    public string ThreatSource { get; set; } = "";
    public string FileName { get; set; } = "";
    public string Path { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Verdict { get; set; } = "";
    public int Score { get; set; }
    public string Detail { get; set; } = "";
}

/// <summary>
/// 本地命中历史，一行一条 JSON。只在 C:\C2H6O\data\history.jsonl 里，供控制台检索。
///
/// 刻意不做的事情：不提供导出/下载接口，不上传云端，不做批量复制。
/// 历史是给这台机器的用户看的，不是给外部拿走的清单。
/// </summary>
public static class HistoryStore
{
    private static readonly object Gate = new();
    private const int KeepLines = 2000;
    private const int TrimAt = KeepLines + 300;
    private const int DetailMax = 400;

    public static string Dir => System.IO.Path.Combine(@"C:\C2H6O", "data");
    public static string FilePath => System.IO.Path.Combine(Dir, "history.jsonl");

    private static string _lastKey = "";
    private static DateTime _lastAt = DateTime.MinValue;

    public static void Append(HistoryEntry entry)
    {
        try
        {
            // 同一个文件在十分钟内反复触发，只留第一条，避免把历史刷成一片重复
            string dedupe = $"{entry.ThreatName}|{entry.Path}|{entry.Verdict}";
            if (dedupe == _lastKey && DateTime.Now - _lastAt < TimeSpan.FromMinutes(10)) return;

            if (string.IsNullOrWhiteSpace(entry.FileName))
                entry.FileName = System.IO.Path.GetFileName(entry.Path);
            if (entry.Detail.Length > DetailMax) entry.Detail = entry.Detail[..DetailMax];

            lock (Gate)
            {
                Directory.CreateDirectory(Dir);
                string line = JsonSerializer.Serialize(entry);
                File.AppendAllText(FilePath, line + "\n", Encoding.UTF8);
                _lastKey = dedupe;
                _lastAt = DateTime.Now;
                TrimIfNeeded();
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log($"history append failed: {ex.Message}");
        }
    }

    /// <summary>按名字 / 路径 / 哈希模糊匹配，返回最新的在前。空条件返回最近 limit 条。</summary>
    public static List<HistoryEntry> Query(string? filter, int limit = 200)
    {
        var result = new List<HistoryEntry>();
        try
        {
            if (!File.Exists(FilePath)) return result;

            string[] lines;
            lock (Gate) lines = File.ReadAllLines(FilePath);

            string key = (filter ?? "").Trim().ToLowerInvariant();
            for (int i = lines.Length - 1; i >= 0 && result.Count < limit; i--)
            {
                if (string.IsNullOrWhiteSpace(lines[i])) continue;
                HistoryEntry? e;
                try { e = JsonSerializer.Deserialize<HistoryEntry>(lines[i]); }
                catch { continue; }
                if (e == null) continue;

                if (key.Length > 0)
                {
                    bool hit = e.ThreatName.ToLowerInvariant().Contains(key)
                               || e.Path.ToLowerInvariant().Contains(key)
                               || e.FileName.ToLowerInvariant().Contains(key)
                               || e.Sha256.ToLowerInvariant().Contains(key);
                    if (!hit) continue;
                }
                result.Add(e);
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log($"history query failed: {ex.Message}");
        }
        return result;
    }

    private static void TrimIfNeeded()
    {
        if (!File.Exists(FilePath)) return;
        var lines = File.ReadAllLines(FilePath);
        if (lines.Length <= TrimAt) return;

        var keep = lines.Skip(lines.Length - KeepLines).ToArray();
        File.WriteAllLines(FilePath, keep, Encoding.UTF8);
    }
}
