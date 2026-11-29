using System.Collections.Concurrent;

namespace C2H6O.Service;

/// <summary>
/// 批量改写熔断：按 PID 统计窗口内"文档/图片/压缩包"类文件的写入去重数，
/// 超阈值就认为像勒索加密，交给 ProcessGuard 终止。
/// 服务本来就收得到每一条 IRP_MJ_WRITE 事件，不需要改驱动。
/// </summary>
public static class RansomGuard
{
    private sealed class Window
    {
        public DateTime Start = DateTime.UtcNow;
        public readonly HashSet<string> Paths = new(StringComparer.OrdinalIgnoreCase);
    }

    private static readonly ConcurrentDictionary<uint, Window> State = new();

    private static readonly HashSet<string> Extensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".txt", ".md",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".psd", ".ai",
        ".mp4", ".mov", ".avi", ".mkv", ".mp3", ".wav",
        ".zip", ".rar", ".7z", ".sql", ".db", ".bak"
    };

    /// <summary>Returns true when the process tripped the fuse in this call.</summary>
    public static bool Observe(uint pid, string dosPath, bool enabled, int threshold, int seconds)
    {
        if (!enabled || pid <= 4 || string.IsNullOrEmpty(dosPath)) return false;
        string ext = Path.GetExtension(dosPath);
        if (ext.Length == 0 || !Extensions.Contains(ext)) return false;

        var window = State.GetOrAdd(pid, _ => new Window());
        bool tripped = false;
        lock (window)
        {
            var now = DateTime.UtcNow;
            if ((now - window.Start).TotalSeconds > Math.Clamp(seconds, 3, 60))
            {
                window.Start = now;
                window.Paths.Clear();
            }

            // 同一个文件反复写只算一次，避免 Word 自动保存误伤。
            if (window.Paths.Count < 4000) window.Paths.Add(dosPath);

            if (window.Paths.Count >= Math.Clamp(threshold, 20, 2000))
            {
                State.TryRemove(pid, out _);
                tripped = true;
            }
        }

        if (tripped)
        {
            string image = ProcessGuard.ImagePath(pid);
            // 已签名的正常备份/同步工具（OneDrive、坚果云之类）会大量写文档，放过。
            var trust = Detection.TrustStore.Inspect(image);
            if (trust.Status is "signed" or "trusted")
            {
                EventLog.Watch("ransom-burst-skip", $"pid={pid} signed={trust.Publisher} image={image}");
                State.TryRemove(pid, out _);
                return false;
            }
            EventLog.Watch("ransom-burst",
                $"pid={pid} files={threshold}+ window={seconds}s image={image}");
            ProcessGuard.Kill(pid, "ransom-burst");
        }
        return tripped;
    }

    public static void Reset(uint pid) => State.TryRemove(pid, out _);
}
