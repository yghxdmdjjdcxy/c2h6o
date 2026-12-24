using System.Text.Json;

namespace C2H6O.Service.Recovery;

/// <summary>
/// 进程内文件快照。VSS 依赖 COM+ Event System / 卷影服务，在被精简或注册损坏的 Windows 上
/// 可能直接 0x80070005 起不来；这里退一步，只复制用户内容目录，换来一条不依赖系统组件的
/// 可恢复链路。仍然受白名单目录、扩展名、单文件与总容量上限约束，避免把整盘拖进来。
/// </summary>
public sealed class FileSnapshotProvider
{
    public const int MaxFiles = 2000;
    public const long MaxTotalBytes = 2L * 1024 * 1024 * 1024;
    public const long MaxFileBytes = 512L * 1024 * 1024;

    private readonly SnapshotStore _store;
    private readonly int _keep;
    private readonly Action<int, int, string>? _progress;

    public FileSnapshotProvider(SnapshotStore store, int keep, Action<int, int, string>? progress = null)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _keep = Math.Max(1, keep);
        _progress = progress;
    }

    public SnapshotRecord Create(string reason, IReadOnlyList<string>? roots = null, string fallbackReason = "")
    {
        var sourceRoots = (roots ?? RestoreOptions.DefaultSnapshotRoots())
            .Where(r => !string.IsNullOrWhiteSpace(r))
            .Select(r => Path.GetFullPath(r))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (sourceRoots.Count == 0)
            throw new SnapshotException("没有可备份的用户内容目录。");

        string volume = (Path.GetPathRoot(sourceRoots[0]) ?? @"C:\").TrimEnd('\\', '/');
        var denied = RestoreOptions.DefaultDeniedExtensions();
        var candidates = new List<(string Target, long Length)>();

        foreach (string root in sourceRoots)
        {
            string rootVolume = (Path.GetPathRoot(root) ?? "").TrimEnd('\\', '/');
            if (!string.Equals(rootVolume, volume, StringComparison.OrdinalIgnoreCase)) continue;
            if (!Directory.Exists(root)) continue;

            var stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                IEnumerable<string> entries;
                try { entries = Directory.EnumerateFileSystemEntries(dir); }
                catch { continue; }
                foreach (string entry in entries)
                {
                    FileAttributes attr;
                    try { attr = File.GetAttributes(entry); }
                    catch { continue; }
                    if ((attr & FileAttributes.ReparsePoint) != 0) continue;
                    if ((attr & FileAttributes.Directory) != 0)
                    {
                        string name = Path.GetFileName(entry);
                        if (string.Equals(name, "AppData", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(name, ".git", StringComparison.OrdinalIgnoreCase) ||
                            string.Equals(name, "node_modules", StringComparison.OrdinalIgnoreCase))
                            continue;
                        stack.Push(entry);
                        continue;
                    }

                    string ext = Path.GetExtension(entry);
                    if (!string.IsNullOrEmpty(ext) && denied.Contains(ext)) continue;
                    long length;
                    try { length = new FileInfo(entry).Length; }
                    catch { continue; }
                    if (length > MaxFileBytes) continue;
                    candidates.Add((entry, length));
                }
            }
        }

        candidates.Sort((a, b) => string.Compare(a.Target, b.Target, StringComparison.OrdinalIgnoreCase));

        string id = "files-" + DateTimeOffset.Now.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..6];
        string snapshotRoot = Path.Combine(_store.DataRoot, "file-snapshots", id);
        Directory.CreateDirectory(snapshotRoot);

        int copied = 0;
        long copiedBytes = 0;
        bool truncated = false;
        var skipped = new List<string>();
        int total = Math.Min(candidates.Count, MaxFiles);

        foreach (var (target, length) in candidates)
        {
            if (copied >= MaxFiles || copiedBytes + length > MaxTotalBytes)
            {
                truncated = true;
                break;
            }

            string relative = target.Substring(Path.GetPathRoot(target)!.Length)
                .TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
            string destination = Path.Combine(snapshotRoot, relative);
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(destination)!);
                File.Copy(target, destination, false);
                copied++;
                copiedBytes += length;
                if (copied == 1 || (copied % 25) == 0 || copied == total)
                    _progress?.Invoke(copied, total, relative);
            }
            catch (Exception ex)
            {
                skipped.Add($"{target}: {ex.Message}");
            }
        }

        var record = new SnapshotRecord
        {
            Id = id,
            DeviceObject = snapshotRoot,
            Volume = volume,
            CreatedAt = DateTimeOffset.Now,
            Reason = reason,
            Usable = copied > 0,
            Kind = "files",
            FileCount = copied,
            TotalBytes = copiedBytes,
            Truncated = truncated,
            FallbackReason = fallbackReason
        };

        if (copied == 0)
        {
            try { Directory.Delete(snapshotRoot, true); } catch { }
            throw new SnapshotException("用户内容目录中没有可备份的文件（或全部被过滤/占用）。");
        }

        try
        {
            File.WriteAllText(Path.Combine(snapshotRoot, "manifest.json"),
                JsonSerializer.Serialize(new
                {
                    record.Id,
                    record.CreatedAt,
                    record.Volume,
                    record.Reason,
                    record.FileCount,
                    record.TotalBytes,
                    record.Truncated,
                    record.FallbackReason,
                    Skipped = skipped
                }, new JsonSerializerOptions { WriteIndented = true }));
        }
        catch { /* manifest 只是诊断辅助，写不进去不影响快照本体 */ }

        _store.Add(record);
        SnapshotCleaner.DeleteOld(_store, _keep);
        return record;
    }
}

/// <summary>按种类清理被保留策略裁掉的旧快照：VSS 调 vssadmin，文件快照删目录。</summary>
public static class SnapshotCleaner
{
    public static void DeleteOld(SnapshotStore store, int keep)
    {
        foreach (var old in store.Trim(keep))
        {
            try
            {
                if (string.Equals(old.Kind, "files", StringComparison.OrdinalIgnoreCase))
                {
                    if (!string.IsNullOrWhiteSpace(old.DeviceObject) && Directory.Exists(old.DeviceObject))
                        Directory.Delete(old.DeviceObject, true);
                }
                else
                {
                    new VssSnapshotProvider(store, old.Volume, keep).Delete(old.Id);
                }
            }
            catch { /* 旧快照删不掉不阻断新快照 */ }
        }
    }
}
