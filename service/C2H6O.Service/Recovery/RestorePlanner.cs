namespace C2H6O.Service.Recovery;

public sealed class RestoreOptions
{
    /// <summary>允许恢复的根目录。越界一律拒绝——恢复动作不能变成任意写文件。</summary>
    public IReadOnlyList<string> AllowedRoots { get; init; } = DefaultAllowedRoots();

    /// <summary>明确拒绝的目录前缀（系统目录、程序目录、自身安装目录）。</summary>
    public IReadOnlyList<string> DeniedPrefixes { get; init; } = DefaultDeniedPrefixes();

    /// <summary>不还原可执行类文件，避免把恶意样本"恢复"回用户目录形成二次感染。</summary>
    public IReadOnlySet<string> DeniedExtensions { get; init; } = DefaultDeniedExtensions();

    public long MaxFileBytes { get; init; } = 512L * 1024 * 1024;
    public int MaxFiles { get; init; } = 2000;
    public long MaxTotalBytes { get; init; } = 4L * 1024 * 1024 * 1024;

    public static IReadOnlyList<string> DefaultAllowedRoots()
    {
        var roots = new List<string>();
        void Add(string? p)
        {
            if (!string.IsNullOrWhiteSpace(p)) roots.Add(Path.GetFullPath(p));
        }

        Add(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile));
        Add(Environment.GetEnvironmentVariable("PUBLIC"));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments));
        // 策略服务以 LocalSystem 运行时，当前用户目录是 systemprofile；
        // 真正要保护的是 C:\Users 下各个交互用户的桌面/文档，统一放开这个根，再由拒绝前缀挡住系统目录。
        string systemDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";
        Add(Path.Combine(systemDrive + "\\", "Users"));
        return roots;
    }

    public static IReadOnlyList<string> DefaultDeniedPrefixes()
    {
        var list = new List<string>();
        void Add(string? p)
        {
            if (!string.IsNullOrWhiteSpace(p)) list.Add(Path.GetFullPath(p));
        }

        Add(Environment.GetFolderPath(Environment.SpecialFolder.Windows));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData));
        Add(@"C:\C2H6O");
        return list;
    }

    /// <summary>
    /// 快照/恢复默认覆盖的用户内容目录。不包含 AppData 与程序目录，
    /// 既避免文件快照失控膨胀，也避免恢复动作碰系统文件。
    /// </summary>
    public static IReadOnlyList<string> DefaultSnapshotRoots()
    {
        var roots = new List<string>();
        void Add(string? p)
        {
            if (string.IsNullOrWhiteSpace(p)) return;
            string full;
            try { full = Path.GetFullPath(p); }
            catch { return; }
            if (!roots.Any(r => string.Equals(r, full, StringComparison.OrdinalIgnoreCase))) roots.Add(full);
        }

        void AddUserProfile(string userDir)
        {
            if (string.IsNullOrWhiteSpace(userDir)) return;
            Add(Path.Combine(userDir, "Desktop"));
            Add(Path.Combine(userDir, "Documents"));
            Add(Path.Combine(userDir, "Pictures"));
            Add(Path.Combine(userDir, "Downloads"));
            Add(Path.Combine(userDir, "Videos"));
            Add(Path.Combine(userDir, "Music"));
        }

        string systemDrive = Environment.GetEnvironmentVariable("SystemDrive") ?? "C:";
        string usersRoot = Path.Combine(systemDrive + "\\", "Users");
        try
        {
            if (Directory.Exists(usersRoot))
            {
                foreach (string dir in Directory.EnumerateDirectories(usersRoot))
                {
                    string name = Path.GetFileName(dir);
                    if (name.Equals("Public", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("Default", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("Default User", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("All Users", StringComparison.OrdinalIgnoreCase) ||
                        name.Equals("systemprofile", StringComparison.OrdinalIgnoreCase))
                        continue;
                    AddUserProfile(dir);
                }
            }
        }
        catch { /* 枚举用户目录失败就退回当前用户与公共目录 */ }

        string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (!Path.GetFileName(profile.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))
                .Equals("systemprofile", StringComparison.OrdinalIgnoreCase))
            AddUserProfile(profile);

        string publicDir = Environment.GetEnvironmentVariable("PUBLIC") ?? "";
        if (!string.IsNullOrWhiteSpace(publicDir))
        {
            Add(Path.Combine(publicDir, "Desktop"));
            Add(Path.Combine(publicDir, "Documents"));
            Add(Path.Combine(publicDir, "Pictures"));
            Add(Path.Combine(publicDir, "Downloads"));
        }
        return roots;
    }

    public static IReadOnlySet<string> DefaultDeniedExtensions() => new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        ".exe", ".dll", ".sys", ".drv", ".scr", ".com", ".pif", ".msi", ".msp",
        ".bat", ".cmd", ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".wsh",
        ".hta", ".cpl", ".ocx", ".efi", ".reg", ".lnk"
    };
}

/// <summary>把目标路径映射到影子卷上的路径。只支持单卷（默认 C:）。</summary>
public static class SnapshotPathMapper
{
    public static string Map(SnapshotRecord snapshot, string targetPath)
    {
        if (string.IsNullOrWhiteSpace(snapshot.DeviceObject)) return "";
        string full = Path.GetFullPath(targetPath);
        string root = (Path.GetPathRoot(full) ?? "").TrimEnd('\\', '/');
        string volume = snapshot.Volume.TrimEnd('\\', '/');
        if (root.Length == 0 || !string.Equals(root, volume, StringComparison.OrdinalIgnoreCase)) return "";
        string relative = full.Substring(root.Length)
            .TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        if (string.IsNullOrEmpty(relative)) return "";
        return Path.Combine(snapshot.DeviceObject, relative);
    }

    /// <summary>影子卷/文件快照内的路径反推回原始磁盘路径。</summary>
    public static string Unmap(SnapshotRecord snapshot, string snapshotPath)
    {
        if (string.IsNullOrWhiteSpace(snapshot.DeviceObject)) return "";
        string root = Path.GetFullPath(snapshot.DeviceObject);
        string full = Path.GetFullPath(snapshotPath);
        string prefix = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!full.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) return "";
        string relative = full.Substring(prefix.Length);
        if (string.IsNullOrEmpty(relative)) return "";
        return Path.Combine(snapshot.Volume.TrimEnd('\\', '/') + Path.DirectorySeparatorChar, relative);
    }
}

public static class RestorePlanner
{
    /// <summary>
    /// 生成恢复计划。纯计算：不写任何文件，只判断每个目标该恢复还是该拒绝。
    /// </summary>
    public static RestorePlan Build(
        SnapshotRecord snapshot,
        IEnumerable<string> targets,
        RestoreOptions options,
        IRecoveryFileSystem fs,
        DateTimeOffset? now = null)
    {
        var entries = new List<RestorePlanEntry>();
        int accepted = 0;
        long acceptedBytes = 0;

        foreach (string raw in targets)
        {
            if (string.IsNullOrWhiteSpace(raw)) continue;
            string target;
            try { target = Path.GetFullPath(raw); }
            catch { continue; }

            string snapshotPath = SnapshotPathMapper.Map(snapshot, target);

            // 1) 越界与类型拒绝优先判断，避免哪怕读一次不该读的文件
            if (!UnderAnyRoot(target, options.AllowedRoots))
            {
                entries.Add(Skip(target, snapshotPath, RestoreAction.SkipDeniedPath,
                    "不在允许恢复的目录范围内"));
                continue;
            }

            if (options.DeniedPrefixes.Any(p => target.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
            {
                entries.Add(Skip(target, snapshotPath, RestoreAction.SkipDeniedPath,
                    "位于系统或程序目录，拒绝恢复"));
                continue;
            }

            string ext = Path.GetExtension(target);
            if (!string.IsNullOrEmpty(ext) && options.DeniedExtensions.Contains(ext))
            {
                entries.Add(Skip(target, snapshotPath, RestoreAction.SkipDeniedType,
                    $"可执行类文件({ext})，禁止还原"));
                continue;
            }

            if (string.IsNullOrEmpty(snapshotPath) || !fs.FileExists(snapshotPath))
            {
                entries.Add(Skip(target, snapshotPath, RestoreAction.SkipNotInSnapshot,
                    "快照中没有该文件（可能是快照之后新建的）"));
                continue;
            }

            long size;
            try { size = fs.GetLength(snapshotPath); }
            catch
            {
                entries.Add(Skip(target, snapshotPath, RestoreAction.SkipNotInSnapshot, "快照文件无法读取"));
                continue;
            }

            if (size > options.MaxFileBytes)
            {
                entries.Add(Skip(target, snapshotPath, RestoreAction.SkipTooLarge,
                    $"单文件 {size / 1024.0 / 1024.0:F1} MB 超过上限"));
                continue;
            }

            bool exists = fs.FileExists(target);
            string snapshotHash = fs.ComputeSha256(snapshotPath);
            string targetHash = exists ? fs.ComputeSha256(target) : "";

            RestoreAction action;
            string reason;
            if (!exists)
            {
                action = RestoreAction.RestoreMissing;
                reason = "文件已不存在，从快照重建";
            }
            else if (string.Equals(targetHash, snapshotHash, StringComparison.OrdinalIgnoreCase))
            {
                action = RestoreAction.SkipUnchanged;
                reason = "与快照内容一致，无需恢复";
            }
            else
            {
                action = RestoreAction.RestoreOverwrite;
                reason = "内容与快照不一致，按快照覆盖";
            }

            if (action is RestoreAction.RestoreMissing or RestoreAction.RestoreOverwrite)
            {
                if (accepted >= options.MaxFiles || acceptedBytes + size > options.MaxTotalBytes)
                {
                    entries.Add(new RestorePlanEntry
                    {
                        TargetPath = target,
                        SnapshotPath = snapshotPath,
                        Action = RestoreAction.SkipBudget,
                        Reason = $"超出本次恢复预算（{options.MaxFiles} 文件 / {options.MaxTotalBytes / 1024 / 1024} MB）",
                        Size = size,
                        TargetSha256 = targetHash,
                        SnapshotSha256 = snapshotHash
                    });
                    continue;
                }

                accepted++;
                acceptedBytes += size;
            }

            entries.Add(new RestorePlanEntry
            {
                TargetPath = target,
                SnapshotPath = snapshotPath,
                Action = action,
                Reason = reason,
                Size = size,
                TargetSha256 = targetHash,
                SnapshotSha256 = snapshotHash
            });
        }

        entries.Sort((a, b) => string.Compare(a.TargetPath, b.TargetPath, StringComparison.OrdinalIgnoreCase));
        return new RestorePlan { Snapshot = snapshot, CreatedAt = now ?? DateTimeOffset.Now, Entries = entries };
    }

    /// <summary>
    /// 从快照本身枚举可恢复目标：只遍历快照根，不扫整盘。
    /// 适用于 VSS 卷影副本与文件快照两种形态。
    /// </summary>
    public static List<string> TargetsFromSnapshot(
        SnapshotRecord snapshot,
        IRecoveryFileSystem fs,
        IEnumerable<string>? roots = null)
    {
        var result = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (string root in roots ?? RestoreOptions.DefaultSnapshotRoots())
        {
            string mapped = SnapshotPathMapper.Map(snapshot, root);
            if (string.IsNullOrEmpty(mapped)) continue;
            foreach (string file in fs.EnumerateFiles(mapped))
            {
                string target = SnapshotPathMapper.Unmap(snapshot, file);
                if (string.IsNullOrEmpty(target)) continue;
                if (seen.Add(target)) result.Add(target);
            }
        }
        result.Sort(StringComparer.OrdinalIgnoreCase);
        return result;
    }

    private static RestorePlanEntry Skip(string target, string snapshotPath, RestoreAction action, string reason)
        => new() { TargetPath = target, SnapshotPath = snapshotPath, Action = action, Reason = reason };

    private static bool UnderAnyRoot(string path, IReadOnlyList<string> roots)
    {
        foreach (string root in roots)
        {
            string normalized = root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
                                + Path.DirectorySeparatorChar;
            if (path.StartsWith(normalized, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }
}
