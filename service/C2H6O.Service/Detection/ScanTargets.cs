namespace C2H6O.Service.Detection;

/// <summary>
/// 快速查杀的扫描范围。策略服务跑在 LocalSystem 下，Environment.GetFolderPath
/// 拿到的是 C:\Windows\system32\config\systemprofile，那里的 Desktop/Downloads
/// 根本不存在 —— 0.5.4 的"快速查杀 0 个文件"就是这么来的。
/// 这里改成按磁盘上真实存在的用户配置目录枚举，并带上公共桌面、启动项、
/// ProgramData 与各用户 TEMP，这些才是落样本的地方。
/// </summary>
public static class ScanTargets
{
    public static List<string> Roots()
    {
        var roots = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        void Add(string? path)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            if (!Directory.Exists(path)) return;
            if (seen.Add(path)) roots.Add(path);
        }

        string systemDrive = Path.GetPathRoot(Environment.SystemDirectory) ?? @"C:\";
        string usersRoot = Path.Combine(systemDrive, "Users");

        try
        {
            foreach (var dir in Directory.EnumerateDirectories(usersRoot))
            {
                string name = Path.GetFileName(dir);
                // Default / Default User / All Users 是模板与链接，All Users 指向 ProgramData
                if (name.StartsWith("Default", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("All Users", StringComparison.OrdinalIgnoreCase) ||
                    name.Equals("Public", StringComparison.OrdinalIgnoreCase))
                    continue;

                Add(Path.Combine(dir, "Desktop"));
                Add(Path.Combine(dir, "Downloads"));
                Add(Path.Combine(dir, "Documents"));
                Add(Path.Combine(dir, "AppData", "Local", "Temp"));
                Add(Path.Combine(dir, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log($"scan targets: enumerate users failed {ex.Message}");
        }

        Add(Path.Combine(usersRoot, "Public", "Desktop"));
        Add(Path.Combine(usersRoot, "Public", "Documents"));
        // ProgramData 根目录装的是各家正常软件（Synaptics、obs-hook 之类），
        // 整棵扫只会把正常 DLL 判成可疑；只取它的 Temp。
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "Temp"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "Temp"));
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks"));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu) is { Length: > 0 } startMenu
            ? Path.Combine(startMenu, "Programs", "Startup")
            : null);

        // TEMP 里可能有指向不存在目录的符号链接，Add 里已经过滤
        return roots;
    }

    /// <summary>
    /// 自己走目录，不用 Directory.EnumerateFiles(AllDirectories)：后者碰到一个
    /// 没权限的子目录（ProgramData 下到处是）就整棵树抛异常，最后一根毛都扫不到。
    /// 这里逐层 try/catch，坏目录跳过，最多收 cap 个文件。
    /// </summary>
    public static List<string> Enumerate(IEnumerable<string> roots, Func<string, bool> filter,
        int cap, int maxDepth = 6, Action<string, string>? onError = null)
    {
        var files = new List<string>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var queue = new Queue<(string Path, int Depth)>();

        foreach (var root in roots)
        {
            if (File.Exists(root))
            {
                if (filter(root) && seen.Add(root)) files.Add(root);
                continue;
            }
            if (Directory.Exists(root)) queue.Enqueue((root, 0));
        }

        while (queue.Count > 0 && files.Count < cap)
        {
            var (dir, depth) = queue.Dequeue();
            IEnumerable<string> subDirs;
            IEnumerable<string> entries;
            try
            {
                entries = Directory.EnumerateFiles(dir).ToList();
                subDirs = Directory.EnumerateDirectories(dir).ToList();
            }
            catch (Exception ex)
            {
                onError?.Invoke(dir, ex.Message);
                continue;
            }

            foreach (var file in entries)
            {
                if (files.Count >= cap) break;
                if (!filter(file)) continue;
                try
                {
                    var info = new FileInfo(file);
                    if (info.Length <= 0 || info.Length > 512L * 1024 * 1024) continue;
                }
                catch { continue; }
                if (seen.Add(file)) files.Add(file);
            }

            if (depth >= maxDepth) continue;
            foreach (var sub in subDirs) queue.Enqueue((sub, depth + 1));
        }

        return files;
    }
}
