using System.Security.Cryptography;
using C2H6O.Service.Recovery;
using C2H6O.Service.UserMode;

namespace C2H6O.RecoveryCli;

internal static class Program
{
    private const string DefaultDataRoot = @"C:\C2H6O\data";

    private static int Main(string[] args)
    {
        if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
        {
            PrintHelp();
            return 0;
        }

        try
        {
            return args[0].ToLowerInvariant() switch
            {
                "snapshot" => Snapshot(args),
                "list" => List(args),
                "plan" => Plan(args),
                "restore" => Restore(args),
                "undo" => Undo(args),
                "selftest" => SelfTest(args),
                "watch" => Watch(args),
                _ => Unknown(args[0])
            };
        }
        catch (SnapshotException ex)
        {
            Console.Error.WriteLine($"错误：{ex.Message}");
            return 20;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"未处理异常：{ex}");
            return 21;
        }
    }

    private static int Snapshot(string[] args)
    {
        string dataRoot = Arg(args, "--data-root") ?? DefaultDataRoot;
        string reason = Arg(args, "--reason") ?? "手动创建";
        string volume = Arg(args, "--volume") ?? "C:";
        int keep = int.TryParse(Arg(args, "--keep"), out int k) ? k : 3;

        var record = RecoveryHost.Create(keep, reason, dataRoot);
        Console.WriteLine(record.Kind == "files" ? "已创建文件快照（VSS 不可用，已自动降级）：" : "已创建卷影副本：");
        Console.WriteLine($"  Id       : {record.Id}");
        Console.WriteLine($"  快照位置 : {record.DeviceObject}");
        Console.WriteLine($"  创建时间 : {record.CreatedAt:yyyy-MM-dd HH:mm:ss}");
        if (record.Kind == "files")
            Console.WriteLine($"  文件数   : {record.FileCount}（{record.TotalBytes / 1024.0 / 1024.0:F1} MB）{(record.Truncated ? "，已截断" : "")}");
        if (!string.IsNullOrEmpty(record.FallbackReason))
            Console.WriteLine($"  降级原因 : {record.FallbackReason}");
        return 0;
    }

    private static int List(string[] args)
    {
        string dataRoot = Arg(args, "--data-root") ?? DefaultDataRoot;
        var records = new SnapshotStore(dataRoot).Load();
        if (records.Count == 0)
        {
            Console.WriteLine("没有由本产品创建的卷影副本。");
            return 0;
        }

        foreach (var record in records)
        {
            string kind = record.Kind == "files" ? $"文件快照/{record.FileCount} 个文件" : "VSS";
            Console.WriteLine($"{record.Id}  {record.CreatedAt:yyyy-MM-dd HH:mm:ss}  {kind}  {record.Reason}");
            Console.WriteLine($"    {record.DeviceObject}");
        }
        return 0;
    }

    private static int Plan(string[] args)
    {
        var (snapshot, targets, options, dataRoot) = Prepare(args);
        var plan = RestorePlanner.Build(snapshot, targets, options, new PhysicalRecoveryFileSystem());

        if (HasFlag(args, "--json")) Console.WriteLine(plan.ToJson());
        else Console.Write(plan.ToMarkdown());

        Console.WriteLine();
        Console.WriteLine(plan.RestoreCount == 0
            ? "结论：没有需要恢复的文件。"
            : $"结论：将恢复 {plan.RestoreCount} 个文件（{plan.RestoreBytes / 1024.0 / 1024.0:F1} MB），本次为预演，未写入磁盘。");
        return 0;
    }

    private static int Restore(string[] args)
    {
        var (snapshot, targets, options, dataRoot) = Prepare(args);
        bool apply = HasFlag(args, "--apply");
        var fs = new PhysicalRecoveryFileSystem();
        var plan = RestorePlanner.Build(snapshot, targets, options, fs);

        Console.Write(plan.ToMarkdown());
        Console.WriteLine();

        if (!apply)
        {
            Console.WriteLine("当前为预演模式。确认无误后加 --apply 真正写入。");
            return 0;
        }

        var report = new RestoreExecutor(fs).Execute(plan, dataRoot, apply: true);
        Console.WriteLine($"恢复编号：{report.RestoreId}");
        Console.WriteLine($"成功 {report.Restored} 个，失败 {report.Failed} 个。");
        if (report.Failed > 0)
        {
            foreach (var failed in report.Results.Where(r => !r.Success))
                Console.WriteLine($"  失败: {failed.TargetPath} → {failed.Detail}");
        }
        if (!string.IsNullOrEmpty(report.UndoDirectory))
            Console.WriteLine($"反悔包：{report.UndoDirectory}（可用 undo --restore {report.RestoreId} 回退）");
        return report.Failed == 0 ? 0 : 30;
    }

    private static int Undo(string[] args)
    {
        string dataRoot = Arg(args, "--data-root") ?? DefaultDataRoot;
        string restoreId = Arg(args, "--restore") ?? throw new ArgumentException("缺少 --restore <恢复编号>");
        var results = new RestoreExecutor(new PhysicalRecoveryFileSystem()).Undo(restoreId, dataRoot);
        foreach (var r in results)
            Console.WriteLine($"{(r.Success ? "OK  " : "FAIL")} {r.TargetPath}  {r.Detail}");
        return results.Any(r => !r.Success) ? 31 : 0;
    }

    private static (SnapshotRecord Snapshot, List<string> Targets, RestoreOptions Options, string DataRoot) Prepare(string[] args)
    {
        string dataRoot = Arg(args, "--data-root") ?? DefaultDataRoot;
        string snapshotId = Arg(args, "--snapshot") ?? throw new ArgumentException("缺少 --snapshot <快照Id>");
        var record = new SnapshotStore(dataRoot).Load()
            .FirstOrDefault(r => string.Equals(r.Id, snapshotId, StringComparison.OrdinalIgnoreCase))
            ?? throw new ArgumentException($"找不到快照 {snapshotId}，先用 list 查看。");

        string pathsFile = Arg(args, "--paths") ?? throw new ArgumentException("缺少 --paths <文件清单.txt>");
        var targets = File.ReadAllLines(pathsFile)
            .Select(l => l.Trim().Trim('"'))
            .Where(l => l.Length > 0 && !l.StartsWith('#'))
            .ToList();

        var allowedRoots = new List<string>();
        foreach (string value in MultiArg(args, "--allowed-root"))
            allowedRoots.Add(Path.GetFullPath(value));

        var options = new RestoreOptions
        {
            AllowedRoots = allowedRoots.Count > 0 ? allowedRoots : RestoreOptions.DefaultAllowedRoots(),
            DeniedPrefixes = HasFlag(args, "--no-denied-prefix")
                ? Array.Empty<string>()
                : RestoreOptions.DefaultDeniedPrefixes()
        };

        return (record, targets, options, dataRoot);
    }

    private static int SelfTest(string[] args)
    {
        string baseDir = Path.GetFullPath(Arg(args, "--dir")
            ?? Path.Combine(Path.GetTempPath(), "c2h6o-selftest-" + DateTime.Now.ToString("HHmmss")));
        string dataRoot = Arg(args, "--data-root") ?? Path.Combine(baseDir, "data");

        Directory.CreateDirectory(baseDir);
        Console.WriteLine($"自测目录: {baseDir}");

        var originals = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        // 造 4 个"被加密后改名"的文件 + 2 个"原地被改写"的文件
        for (int i = 1; i <= 6; i++)
        {
            string dir = Path.Combine(baseDir, i <= 3 ? "Documents" : "Desktop");
            Directory.CreateDirectory(dir);
            string path = Path.Combine(dir, $"report-{i}.docx");
            byte[] content = RandomNumberGenerator.GetBytes(96 * 1024 + i * 137);
            File.WriteAllBytes(path, content);
            originals[path] = Convert.ToHexString(SHA256.HashData(content));
        }

        Console.WriteLine($"已生成 {originals.Count} 个测试文件并记录哈希。");

        Console.WriteLine("正在创建快照（优先 VSS，失败自动降级为文件快照）...");
        var snapshot = RecoveryHost.Create(3, "selftest", dataRoot, new[] { baseDir });
        Console.WriteLine($"快照就绪（{snapshot.Kind}）: {snapshot.Id}");
        if (!string.IsNullOrEmpty(snapshot.FallbackReason))
            Console.WriteLine($"VSS 不可用，已降级: {snapshot.FallbackReason}");

        // 模拟勒索：一半加密后改名，一半原地改写
        int renamed = 0, overwritten = 0;
        foreach (var path in originals.Keys)
        {
            if (renamed < 4)
            {
                File.WriteAllBytes(path, RandomNumberGenerator.GetBytes(4096));
                File.Move(path, path + ".locked", true);
                renamed++;
            }
            else
            {
                File.WriteAllBytes(path, RandomNumberGenerator.GetBytes(8192));
                overwritten++;
            }
        }
        Console.WriteLine($"模拟攻击完成：{renamed} 个改名加密，{overwritten} 个原地改写。");

        var fs = new PhysicalRecoveryFileSystem();
        var options = new RestoreOptions
        {
            AllowedRoots = new[] { baseDir },
            DeniedPrefixes = Array.Empty<string>()
        };

        var plan = RestorePlanner.Build(snapshot, originals.Keys, options, fs);
        Console.WriteLine();
        Console.Write(plan.ToMarkdown());
        Console.WriteLine();

        int failures = 0;
        void Check(bool condition, string name)
        {
            Console.WriteLine($"{(condition ? "PASS" : "FAIL")} {name}");
            if (!condition) failures++;
        }

        Check(plan.RestoreCount == originals.Count, $"计划应恢复 {originals.Count} 个文件（实际 {plan.RestoreCount}）");

        var report = new RestoreExecutor(fs).Execute(plan, dataRoot, apply: true);
        Check(report.Failed == 0, $"执行失败数为 0（实际 {report.Failed}）");

        foreach (var pair in originals)
        {
            string actual = File.Exists(pair.Key) ? fs.ComputeSha256(pair.Key) : "(缺失)";
            Check(string.Equals(actual, pair.Value, StringComparison.OrdinalIgnoreCase),
                $"哈希还原一致: {Path.GetFileName(pair.Key)}");
        }

        // 撤销测试：只有原地覆盖的那两个有反悔包
        var undone = new RestoreExecutor(fs).Undo(report.RestoreId, dataRoot);
        Check(undone.Count == overwritten, $"反悔包应有 {overwritten} 条（实际 {undone.Count}）");
        foreach (var entry in undone)
        {
            string hash = File.Exists(entry.TargetPath) ? fs.ComputeSha256(entry.TargetPath) : "";
            Check(!string.Equals(hash, originals[entry.TargetPath], StringComparison.OrdinalIgnoreCase),
                $"撤销后应回到加密内容: {Path.GetFileName(entry.TargetPath)}");
        }

        Console.WriteLine();
        Console.WriteLine(failures == 0 ? "自测通过：快照 → 加密 → 预演 → 恢复 → 撤销 全链路可用。" : $"自测失败 {failures} 项。");
        return failures == 0 ? 0 : 40;
    }

    /// <summary>
    /// 诱饵 oplock 监视：在指定目录放几个诱饵文件并持有独占 oplock，
    /// 任何进程试图写它们时，我们在写之前收到信号并尽量归因到进程。
    /// </summary>
    private static int Watch(string[] args)
    {
        var roots = MultiArg(args, "--dir").Select(Path.GetFullPath).ToList();
        if (roots.Count == 0)
        {
            Console.Error.WriteLine("至少给一个 --dir 目录。");
            return 2;
        }

        int minutes = int.TryParse(Arg(args, "--minutes"), out int m) ? m : 5;
        int perRoot = int.TryParse(Arg(args, "--per-root"), out int p) ? p : 3;

        using var watcher = new DecoyOplockWatcher();
        watcher.Diagnostic += msg => Console.WriteLine($"[诊断] {msg}");
        watcher.Touched += touch =>
        {
            string who = touch.ProcessId is null
                ? "未归因"
                : $"PID {touch.ProcessId} ({touch.ProcessName})";
            Console.WriteLine($"[诱饵触发] {touch.At:HH:mm:ss} {Path.GetFileName(touch.Path)} ← {who}；" +
                              $"内容已复原={touch.ContentRestored}");
        };

        var decoys = watcher.CreateDecoys(roots, perRoot);
        Console.WriteLine($"已放置 {decoys.Count} 个诱饵：");
        foreach (string decoy in decoys) Console.WriteLine($"  {decoy}");

        watcher.Start();
        Console.WriteLine($"开始监视，最长 {minutes} 分钟。现在可以试着往诱饵里写点东西。");

        var deadline = DateTime.Now.AddMinutes(minutes);
        while (DateTime.Now < deadline)
        {
            Thread.Sleep(500);
        }

        Console.WriteLine();
        Console.WriteLine($"监视结束：共捕获 {watcher.TouchCount} 次触碰。");
        return 0;
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine($"未知命令: {command}");
        PrintHelp();
        return 2;
    }

    private static string? Arg(string[] args, string name)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
                return args[i + 1];
        return null;
    }

    private static bool HasFlag(string[] args, string name)
        => args.Any(a => string.Equals(a, name, StringComparison.OrdinalIgnoreCase));

    private static IEnumerable<string> MultiArg(string[] args, string name)
    {
        for (int i = 0; i < args.Length - 1; i++)
            if (string.Equals(args[i], name, StringComparison.OrdinalIgnoreCase))
                yield return args[i + 1];
    }

    private static void PrintHelp()
    {
        Console.WriteLine("""
            c2h6o-recovery —— C2H6O 卷影快照与文件恢复工具

              snapshot  --reason "原因" [--data-root 目录] [--volume C:] [--keep 3]
              list      [--data-root 目录]
              plan      --snapshot <Id> --paths <清单.txt> [--allowed-root 目录]... [--json]
              restore   --snapshot <Id> --paths <清单.txt> [--allowed-root 目录]... [--apply]
              undo      --restore <恢复编号> [--data-root 目录]
              selftest  [--dir 测试目录] [--data-root 目录]
              watch     --dir <目录> [--dir <目录>]... [--minutes 5] [--per-root 3]

            说明：
              * plan 只生成预演报告，不写磁盘；restore 默认也是预演，加 --apply 才真正写入。
              * 恢复前会把当前内容备份到 undo 目录，可用 undo 回退。
              * 创建/删除卷影副本需要管理员权限。
            """);
    }
}
