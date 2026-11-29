using System.Security.Cryptography;
using C2H6O.Service.Recovery;

namespace RollbackPlanTests;

internal static class Program
{
    private static int _failed;
    private static string _root = "";

    private static void Check(bool condition, string name)
    {
        Console.WriteLine($"{(condition ? "PASS" : "FAIL")} {name}");
        if (!condition) _failed++;
    }

    private static int Main()
    {
        _root = Path.Combine(Path.GetTempPath(), "c2h6o-plan-" + Guid.NewGuid().ToString("N")[..8]);
        string live = Path.Combine(_root, "live");
        string snap = Path.Combine(_root, "snap");
        Directory.CreateDirectory(live);
        Directory.CreateDirectory(snap);

        var snapshot = new SnapshotRecord
        {
            Id = "{11111111-2222-3333-4444-555555555555}",
            DeviceObject = snap,
            Volume = "C:",
            CreatedAt = DateTimeOffset.Now,
            Reason = "unit-test"
        };

        var fs = new PhysicalRecoveryFileSystem();

        // 构造场景文件
        string same = Write(live, "same.txt", "identical");
        string missing = Write(live, "missing.txt", "only-in-snapshot");
        string changed = Write(live, "changed.txt", "original-content");
        string notInSnap = Write(live, "new-after-snapshot.txt", "created later");
        string exe = Write(live, "tool.exe", "MZ-original");
        string tooBig = Write(live, "big.bin", new string('x', 4096));

        // 快照侧
        Write(Path.GetDirectoryName(SnapshotPath(snapshot, same))!, Path.GetFileName(SnapshotPath(snapshot, same)), "identical");

        string missingSnap = SnapshotPath(snapshot, missing);
        Write(Path.GetDirectoryName(missingSnap)!, Path.GetFileName(missingSnap), "only-in-snapshot");

        string changedSnap = SnapshotPath(snapshot, changed);
        Write(Path.GetDirectoryName(changedSnap)!, Path.GetFileName(changedSnap), "original-content");

        string exeSnap = SnapshotPath(snapshot, exe);
        Write(Path.GetDirectoryName(exeSnap)!, Path.GetFileName(exeSnap), "MZ-original");

        string bigSnap = SnapshotPath(snapshot, tooBig);
        Write(Path.GetDirectoryName(bigSnap)!, Path.GetFileName(bigSnap), new string('x', 4096));

        // 现场侧被"加密"
        Write(live, "changed.txt", "ENCRYPTED-BYTES");
        File.Delete(missing);
        Write(live, "tool.exe", "MZ-ENCRYPTED");

        string outside = Path.Combine(Path.GetTempPath(), "outside-" + Guid.NewGuid().ToString("N")[..6] + ".txt");
        Write(Path.GetDirectoryName(outside)!, Path.GetFileName(outside), "outside");

        var options = new RestoreOptions
        {
            AllowedRoots = new[] { live },
            DeniedPrefixes = Array.Empty<string>(),
            MaxFileBytes = 2 * 1024,
            MaxFiles = 10,
            MaxTotalBytes = 1024 * 1024
        };

        var targets = new[] { same, missing, changed, notInSnap, exe, outside, tooBig };
        var plan = RestorePlanner.Build(snapshot, targets, options, fs);

        RestoreAction ActionOf(string path) =>
            plan.Entries.First(e => string.Equals(e.TargetPath, path, StringComparison.OrdinalIgnoreCase)).Action;

        Check(ActionOf(same) == RestoreAction.SkipUnchanged, "内容一致的文件被跳过");
        Check(ActionOf(missing) == RestoreAction.RestoreMissing, "已删除的文件计划重建");
        Check(ActionOf(changed) == RestoreAction.RestoreOverwrite, "被改写的文件计划覆盖");
        Check(ActionOf(notInSnap) == RestoreAction.SkipNotInSnapshot, "快照之后的文件不在恢复范围");
        Check(ActionOf(exe) == RestoreAction.SkipDeniedType, "可执行文件拒绝还原");
        Check(ActionOf(outside) == RestoreAction.SkipDeniedPath, "越界路径拒绝恢复");
        Check(ActionOf(tooBig) == RestoreAction.SkipTooLarge, "超限文件跳过");
        Check(plan.RestoreCount == 2, $"只有 2 个文件需要恢复（实际 {plan.RestoreCount}）");

        // 预算：把 MaxFiles 压到 1，应有一个落到 SkipBudget
        var tight = RestorePlanner.Build(snapshot, new[] { missing, changed },
            new RestoreOptions
            {
                AllowedRoots = new[] { live },
                DeniedPrefixes = Array.Empty<string>(),
                MaxFiles = 1
            }, fs);
        Check(tight.Entries.Count(e => e.Action == RestoreAction.SkipBudget) == 1, "预算上限生效");

        // 执行
        var executor = new RestoreExecutor(fs);
        var report = executor.Execute(plan, _root, apply: true);
        Check(report.Failed == 0, "恢复执行无失败");
        Check(fs.ComputeSha256(missing) == Sha("only-in-snapshot"), "缺失文件内容还原正确");
        Check(fs.ComputeSha256(changed) == Sha("original-content"), "被改写文件内容还原正确");
        Check(fs.ComputeSha256(same) == Sha("identical"), "未变文件保持原样");
        Check(fs.ComputeSha256(exe) == Sha("MZ-ENCRYPTED"), "可执行文件未被还原");

        // 撤销：改写的文件应回到"加密后"的内容
        var undone = executor.Undo(report.RestoreId, _root);
        Check(undone.Count == 1, $"反悔包只包含被覆盖的 1 个文件（实际 {undone.Count}）");
        Check(fs.ComputeSha256(changed) == Sha("ENCRYPTED-BYTES"), "撤销后回到恢复前内容");

        // 干跑不写盘
        Write(live, "changed.txt", "ENCRYPTED-AGAIN");
        var dryPlan = RestorePlanner.Build(snapshot, new[] { changed }, options, fs);
        var dryReport = executor.Execute(dryPlan, _root, apply: false);
        Check(dryReport.Restored == 1 && fs.ComputeSha256(changed) == Sha("ENCRYPTED-AGAIN"), "预演模式不写入磁盘");

        // 台账保留策略
        var store = new SnapshotStore(Path.Combine(_root, "store"));
        for (int i = 0; i < 5; i++)
            store.Add(new SnapshotRecord { Id = $"{{snap-{i}}}", CreatedAt = DateTimeOffset.Now.AddMinutes(i) });
        var trimmed = store.Trim(3);
        Check(trimmed.Count == 2 && store.Load().Count == 3, "快照台账按保留数裁剪");

        Console.WriteLine();
        Console.WriteLine(_failed == 0 ? "全部通过" : $"{_failed} 项失败");
        try { Directory.Delete(_root, true); } catch { }
        return _failed == 0 ? 0 : 1;
    }

    private static string SnapshotPath(SnapshotRecord snapshot, string target)
        => SnapshotPathMapper.Map(snapshot, target);

    private static string Write(string dir, string name, string content)
    {
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, name);
        File.WriteAllText(path, content);
        return path;
    }

    private static string Sha(string content)
        => Convert.ToHexString(SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(content)));
}
