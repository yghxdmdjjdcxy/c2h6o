using System.Text.Json;

namespace C2H6O.Service.Recovery;

public sealed record RestoreStepResult(
    string TargetPath,
    string Action,
    bool Success,
    string Detail);

public sealed record UndoEntry(string TargetPath, string BackupPath);

public sealed record RestoreReport
{
    public string RestoreId { get; init; } = "";
    public string SnapshotId { get; init; } = "";
    public bool DryRun { get; init; }
    public string UndoDirectory { get; init; } = "";
    public DateTimeOffset StartedAt { get; init; }
    public DateTimeOffset FinishedAt { get; init; }
    public IReadOnlyList<RestoreStepResult> Results { get; init; } = Array.Empty<RestoreStepResult>();

    public int Restored => Results.Count(r => r.Success && (r.Action == nameof(RestoreAction.RestoreMissing)
                                                          || r.Action == nameof(RestoreAction.RestoreOverwrite)));
    public int Failed => Results.Count(r => !r.Success);
}

/// <summary>
/// 恢复执行器。三条硬规则：
/// 1) 覆盖前必须先给当前内容留一份"反悔包"，恢复本身也要可撤销；
/// 2) 写回后必须校验哈希，不一致就报失败，不假装成功；
/// 3) 每次执行都落一份审计 JSON，谁在什么时候把哪些文件从哪个快照恢复，可追溯。
/// </summary>
public sealed class RestoreExecutor
{
    private readonly IRecoveryFileSystem _fs;

    public RestoreExecutor(IRecoveryFileSystem fs) => _fs = fs;

    public RestoreReport Execute(RestorePlan plan, string dataRoot, bool apply)
    {
        DateTimeOffset started = DateTimeOffset.Now;
        string restoreId = started.ToString("yyyyMMdd-HHmmss") + "-" + Guid.NewGuid().ToString("N")[..6];
        string undoDir = Path.Combine(dataRoot, "undo", restoreId);
        var results = new List<RestoreStepResult>();
        var undoEntries = new List<UndoEntry>();

        foreach (var entry in plan.Entries)
        {
            bool actionable = entry.Action is RestoreAction.RestoreMissing or RestoreAction.RestoreOverwrite;
            if (!actionable)
            {
                results.Add(new RestoreStepResult(entry.TargetPath, entry.Action.ToString(), true, entry.Reason));
                continue;
            }

            if (!apply)
            {
                results.Add(new RestoreStepResult(entry.TargetPath, entry.Action.ToString(), true,
                    "预演：未写入磁盘"));
                continue;
            }

            try
            {
                if (entry.Action == RestoreAction.RestoreOverwrite && _fs.FileExists(entry.TargetPath))
                {
                    string backupPath = Path.Combine(undoDir, UndoRelativePath(entry.TargetPath));
                    _fs.CreateDirectory(Path.GetDirectoryName(backupPath) ?? undoDir);
                    _fs.Copy(entry.TargetPath, backupPath, true);
                    undoEntries.Add(new UndoEntry(entry.TargetPath, backupPath));
                }

                string? parent = Path.GetDirectoryName(entry.TargetPath);
                if (!string.IsNullOrEmpty(parent)) _fs.CreateDirectory(parent);

                _fs.Copy(entry.SnapshotPath, entry.TargetPath, true);

                string after = _fs.ComputeSha256(entry.TargetPath);
                bool ok = string.Equals(after, entry.SnapshotSha256, StringComparison.OrdinalIgnoreCase);
                results.Add(new RestoreStepResult(entry.TargetPath, entry.Action.ToString(), ok,
                    ok ? "已恢复，哈希与快照一致" : "恢复后哈希不一致"));
            }
            catch (Exception ex)
            {
                results.Add(new RestoreStepResult(entry.TargetPath, entry.Action.ToString(), false, ex.Message));
            }
        }

        var report = new RestoreReport
        {
            RestoreId = restoreId,
            SnapshotId = plan.Snapshot.Id,
            DryRun = !apply,
            UndoDirectory = apply ? undoDir : "",
            StartedAt = started,
            FinishedAt = DateTimeOffset.Now,
            Results = results
        };

        if (apply) WriteAudit(dataRoot, report, plan, undoEntries);
        return report;
    }

    /// <summary>找最近一次真正执行过恢复的编号。</summary>
    public static string? LatestRestoreId(string dataRoot)
    {
        try
        {
            string auditDir = Path.Combine(dataRoot, "audit");
            if (!Directory.Exists(auditDir)) return null;
            var newest = new DirectoryInfo(auditDir).GetFiles("restore-*.json")
                .OrderByDescending(f => f.LastWriteTimeUtc)
                .FirstOrDefault();
            if (newest is null) return null;
            using var doc = JsonDocument.Parse(File.ReadAllText(newest.FullName));
            if (doc.RootElement.TryGetProperty("RestoreId", out var id))
            {
                string? value = id.GetString();
                if (!string.IsNullOrWhiteSpace(value)) return value;
            }
            string name = Path.GetFileNameWithoutExtension(newest.Name);
            return name.StartsWith("restore-", StringComparison.OrdinalIgnoreCase) ? name["restore-".Length..] : null;
        }
        catch
        {
            return null;
        }
    }

    /// <summary>撤销最近一次恢复：把"反悔包"里的内容写回原位置。</summary>
    public IReadOnlyList<RestoreStepResult> UndoLast(string dataRoot)
    {
        string? restoreId = LatestRestoreId(dataRoot);
        if (string.IsNullOrWhiteSpace(restoreId))
        {
            return new[] { new RestoreStepResult(Path.Combine(dataRoot, "audit"), "Undo", false, "还没有可撤销的恢复记录") };
        }
        string manifest = Path.Combine(dataRoot, "undo", restoreId, "manifest.json");
        if (!File.Exists(manifest))
        {
            return new[] { new RestoreStepResult(Path.Combine(dataRoot, "undo", restoreId), "Undo", false, "最近一次恢复没有覆盖任何原文件（只重建了缺失文件），没有需要撤销的内容") };
        }
        return Undo(restoreId, dataRoot);
    }

    /// <summary>撤销指定恢复：把"反悔包"里的内容写回原位置。</summary>
    public IReadOnlyList<RestoreStepResult> Undo(string restoreId, string dataRoot)
    {
        var results = new List<RestoreStepResult>();
        string undoDir = Path.Combine(dataRoot, "undo", restoreId);
        string manifestPath = Path.Combine(undoDir, "manifest.json");
        if (!File.Exists(manifestPath))
        {
            results.Add(new RestoreStepResult(undoDir, "Undo", false, "找不到该次恢复的反悔清单"));
            return results;
        }

        var entries = JsonSerializer.Deserialize<List<UndoEntry>>(File.ReadAllText(manifestPath))
                      ?? new List<UndoEntry>();

        foreach (var entry in entries)
        {
            try
            {
                if (!_fs.FileExists(entry.BackupPath))
                {
                    results.Add(new RestoreStepResult(entry.TargetPath, "Undo", false, "反悔副本已不存在"));
                    continue;
                }

                string? parent = Path.GetDirectoryName(entry.TargetPath);
                if (!string.IsNullOrEmpty(parent)) _fs.CreateDirectory(parent);
                _fs.Copy(entry.BackupPath, entry.TargetPath, true);
                results.Add(new RestoreStepResult(entry.TargetPath, "Undo", true, "已回退到恢复前内容"));
            }
            catch (Exception ex)
            {
                results.Add(new RestoreStepResult(entry.TargetPath, "Undo", false, ex.Message));
            }
        }

        return results;
    }

    private static void WriteAudit(string dataRoot, RestoreReport report, RestorePlan plan, List<UndoEntry> undoEntries)
    {
        try
        {
            string auditDir = Path.Combine(dataRoot, "audit");
            Directory.CreateDirectory(auditDir);
            string path = Path.Combine(auditDir, $"restore-{report.RestoreId}.json");
            var payload = new
            {
                report.RestoreId,
                report.SnapshotId,
                report.StartedAt,
                report.FinishedAt,
                report.Restored,
                report.Failed,
                Snapshot = plan.Snapshot,
                Plan = plan.Entries,
                Results = report.Results
            };
            File.WriteAllText(path, JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }));

            if (undoEntries.Count > 0)
            {
                string undoDir = Path.Combine(dataRoot, "undo", report.RestoreId);
                Directory.CreateDirectory(undoDir);
                File.WriteAllText(Path.Combine(undoDir, "manifest.json"),
                    JsonSerializer.Serialize(undoEntries, new JsonSerializerOptions { WriteIndented = true }));
            }
        }
        catch
        {
            // 审计写不进去不该让恢复失败，但要留下事件（服务层会记录）。
        }
    }

    /// <summary>把 C:\Users\a\b.txt 压成可存进 undo 目录的安全相对路径。</summary>
    internal static string UndoRelativePath(string targetPath)
    {
        string full = Path.GetFullPath(targetPath);
        string root = Path.GetPathRoot(full) ?? "";
        string relative = full.Substring(root.Length)
            .TrimStart(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        string drive = root.Replace(":", "").Replace("\\", "").Replace("/", "");
        if (drive.Length > 0) relative = Path.Combine(drive, relative);
        return relative;
    }
}
