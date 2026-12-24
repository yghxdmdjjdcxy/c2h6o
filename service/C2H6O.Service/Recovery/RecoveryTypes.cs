using System.Text.Json;
using System.Text.Json.Serialization;

namespace C2H6O.Service.Recovery;

/// <summary>一条卷影副本记录。Id 是 VSS 的 ShadowID（带花括号的 GUID）。</summary>
public sealed record SnapshotRecord
{
    public string Id { get; init; } = "";
    public string DeviceObject { get; init; } = "";
    public string Volume { get; init; } = "C:";
    public DateTimeOffset CreatedAt { get; init; } = DateTimeOffset.Now;
    public string Reason { get; init; } = "";
    public string Machine { get; init; } = Environment.MachineName;
    public bool Usable { get; init; } = true;
    /// <summary>vss = 卷影副本；files = 进程内文件备份（VSS 不可用时的降级方案）。</summary>
    public string Kind { get; init; } = "vss";
    public int FileCount { get; init; }
    public long TotalBytes { get; init; }
    public bool Truncated { get; init; }
    public string FallbackReason { get; init; } = "";
}

/// <summary>单个文件在恢复计划里的处置动作。</summary>
[JsonConverter(typeof(JsonStringEnumConverter))]
public enum RestoreAction
{
    RestoreMissing,
    RestoreOverwrite,
    SkipUnchanged,
    SkipNotInSnapshot,
    SkipTooLarge,
    SkipDeniedPath,
    SkipDeniedType,
    SkipBudget
}

public sealed record RestorePlanEntry
{
    public string TargetPath { get; init; } = "";
    public string SnapshotPath { get; init; } = "";
    public RestoreAction Action { get; init; }
    public string Reason { get; init; } = "";
    public long Size { get; init; }
    public string TargetSha256 { get; init; } = "";
    public string SnapshotSha256 { get; init; } = "";
}

public sealed record RestorePlan
{
    public SnapshotRecord Snapshot { get; init; } = new();
    public DateTimeOffset CreatedAt { get; init; } = DateTimeOffset.Now;
    public IReadOnlyList<RestorePlanEntry> Entries { get; init; } = Array.Empty<RestorePlanEntry>();

    [JsonIgnore]
    public int RestoreCount => Entries.Count(e =>
        e.Action is RestoreAction.RestoreMissing or RestoreAction.RestoreOverwrite);

    [JsonIgnore]
    public long RestoreBytes => Entries
        .Where(e => e.Action is RestoreAction.RestoreMissing or RestoreAction.RestoreOverwrite)
        .Sum(e => e.Size);

    [JsonIgnore]
    public int SkipCount => Entries.Count - RestoreCount;

    public string ToJson()
        => JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });

    /// <summary>界面用的紧凑摘要，避免把 2000 个文件全塞进控制台。</summary>
    public string ToCompactText(int maxEntries = 40)
    {
        var sb = new System.Text.StringBuilder();
        string kind = Snapshot.Kind == "files" ? "文件快照" : "VSS 快照";
        sb.AppendLine($"{kind} · {Snapshot.CreatedAt:yyyy-MM-dd HH:mm:ss} · {Snapshot.Reason}");
        int missing = Entries.Count(e => e.Action == RestoreAction.RestoreMissing);
        int overwrite = Entries.Count(e => e.Action == RestoreAction.RestoreOverwrite);
        sb.AppendLine($"待恢复 {RestoreCount} 个（缺失 {missing}，覆盖 {overwrite}），共 {RestoreBytes / 1024.0 / 1024.0:F1} MB；跳过 {SkipCount} 个");
        var actionable = Entries.Where(e => e.Action is RestoreAction.RestoreMissing or RestoreAction.RestoreOverwrite).ToList();
        foreach (var e in actionable.Take(maxEntries))
            sb.AppendLine($"  {(e.Action == RestoreAction.RestoreMissing ? "恢复(缺失)" : "恢复(覆盖)")}  {e.TargetPath}  [{e.Reason}]");
        if (actionable.Count > maxEntries)
            sb.AppendLine($"  ……另有 {actionable.Count - maxEntries} 个待恢复文件未展开");
        return sb.ToString();
    }

    /// <summary>人读的预演报告。只描述将要发生什么，不执行任何写入。</summary>
    public string ToMarkdown()
    {
        var sb = new System.Text.StringBuilder();
        sb.AppendLine($"# 恢复预演报告");
        sb.AppendLine();
        sb.AppendLine($"- 快照：`{Snapshot.Id}`（{Snapshot.CreatedAt:yyyy-MM-dd HH:mm:ss}，{Snapshot.Reason}）");
        sb.AppendLine($"- 影子卷：`{Snapshot.DeviceObject}`");
        sb.AppendLine($"- 待恢复：**{RestoreCount}** 个文件，共 {RestoreBytes / 1024.0 / 1024.0:F1} MB");
        sb.AppendLine($"- 跳过：{SkipCount} 个");
        sb.AppendLine();
        sb.AppendLine("| 动作 | 文件 | 大小 | 说明 |");
        sb.AppendLine("|---|---|---:|---|");
        foreach (var e in Entries)
        {
            string action = e.Action switch
            {
                RestoreAction.RestoreMissing => "恢复(缺失)",
                RestoreAction.RestoreOverwrite => "恢复(覆盖)",
                RestoreAction.SkipUnchanged => "跳过(未变)",
                RestoreAction.SkipNotInSnapshot => "跳过(快照无)",
                RestoreAction.SkipTooLarge => "跳过(过大)",
                RestoreAction.SkipDeniedPath => "拒绝(越界)",
                RestoreAction.SkipDeniedType => "拒绝(可执行)",
                RestoreAction.SkipBudget => "跳过(超预算)",
                _ => e.Action.ToString()
            };
            sb.AppendLine($"| {action} | `{e.TargetPath}` | {e.Size / 1024.0:F1} KB | {e.Reason} |");
        }
        return sb.ToString();
    }
}
