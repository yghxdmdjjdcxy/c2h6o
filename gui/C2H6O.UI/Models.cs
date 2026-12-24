namespace C2H6O.UI;

public sealed class PendingDto
{
    public string Id { get; set; } = "";
    public string FileName { get; set; } = "";
    public string Path { get; set; } = "";
    public string NtPath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Signature { get; set; } = "";
    public string DefenderResult { get; set; } = "";
    // 服务端按命名规则 v1 给的名字与来源；界面只显示，不自己编
    public string ThreatName { get; set; } = "";
    public string ThreatSource { get; set; } = "";
    public string ScanEngine { get; set; } = "";
    public string Status { get; set; } = "";
    public string Verdict { get; set; } = "";
    public int Score { get; set; }
    public List<string> Reasons { get; set; } = new();
    public string ProcessName { get; set; } = "";
    public DateTime CreatedAt { get; set; }
    public string SandboxOutput { get; set; } = "";
    public bool SandboxAvailable { get; set; }
    // 上云递交进度（服务端按真实字节上报）
    public long UploadBytes { get; set; }
    public long UploadTotal { get; set; }
    public bool CanDecide { get; set; }
    public string? Decision { get; set; }
    public int MlScore { get; set; }
    public List<string> RuleHits { get; set; } = new();
    public int Confidence { get; set; }
    public string Tier { get; set; } = "unknown";
    public string TrustLabel { get; set; } = "";
    public string Publisher { get; set; } = "";

    public string StatusText => Status switch
    {
        "scan_malicious" => "扫描命中 · 恶意",
        "scan_suspicious" => "扫描命中 · 可疑",
        _ => Status
    };
    public string MlText => MlScore > 0 ? $"ML {MlScore}" : "ML —";
    public string TierText => Tier switch
    {
        "block" => $"高置信阻断 {Confidence}",
        "sandbox" => $"沙箱复核 {Confidence}",
        "observe" => $"仅记录 {Confidence}",
        "clean" => "放行",
        _ => ""
    };
    public string TrustText => string.IsNullOrEmpty(TrustLabel) ? "" : TrustLabel;
    public string RuleText => RuleHits.Count == 0 ? "" : $"规则 {RuleHits.Count}";
    public bool HasRules => RuleHits.Count > 0;
}

public sealed class QuarantineDto
{
    public string Id { get; set; } = "";
    public string FileName { get; set; } = "";
    public string OriginalPath { get; set; } = "";
    public string QuarantinePath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Verdict { get; set; } = "";
    public List<string> Reasons { get; set; } = new();
    public DateTime CreatedAt { get; set; }
    public string DefenderResult { get; set; } = "";

    public string CreatedText => CreatedAt.ToString("MM-dd HH:mm");
    public string ShaShort => Sha256.Length > 16 ? Sha256.Substring(0, 16) : Sha256;
}

public sealed class RecentDto
{
    public DateTime Time { get; set; }
    public string Kind { get; set; } = "";
    public string Path { get; set; } = "";
    public uint Flags { get; set; }
    public uint Pid { get; set; }
    public string Subject { get; set; } = "";
    public bool Blocked { get; set; }

    public string ResultLabel => Blocked ? "BLOCK" : "INFO";
    public string TimeText => Time.ToString("HH:mm:ss");
}

public sealed class StatsDto
{
    public long TotalEvents { get; set; }
    public long BlockedEvents { get; set; }
    public long SandboxRuns { get; set; }
    public int PendingCount { get; set; }
    public int QuarantineCount { get; set; }
}

public sealed class CapabilityDto
{
    public string Key { get; set; } = "";
    public string Label { get; set; } = "";
    public int Weight { get; set; }
    public bool Ok { get; set; }
    public string Detail { get; set; } = "";
    public string Mark => Ok ? "●" : "○";
}

public sealed class ProtectionDto
{
    public int Score { get; set; }
    public string Grade { get; set; } = "";
    public string Summary { get; set; } = "";
    public List<CapabilityDto> Items { get; set; } = new();
}

public sealed class DefsDto
{
    public string Version { get; set; } = "";
    public string Generated { get; set; } = "";
    public int Hashes { get; set; }
    public int Patterns { get; set; }
    public int Rules { get; set; }
    public string InstalledAt { get; set; } = "";
    public string Source { get; set; } = "";
    public string State { get; set; } = "idle";
    public string Message { get; set; } = "";
    public bool UpdateAvailable { get; set; }
    public string LatestVersion { get; set; } = "";
    public long LatestSize { get; set; }
    public string LastCheck { get; set; } = "";
}

public sealed class StateDto
{
    public string Mode { get; set; } = "audit";
    public bool DriverConnected { get; set; }
    public bool AutoSandbox { get; set; }
    public bool PreScanWithDefender { get; set; }
    public bool DefenderAvailable { get; set; }
    public bool FallbackEngineActive { get; set; }
    public string SignatureVersion { get; set; } = "";
    public string DefenderStatus { get; set; } = "";
    public int PromptTimeoutSeconds { get; set; } = 30;
    public string SandboxBox { get; set; } = "C2H6O_Analysis";
    public List<PendingDto> Pending { get; set; } = new();
    public List<QuarantineDto> Quarantine { get; set; } = new();
    public List<RecentDto> Recent { get; set; } = new();
    public StatsDto Stats { get; set; } = new();
    public ScanDto Scan { get; set; } = new();
    public bool MlEnabled { get; set; } = true;
    public string MlModel { get; set; } = "";
    public int MlFeatureCount { get; set; }
    public bool MlWeightsFromDisk { get; set; }
    public bool RuleEngineEnabled { get; set; } = true;
    public int RuleCount { get; set; }
    public string RuleVersion { get; set; } = "";
    public int GoodCacheCount { get; set; }
    public bool RollbackEnabled { get; set; } = true;
    public string RollbackStatus { get; set; } = "";
    public ProtectionDto Protection { get; set; } = new();
    public DefsDto Defs { get; set; } = new();
    public string Version { get; set; } = "";
}

public sealed class ScanFindingDto
{
    public DateTime Time { get; set; }
    public string FileName { get; set; } = "";
    public string Path { get; set; } = "";
    public string Verdict { get; set; } = "";
    public int Score { get; set; }
    public int MlScore { get; set; }
    public List<string> Rules { get; set; } = new();
    public string Detail { get; set; } = "";
    public string ThreatName { get; set; } = "";
    public string ThreatSource { get; set; } = "";
    public string TitleText => string.IsNullOrWhiteSpace(ThreatName) ? FileName : ThreatName;
    public string TimeText => Time.ToString("HH:mm:ss");
    public string VerdictLabel => Verdict switch
    {
        "malicious" => "恶意",
        "suspicious" => "可疑",
        "failed" => "失败",
        _ => "未定"
    };
    public bool IsMalicious => Verdict == "malicious";
}

/// <summary>本机历史条目。只读展示，页面不提供导出或下载。</summary>
public sealed class HistoryEntryDto
{
    public DateTime Time { get; set; }
    public string ThreatName { get; set; } = "";
    public string ThreatSource { get; set; } = "";
    public string FileName { get; set; } = "";
    public string Path { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Verdict { get; set; } = "";
    public int Score { get; set; }
    public string Detail { get; set; } = "";

    public string TimeText => Time.ToString("MM-dd HH:mm");
    public string NameText => string.IsNullOrWhiteSpace(ThreatName) ? "无签名字样（仅评分）" : ThreatName;
    public string SourceText => string.IsNullOrWhiteSpace(ThreatSource) ? "未标注来源" : ThreatSource;
    public string VerdictLabel => Verdict switch
    {
        "malicious" => "恶意",
        "suspicious" => "可疑",
        "blocked" => "已阻断",
        _ => "未定"
    };
    public bool IsMalicious => Verdict is "malicious" or "blocked";
}

public sealed class ScanDto
{
    public bool Active { get; set; }
    public string Phase { get; set; } = "idle";
    public string Root { get; set; } = "";
    public string CurrentPath { get; set; } = "";
    public int Index { get; set; }
    public int Total { get; set; }
    public int Clean { get; set; }
    public int Suspicious { get; set; }
    public int Malicious { get; set; }
    public int MlFlagged { get; set; }
    public int RuleHitFiles { get; set; }
    public int Failed { get; set; }
    public int CacheSkipped { get; set; }
    public int Percent { get; set; }
    public double ElapsedSeconds { get; set; }
    public string StartedText { get; set; } = "";
    public string FinishedText { get; set; } = "";
    public List<ScanFindingDto> Findings { get; set; } = new();

    public bool HasRun => Phase != "idle" || Total > 0;
    public string CurrentName => string.IsNullOrEmpty(CurrentPath) ? "" : System.IO.Path.GetFileName(CurrentPath);
    public string CountText => $"{Index} / {Total}";
    public string ElapsedText => Active ? $"{ElapsedSeconds:F0}s" : $"{ElapsedSeconds:F0}s";
}

public sealed class PipeRequest
{
    public string Cmd { get; set; } = "";
    public string? Id { get; set; }
    public string? Mode { get; set; }
    public string? Decision { get; set; }
    public string? Setting { get; set; }
    public string? Value { get; set; }
    public string? Path { get; set; }
    public int? Pid { get; set; }
    public string? Note { get; set; }
}

public sealed class RecoveryResultDto
{
    public string Kind { get; set; } = "";
    public string SnapshotId { get; set; } = "";
    public string CreatedAt { get; set; } = "";
    public int RestoreCount { get; set; }
    public int SkipCount { get; set; }
    public long TotalBytes { get; set; }
    public string RestoreId { get; set; } = "";
    public int Restored { get; set; }
    public int Failed { get; set; }
    public string Summary { get; set; } = "";
    public string Detail { get; set; } = "";
    public string UndoId { get; set; } = "";
}

public sealed class PipeResponse
{
    public bool Ok { get; set; }
    public string? Error { get; set; }
    public StateDto? State { get; set; }
    public string? Message { get; set; }
    public string? ProcessPath { get; set; }
    public bool? Signed { get; set; }
    public List<HistoryEntryDto>? History { get; set; }
    public RecoveryResultDto? Recovery { get; set; }
}
