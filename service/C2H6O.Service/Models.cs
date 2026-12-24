using System.Text.Json.Serialization;
using C2H6O.Detection;
using C2H6O.Service.Detection;

namespace C2H6O.Service;

public sealed class ServiceConfig
{
    public string Mode { get; set; } = "block";
    // 0.5.1 起产品只做用户态。内核驱动源码还在 driver\，签得动的那天把这里改 true 再接回；
    // 默认关掉可以省掉每 2 秒一次的 FilterConnectCommunicationPort 失败重试（那会把日志刷爆）。
    public bool LegacyDriver { get; set; } = false;
    public bool AutoSandbox { get; set; } = true;
    // 分析不出结果 / 沙箱不可用时是否按"拒绝"处理（fail-closed）
    public bool FailClosed { get; set; } = true;
    public int PromptTimeoutSeconds { get; set; } = 30;
    public int SandboxTimeoutSeconds { get; set; } = 60;
    public bool PreScanWithDefender { get; set; } = true;
    public bool MlEnabled { get; set; } = true;
    public bool RuleEngineEnabled { get; set; } = true;
    public string SandboxBox { get; set; } = "C2H6O_Analysis";
    // 云端版构建：默认开启云查，预置构建专用令牌（部署后可在 config.json 改写）
    public bool CloudLookupEnabled { get; set; } = true;
    public string CloudBaseUrl { get; set; } = "https://154.219.110.51";
    public string CloudToken { get; set; } = "42674deaa569f6792826ad89a644fe7fb6e088eefd141c6a";
    public int CloudTimeoutMs { get; set; } = 2500;
    // 本地可疑且哈希未收录时，自动上传样本做云端静态分析
    public bool CloudAutoUpload { get; set; } = true;
    public int CloudUploadMaxMb { get; set; } = 8;
    public int CloudUploadWaitMs { get; set; } = 12000;
    // 运行后看护：批量改写熔断
    public bool RansomGuardEnabled { get; set; } = true;
    public int RansomBurstFiles { get; set; } = 80;
    public int RansomBurstSeconds { get; set; } = 10;
    // 文件回滚：服务启动时建卷影快照；可随时关闭，关掉后不再快照也不恢复
    public bool RollbackEnabled { get; set; } = true;
    public bool RollbackOnStart { get; set; } = true;
    public int RollbackKeep { get; set; } = 3;
    // MBR/GPT 完整性看护
    public bool BootGuardEnabled { get; set; } = true;
    public int BootGuardIntervalMinutes { get; set; } = 1;
    public bool BootGuardRestoreMbr { get; set; } = false;
    // 行为分析引擎（用户态 ETW + 会话特征 + 规则/本地模型；默认仅审计不处置）
    public bool BehaviorEngineEnabled { get; set; } = true;
    public bool BehaviorEtwEnabled { get; set; } = true;
    public int BehaviorWindowSeconds { get; set; } = 60;
    public bool BehaviorAutoResponse { get; set; } = false;
    public string BehaviorLogDir { get; set; } = @"C:\C2H6O\logs\behavior";
    public string BehaviorModelPath { get; set; } = @"C:\C2H6O\models\behavior-model.json";
    public List<string> AllowHashes { get; set; } = new();
    public List<string> DenyHashes { get; set; } = new();
    public List<string> AllowPaths { get; set; } = new();
}

public sealed class PendingItem
{
    public string Id { get; set; } = "";
    public string FileName { get; set; } = "";
    public string Path { get; set; } = "";
    public string NtPath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Signature { get; set; } = "unsigned";
    public string DefenderResult { get; set; } = "not_scanned";
    // 命名规则 v1 生成的名字与来源，界面只负责显示，不自己编
    public string ThreatName { get; set; } = "";
    public string ThreatSource { get; set; } = "";
    public string ScanEngine { get; set; } = "";
    public string Status { get; set; } = "analyzing";
    public string Verdict { get; set; } = "unknown";
    public int Score { get; set; }
    public List<string> Reasons { get; set; } = new();
    public string ProcessName { get; set; } = "";
    public DateTime CreatedAt { get; set; } = DateTime.Now;
    public string SandboxOutput { get; set; } = "";
    public int MlScore { get; set; }
    public List<string> RuleHits { get; set; } = new();
    public int Confidence { get; set; }
    public string Tier { get; set; } = "unknown";
    public string TrustLabel { get; set; } = "";
    public string Publisher { get; set; } = "";
    public bool SandboxAvailable { get; set; }
    public bool CanDecide { get; set; }
    public string? Decision { get; set; }
    public DateTime? DecidedAt { get; set; }

    // 上云递交进度：界面按真实字节画进度，不猜百分比
    public long UploadBytes { get; set; }
    public long UploadTotal { get; set; }

    [JsonIgnore] public ManualResetEventSlim DecisionEvent { get; } = new(false);
    [JsonIgnore] public bool AllowOnce { get; set; }
    [JsonIgnore] public bool AllowAlways { get; set; }
}

public sealed class QuarantineItem
{
    public string Id { get; set; } = "";
    public string FileName { get; set; } = "";
    public string OriginalPath { get; set; } = "";
    public string QuarantinePath { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string Verdict { get; set; } = "dangerous";
    public List<string> Reasons { get; set; } = new();
    public DateTime CreatedAt { get; set; } = DateTime.Now;
    public string DefenderResult { get; set; } = "not_scanned";
    public ScanVerdict ScanVerdict { get; set; } = ScanVerdict.Unknown;
    public DateTime? ScannedAt { get; set; }
}

public sealed class RecentEvent
{
    public DateTime Time { get; set; }
    public string Kind { get; set; } = "";
    public string Path { get; set; } = "";
    public uint Flags { get; set; }
    public uint Pid { get; set; }
    public string Subject { get; set; } = "";
    public bool Blocked { get; set; }
}

public sealed class Stats
{
    public long TotalEvents { get; set; }
    public long BlockedEvents { get; set; }
    public long SandboxRuns { get; set; }
    public int PendingCount { get; set; }
    public int QuarantineCount { get; set; }
}

public sealed class CapabilityItem
{
    public string Key { get; set; } = "";
    public string Label { get; set; } = "";
    public int Weight { get; set; }
    public bool Ok { get; set; }
    public string Detail { get; set; } = "";
}

/// <summary>
/// 防护能力是各条链路真实可用性的加权和，不是"服务在线就算满分"。
/// 驱动没加载、Defender 停了、VSS 建不出快照，都要在这里扣分并给出原因。
/// </summary>
public sealed class ProtectionDto
{
    public int Score { get; set; }
    public string Grade { get; set; } = "";
    public string Summary { get; set; } = "";
    public List<CapabilityItem> Items { get; set; } = new();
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
    public int PromptTimeoutSeconds { get; set; }
    public string SandboxBox { get; set; } = "C2H6O_Analysis";
    public List<PendingItem> Pending { get; set; } = new();
    public List<QuarantineItem> Quarantine { get; set; } = new();
    public List<RecentEvent> Recent { get; set; } = new();
    public Stats Stats { get; set; } = new();
    public ScanStateDto Scan { get; set; } = new();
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
    public Behavior.BehaviorStatsDto? Behavior { get; set; }
    public string Version { get; set; } = "0.5.6";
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
    public string? Note { get; set; }}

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
    public bool Ok { get; set; } = true;
    public string? Error { get; set; }
    public StateDto? State { get; set; }
    public string? Message { get; set; }
    public string? ProcessPath { get; set; }
    public bool? Signed { get; set; }
    // 历史检索结果：只回给本机控制台，没有对应的导出/下载命令
    public List<HistoryEntry>? History { get; set; }
    public RecoveryResultDto? Recovery { get; set; }
}

