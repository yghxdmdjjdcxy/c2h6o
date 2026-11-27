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
    public string ScanEngine { get; set; } = "";
    public string Status { get; set; } = "";
    public string Verdict { get; set; } = "";
    public int Score { get; set; }
    public List<string> Reasons { get; set; } = new();
    public string ProcessName { get; set; } = "";
    public DateTime CreatedAt { get; set; }
    public string SandboxOutput { get; set; } = "";
    public bool SandboxAvailable { get; set; }
    public bool CanDecide { get; set; }
    public string? Decision { get; set; }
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
    public string Version { get; set; } = "";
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
}

public sealed class PipeResponse
{
    public bool Ok { get; set; }
    public string? Error { get; set; }
    public StateDto? State { get; set; }
    public string? Message { get; set; }
}
