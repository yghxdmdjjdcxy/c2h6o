using System.Collections.Concurrent;

namespace C2H6O.Service.Rollback;

/// <summary>
/// Rollback is a last-resort recovery action, not a generic response to every
/// detection. The guard exists so a false positive can never turn the product
/// into a "rollback on everything" antivirus.
/// </summary>
public enum RollbackMode
{
    Disabled,
    Prompt,
    Auto
}

public enum RollbackDecisionKind
{
    Denied,
    ConfirmationRequired,
    AutoApproved
}

public sealed record RollbackEvidence
{
    public int ProcessId { get; init; }
    public string ProcessName { get; init; } = "";
    public int BehaviorScore { get; init; }
    public int HoneypotHits { get; init; }
    public bool SnapshotAvailable { get; init; }
    public string SnapshotId { get; init; } = "";
    public int FileCount { get; init; }
    public long TotalBytes { get; init; }
    public IReadOnlyList<string> Signals { get; init; } = Array.Empty<string>();
    public DateTimeOffset ObservedAt { get; init; } = DateTimeOffset.UtcNow;
}

public sealed record RollbackDecision(
    RollbackDecisionKind Kind,
    string Reason,
    string AuditId)
{
    public bool Allowed => Kind != RollbackDecisionKind.Denied;
    public bool RequiresConfirmation => Kind == RollbackDecisionKind.ConfirmationRequired;
}

public sealed record RollbackAuditEntry(
    string AuditId,
    DateTimeOffset Timestamp,
    int ProcessId,
    string ProcessName,
    RollbackDecisionKind Kind,
    string Reason);

public sealed class RollbackGuardOptions
{
    public RollbackMode Mode { get; set; } = RollbackMode.Prompt;

    /// <summary>Behavior score is a 0-100 aggregate, not a raw event count.</summary>
    public int MinimumBehaviorScore { get; init; } = 85;

    /// <summary>At least two distinct honeypot files must be touched.</summary>
    public int MinimumHoneypotHits { get; init; } = 2;

    public bool RequireSnapshot { get; init; } = true;
    public int MaximumFiles { get; init; } = 5000;
    public long MaximumBytes { get; init; } = 2L * 1024 * 1024 * 1024;
    public TimeSpan PerProcessCooldown { get; init; } = TimeSpan.FromHours(24);
    public TimeSpan FailureWindow { get; init; } = TimeSpan.FromHours(1);
    public int FailureCircuitBreaker { get; init; } = 3;
}

public sealed class RollbackGuard
{
    private readonly RollbackGuardOptions _options;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Action<RollbackAuditEntry>? _auditSink;
    private readonly object _gate = new();
    private readonly ConcurrentDictionary<int, DateTimeOffset> _lastAttempt = new();
    private readonly ConcurrentDictionary<int, Queue<DateTimeOffset>> _failures = new();
    private readonly List<RollbackAuditEntry> _audit = new();
    private bool _killSwitch;

    public RollbackGuard(
        RollbackGuardOptions? options = null,
        Func<DateTimeOffset>? clock = null,
        Action<RollbackAuditEntry>? auditSink = null)
    {
        _options = options ?? new RollbackGuardOptions();
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _auditSink = auditSink;
    }

    public RollbackMode Mode
    {
        get => _options.Mode;
        set => _options.Mode = value;
    }

    public bool KillSwitchEngaged
    {
        get { lock (_gate) return _killSwitch; }
    }

    public IReadOnlyList<RollbackAuditEntry> AuditEntries
    {
        get { lock (_gate) return _audit.ToArray(); }
    }

    public RollbackDecision Evaluate(RollbackEvidence evidence)
    {
        var now = _clock();
        lock (_gate)
        {
            if (_killSwitch)
                return Deny(evidence, now, "rollback kill switch is engaged");

            if (_options.Mode == RollbackMode.Disabled)
                return Deny(evidence, now, "rollback is disabled by policy");

            if (CircuitOpen(evidence.ProcessId, now))
                return Deny(evidence, now, "repeated rollback failures opened the circuit breaker");

            if (_lastAttempt.TryGetValue(evidence.ProcessId, out var last) &&
                now - last < _options.PerProcessCooldown)
            {
                return Deny(evidence, now, "per-process rollback cooldown is active");
            }

            if (evidence.BehaviorScore < _options.MinimumBehaviorScore)
                return Deny(evidence, now,
                    $"behavior score {evidence.BehaviorScore} is below {_options.MinimumBehaviorScore}");

            if (evidence.HoneypotHits < _options.MinimumHoneypotHits)
                return Deny(evidence, now,
                    $"honeypot hits {evidence.HoneypotHits} are below {_options.MinimumHoneypotHits}");

            if (_options.RequireSnapshot && (!evidence.SnapshotAvailable || string.IsNullOrWhiteSpace(evidence.SnapshotId)))
                return Deny(evidence, now, "no trusted pre-infection snapshot is available");

            if (evidence.FileCount < 1 || evidence.FileCount > _options.MaximumFiles)
                return Deny(evidence, now, "rollback file count is outside the allowed range");

            if (evidence.TotalBytes < 0 || evidence.TotalBytes > _options.MaximumBytes)
                return Deny(evidence, now, "rollback byte budget is outside the allowed range");

            var kind = _options.Mode == RollbackMode.Auto
                ? RollbackDecisionKind.AutoApproved
                : RollbackDecisionKind.ConfirmationRequired;
            return Record(evidence, now, kind, "high-confidence ransomware evidence accepted");
        }
    }

    /// <summary>Call only when the caller has actually started the rollback.</summary>
    public void MarkRollbackStarted(int processId)
    {
        _lastAttempt[processId] = _clock();
    }

    public void RecordFailure(int processId, string reason)
    {
        var now = _clock();
        lock (_gate)
        {
            _lastAttempt[processId] = now;
            var q = _failures.GetOrAdd(processId, _ => new Queue<DateTimeOffset>());
            q.Enqueue(now);
            while (q.Count > 0 && now - q.Peek() > _options.FailureWindow) q.Dequeue();
            AddAudit(new RollbackAuditEntry(
                NewAuditId(), now, processId, "", RollbackDecisionKind.Denied,
                $"rollback failed: {reason}"));
        }
    }

    public void RecordSuccess(int processId)
    {
        lock (_gate)
        {
            _lastAttempt[processId] = _clock();
            _failures.TryRemove(processId, out _);
        }
    }

    public void SetKillSwitch(bool engaged)
    {
        lock (_gate) _killSwitch = engaged;
    }

    private bool CircuitOpen(int processId, DateTimeOffset now)
    {
        if (!_failures.TryGetValue(processId, out var q)) return false;
        while (q.Count > 0 && now - q.Peek() > _options.FailureWindow) q.Dequeue();
        return q.Count >= _options.FailureCircuitBreaker;
    }

    private RollbackDecision Deny(RollbackEvidence evidence, DateTimeOffset now, string reason)
    {
        var auditId = NewAuditId();
        AddAudit(new RollbackAuditEntry(
            auditId, now, evidence.ProcessId, evidence.ProcessName,
            RollbackDecisionKind.Denied, reason));
        return new RollbackDecision(RollbackDecisionKind.Denied, reason, auditId);
    }

    private RollbackDecision Record(
        RollbackEvidence evidence, DateTimeOffset now,
        RollbackDecisionKind kind, string reason)
    {
        var auditId = NewAuditId();
        AddAudit(new RollbackAuditEntry(
            auditId, now, evidence.ProcessId, evidence.ProcessName, kind, reason));
        return new RollbackDecision(kind, reason, auditId);
    }

    private void AddAudit(RollbackAuditEntry entry)
    {
        _audit.Add(entry);
        if (_audit.Count > 2000) _audit.RemoveRange(0, _audit.Count - 2000);
        _auditSink?.Invoke(entry);
    }

    private static string NewAuditId() => Guid.NewGuid().ToString("N")[..12];
}
