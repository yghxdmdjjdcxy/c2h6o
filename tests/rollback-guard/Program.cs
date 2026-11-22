using C2H6O.Service.Rollback;

namespace RollbackGuardTests;

internal sealed class Clock
{
    public DateTimeOffset Now { get; set; } = new(2026, 11, 22, 12, 0, 0, TimeSpan.Zero);
    public DateTimeOffset Get() => Now;
}

internal static class Program
{
    private static int _failed;

    private static void Check(bool condition, string name)
    {
        if (condition)
        {
            Console.WriteLine($"PASS {name}");
        }
        else
        {
            _failed++;
            Console.WriteLine($"FAIL {name}");
        }
    }

    private static RollbackEvidence Strong(int pid = 100) => new()
    {
        ProcessId = pid,
        ProcessName = "locked.exe",
        BehaviorScore = 95,
        HoneypotHits = 3,
        SnapshotAvailable = true,
        SnapshotId = "snap-001",
        FileCount = 120,
        TotalBytes = 8L * 1024 * 1024,
        Signals = new[] { "mass-rename", "canary-touched", "entropy-spike" }
    };

    private static RollbackGuard NewGuard(
        RollbackMode mode = RollbackMode.Prompt,
        Clock? clock = null,
        Action<RollbackAuditEntry>? sink = null)
    {
        var options = new RollbackGuardOptions { Mode = mode };
        return new RollbackGuard(options, (clock ?? new Clock()).Get, sink);
    }

    private static void Main()
    {
        var clock = new Clock();

        var guard = NewGuard(clock: clock);
        var decision = guard.Evaluate(Strong());
        Check(decision.Kind == RollbackDecisionKind.ConfirmationRequired,
            "prompt mode requires confirmation for strong ransomware evidence");
        Check(decision.Allowed && decision.RequiresConfirmation, "prompt decision is allowed but not automatic");

        var auto = NewGuard(RollbackMode.Auto, clock);
        Check(auto.Evaluate(Strong()).Kind == RollbackDecisionKind.AutoApproved,
            "auto mode approves only with the same evidence bar");

        var disabled = NewGuard(RollbackMode.Disabled, clock);
        Check(!disabled.Evaluate(Strong()).Allowed, "disabled mode never rolls back");

        var lowScore = NewGuard(clock: clock);
        var lowScoreDecision = lowScore.Evaluate(Strong() with { BehaviorScore = 70 });
        Check(!lowScoreDecision.Allowed, "behavior score below threshold is denied");
        Check(lowScoreDecision.Reason.Contains("behavior score"), "low score reason names the score gate");

        var oneCanary = NewGuard(clock: clock);
        Check(!oneCanary.Evaluate(Strong() with { HoneypotHits = 1 }).Allowed,
            "one honeypot hit is not enough for rollback");

        var noSnapshot = NewGuard(clock: clock);
        Check(!noSnapshot.Evaluate(Strong() with { SnapshotAvailable = false }).Allowed,
            "rollback without a trusted snapshot is denied");

        var tooManyFiles = NewGuard(clock: clock);
        Check(!tooManyFiles.Evaluate(Strong() with { FileCount = 6000 }).Allowed,
            "oversized rollback set is denied");

        var cooldown = NewGuard(clock: clock);
        Check(cooldown.Evaluate(Strong(200)).Allowed, "first high-confidence rollback is allowed");
        cooldown.MarkRollbackStarted(200);
        Check(!cooldown.Evaluate(Strong(200)).Allowed, "same process is denied during 24h cooldown");

        var failureGuard = NewGuard(clock: clock);
        failureGuard.RecordFailure(300, "snapshot restore failed");
        failureGuard.RecordFailure(300, "driver rejected restore");
        failureGuard.RecordFailure(300, "timeout");
        var circuitDecision = failureGuard.Evaluate(Strong(300));
        Check(!circuitDecision.Allowed, "three failures open the circuit breaker");
        Check(circuitDecision.Reason.Contains("circuit breaker"), "circuit breaker reason is explicit");

        var kill = NewGuard(clock: clock);
        kill.SetKillSwitch(true);
        Check(!kill.Evaluate(Strong()).Allowed, "global kill switch blocks rollback");
        Check(kill.KillSwitchEngaged, "kill switch state is readable");

        var ordinary = NewGuard(clock: clock);
        var ordinaryDecision = ordinary.Evaluate(new RollbackEvidence
        {
            ProcessId = 400,
            ProcessName = "stealer.exe",
            BehaviorScore = 60,
            HoneypotHits = 0,
            SnapshotAvailable = true,
            SnapshotId = "snap-002",
            FileCount = 3,
            TotalBytes = 4096,
            Signals = new[] { "credential-access" }
        });
        Check(!ordinaryDecision.Allowed, "ordinary trojan/stealer detection never triggers rollback");

        var audit = new List<RollbackAuditEntry>();
        var audited = NewGuard(clock: clock, sink: audit.Add);
        audited.Evaluate(Strong(500));
        Check(audit.Count == 1 && audit[0].ProcessId == 500, "rollback decisions are written to audit sink");

        var recover = NewGuard(clock: clock);
        recover.RecordFailure(600, "one failure");
        recover.RecordSuccess(600);
        clock.Now = clock.Now.AddHours(25);
        Check(recover.Evaluate(Strong(600)).Allowed, "success plus cooldown expiry restores eligibility");

        Check(_failed == 0, "all rollback guard tests passed");
        Console.WriteLine(_failed == 0 ? "RESULT OK" : $"RESULT FAILED count={_failed}");
        Environment.ExitCode = _failed == 0 ? 0 : 1;
    }
}
