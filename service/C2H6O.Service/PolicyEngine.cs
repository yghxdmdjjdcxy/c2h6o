using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;

namespace C2H6O.Service;

public sealed class PolicyEngine : IDisposable
{
    public const string QuarantineDir = @"C:\C2H6O\quarantine";
    private readonly ConfigStore _configStore;
    private readonly DriverClient _driver;
    private readonly ConcurrentDictionary<string, PendingItem> _pending = new();
    private readonly ConcurrentDictionary<string, QuarantineItem> _quarantine = new();
    private readonly ConcurrentQueue<RecentEvent> _recent = new();
    private readonly HashSet<string> _activePaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _activeGate = new();
    private readonly Stats _stats = new();
    private NamedPipeServer? _pipe;
    private bool _disposed;
    private long _totalEvents;
    private long _blockedEvents;
    private long _sandboxRuns;

    public PolicyEngine(ConfigStore configStore, DriverClient driver)
    {
        _configStore = configStore;
        _driver = driver;
        Directory.CreateDirectory(QuarantineDir);
    }

    public void Start()
    {
        _driver.EventReceived += OnEvent;
        _driver.ConnectionChanged += OnConnectionChanged;
        _driver.Start();
        _pipe = new NamedPipeServer(this);
        _pipe.Start();
        ApplyModeToDriver();
        DriverClient.Log("policy engine started");
    }

    private void OnConnectionChanged(bool connected)
    {
        if (connected) ApplyModeToDriver();
    }

    private void ApplyModeToDriver()
    {
        var cfg = _configStore.Current;
        uint mode = cfg.Mode == "block" ? C2H6OProtocol.ModeBlock : C2H6OProtocol.ModeAudit;
        _driver.SendControl(C2H6OProtocol.ControlSetMode, mode: mode);
    }

    private void OnEvent(C2H6OEventNative ev)
    {
        Interlocked.Increment(ref _totalEvents);
        string ntPath = ev.ObjectText;
        string dosPath = PathMapper.ToDosPath(ntPath);
        bool blocked = (ev.flags & C2H6OProtocol.FlagFileBlocked) != 0;
        if (blocked) Interlocked.Increment(ref _blockedEvents);

        _recent.Enqueue(new RecentEvent
        {
            Time = DateTime.Now,
            Kind = KindName(ev.kind, ev.flags),
            Path = dosPath,
            Flags = ev.flags,
            Pid = ev.pid,
            Subject = ev.SubjectText,
            Blocked = blocked
        });
        while (_recent.Count > 200) _recent.TryDequeue(out _);

        if (blocked)
        {
            _ = Task.Run(() => AnalyzeAsync(ev, ntPath, dosPath));
            return;
        }

        // If an allowed file is modified or renamed, revoke its path so the next
        // execution is gated again. The driver matches exact NT paths.
        // CREATE events also use kind=FILE_WRITE; do not revoke on a plain open.
        if ((ev.flags & (C2H6OProtocol.FlagFileSetInfo | C2H6OProtocol.FlagFileRename)) != 0 ||
            (ev.kind == 2 && (ev.flags & C2H6OProtocol.FlagFileCreate) == 0))
        {
            _driver.SendControl(C2H6OProtocol.ControlRevokePath, ntPath);
        }
    }

    private async Task AnalyzeAsync(C2H6OEventNative ev, string ntPath, string dosPath)
    {
        lock (_activeGate)
        {
            if (_activePaths.Contains(ntPath)) return;
            _activePaths.Add(ntPath);
        }

        PendingItem? item = null;
        try
        {
            if (ntPath.Length == 0 || ntPath == "<unknown>" || !File.Exists(dosPath))
            {
                DriverClient.Log($"blocked event without readable file: nt={ntPath} dos={dosPath}");
                return;
            }

            string hash = ComputeSha256(dosPath);
            var cfg = _configStore.Current;

            if (cfg.DenyHashes.Any(h => string.Equals(h, hash, StringComparison.OrdinalIgnoreCase)))
            {
                item = NewPending(ev, ntPath, dosPath, hash, "denylist", 100,
                    new List<string> { "hash in denylist" });
                item.Status = "dangerous";
                item.Verdict = "dangerous";
                item.CanDecide = false;
                _pending[item.Id] = item;
                Dangerous(item);
                return;
            }

            bool knownSafe = cfg.AllowHashes.Any(h => string.Equals(h, hash, StringComparison.OrdinalIgnoreCase)) ||
                             cfg.AllowPaths.Any(p => string.Equals(p, ntPath, StringComparison.OrdinalIgnoreCase));
            item = NewPending(ev, ntPath, dosPath, hash, "unchecked", 0, new List<string>());
            item.Status = "analyzing";
            _pending[item.Id] = item;
            item.SandboxAvailable = SandboxieRunner.FindStartExe() != null;
            DriverClient.Log($"analyzing {dosPath} sha256={hash} safeCache={knownSafe}");

            if (knownSafe)
            {
                Safe(item, persist: false);
                return;
            }

            if (!cfg.AutoSandbox)
            {
                item.Status = "unknown";
                item.Verdict = "unknown";
                item.Reasons.Add("auto sandbox disabled");
                item.CanDecide = true;
                await WaitForDecisionAsync(item, cfg.PromptTimeoutSeconds);
                return;
            }

            var runner = new SandboxieRunner(cfg.SandboxBox);
            Interlocked.Increment(ref _sandboxRuns);
            var sandbox = runner.Run(dosPath, cfg.SandboxTimeoutSeconds, CancellationToken.None);
            item.SandboxAvailable = sandbox.Available;
            item.SandboxOutput = Trim(sandbox.Output, 4000);
            var score = Score(sandbox.Changes, sandbox.TimedOut, dosPath);
            item.Score = score.Score;
            item.Reasons = score.Reasons;
            item.Signature = "unchecked";

            if (!sandbox.Available)
            {
                item.Status = "sandbox_unavailable";
                item.Verdict = "unknown";
                item.Reasons.Add("Sandboxie-Plus Start.exe not found");
                item.CanDecide = true;
                await WaitForDecisionAsync(item, cfg.PromptTimeoutSeconds);
                return;
            }

            if (score.Score >= 40)
            {
                item.Status = "dangerous";
                item.Verdict = "dangerous";
                item.CanDecide = false;
                Dangerous(item);
                return;
            }

            if (score.Score < 10 && IsTrustedSignature(item.Signature))
            {
                Safe(item, persist: false);
                return;
            }

            item.Status = "unknown";
            item.Verdict = "unknown";
            if (item.Reasons.Count == 0) item.Reasons.Add("no strong malicious indicators");
            item.CanDecide = true;
            await WaitForDecisionAsync(item, cfg.PromptTimeoutSeconds);
        }
        catch (Exception ex)
        {
            DriverClient.Log($"analysis failed for {dosPath}: {ex}");
            if (item != null)
            {
                item.Status = "unknown";
                item.Verdict = "unknown";
                item.Reasons.Add("analysis error: " + ex.Message);
                item.CanDecide = true;
            }
        }
        finally
        {
            lock (_activeGate) _activePaths.Remove(ntPath);
        }
    }

    private async Task WaitForDecisionAsync(PendingItem item, int timeoutSeconds)
    {
        bool signaled = await Task.Run(() => item.DecisionEvent.Wait(TimeSpan.FromSeconds(timeoutSeconds)));
        string decision = signaled ? (item.Decision ?? "block") : "block";
        DriverClient.Log($"decision {item.Id} file={item.Path} decision={decision}");

        switch (decision)
        {
            case "allow_once":
                item.Status = "safe";
                item.Verdict = "safe";
                item.CanDecide = false;
                item.Reasons.Add("user allowed once");
                _driver.SendControl(C2H6OProtocol.ControlAllowPath, item.NtPath, ttlSeconds: 3600);
                StartSample(item.Path);
                break;
            case "allow_always":
                item.Status = "safe";
                item.Verdict = "safe";
                item.CanDecide = false;
                item.Reasons.Add("user allowed always");
                _configStore.Update(c =>
                {
                    if (!c.AllowHashes.Contains(item.Sha256, StringComparer.OrdinalIgnoreCase))
                        c.AllowHashes.Add(item.Sha256);
                    if (!c.AllowPaths.Contains(item.NtPath, StringComparer.OrdinalIgnoreCase))
                        c.AllowPaths.Add(item.NtPath);
                });
                _driver.SendControl(C2H6OProtocol.ControlAllowPath, item.NtPath, ttlSeconds: 0);
                StartSample(item.Path);
                break;
            case "observe":
                item.Status = "unknown";
                item.CanDecide = true;
                item.Reasons.Add("user requested more observation");
                break;
            default:
                item.Status = "blocked";
                item.Verdict = "unknown";
                item.CanDecide = false;
                item.Reasons.Add("user blocked or prompt timed out");
                _driver.SendControl(C2H6OProtocol.ControlDenyPath, item.NtPath);
                Quarantine(item, "user blocked");
                break;
        }
    }

    private void Dangerous(PendingItem item)
    {
        _driver.SendControl(C2H6OProtocol.ControlDenyPath, item.NtPath);
        _configStore.Update(c =>
        {
            if (!c.DenyHashes.Contains(item.Sha256, StringComparer.OrdinalIgnoreCase))
                c.DenyHashes.Add(item.Sha256);
        });
        var q = Quarantine(item, "behavior score >= 40 or denylist");
        q.DefenderResult = DefenderScan(q.QuarantinePath);
        DriverClient.Log($"dangerous {item.Path} score={item.Score} defender={q.DefenderResult}");
    }

    private void Safe(PendingItem item, bool persist)
    {
        item.Status = "safe";
        item.Verdict = "safe";
        item.CanDecide = false;
        if (persist)
        {
            _configStore.Update(c =>
            {
                if (!c.AllowHashes.Contains(item.Sha256, StringComparer.OrdinalIgnoreCase))
                    c.AllowHashes.Add(item.Sha256);
            });
        }
        _driver.SendControl(C2H6OProtocol.ControlAllowPath, item.NtPath, ttlSeconds: persist ? 0u : 3600u);
        StartSample(item.Path);
    }

    private QuarantineItem Quarantine(PendingItem item, string reason)
    {
        string dir = Path.Combine(QuarantineDir, item.Sha256);
        Directory.CreateDirectory(dir);
        string target = Path.Combine(dir, item.FileName);
        try
        {
            if (File.Exists(item.Path))
            {
                if (File.Exists(target)) File.Delete(target);
                File.Move(item.Path, target);
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log($"quarantine move failed: {ex.Message}");
            target = item.Path;
        }

        var q = new QuarantineItem
        {
            Id = item.Id,
            FileName = item.FileName,
            OriginalPath = item.Path,
            QuarantinePath = target,
            Sha256 = item.Sha256,
            Verdict = item.Verdict,
            Reasons = new List<string>(item.Reasons) { reason },
            CreatedAt = DateTime.Now
        };
        _quarantine[item.Id] = q;
        return q;
    }

    private static string DefenderScan(string path)
    {
        try
        {
            string? mp = FindMpCmdRun();
            if (mp == null) return "defender_not_found";
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = mp,
                Arguments = $"-Scan -ScanType 3 -File \"{path}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (p == null) return "defender_start_failed";
            if (!p.WaitForExit(120000))
            {
                try { p.Kill(entireProcessTree: true); } catch { }
                return "defender_timeout";
            }
            string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            return p.ExitCode == 0 ? "clean" : $"threat_or_error exit={p.ExitCode} {Trim(output, 1200)}";
        }
        catch (Exception ex)
        {
            return "defender_error: " + ex.Message;
        }
    }

    private static string? FindMpCmdRun()
    {
        string[] fixedPaths =
        {
            @"C:\Program Files\Windows Defender\MpCmdRun.exe",
            @"C:\Program Files (x86)\Windows Defender\MpCmdRun.exe"
        };
        foreach (var p in fixedPaths) if (File.Exists(p)) return p;
        try
        {
            string platformRoot = @"C:\ProgramData\Microsoft\Windows Defender\Platform";
            if (Directory.Exists(platformRoot))
            {
                foreach (var dir in Directory.GetDirectories(platformRoot).OrderByDescending(x => x))
                {
                    string p = Path.Combine(dir, "MpCmdRun.exe");
                    if (File.Exists(p)) return p;
                }
            }
        }
        catch { }
        return null;
    }

    private static void StartSample(string path)
    {
        try
        {
            Process.Start(new ProcessStartInfo
            {
                FileName = path,
                UseShellExecute = true,
                WorkingDirectory = Path.GetDirectoryName(path) ?? ""
            });
        }
        catch (Exception ex)
        {
            DriverClient.Log($"relaunch failed {path}: {ex.Message}");
        }
    }

    private PendingItem NewPending(C2H6OEventNative ev, string ntPath, string dosPath,
        string hash, string signature, int score, List<string> reasons)
    {
        return new PendingItem
        {
            Id = Guid.NewGuid().ToString("N")[..12],
            FileName = Path.GetFileName(dosPath),
            Path = dosPath,
            NtPath = ntPath,
            Sha256 = hash,
            Signature = signature,
            Score = score,
            Reasons = reasons,
            ProcessName = ev.SubjectText,
            CreatedAt = DateTime.Now
        };
    }

    private static string ComputeSha256(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    private static bool IsTrustedSignature(string signature) =>
        signature.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);

    private static (int Score, List<string> Reasons) Score(List<SandboxChange> changes, bool timedOut, string samplePath)
    {
        int score = 0;
        var reasons = new List<string>();
        if (timedOut)
        {
            score += 10;
            reasons.Add("sandbox run timed out");
        }

        int createdExe = 0, startup = 0, system = 0, deleted = 0, total = 0;
        foreach (var c in changes)
        {
            string p = c.Path;
            // Sandboxie mirrors the sample itself into the box; do not count that
            // as a new executable created by the sample.
            if (string.Equals(p, samplePath, StringComparison.OrdinalIgnoreCase))
                continue;
            total++;
            if (c.Kind == "deleted") deleted++;
            if (p.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ||
                p.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) ||
                p.EndsWith(".scr", StringComparison.OrdinalIgnoreCase) ||
                p.EndsWith(".bat", StringComparison.OrdinalIgnoreCase) ||
                p.EndsWith(".ps1", StringComparison.OrdinalIgnoreCase))
                createdExe++;
            if (p.Contains(@"\Start Menu\Programs\Startup\", StringComparison.OrdinalIgnoreCase) ||
                p.Contains(@"\Windows\System32\Tasks\", StringComparison.OrdinalIgnoreCase) ||
                p.Contains(@"\Run\", StringComparison.OrdinalIgnoreCase))
                startup++;
            if (p.Contains(@"\Windows\System32\", StringComparison.OrdinalIgnoreCase) ||
                p.Contains(@"\Program Files\", StringComparison.OrdinalIgnoreCase))
                system++;
        }

        if (createdExe > 0) { score += 20; reasons.Add($"{createdExe} executable/script files created"); }
        if (startup > 0) { score += 30; reasons.Add($"{startup} persistence locations touched"); }
        if (system > 0) { score += 25; reasons.Add($"{system} system/program files touched"); }
        if (deleted > 0) { score += 10; reasons.Add($"{deleted} files deleted"); }
        if (total > 50) { score += 10; reasons.Add($"{total} sandbox file changes"); }
        return (Math.Min(score, 100), reasons);
    }

    public StateDto GetState()
    {
        var cfg = _configStore.Current;
        var pending = _pending.Values.OrderByDescending(x => x.CreatedAt).Take(100).ToList();
        var quarantine = _quarantine.Values.OrderByDescending(x => x.CreatedAt).Take(200).ToList();
        var recent = _recent.Reverse().Take(50).ToList();
        _stats.PendingCount = pending.Count(x => x.CanDecide);
        _stats.QuarantineCount = quarantine.Count;
        return new StateDto
        {
            Mode = cfg.Mode,
            DriverConnected = _driver.Connected,
            AutoSandbox = cfg.AutoSandbox,
            PromptTimeoutSeconds = cfg.PromptTimeoutSeconds,
            SandboxBox = cfg.SandboxBox,
            Pending = pending,
            Quarantine = quarantine,
            Recent = recent,
            Stats = new Stats
            {
                TotalEvents = _totalEvents,
                BlockedEvents = _blockedEvents,
                SandboxRuns = _sandboxRuns,
                PendingCount = _stats.PendingCount,
                QuarantineCount = _stats.QuarantineCount
            }
        };
    }

    public PipeResponse Handle(PipeRequest req)
    {
        try
        {
            switch (req.Cmd)
            {
                case "ping":
                    return new PipeResponse { Message = "pong" };
                case "get_state":
                    return new PipeResponse { State = GetState() };
                case "set_mode":
                    if (req.Mode != "audit" && req.Mode != "block")
                        return new PipeResponse { Ok = false, Error = "mode must be audit or block" };
                    _configStore.Update(c => c.Mode = req.Mode!);
                    ApplyModeToDriver();
                    return new PipeResponse { State = GetState(), Message = "mode=" + req.Mode };
                case "set_setting":
                    return SetSetting(req);
                case "decide":
                    return Decide(req);
                case "clear_history":
                    while (_recent.TryDequeue(out _)) { }
                    return new PipeResponse { State = GetState() };
                default:
                    return new PipeResponse { Ok = false, Error = "unknown command" };
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log($"pipe command failed: {ex}");
            return new PipeResponse { Ok = false, Error = ex.Message };
        }
    }

    private PipeResponse SetSetting(PipeRequest req)
    {
        switch (req.Setting)
        {
            case "auto_sandbox":
                _configStore.Update(c => c.AutoSandbox = req.Value == "true");
                break;
            case "prompt_timeout":
                if (!int.TryParse(req.Value, out int sec))
                    return new PipeResponse { Ok = false, Error = "value must be integer" };
                _configStore.Update(c => c.PromptTimeoutSeconds = Math.Clamp(sec, 5, 300));
                break;
            default:
                return new PipeResponse { Ok = false, Error = "unknown setting" };
        }
        return new PipeResponse { State = GetState() };
    }

    private PipeResponse Decide(PipeRequest req)
    {
        if (req.Id == null || !_pending.TryGetValue(req.Id, out var item))
            return new PipeResponse { Ok = false, Error = "pending item not found" };
        if (!item.CanDecide)
            return new PipeResponse { Ok = false, Error = "item is not waiting for a decision" };
        if (req.Decision is not ("block" or "allow_once" or "allow_always" or "observe"))
            return new PipeResponse { Ok = false, Error = "invalid decision" };

        item.Decision = req.Decision;
        item.DecidedAt = DateTime.Now;
        item.CanDecide = false;
        item.DecisionEvent.Set();
        return new PipeResponse { State = GetState(), Message = "decision=" + req.Decision };
    }

    private static string KindName(uint kind, uint flags)
    {
        if ((flags & C2H6OProtocol.FlagFileBlocked) != 0) return "blocked";
        if ((flags & C2H6OProtocol.FlagFileRename) != 0) return "rename";
        if ((flags & C2H6OProtocol.FlagFileSetInfo) != 0) return "setinfo";
        return kind switch
        {
            0 => "process_start",
            1 => "process_exit",
            2 => "write",
            3 => "delete",
            4 => "registry",
            5 => "network",
            6 => "image_load",
            7 => "privilege",
            8 => "service",
            _ => "unknown"
        };
    }

    private static string Trim(string s, int max) =>
        s.Length <= max ? s : s.Substring(0, max) + "...";

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        _pipe?.Dispose();
        _driver.Dispose();
    }
}
