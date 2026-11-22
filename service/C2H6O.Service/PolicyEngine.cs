using System.Collections.Concurrent;
using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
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

            // Defender is the first opinion, before any code is allowed to run in
            // Sandboxie. This catches known malware even when its behavior score
            // would otherwise be too low to quarantine.
            if (cfg.PreScanWithDefender)
            {
                item.DefenderResult = DefenderScan(dosPath);
                DriverClient.Log($"defender pre-scan {dosPath}: {item.DefenderResult}");
                if (IsThreatResult(item.DefenderResult))
                {
                    item.Status = "dangerous";
                    item.Verdict = "dangerous";
                    item.CanDecide = false;
                    item.Reasons.Add("Defender detected a threat: " + item.DefenderResult);
                    Dangerous(item, item.DefenderResult);
                    return;
                }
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

    private void Dangerous(PendingItem item, string? defenderResult = null)
    {
        _driver.SendControl(C2H6OProtocol.ControlDenyPath, item.NtPath);
        _configStore.Update(c =>
        {
            if (!c.DenyHashes.Contains(item.Sha256, StringComparer.OrdinalIgnoreCase))
                c.DenyHashes.Add(item.Sha256);
        });
        var q = Quarantine(item, "behavior score >= 40 or denylist");
        q.DefenderResult = defenderResult ?? DefenderScan(q.QuarantinePath);
        q.ScannedAt = DateTime.Now;
        item.DefenderResult = q.DefenderResult;

        // "消毒": when Defender confirms a threat, the quarantined payload is
        // removed rather than kept indefinitely. Metadata and hashes remain.
        if (IsThreatResult(q.DefenderResult) && File.Exists(q.QuarantinePath))
        {
            try
            {
                File.Delete(q.QuarantinePath);
                q.DefenderResult += " (removed)";
            }
            catch (Exception ex)
            {
                DriverClient.Log($"disinfect delete failed {q.QuarantinePath}: {ex.Message}");
            }
        }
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

    private static string? BuiltInSignatureScan(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            byte[] head = new byte[2048];
            int read = fs.Read(head, 0, head.Length);
            string text = Encoding.ASCII.GetString(head, 0, read);
            if (text.Contains("EICAR-STANDARD-ANTIVIRUS-TEST-FILE", StringComparison.OrdinalIgnoreCase))
                return "local_signature: EICAR test string";
        }
        catch { }
        return null;
    }

    private static string DefenderScan(string path)
    {
        try
        {
            if (!File.Exists(path)) return "file_missing";
            string? local = BuiltInSignatureScan(path);
            if (local != null) return local;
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

    private static bool IsThreatResult(string result)
    {
        if (string.IsNullOrWhiteSpace(result)) return false;
        string lower = result.ToLowerInvariant();
        return lower == "threat" ||
               lower.Contains("exit=2") ||
               lower.Contains("found threat") ||
               lower.Contains("malware") ||
               lower.Contains("eicar") ||
               lower.Contains("local_signature");
    }

    private static bool IsAllowedScanPath(string path)
    {
        try
        {
            string full = Path.GetFullPath(path);
            string profile = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string[] roots = { profile, @"C:\Windows\Temp", QuarantineDir };
            return roots.Any(root => full.StartsWith(root.TrimEnd('\\') + @"\", StringComparison.OrdinalIgnoreCase) ||
                                     string.Equals(full.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            return false;
        }
    }

    public void ScanQuarantine()
    {
        _ = Task.Run(() =>
        {
            DriverClient.Log("quarantine scan started");
            foreach (var q in _quarantine.Values)
            {
                if (!File.Exists(q.QuarantinePath)) { q.DefenderResult = "file_missing"; continue; }
                q.DefenderResult = DefenderScan(q.QuarantinePath);
                q.ScannedAt = DateTime.Now;
                DriverClient.Log($"quarantine scan {q.FileName}: {q.DefenderResult}");
            }
            DriverClient.Log("quarantine scan finished");
        });
    }

    public void CleanQuarantine()
    {
        _ = Task.Run(() =>
        {
            DriverClient.Log("quarantine clean started");
            foreach (var q in _quarantine.Values)
            {
                if (!IsThreatResult(q.DefenderResult)) continue;
                if (!File.Exists(q.QuarantinePath)) { q.DefenderResult = "removed"; continue; }
                try
                {
                    File.Delete(q.QuarantinePath);
                    q.DefenderResult += " (removed)";
                    DriverClient.Log($"quarantine removed {q.QuarantinePath}");
                }
                catch (Exception ex)
                {
                    DriverClient.Log($"quarantine remove failed {q.QuarantinePath}: {ex.Message}");
                }
            }
            DriverClient.Log("quarantine clean finished");
        });
    }

    public void ScanPath(string path)
    {
        _ = Task.Run(() =>
        {
            try
            {
                var files = new List<string>();
                if (Directory.Exists(path))
                {
                    foreach (var f in Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories).Take(2000))
                    {
                        string ext = Path.GetExtension(f).ToLowerInvariant();
                        if (ext is ".exe" or ".dll" or ".scr" or ".com" or ".pif" or ".bat" or ".ps1" or ".vbs" or ".js")
                            files.Add(f);
                    }
                }
                else if (File.Exists(path)) files.Add(path);
                else { DriverClient.Log($"scan path not found: {path}"); return; }

                DriverClient.Log($"manual scan started: {path}, files={files.Count}");
                foreach (var file in files)
                {
                    string hash = ComputeSha256(file);
                    var item = new PendingItem
                    {
                        Id = Guid.NewGuid().ToString("N")[..12],
                        FileName = Path.GetFileName(file),
                        Path = file,
                        NtPath = PathMapper.ToNtPath(file),
                        Sha256 = hash,
                        Status = "scanning",
                        Verdict = "unknown",
                        CreatedAt = DateTime.Now,
                        ProcessName = "manual scan"
                    };
                    _pending[item.Id] = item;
                    item.DefenderResult = DefenderScan(file);
                    item.Reasons.Add("manual Defender scan");
                    if (IsThreatResult(item.DefenderResult))
                    {
                        item.Status = "dangerous";
                        item.Verdict = "dangerous";
                        item.Reasons.Add("Defender detected a threat");
                        Dangerous(item, item.DefenderResult);
                    }
                    else
                    {
                        item.Status = "scan_clean";
                        item.Verdict = "clean";
                        item.Reasons.Add("Defender returned clean");
                    }
                }
                DriverClient.Log($"manual scan finished: {path}");
            }
            catch (Exception ex)
            {
                DriverClient.Log($"manual scan failed: {ex}");
            }
        });
    }

    public void ScanDefaults()
    {
        string desktop = Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);
        string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        string temp = Path.GetTempPath();
        ScanPath(desktop);
        ScanPath(downloads);
        ScanPath(temp);
        ScanPath(@"C:\Windows\Temp");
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
            PreScanWithDefender = cfg.PreScanWithDefender,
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
                case "scan_quarantine":
                    ScanQuarantine();
                    return new PipeResponse { Message = "quarantine scan started" };
                case "clean_quarantine":
                    CleanQuarantine();
                    return new PipeResponse { Message = "quarantine clean started" };
                case "scan_path":
                    if (string.IsNullOrWhiteSpace(req.Path))
                        return new PipeResponse { Ok = false, Error = "path is required" };
                    if (!IsAllowedScanPath(req.Path))
                        return new PipeResponse { Ok = false, Error = "path is outside the allowed scan roots" };
                    ScanPath(req.Path);
                    return new PipeResponse { Message = "scan started: " + req.Path };
                case "scan_defaults":
                    ScanDefaults();
                    return new PipeResponse { Message = "default scan started" };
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
            case "prescan_defender":
                _configStore.Update(c => c.PreScanWithDefender = req.Value == "true");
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
