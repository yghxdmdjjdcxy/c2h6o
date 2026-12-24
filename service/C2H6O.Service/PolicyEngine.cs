using System.Collections.Concurrent;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using C2H6O.Detection;
using C2H6O.Service.Detection;
using C2H6O.Service.UserMode;

namespace C2H6O.Service;

public sealed class PolicyEngine : IDisposable
{
    public const string QuarantineDir = @"C:\C2H6O\quarantine";

    private const uint MoveFileDelayUntilReboot = 0x4;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool MoveFileExW(string existingFileName, string? newFileName, uint flags);

    private readonly ConfigStore _configStore;
    private readonly DriverClient _driver;
    private readonly ConcurrentDictionary<string, PendingItem> _pending = new();
    private readonly ConcurrentDictionary<string, QuarantineItem> _quarantine = new();
    private readonly ConcurrentQueue<RecentEvent> _recent = new();
    private readonly HashSet<string> _activePaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly ConcurrentDictionary<string, DateTime> _watchdogReported = new(StringComparer.OrdinalIgnoreCase);
    private readonly object _activeGate = new();
    private readonly Stats _stats = new();
    private readonly ScanSession _scan = new();
    private NamedPipeServer? _pipe;
    private ProcessWatchdog? _watchdog;
    private Behavior.BehaviorEngine? _behavior;
    private bool _disposed;
    private bool? _lastDriverConnected;
    private long _totalEvents;
    private long _blockedEvents;
    private long _sandboxRuns;

    private bool WatchdogActive => _watchdog?.Running == true;

    public PolicyEngine(ConfigStore configStore, DriverClient driver)
    {
        _configStore = configStore;
        _driver = driver;
        YaraLite.SeedEditable();
        Directory.CreateDirectory(QuarantineDir);
    }

    public void Start()
    {
        _driver.EventReceived += OnEvent;
        _driver.ConnectionChanged += OnConnectionChanged;
        var bootCfg = _configStore.Current;
        if (bootCfg.LegacyDriver)
        {
            _driver.Start();
            ApplyModeToDriver();
        }
        else
        {
            DriverClient.Log("userland only: driver port client disabled");
        }
        _pipe = new NamedPipeServer(this);
        _pipe.Start();

        // 没有驱动就没有事件源：0.5.4 在这种机器上事件数恒为 0，界面却写着"已受保护"。
        // 现在至少把用户态进程看护拉起来，能事后阻断；驱动接上后它自动退场。
        if (!_driver.Connected) StartWatchdog("driver not connected");
        if (_configStore.Current.BootGuardEnabled)
        {
            BootGuard.Start(ReportBoot, _configStore.Current.BootGuardIntervalMinutes,
                _configStore.Current.BootGuardRestoreMbr);
        }
        var rollback = _configStore.Current;
        Recovery.RecoveryHost.Apply(rollback.RollbackEnabled, rollback.RollbackOnStart, rollback.RollbackKeep, ConfigStore.DataDir);
        StartDiskGuardPoll();
        if (bootCfg.BehaviorEngineEnabled)
        {
            try
            {
                _behavior = new Behavior.BehaviorEngine(() => _configStore.Current);
                _behavior.Start();
            }
            catch (Exception ex)
            {
                // 行为引擎只是新增检测层，起不来不能让整个策略服务躺平
                DriverClient.Log("behavior engine start failed (degraded): " + ex.Message);
                _behavior = null;
            }
        }
        DriverClient.Log("policy engine started");
    }

    /// <summary>管道重建：控制台连不上时由宿主每隔几秒重试一次。</summary>
    public void RestartPipe()
    {
        try { _pipe?.Dispose(); } catch (Exception) { }
        _pipe = new NamedPipeServer(this);
        _pipe.Start();
    }

    private void StartDiskGuardPoll()
    {
        _ = Task.Run(async () =>
        {
            long lastBlocked = -1;
            while (!_disposed)
            {
                try
                {
                    var maybe = DiskGuardClient.Query();
                    if (maybe.HasValue)
                    {
                        var stats = maybe.Value;
                        if (lastBlocked >= 0 && stats.Blocked > lastBlocked)
                        {
                            _recent.Enqueue(new RecentEvent
                            {
                                Time = DateTime.Now,
                                Kind = "disk-guard",
                                Path = $"pid={stats.LastPid} ioctl=0x{stats.LastIoControl:X8}",
                                Flags = 0,
                                Pid = stats.LastPid,
                                Subject = "DiskGuard",
                                Blocked = true
                            });
                            while (_recent.Count > 200) _recent.TryDequeue(out _);
                            EventLog.Watch("disk-guard",
                                $"blocked={stats.Blocked} pid={stats.LastPid} ioctl=0x{stats.LastIoControl:X8}");
                        }
                        lastBlocked = stats.Blocked;
                    }
                }
                catch { }
                await Task.Delay(TimeSpan.FromSeconds(5)).ConfigureAwait(false);
            }
        });
    }

    private void ReportBoot(string path, string detail)
    {
        _recent.Enqueue(new RecentEvent
        {
            Time = DateTime.Now,
            Kind = "boot-integrity",
            Path = path,
            Flags = 0,
            Pid = 0,
            Subject = "BootGuard",
            // 这里只代表“发现被改”，不是已经拦截；别把事后检测伪装成阻断。
            Blocked = false
        });
        while (_recent.Count > 200) _recent.TryDequeue(out _);
        DriverClient.Log("boot-integrity: " + detail);
    }

    private void OnConnectionChanged(bool connected)
    {
        if (connected)
        {
            ApplyModeToDriver();
            // 驱动回来就交给驱动，避免同一进程被记两次、杀两次
            StopWatchdog("driver connected");
        }
        else
        {
            StartWatchdog("driver disconnected");
        }
    }

    private void StartWatchdog(string reason)
    {
        if (_watchdog != null) return;
        _watchdog = new ProcessWatchdog(OnUserModeProcessStart);
        _watchdog.Start();
        DriverClient.Log($"watchdog: started ({reason})");
    }

    private void StopWatchdog(string reason)
    {
        if (_watchdog == null) return;
        _watchdog.Dispose();
        _watchdog = null;
        DriverClient.Log($"watchdog: stopped ({reason})");
    }

    /// <summary>
    /// 用户态看护看到的是"已经启动"的进程，所以这里只能事后处置：
    /// 判成恶意就杀掉并把事件标成 blocked；判不清就留下来等人工裁决。
    /// 系统目录与 Program Files 不在这里处理，避免把正常更新当成样本。
    /// </summary>
    private void OnUserModeProcessStart(uint pid, string path)
    {
        if (_disposed || string.IsNullOrWhiteSpace(path)) return;
        if (!IsWatchedProcessPath(path)) return;

        var cfg = _configStore.Current;
        if (_behavior != null && !_behavior.EtwRunning) _behavior.ObserveProcess(pid, path);
        Interlocked.Increment(ref _totalEvents);
        _recent.Enqueue(new RecentEvent
        {
            Time = DateTime.Now,
            Kind = "usermode-exec",
            Path = path,
            Flags = 0,
            Pid = pid,
            Subject = Path.GetFileName(path),
            Blocked = false
        });
        while (_recent.Count > 200) _recent.TryDequeue(out _);

        _ = Task.Run(() => JudgeUserModeProcess(pid, path, cfg));
    }

    private static bool IsWatchedProcessPath(string path)
    {
        string p = path.ToLowerInvariant();
        if (p.StartsWith(@"c:\windows\", StringComparison.Ordinal)) return false;
        if (p.StartsWith(@"c:\program files\", StringComparison.Ordinal)) return false;
        if (p.StartsWith(@"c:\program files (x86)\", StringComparison.Ordinal)) return false;
        if (p.StartsWith(@"c:\programdata\microsoft\", StringComparison.Ordinal)) return false;
        if (p.StartsWith(@"c:\c2h6o\", StringComparison.Ordinal)) return false;
        return true;
    }

    private void JudgeUserModeProcess(uint pid, string path, ServiceConfig cfg)
    {
        try
        {
            if (!File.Exists(path)) return;
            string hash = ComputeSha256(path);
            if (cfg.AllowHashes.Any(h => string.Equals(h, hash, StringComparison.OrdinalIgnoreCase))) return;
            if (GoodCache.TryGet(hash, out _)) return;
            if (cfg.DenyHashes.Any(h => string.Equals(h, hash, StringComparison.OrdinalIgnoreCase)))
            {
                KillAndRecord(pid, path, "deny-list hash", cfg);
                return;
            }

            var report = ScanEngine.ScanFile(path, hash, cfg.PreScanWithDefender, cfg.MlEnabled, cfg.RuleEngineEnabled);
            var trust = TrustStore.Inspect(path);
            var risk = RiskFusion.Evaluate(report, trust, false, "", cfg.Mode);
            string detail = $"fused={risk.TierText}/{risk.Confidence} raw={report.Summary} trust={risk.TrustLabel}";
            DriverClient.Log($"watchdog scan {path} pid={pid}: {detail}");

            // 看门狗此前直接按原始 scan verdict 击杀，绕过了 TrustStore/RiskFusion 与已知良好缓存，
            // 导致签名正常的豆包/夸克等 Electron 程序被反复判 Malicious 并刷屏 kill 失败。
            if (risk.Tier == RiskTier.Clean)
            {
                GoodCache.MarkGood(hash, path, risk.Guards.FirstOrDefault() ?? "watchdog fused clean");
                return;
            }

            if (risk.Tier == RiskTier.Block)
            {
                if (cfg.Mode == "block")
                {
                    string why = risk.Guards.FirstOrDefault() ?? risk.Reasons.FirstOrDefault() ?? "risk fusion block";
                    KillAndRecord(pid, path, $"fused {risk.TierText}/{risk.Confidence}: {why}", cfg);
                }
                else
                {
                    RegisterScanFinding(path, report, risk, ScanVerdict.Suspicious);
                }
                return;
            }

            // Observe/Sandbox：只登记一次，给同一路径加冷却，避免同一程序反复拉起子进程时刷爆历史。
            if (ShouldReportWatchdog(path, TimeSpan.FromMinutes(5)))
                RegisterScanFinding(path, report, risk, ScanVerdict.Suspicious);
        }
        catch (Exception ex)
        {
            DriverClient.Log($"watchdog judge failed {path}: {ex.Message}");
        }
    }

    private bool ShouldReportWatchdog(string path, TimeSpan interval)
    {
        var now = DateTime.UtcNow;
        if (_watchdogReported.TryGetValue(path, out var last) && now - last < interval)
            return false;
        if (_watchdogReported.Count > 4096)
        {
            foreach (var kv in _watchdogReported)
                if (now - kv.Value > TimeSpan.FromHours(1)) _watchdogReported.TryRemove(kv.Key, out _);
        }
        _watchdogReported[path] = now;
        return true;
    }

    private static ScanVerdict FusedVerdict(ScanVerdict raw, RiskDecision risk) => risk.Tier switch
    {
        RiskTier.Clean => ScanVerdict.Clean,
        RiskTier.Block => ScanVerdict.Malicious,
        RiskTier.Observe or RiskTier.Sandbox => ScanVerdict.Suspicious,
        _ => raw
    };

    private static string RiskDetail(ScanReport report, RiskDecision risk)
    {
        var parts = new List<string>
        {
            $"fused={risk.TierText}/{risk.Confidence}",
            $"raw={report.Summary}"
        };
        if (!string.IsNullOrWhiteSpace(risk.TrustLabel)) parts.Add("trust=" + risk.TrustLabel);
        foreach (var g in risk.Guards.Take(2)) parts.Add(g);
        return string.Join("; ", parts);
    }

    private void KillAndRecord(uint pid, string path, string reason, ServiceConfig cfg)
    {
        bool killed = ProcessGuard.Kill(pid, reason);
        if (killed) Interlocked.Increment(ref _blockedEvents);
        _recent.Enqueue(new RecentEvent
        {
            Time = DateTime.Now,
            Kind = killed ? "usermode-block" : "usermode-block-failed",
            Path = path,
            Flags = 0,
            Pid = pid,
            Subject = Path.GetFileName(path),
            Blocked = killed
        });
        while (_recent.Count > 200) _recent.TryDequeue(out _);
        DriverClient.Log($"watchdog block pid={pid} path={path} killed={killed} reason={reason}");
        if (!killed && cfg.Mode == "block")
        {
            EventLog.Watch("watchdog-fail", $"pid={pid} {reason}");
        }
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

        // Ransomware fuse: count distinct document writes per process. This runs
        // before the early return so it also covers writes to allowed paths.
        if (ev.kind == 2 && (ev.flags & C2H6OProtocol.FlagFileSetInfo) == 0 &&
            (ev.flags & C2H6OProtocol.FlagFileRename) == 0 &&
            RansomGuard.Observe(ev.pid, dosPath, _configStore.Current.RansomGuardEnabled,
                _configStore.Current.RansomBurstFiles, _configStore.Current.RansomBurstSeconds))
        {
            _recent.Enqueue(new RecentEvent
            {
                Time = DateTime.Now,
                Kind = "ransom-burst",
                Path = dosPath,
                Flags = ev.flags,
                Pid = ev.pid,
                Subject = ev.SubjectText,
                Blocked = true
            });
            while (_recent.Count > 200) _recent.TryDequeue(out _);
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
                item.ThreatName = ThreatNaming.Deny(dosPath, hash);
                item.ThreatSource = "黑名单";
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

            // Defender is the first opinion; the built-in engine runs even when
            // Defender is disabled/removed, and both feed the same verdict model.
            var scan = ScanEngine.ScanFile(dosPath, hash, cfg.PreScanWithDefender, cfg.MlEnabled, cfg.RuleEngineEnabled);
            item.DefenderResult = scan.Summary;
            item.MlScore = scan.MlScore;
            item.RuleHits = scan.RuleHits;
            item.ScanEngine = scan.SignatureVersion;
            (item.ThreatName, item.ThreatSource) = ThreatNaming.Describe(dosPath, hash, scan.Summary, scan.RuleHits, scan.MlScore);
            DriverClient.Log($"pre-scan {dosPath}: {scan.Summary}");

            // Everything below is driven by one fused risk decision, not by a
            // single engine's verdict. Rules, the model, PE structure and
            // publisher trust all vote; only a high-confidence result blocks.
            var trust = TrustStore.Inspect(dosPath);
            bool cachedGood = GoodCache.TryGet(hash, out var cacheEntry);
            var risk = RiskFusion.Evaluate(scan, trust, cachedGood, cacheEntry?.Reason ?? "", cfg.Mode);
            item.Score = risk.Score;
            item.Confidence = risk.Confidence;
            item.Tier = risk.TierText;
            item.TrustLabel = risk.TrustLabel;
            item.Publisher = risk.Publisher;
            item.Reasons.AddRange(risk.Reasons);
            item.Reasons.AddRange(risk.Guards);
            DriverClient.Log($"risk {dosPath} tier={risk.TierText} conf={risk.Confidence} trust={risk.TrustLabel}");

            if (risk.Tier == RiskTier.Clean)
            {
                if (!cachedGood)
                    GoodCache.MarkGood(hash, dosPath, risk.Guards.FirstOrDefault() ?? "scan clean");
                Safe(item, persist: false);
                return;
            }

            if (risk.Tier == RiskTier.Block)
            {
                item.Status = "dangerous";
                item.Verdict = "dangerous";
                item.CanDecide = false;
                Dangerous(item, scan.Summary);
                return;
            }

            if (risk.Tier == RiskTier.Observe)
            {
                item.Status = "observe";
                item.Verdict = "unknown";
                item.CanDecide = false;
                item.Reasons.Add("fused confidence too low to interrupt the user");
                return;
            }

            // 本地可疑但云端没收录：先上传原件做静态分析，能定性就直接处置，
            // 不必等 Sandboxie（没装的时候就靠这一层兜底）。
            if (risk.Tier == RiskTier.Sandbox && cfg.CloudAutoUpload && CloudLookup.Enabled)
            {
                item.Reasons.Add("云端未收录，上传样本做静态分析…");
                // 上传进度写进待决项：控制台按真实字节画进度条
                item.UploadBytes = 0;
                try { item.UploadTotal = new FileInfo(dosPath).Length; } catch { item.UploadTotal = 0; }
                var deep = CloudLookup.AnalyzeFile(dosPath, hash, cfg.CloudUploadMaxMb, cfg.CloudUploadWaitMs,
                    (sent, total) => { item.UploadBytes = sent; item.UploadTotal = total; });
                item.UploadBytes = item.UploadTotal;
                if (deep is { Known: true })
                {
                    item.Reasons.Add(deep.Detail);
                    if (deep.Analysis is { } ca)
                        foreach (var r in ca.Reasons.Take(3)) item.Reasons.Add("云端分析：" + r);

                    if (deep.Verdict == "malicious")
                    {
                        item.Score = Math.Max(item.Score, deep.Score);
                        item.Status = "dangerous";
                        item.Verdict = "dangerous";
                        item.CanDecide = false;
                        Dangerous(item, scan.Summary);
                        return;
                    }

                    if (deep.Verdict == "clean" && deep.Score >= 85)
                    {
                        GoodCache.MarkGood(hash, dosPath, "cloud static analysis clean");
                        Safe(item, persist: false);
                        return;
                    }
                }
                else
                {
                    item.Reasons.Add("云端分析未返回结论，按本地判定继续");
                }
            }

            // Sandbox tier still needs the box; without it we ask instead of guess.
            if (!cfg.AutoSandbox)
            {
                item.Status = "unknown";
                item.Verdict = "unknown";
                item.Reasons.Add("auto sandbox disabled, waiting for a decision");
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
                item.SandboxAvailable = false;
                item.Reasons.Add("Sandboxie-Plus Start.exe not found");

                if (cfg.FailClosed)
                {
                    // 沙箱装不上就别装作没事：默认拒绝执行并隔离，
                    // 而不是挂 30 秒后默默放行（audit 模式下等于直接摆烂）。
                    item.Status = "dangerous";
                    item.Verdict = "dangerous";
                    item.CanDecide = false;
                    item.Reasons.Add("沙箱不可用 · fail-closed：先按可疑处置，装好沙箱再复核");
                    Dangerous(item, scan.Summary);
                    return;
                }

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

            if (score.Score < 10)
            {
                GoodCache.MarkGood(item.Sha256, item.Path, "sandbox produced no malicious changes");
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
                GoodCache.MarkGood(item.Sha256, item.Path, "user allowed always");
                StartSample(item.Path);
                break;
            case "observe":
                item.Status = "observe";
                item.Verdict = "unknown";
                item.CanDecide = false;
                item.Reasons.Add("user requested observation; allowed for 1 hour");
                _driver.SendControl(C2H6OProtocol.ControlAllowPath, item.NtPath, ttlSeconds: 3600);
                StartSample(item.Path);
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
        var report = ScanEngine.ScanFile(q.QuarantinePath);
        q.DefenderResult = report.Summary;
        q.ScanVerdict = report.Verdict;
        q.ScannedAt = DateTime.Now;
        item.DefenderResult = q.DefenderResult;

        // "消毒": only a confirmed malicious verdict removes the payload.
        // Metadata and hashes remain even after the file is gone.
        if (report.Verdict == ScanVerdict.Malicious && File.Exists(q.QuarantinePath))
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
        HistoryStore.Append(new HistoryEntry
        {
            Time = DateTime.Now,
            ThreatName = item.ThreatName,
            ThreatSource = item.ThreatSource,
            FileName = item.FileName,
            Path = item.Path,
            Sha256 = item.Sha256,
            Verdict = string.IsNullOrWhiteSpace(item.Verdict) ? "blocked" : item.Verdict,
            Score = item.Score,
            Detail = q.DefenderResult
        });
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

            // 文件被占用时移不走（正在运行的进程持有句柄）。服务是 LocalSystem，
            // 可以登记一个重启时删除：否则这条记录永远停在“已隔离”，磁盘上却还在。
            try
            {
                if (File.Exists(item.Path) && MoveFileExW(item.Path, null, MoveFileDelayUntilReboot))
                    DriverClient.Log($"quarantine deferred to reboot: {item.Path}");
                else
                    DriverClient.Log($"quarantine deferred failed: {item.Path} win32={Marshal.GetLastWin32Error()}");
            }
            catch (Exception inner)
            {
                DriverClient.Log($"quarantine deferred error: {inner.Message}");
            }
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

    private static string? BuiltInSignatureScan(string path) => ScanEngine.BuiltInSignatureScan(path);

    private static string DefenderScan(string path) => ScanEngine.DefenderScan(path);

    private static bool IsThreatResult(string result) => ScanEngine.IsThreatText(result);

    private static bool IsAllowedScanPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        try
        {
            // 只接受本机固定磁盘上的文件或目录；拒绝 UNC、设备路径和相对路径。
            // 旧版只允许用户配置目录 / Windows\Temp / 隔离区，导致用户在
            // D:、Program Files 等位置选文件时直接报 "outside allowed scan roots"。
            if (path.StartsWith(@"\\", StringComparison.Ordinal)) return false;
            if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) return false;
            if (!Path.IsPathFullyQualified(path)) return false;
            string full = Path.GetFullPath(path);
            if (!Path.IsPathFullyQualified(full)) return false;
            if (full.StartsWith(@"\\", StringComparison.Ordinal)) return false;

            string? root = Path.GetPathRoot(full);
            if (string.IsNullOrWhiteSpace(root)) return false;
            var drive = new DriveInfo(root);
            if (drive.DriveType is not (DriveType.Fixed or DriveType.Removable)) return false;
            return File.Exists(full) || Directory.Exists(full);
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
                if (!File.Exists(q.QuarantinePath)) { q.DefenderResult = "file_missing"; q.ScanVerdict = ScanVerdict.Unknown; continue; }
                var report = ScanEngine.ScanFile(q.QuarantinePath);
                q.DefenderResult = report.Summary;
                q.ScanVerdict = report.Verdict;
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
                if (q.ScanVerdict != ScanVerdict.Malicious && !ScanEngine.IsThreatText(q.DefenderResult)) continue;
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

    /// <summary>
    /// 用户判定误报后把文件放回原位置。这是承认“之前判错了”的路径，
    /// 所以三件事必须一起做：移回文件、把哈希写进允许清单、把这件事记成 info 而不是 block。
    /// 否则文件一落地就会被同一条规则再抓一次，用户会以为恢复没生效。
    /// </summary>
    public PipeResponse RestoreQuarantine(PipeRequest req)
    {
        if (string.IsNullOrWhiteSpace(req.Id) || !_quarantine.TryGetValue(req.Id, out var q))
            return new PipeResponse { Ok = false, Error = "隔离记录不存在，可能已经被清理" };

        if (string.Equals(q.QuarantinePath, q.OriginalPath, StringComparison.OrdinalIgnoreCase))
            return new PipeResponse { Ok = false, Error = "这个文件还没真正移出：它被进程占用，已登记为重启时删除，现在放不回去" };

        if (!File.Exists(q.QuarantinePath))
            return new PipeResponse { Ok = false, Error = "隔离区里找不到这个文件了，可能被手动删除" };

        if (File.Exists(q.OriginalPath))
            return new PipeResponse { Ok = false, Error = "原位置已经有同名文件。为避免覆盖，这次恢复没有执行" };

        try
        {
            string? dir = Path.GetDirectoryName(q.OriginalPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.Move(q.QuarantinePath, q.OriginalPath);
        }
        catch (Exception ex)
        {
            DriverClient.Log($"quarantine restore failed {q.QuarantinePath}: {ex.Message}");
            return new PipeResponse { Ok = false, Error = "恢复失败：" + ex.Message };
        }

        _quarantine.TryRemove(q.Id, out _);

        if (!string.IsNullOrWhiteSpace(q.Sha256))
        {
            _configStore.Update(c =>
            {
                if (!c.AllowHashes.Contains(q.Sha256, StringComparer.OrdinalIgnoreCase))
                    c.AllowHashes.Add(q.Sha256);
            });
            GoodCache.MarkGood(q.Sha256, q.OriginalPath, "user restored from quarantine");
        }

        if (_pending.TryRemove(q.Id, out var pending))
            _driver.SendControl(C2H6OProtocol.ControlAllowPath, pending.NtPath, ttlSeconds: 0u);

        _recent.Enqueue(new RecentEvent
        {
            Time = DateTime.Now,
            Kind = "restore",
            Path = q.OriginalPath,
            Flags = 0,
            Pid = 0,
            Subject = "用户从隔离区恢复",
            Blocked = false
        });
        while (_recent.Count > 200) _recent.TryDequeue(out _);

        DriverClient.Log($"quarantine restored {q.OriginalPath}");
        return new PipeResponse { Ok = true, Message = "已恢复到原位置", State = GetState() };
    }

    public void ScanPath(string path) => StartScan(path, new[] { path }, 50000, 32);

    public void ScanFull()
    {
        var roots = new List<string>();
        try
        {
            foreach (var drive in DriveInfo.GetDrives())
            {
                if (!drive.IsReady) continue;
                if (drive.DriveType is not (DriveType.Fixed or DriveType.Removable)) continue;
                roots.Add(drive.RootDirectory.FullName);
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log($"full scan: enumerate drives failed {ex.Message}");
        }
        if (roots.Count == 0)
        {
            _scan.Begin("全盘查杀", 0);
            _scan.Empty("没有找到可扫描的本地磁盘");
            return;
        }
        DriverClient.Log("full scan roots: " + string.Join(" | ", roots));
        StartScan("全盘查杀", roots, 150000, 64);
    }

    public void ScanDefaults()
    {
        // LocalSystem 的"桌面"是 systemprofile 下不存在的目录，按它扫一定是 0 个文件。
        // 这里改成磁盘上真实存在的用户目录 + 公共位置。
        var roots = ScanTargets.Roots();
        DriverClient.Log($"scan targets: {roots.Count} roots -> " + string.Join(" | ", roots.Take(8)));
        StartScan("快速查杀", roots);
    }

    /// <summary>
    /// One scan worker at a time. The UI reads progress through get_state, so
    /// this loop only publishes counters and findings; it never pushes.
    /// </summary>
    private void StartScan(string label, IEnumerable<string> roots, int cap = 4000, int maxDepth = 6)
    {
        if (_scan.Active)
        {
            DriverClient.Log($"scan already running, ignoring request: {label}");
            return;
        }

        var rootList = roots.Where(r => !string.IsNullOrWhiteSpace(r)).ToList();
        _ = Task.Run(() =>
        {
            try
            {
                var cfg = _configStore.Current;
                var files = ScanTargets.Enumerate(rootList, IsScanTarget, cap, maxDepth,
                    (dir, msg) => DriverClient.Log($"scan skip {dir}: {msg}"));

                if (files.Count == 0)
                {
                    _scan.Begin(label, 0);
                    _scan.Empty($"扫描范围内没有可扫描的文件（{rootList.Count} 个目录）");
                    DriverClient.Log($"scan empty: {label} roots={rootList.Count} -> " + string.Join(" | ", rootList));
                    return;
                }

                _scan.Begin(label, files.Count);
                DriverClient.Log($"scan started: {label} files={files.Count} ml={cfg.MlEnabled} rules={cfg.RuleEngineEnabled}");
                foreach (var file in files)
                {
                    _scan.Step(file);
                    ScanReport report;
                    string hash = "";
                    try
                    {
                        hash = ComputeSha256(file);
                        if (GoodCache.TryGet(hash, out var known))
                        {
                            _scan.NoteCacheHit();
                            _scan.Record(file, "clean", 0, 0, new List<string>(), "known-good cache: " + known.Reason);
                            continue;
                        }
                        report = ScanEngine.ScanFile(file, hash, true, cfg.MlEnabled, cfg.RuleEngineEnabled);
                    }
                    catch (Exception ex)
                    {
                        _scan.Record(file, "unknown", 0, 0, new List<string>(), ex.Message, failed: true);
                        continue;
                    }

                    var trust = TrustStore.Inspect(file);
                    var risk = RiskFusion.Evaluate(report, trust, false, "", cfg.Mode);
                    var fusedVerdict = FusedVerdict(report.Verdict, risk);
                    int fusedScore = fusedVerdict == ScanVerdict.Clean ? 0 : risk.Confidence;
                    string riskDetail = RiskDetail(report, risk);
                    if (report.Verdict != ScanVerdict.Clean && fusedVerdict == ScanVerdict.Clean)
                        DriverClient.Log($"scan fp-guard downgraded {file}: {riskDetail}");
                    var (scanName, scanSource) = ThreatNaming.Describe(file, hash, riskDetail, report.RuleHits, report.MlScore);
                    if (fusedVerdict == ScanVerdict.Clean)
                    {
                        scanName = "";
                        scanSource = "";
                    }
                    _scan.Record(file, VerdictName(fusedVerdict), fusedScore, report.MlScore, report.RuleHits, riskDetail,
                        threatName: scanName, threatSource: scanSource);
                    if (fusedVerdict == ScanVerdict.Clean) continue;

                    HistoryStore.Append(new HistoryEntry
                    {
                        Time = DateTime.Now,
                        ThreatName = scanName,
                        ThreatSource = scanSource,
                        FileName = Path.GetFileName(file),
                        Path = file,
                        Sha256 = hash,
                        Verdict = VerdictName(fusedVerdict),
                        Score = fusedScore,
                        Detail = "manual scan: " + riskDetail
                    });
                    RegisterScanFinding(file, report, risk, fusedVerdict);
                }
                _scan.Finish();
                DriverClient.Log($"scan finished: {label} files={files.Count}");
            }
            catch (Exception ex)
            {
                _scan.Fail(ex.Message);
                DriverClient.Log($"scan failed {label}: {ex}");
            }
        });
    }

    private void RegisterScanFinding(string file, ScanReport report, RiskDecision risk, ScanVerdict fusedVerdict)
    {
        int score = fusedVerdict == ScanVerdict.Clean ? 0 : risk.Confidence;
        var item = new PendingItem
        {
            Id = Guid.NewGuid().ToString("N")[..12],
            FileName = Path.GetFileName(file),
            Path = file,
            NtPath = PathMapper.ToNtPath(file),
            Sha256 = report.Sha256,
            Status = "scan_" + VerdictName(fusedVerdict),
            Verdict = VerdictName(fusedVerdict),
            Score = score,
            MlScore = report.MlScore,
            RuleHits = report.RuleHits,
            DefenderResult = report.Summary,
            ScanEngine = report.SignatureVersion,
            CreatedAt = DateTime.Now,
            ProcessName = "manual scan",
            // 扫描命中不卡执行门禁，但需要用户在“判定”页决定怎么处置：
            // 阻止（隔离）、仅本次忽略、始终允许或观察放行。Decide 会走 DecideScanFinding。
            CanDecide = true
        };
        (item.ThreatName, item.ThreatSource) = ThreatNaming.Describe(file, report.Sha256, report.Summary, report.RuleHits, report.MlScore);
        item.Confidence = risk.Confidence;
        item.Tier = risk.TierText;
        item.TrustLabel = risk.TrustLabel;
        item.Publisher = risk.Publisher;
        item.Reasons.Add("fused scan: " + RiskDetail(report, risk));
        item.Reasons.AddRange(risk.Reasons);
        item.Reasons.AddRange(risk.Guards);
        _pending[item.Id] = item;
    }

    private static bool IsScanTarget(string file)
    {
        string ext = Path.GetExtension(file).ToLowerInvariant();
        return ext is ".exe" or ".dll" or ".scr" or ".com" or ".pif" or ".bat" or ".cmd"
            or ".ps1" or ".vbs" or ".js" or ".hta" or ".jar";
    }

    private static string VerdictName(ScanVerdict v) => v switch
    {
        ScanVerdict.Malicious => "malicious",
        ScanVerdict.Suspicious => "suspicious",
        ScanVerdict.Clean => "clean",
        _ => "unknown"
    };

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

    /// <summary>
    /// 防护能力 = 五条链路真实可用性的加权和。这一版是纯用户态产品，没有内核驱动，
    /// 所以评分里不摆"驱动"这一项——挂一条永远拿不到的分，等于宣称自己有个并不存在的能力。
    /// 看护没起来、云查挂了、VSS 建不出快照，都要如实扣分；"服务在线"不等于"防护满血"。
    /// </summary>
    private ProtectionDto ComputeProtection()
    {
        var cfg = _configStore.Current;
        string rollbackStatus = Recovery.RecoveryHost.Status ?? "";
        bool engineOk = !string.IsNullOrWhiteSpace(ScanEngine.SignatureVersion);
        bool cloudOk = cfg.CloudLookupEnabled && CloudLookup.Enabled && CloudLookup.Healthy;
        bool sandboxOk = SandboxieRunner.FindStartExe() != null;
        bool rollbackOk = cfg.RollbackEnabled &&
                          !rollbackStatus.Contains("失败") &&
                          rollbackStatus is not "已关闭" and not "未初始化";

        var items = new List<CapabilityItem>
        {
            new()
            {
                Key = "watchdog", Label = "用户态进程看护", Weight = 38, Ok = WatchdogActive,
                Detail = WatchdogActive ? "Toolhelp 轮询中，发现即处置" : "未运行：没有事件源"
            },
            new()
            {
                Key = "engine", Label = "本地扫描引擎", Weight = 23, Ok = engineOk,
                Detail = engineOk
                    ? $"签名 {ScanEngine.SignatureVersion} · 规则 {YaraLite.RuleCount} 条 · ML {(cfg.MlEnabled ? "开" : "关")}"
                    : "签名包未加载"
            },
            new()
            {
                Key = "cloud", Label = "云查与云沙箱", Weight = 15, Ok = cloudOk,
                Detail = cfg.CloudLookupEnabled ? CloudLookup.HealthText : "未启用"
            },
            new()
            {
                Key = "sandbox", Label = "Sandboxie 沙箱", Weight = 11, Ok = sandboxOk,
                Detail = sandboxOk ? "Start.exe 在位" : "未安装 Sandboxie-Plus"
            },
            new()
            {
                Key = "rollback", Label = "文件回滚", Weight = 13, Ok = rollbackOk,
                Detail = rollbackOk
                    ? (rollbackStatus.Contains("文件快照") ? "文件快照可用（VSS 不可用时自动降级）" : "VSS 快照可用")
                    : (cfg.RollbackEnabled ? rollbackStatus : "已关闭")
            }
        };

        int score = items.Where(i => i.Ok).Sum(i => i.Weight);
        var missing = items.Where(i => !i.Ok).Select(i => i.Label).ToList();
        string grade = score >= 90 ? "完整" : score >= 70 ? "可用但有缺口" : score >= 40 ? "明显缺口" : "形同虚设";
        return new ProtectionDto
        {
            Score = score,
            Grade = grade,
            Summary = missing.Count == 0 ? "各条链路都在位" : "缺口：" + string.Join("、", missing),
            Items = items
        };
    }

    public StateDto GetState()
    {
        var cfg = _configStore.Current;
        // 已裁决/已放行/已隔离的条目保留一段时间供界面收尾，但不能无限堆积。
        var pruneBefore = DateTime.Now.AddMinutes(-10);
        foreach (var kv in _pending)
        {
            var it = kv.Value;
            if (!it.CanDecide && !string.Equals(it.Status, "analyzing", StringComparison.OrdinalIgnoreCase) &&
                it.CreatedAt < pruneBefore)
                _pending.TryRemove(kv.Key, out _);
        }
        var pending = _pending.Values.OrderByDescending(x => x.CreatedAt).Take(100).ToList();
        var quarantine = _quarantine.Values.OrderByDescending(x => x.CreatedAt).Take(200).ToList();
        var recent = _recent.Reverse().Take(50).ToList();
        _stats.PendingCount = pending.Count(x => x.CanDecide);
        _stats.QuarantineCount = quarantine.Count;
        var driverConnected = _driver.Connected;
        if (_lastDriverConnected != driverConnected)
        {
            _lastDriverConnected = driverConnected;
            DriverClient.Log($"state driverConnected={driverConnected}");
        }
        return new StateDto
        {
            Version = typeof(StateDto).Assembly.GetName().Version?.ToString(3) ?? "0.5.2",
            Mode = cfg.Mode,
            DriverConnected = driverConnected,
            AutoSandbox = cfg.AutoSandbox,
            PreScanWithDefender = cfg.PreScanWithDefender,
            DefenderAvailable = ScanEngine.DefenderAvailable,
            FallbackEngineActive = true,
            SignatureVersion = ScanEngine.SignatureVersion,
            Defs = DefsUpdater.Status(),
            DefenderStatus = ScanEngine.DefenderStatus,
            PromptTimeoutSeconds = cfg.PromptTimeoutSeconds,
            SandboxBox = cfg.SandboxBox,
            Pending = pending,
            Quarantine = quarantine,
            Recent = recent,
            Scan = _scan.Snapshot(),
            MlEnabled = cfg.MlEnabled,
            MlModel = MlModel.ModelVersion,
            MlFeatureCount = MlModel.FeatureCount,
            MlWeightsFromDisk = MlModel.WeightsLoadedFromDisk,
            RuleEngineEnabled = cfg.RuleEngineEnabled,
            RuleCount = YaraLite.RuleCount,
            RuleVersion = YaraLite.RulesVersion,
            GoodCacheCount = GoodCache.Count,
            RollbackEnabled = cfg.RollbackEnabled,
            RollbackStatus = Recovery.RecoveryHost.Status,
            Protection = ComputeProtection(),
            Behavior = _behavior?.GetStats() ?? new Behavior.BehaviorStatsDto { Enabled = cfg.BehaviorEngineEnabled },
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
                case "history_query":
                    return new PipeResponse { History = HistoryStore.Query(req.Value, 200) };
                case "clear_history":
                    while (_recent.TryDequeue(out _)) { }
                    return new PipeResponse { State = GetState() };
                case "scan_quarantine":
                    ScanQuarantine();
                    return new PipeResponse { Message = "quarantine scan started" };
                case "clean_quarantine":
                    CleanQuarantine();
                    return new PipeResponse { Message = "quarantine clean started" };
                case "restore_quarantine":
                    return RestoreQuarantine(req);
                case "recovery_snapshot_now":
                    return RecoverySnapshotNow();
                case "recovery_plan":
                    return RecoveryPlan();
                case "recovery_restore":
                    return RecoveryRestore();
                case "recovery_undo":
                    return RecoveryUndo();
                case "kill_pid":
                    if (req.Pid is null || req.Pid <= 0)
                        return new PipeResponse { Ok = false, Error = "pid is required" };
                    bool killed = ProcessGuard.Kill((uint)req.Pid.Value, req.Note ?? "screen-watchdog");
                    return new PipeResponse { Ok = killed, Message = killed ? "killed" : "kill failed",
                        ProcessPath = ProcessGuard.ImagePath((uint)req.Pid.Value) };
                case "inspect_pid":
                    if (req.Pid is null || req.Pid <= 0)
                        return new PipeResponse { Ok = false, Error = "pid is required" };
                    string image = ProcessGuard.ImagePath((uint)req.Pid.Value);
                    if (image.Length == 0)
                        return new PipeResponse { Ok = false, Error = "cannot query pid" };
                    var trust = Detection.TrustStore.Inspect(image);
                    return new PipeResponse { ProcessPath = image,
                        Signed = trust.Status is "signed" or "trusted", Message = trust.Label };
                case "scan_path":
                    if (string.IsNullOrWhiteSpace(req.Path))
                        return new PipeResponse { Ok = false, Error = "path is required" };
                    if (!IsAllowedScanPath(req.Path))
                        return new PipeResponse { Ok = false, Error = "只能扫描本机固定磁盘上存在的文件或目录（不支持网络路径）" };
                    ScanPath(req.Path);
                    return new PipeResponse { Message = "scan started: " + req.Path };
                case "scan_full":
                    ScanFull();
                    return new PipeResponse { Message = "full scan started" };
                case "defs_status":
                    return new PipeResponse { Message = DefsUpdater.Status().Message, State = GetState() };
                case "defs_check":
                    return new PipeResponse { Message = DefsUpdater.Check().Message, State = GetState() };
                case "defs_install":
                    var installed = DefsUpdater.Install();
                    return new PipeResponse { Ok = installed.State == "installed",
                        Error = installed.State == "installed" ? null : installed.Message,
                        Message = installed.Message, State = GetState() };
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

    private PipeResponse RecoverySnapshotNow()
    {
        var cfg = _configStore.Current;
        if (!cfg.RollbackEnabled)
            return new PipeResponse { Ok = false, Error = "文件回滚已关闭，先在策略页打开开关" };
        bool started = Recovery.RecoveryHost.RequestSnapshot(cfg.RollbackKeep, "手动创建", ConfigStore.DataDir);
        return new PipeResponse
        {
            Ok = true,
            Message = started ? "已开始创建快照" : "已有快照任务在进行，稍等片刻",
            State = GetState()
        };
    }

    private static RecoveryResultDto PlanToDto(Recovery.RestorePlan plan)
    {
        string kind = string.Equals(plan.Snapshot.Kind, "files", StringComparison.OrdinalIgnoreCase) ? "files" : "vss";
        return new RecoveryResultDto
        {
            Kind = kind,
            SnapshotId = plan.Snapshot.Id,
            CreatedAt = plan.Snapshot.CreatedAt.ToString("yyyy-MM-dd HH:mm:ss"),
            RestoreCount = plan.RestoreCount,
            SkipCount = plan.SkipCount,
            TotalBytes = plan.RestoreBytes,
            Summary = plan.RestoreCount == 0
                ? "没有需要恢复的文件"
                : $"待恢复 {plan.RestoreCount} 个文件（{plan.RestoreBytes / 1024.0 / 1024.0:F1} MB）",
            Detail = plan.ToCompactText()
        };
    }

    private PipeResponse RecoveryPlan()
    {
        var cfg = _configStore.Current;
        if (!cfg.RollbackEnabled)
            return new PipeResponse { Ok = false, Error = "文件回滚已关闭，先在策略页打开开关" };
        if (!Recovery.RecoveryHost.TryBuildLatestPlan(ConfigStore.DataDir, out _, out var plan, out string error) || plan is null)
            return new PipeResponse { Ok = false, Error = error, State = GetState() };

        var dto = PlanToDto(plan);
        return new PipeResponse
        {
            Ok = true,
            Message = plan.RestoreCount == 0 ? "没有需要恢复的文件" : "预演完成，未写入磁盘",
            Recovery = dto,
            State = GetState()
        };
    }

    private PipeResponse RecoveryRestore()
    {
        var cfg = _configStore.Current;
        if (!cfg.RollbackEnabled)
            return new PipeResponse { Ok = false, Error = "文件回滚已关闭，先在策略页打开开关" };
        if (!Recovery.RecoveryHost.TryRestoreLatest(ConfigStore.DataDir,
                out _, out var plan, out var report, out string error) || plan is null)
            return new PipeResponse { Ok = false, Error = error, State = GetState() };

        var dto = PlanToDto(plan);
        var sb = new System.Text.StringBuilder(plan.ToCompactText());
        if (plan.RestoreCount == 0)
        {
            sb.AppendLine("没有需要恢复的文件。");
            dto.Summary = "没有需要恢复的文件";
            dto.Detail = sb.ToString();
            return new PipeResponse { Ok = true, Message = dto.Summary, Recovery = dto, State = GetState() };
        }

        if (report != null)
        {
            dto.RestoreId = report.RestoreId;
            dto.Restored = report.Restored;
            dto.Failed = report.Failed;
            dto.UndoId = string.IsNullOrEmpty(report.UndoDirectory) ? "" : report.RestoreId;
            sb.AppendLine($"恢复编号：{report.RestoreId}；成功 {report.Restored} 个，失败 {report.Failed} 个。");
            if (!string.IsNullOrEmpty(report.UndoDirectory))
                sb.AppendLine($"反悔包：{report.UndoDirectory}");
            foreach (var failed in report.Results.Where(r => !r.Success))
                sb.AppendLine($"  失败：{failed.TargetPath} → {failed.Detail}");
        }
        dto.Detail = sb.ToString();
        dto.Summary = report != null && report.Failed == 0
            ? $"已恢复 {report.Restored} 个文件"
            : (report?.Failed > 0 ? $"恢复完成，{report.Failed} 个失败" : "恢复未完成");
        return new PipeResponse
        {
            Ok = report != null && report.Failed == 0,
            Error = report != null && report.Failed > 0 ? error : null,
            Message = dto.Summary,
            Recovery = dto,
            State = GetState()
        };
    }

    private PipeResponse RecoveryUndo()
    {
        var cfg = _configStore.Current;
        if (!cfg.RollbackEnabled)
            return new PipeResponse { Ok = false, Error = "文件回滚已关闭，先在策略页打开开关" };
        var results = new Recovery.RestoreExecutor(new Recovery.PhysicalRecoveryFileSystem()).UndoLast(ConfigStore.DataDir);
        bool allOk = results.Count > 0 && results.All(r => r.Success);
        var sb = new System.Text.StringBuilder();
        sb.AppendLine(allOk ? $"已撤销 {results.Count} 个文件的恢复。" : "撤销没有完成：");
        foreach (var r in results)
            sb.AppendLine($"{(r.Success ? "OK" : "FAIL")}  {r.TargetPath}  {r.Detail}");
        var dto = new RecoveryResultDto
        {
            Kind = "undo",
            Summary = allOk ? $"已撤销 {results.Count} 个文件" : "撤销未完成",
            Detail = sb.ToString()
        };
        return new PipeResponse
        {
            Ok = allOk,
            Error = allOk ? null : results.FirstOrDefault(r => !r.Success)?.Detail ?? "没有可撤销的恢复",
            Message = dto.Summary,
            Recovery = dto,
            State = GetState()
        };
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
            case "ml_enabled":
                _configStore.Update(c => c.MlEnabled = req.Value == "true");
                break;
            case "rule_engine":
                _configStore.Update(c => c.RuleEngineEnabled = req.Value == "true");
                break;
            case "rollback":
                _configStore.Update(c => c.RollbackEnabled = req.Value == "true");
                var rb = _configStore.Current;
                if (rb.RollbackEnabled)
                    Recovery.RecoveryHost.Reenable(rb.RollbackOnStart, rb.RollbackKeep, ConfigStore.DataDir);
                else
                    Recovery.RecoveryHost.Apply(false, rb.RollbackOnStart, rb.RollbackKeep, ConfigStore.DataDir);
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


    private PipeResponse DecideScanFinding(PendingItem item, string decision)
    {
        item.Decision = decision;
        item.DecidedAt = DateTime.Now;
        item.CanDecide = false;
        DriverClient.Log($"scan decision {item.Id} file={item.Path} decision={decision}");

        switch (decision)
        {
            case "allow_once":
                // 只是本次不处理这条扫描命中，不把文件写进白名单；下次扫描仍会提示。
                item.Status = "ignored";
                item.Reasons.Add("user ignored this scan finding for now");
                break;
            case "allow_always":
                item.Status = "safe";
                item.Verdict = "safe";
                item.Reasons.Add("user allowed always from scan finding");
                _configStore.Update(c =>
                {
                    if (!c.AllowHashes.Contains(item.Sha256, StringComparer.OrdinalIgnoreCase))
                        c.AllowHashes.Add(item.Sha256);
                    if (!c.AllowPaths.Contains(item.NtPath, StringComparer.OrdinalIgnoreCase))
                        c.AllowPaths.Add(item.NtPath);
                });
                _driver.SendControl(C2H6OProtocol.ControlAllowPath, item.NtPath, ttlSeconds: 0);
                GoodCache.MarkGood(item.Sha256, item.Path, "user allowed always from scan finding");
                break;
            case "observe":
                item.Status = "observe";
                item.Verdict = "unknown";
                item.Reasons.Add("user requested observation; allowed for 1 hour");
                _driver.SendControl(C2H6OProtocol.ControlAllowPath, item.NtPath, ttlSeconds: 3600);
                break;
            default:
                item.Status = "blocked";
                item.Reasons.Add("user quarantined scan finding");
                _driver.SendControl(C2H6OProtocol.ControlDenyPath, item.NtPath);
                if (!string.IsNullOrWhiteSpace(item.Sha256))
                {
                    _configStore.Update(c =>
                    {
                        if (!c.DenyHashes.Contains(item.Sha256, StringComparer.OrdinalIgnoreCase))
                            c.DenyHashes.Add(item.Sha256);
                    });
                }
                Quarantine(item, "user blocked (scan finding)");
                break;
        }
        return new PipeResponse { State = GetState(), Message = "decision=" + decision };
    }

    private PipeResponse Decide(PipeRequest req)
    {
        if (req.Id == null || !_pending.TryGetValue(req.Id, out var item))
            return new PipeResponse { Ok = false, Error = "pending item not found" };
        if (!item.CanDecide)
            return new PipeResponse { Ok = false, Error = "item is not waiting for a decision" };
        if (req.Decision is not ("block" or "allow_once" or "allow_always" or "observe"))
            return new PipeResponse { Ok = false, Error = "invalid decision" };
        if (item.Status.StartsWith("scan_", StringComparison.OrdinalIgnoreCase))
            return DecideScanFinding(item, req.Decision);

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
        StopWatchdog("dispose");
        try { _behavior?.Dispose(); } catch (Exception) { }
        _behavior = null;
        _pipe?.Dispose();
        _driver.Dispose();
    }
}
