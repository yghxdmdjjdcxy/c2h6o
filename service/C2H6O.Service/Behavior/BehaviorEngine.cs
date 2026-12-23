using System.Collections.Concurrent;

namespace C2H6O.Service.Behavior;

public sealed class BehaviorStatsDto
{
    public bool Enabled { get; set; }
    public bool EtwEnabled { get; set; }
    public bool EtwRunning { get; set; }
    public string EtwLastError { get; set; } = "";
    public long EtwRawEvents { get; set; }
    public long EtwMappedEvents { get; set; }
    public long EventsIngested { get; set; }
    public long EventsWritten { get; set; }
    public long EventsDropped { get; set; }
    public long SessionsAnalyzed { get; set; }
    public long SuspiciousSessions { get; set; }
    public long MaliciousSessions { get; set; }
    public long AlertCount { get; set; }
    public int ActiveSessions { get; set; }
    public bool ModelLoaded { get; set; }
    public string ModelVersion { get; set; } = "";
    public string ModelPath { get; set; } = "";
    public string ModelError { get; set; } = "";
    public string LogDir { get; set; } = "";
}

/// <summary>
/// 行为分析引擎入口：ETW（或进程看护兜底）事件 -> 进程会话聚合 -> 特征提取 -> 规则 + 本地模型评分 -> JSONL 留痕。
/// 第一阶段只审计不处置（BehaviorAutoResponse 默认 false），模型文件缺失时自动退化为规则评分。
/// </summary>
public sealed class BehaviorEngine : IDisposable
{
    private readonly Func<ServiceConfig> _config;
    private readonly object _gate = new();
    private readonly Dictionary<uint, BehaviorSession> _sessions = new();
    private readonly CancellationTokenSource _cts = new();

    private BehaviorEventWriter? _writer;
    private BehaviorEtwCollector? _etw;
    private BehaviorModel _model = new();
    private Task? _loop;
    private ServiceConfig? _cfg;
    private string _logDir = "";
    private string _modelPath = "";
    private string _modelError = "";
    private long _eventsIngested;
    private long _sessionsAnalyzed;
    private long _suspicious;
    private long _malicious;
    private long _alerts;
    private bool _disposed;

    public bool EtwRunning => _etw?.Running == true;
    public string SessionLogPath => Path.Combine(_logDir, "behavior-sessions.jsonl");
    public string AlertLogPath => Path.Combine(_logDir, "behavior-alerts.jsonl");

    public BehaviorEngine(Func<ServiceConfig> config)
    {
        _config = config;
    }

    public void Start()
    {
        var cfg = _config();
        _cfg = cfg;
        _logDir = string.IsNullOrWhiteSpace(cfg.BehaviorLogDir)
            ? @"C:\C2H6O\logs\behavior"
            : cfg.BehaviorLogDir;
        Directory.CreateDirectory(_logDir);

        _modelPath = string.IsNullOrWhiteSpace(cfg.BehaviorModelPath)
            ? @"C:\C2H6O\models\behavior-model.json"
            : cfg.BehaviorModelPath;
        _model = BehaviorModel.TryLoad(_modelPath);
        _modelError = _model.Loaded ? "" : _model.LoadError;
        if (_model.Loaded)
            DriverClient.Log($"behavior: model loaded version={_model.Version} weights={_model.Weights.Count}");
        else
            DriverClient.Log($"behavior: model not loaded ({_modelError}), rules-only mode");

        _writer = new BehaviorEventWriter(_logDir);

        if (cfg.BehaviorEtwEnabled)
        {
            _etw = new BehaviorEtwCollector(Ingest, msg => DriverClient.Log(msg));
            _etw.Start();
        }
        else
        {
            DriverClient.Log("behavior: etw disabled by config, watchdog fallback only");
        }

        _loop = Task.Run(LoopAsync);
        DriverClient.Log($"behavior: engine started (audit-only={!cfg.BehaviorAutoResponse}, window={Math.Clamp(cfg.BehaviorWindowSeconds, 10, 300)}s)");
    }

    /// <summary>进程看护兜底：ETW 未运行时用轮询到的进程启动事件补一条 process_start。</summary>
    public void ObserveProcess(uint pid, string path)
    {
        if (_disposed || pid <= 4 || string.IsNullOrWhiteSpace(path)) return;
        Ingest(new BehaviorEvent
        {
            Seq = Interlocked.Increment(ref _eventsIngested),
            Timestamp = DateTime.UtcNow,
            Kind = "process_start",
            Pid = pid,
            Ppid = 0,
            Image = path,
            Target = path,
            Source = "watchdog",
        });
    }

    public void Ingest(BehaviorEvent ev)
    {
        if (_disposed) return;
        Interlocked.Increment(ref _eventsIngested);
        try { _writer?.Write(ev); } catch (Exception) { }

        var window = Math.Clamp((_cfg ?? _config()).BehaviorWindowSeconds, 10, 300);
        BehaviorSession? toFinalize = null;
        string finalizeReason = "";

        lock (_gate)
        {
            if (ev.Kind == "process_start")
            {
                var session = new BehaviorSession(ev, window);
                if (_sessions.TryGetValue(ev.Pid, out var old))
                {
                    // PID 复用：旧会话直接结算，避免把两个进程混在一起
                    if (!string.Equals(old.Image, session.Image, StringComparison.OrdinalIgnoreCase))
                    {
                        _sessions.Remove(ev.Pid);
                        toFinalize = old;
                        finalizeReason = "pid-reuse";
                    }
                    else
                    {
                        // 同一进程重复启动事件（ETW + 看护兜底）：合并到已有会话
                        old.Touch(ev);
                        return;
                    }
                }
                if (toFinalize == null) _sessions[ev.Pid] = session;
                else
                {
                    FinalizeSession(toFinalize, finalizeReason);
                    toFinalize = null;
                    _sessions[ev.Pid] = session;
                }
                if (ev.Ppid > 4 && ev.Ppid != ev.Pid && _sessions.TryGetValue(ev.Ppid, out var parent))
                    parent.AddChild(ev);
                return;
            }

            if (ev.Kind == "process_exit")
            {
                if (_sessions.Remove(ev.Pid, out var ended))
                {
                    ended.Add(ev);
                    FinalizeSession(ended, "exit");
                }
                return;
            }

            if (!_sessions.TryGetValue(ev.Pid, out var cur))
            {
                if (ev.Pid <= 4) return;
                string image = "";
                try { image = ProcessGuard.ImagePath(ev.Pid) ?? ""; } catch (Exception) { }
                var pseudo = new BehaviorEvent
                {
                    Timestamp = ev.Timestamp,
                    Kind = "process_start",
                    Pid = ev.Pid,
                    Image = image,
                    Target = image,
                    Source = ev.Source,
                };
                cur = new BehaviorSession(pseudo, window);
                _sessions[ev.Pid] = cur;
            }
            cur.Add(ev);
        }
    }

    private async Task LoopAsync()
    {
        var token = _cts.Token;
        while (!token.IsCancellationRequested)
        {
            try { await Task.Delay(5000, token).ConfigureAwait(false); }
            catch (OperationCanceledException) { break; }
            Sweep();
        }
    }

    private void Sweep()
    {
        var now = DateTime.UtcNow;
        var expired = new List<BehaviorSession>();
        lock (_gate)
        {
            foreach (var kv in _sessions.ToList())
            {
                if (!kv.Value.IsExpired(now)) continue;
                _sessions.Remove(kv.Key);
                expired.Add(kv.Value);
            }
        }
        foreach (var s in expired)
        {
            try { FinalizeSession(s, "idle-timeout"); }
            catch (Exception ex) { DriverClient.Log("behavior finalize failed: " + ex.Message); }
        }
    }

    private void FinalizeSession(BehaviorSession s, string reason)
    {
        if (string.IsNullOrEmpty(_logDir)) return;
        var features = s.BuildFeatures();
        var rule = BehaviorRules.Evaluate(features);
        double ml = _model.Score(features);
        int mlScore = ml < 0 ? -1 : (int)Math.Round(ml * 100);
        int finalScore = rule.Score;
        if (ml >= 0 && ml >= _model.Threshold)
            finalScore = Math.Max(finalScore, Math.Max(40, mlScore));
        finalScore = Math.Clamp(finalScore, 0, 100);
        string verdict = finalScore >= 75 ? "malicious" : finalScore >= 40 ? "suspicious" : "clean";
        var end = DateTime.UtcNow;

        var row = new
        {
            sessionId = s.SessionId,
            start = s.StartUtc.ToString("o"),
            end = end.ToString("o"),
            endReason = reason,
            pid = s.Pid,
            ppid = s.Ppid,
            image = s.Image,
            parentImage = s.ParentImage,
            commandLine = s.CommandLine,
            ruleScore = rule.Score,
            ruleVerdict = rule.Verdict,
            ruleReasons = rule.Reasons,
            mlScore = ml < 0 ? (double?)null : Math.Round(ml, 6),
            mlThreshold = _model.Loaded ? (double?)_model.Threshold : null,
            finalScore,
            verdict,
            features,
        };
        BehaviorJson.AppendLine(SessionLogPath, row);
        Interlocked.Increment(ref _sessionsAnalyzed);

        if (verdict != "clean")
        {
            if (verdict == "malicious") Interlocked.Increment(ref _malicious);
            else Interlocked.Increment(ref _suspicious);
            Interlocked.Increment(ref _alerts);
            var alert = new
            {
                time = end.ToString("o"),
                sessionId = s.SessionId,
                verdict,
                finalScore,
                ruleScore = rule.Score,
                mlScore = ml < 0 ? (double?)null : Math.Round(ml, 6),
                image = s.Image,
                parentImage = s.ParentImage,
                commandLine = s.CommandLine,
                reasons = rule.Reasons,
                features,
            };
            BehaviorJson.AppendLine(AlertLogPath, alert);
            EventLog.Watch("behavior-" + verdict,
                $"session={s.SessionId} pid={s.Pid} score={finalScore} image={s.Image} reasons={string.Join(";", rule.Reasons)}");
        }
    }

    public BehaviorStatsDto GetStats()
    {
        int active;
        lock (_gate) active = _sessions.Count;
        return new BehaviorStatsDto
        {
            Enabled = _cfg?.BehaviorEngineEnabled ?? false,
            EtwEnabled = _cfg?.BehaviorEtwEnabled ?? false,
            EtwRunning = _etw?.Running == true,
            EtwLastError = _etw?.LastError ?? "",
            EtwRawEvents = _etw?.RawEvents ?? 0,
            EtwMappedEvents = _etw?.MappedEvents ?? 0,
            EventsIngested = Interlocked.Read(ref _eventsIngested),
            EventsWritten = _writer?.Written ?? 0,
            EventsDropped = _writer?.Dropped ?? 0,
            SessionsAnalyzed = Interlocked.Read(ref _sessionsAnalyzed),
            SuspiciousSessions = Interlocked.Read(ref _suspicious),
            MaliciousSessions = Interlocked.Read(ref _malicious),
            AlertCount = Interlocked.Read(ref _alerts),
            ActiveSessions = active,
            ModelLoaded = _model.Loaded,
            ModelVersion = _model.Version,
            ModelPath = _modelPath,
            ModelError = _modelError,
            LogDir = _logDir,
        };
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;
        try { _cts.Cancel(); } catch (Exception) { }
        try { _loop?.Wait(TimeSpan.FromSeconds(2)); } catch (Exception) { }
        try { _etw?.Dispose(); } catch (Exception) { }
        _etw = null;

        var remaining = new List<BehaviorSession>();
        lock (_gate)
        {
            remaining.AddRange(_sessions.Values);
            _sessions.Clear();
        }
        foreach (var s in remaining)
        {
            try { FinalizeSession(s, "shutdown"); } catch (Exception) { }
        }
        try { _writer?.Dispose(); } catch (Exception) { }
        _writer = null;
        _cts.Dispose();
    }
}