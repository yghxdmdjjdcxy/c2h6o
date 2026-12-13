using System.Text.Json;
using System.Text.Json.Serialization;

namespace C2H6O.Service.Detection;

public sealed class ScanFinding
{
    public DateTime Time { get; set; } = DateTime.Now;
    public string FileName { get; set; } = "";
    public string Path { get; set; } = "";
    public string Verdict { get; set; } = "unknown";
    public int Score { get; set; }
    public int MlScore { get; set; }
    public List<string> Rules { get; set; } = new();
    public string Detail { get; set; } = "";
    public string ThreatName { get; set; } = "";
    public string ThreatSource { get; set; } = "";
}

public sealed class ScanStateDto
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
    public int Percent => Total <= 0 ? 0 : Math.Min(100, (int)Math.Round(Index * 100.0 / Total));
    public double ElapsedSeconds { get; set; }
    public string StartedText { get; set; } = "";
    public string FinishedText { get; set; } = "";
    public List<ScanFinding> Findings { get; set; } = new();
}

/// <summary>
/// Live scan progress shared between the scan worker and the pipe snapshot.
/// The UI polls get_state once a second, so the worker never pushes events:
/// it only updates counters here and the snapshot copies them out.
/// </summary>
public sealed class ScanSession
{
    private readonly object _gate = new();
    private bool _active;
    private string _phase = "idle";
    private string _root = "";
    private string _current = "";
    private int _index;
    private int _total;
    private int _clean;
    private int _suspicious;
    private int _malicious;
    private int _mlFlagged;
    private int _ruleHitFiles;
    private int _failed;
    private int _cacheSkipped;
    private DateTime? _started;
    private DateTime? _finished;
    private readonly List<ScanFinding> _findings = new();

    public bool Active
    {
        get { lock (_gate) return _active; }
    }

    public void Begin(string root, int total)
    {
        lock (_gate)
        {
            _active = true;
            _phase = "enumerating";
            _root = root;
            _current = "";
            _index = 0;
            _total = total;
            _clean = _suspicious = _malicious = _mlFlagged = _ruleHitFiles = _failed = _cacheSkipped = 0;
            _started = DateTime.Now;
            _finished = null;
            _findings.Clear();
        }
    }

    public void SetTotal(int total, string phase = "scanning")
    {
        lock (_gate)
        {
            _total = total;
            _phase = phase;
        }
    }

    public void NoteCacheHit()
    {
        lock (_gate) _cacheSkipped++;
    }

    public void Step(string path)
    {
        lock (_gate)
        {
            _index++;
            _current = path;
            _phase = "scanning";
        }
    }

    public void Record(string path, string verdict, int score, int mlScore, List<string> rules, string detail,
        bool failed = false, string threatName = "", string threatSource = "")
    {
        lock (_gate)
        {
            if (failed) _failed++;
            else if (verdict == "malicious") _malicious++;
            else if (verdict == "suspicious") _suspicious++;
            else _clean++;
            if (mlScore >= 65) _mlFlagged++;
            if (rules.Count > 0) _ruleHitFiles++;
            if (failed || verdict is "malicious" or "suspicious")
            {
                _findings.Add(new ScanFinding
                {
                    Time = DateTime.Now,
                    FileName = Path.GetFileName(path),
                    Path = path,
                    Verdict = failed ? "failed" : verdict,
                    Score = score,
                    MlScore = mlScore,
                    Rules = rules,
                    Detail = detail,
                    ThreatName = threatName,
                    ThreatSource = threatSource
                });
                if (_findings.Count > 40) _findings.RemoveAt(0);
            }
        }
    }

    public void Finish()
    {
        lock (_gate)
        {
            _active = false;
            _phase = "done";
            _current = "";
            _finished = DateTime.Now;
            if (_total > 0) _index = Math.Max(_index, _total);
        }
    }

    public void Fail(string reason)
    {
        lock (_gate)
        {
            _active = false;
            _phase = "failed: " + reason;
            _finished = DateTime.Now;
        }
    }

    /// <summary>扫描范围里一个目标文件都没有：这不是"扫完没发现"，必须分开说。</summary>
    public void Empty(string reason)
    {
        lock (_gate)
        {
            _active = false;
            _phase = "empty: " + reason;
            _finished = DateTime.Now;
        }
    }

    public ScanStateDto Snapshot()
    {
        lock (_gate)
        {
            var started = _started ?? DateTime.Now;
            var end = _active ? DateTime.Now : (_finished ?? started);
            return new ScanStateDto
            {
                Active = _active,
                Phase = _phase,
                Root = _root,
                CurrentPath = _current,
                Index = _index,
                Total = _total,
                Clean = _clean,
                Suspicious = _suspicious,
                Malicious = _malicious,
                MlFlagged = _mlFlagged,
                RuleHitFiles = _ruleHitFiles,
                Failed = _failed,
                CacheSkipped = _cacheSkipped,
                ElapsedSeconds = Math.Max(0, (end - started).TotalSeconds),
                StartedText = _started?.ToString("HH:mm:ss") ?? "",
                FinishedText = _finished?.ToString("HH:mm:ss") ?? "",
                Findings = _findings.ToList()
            };
        }
    }
}
