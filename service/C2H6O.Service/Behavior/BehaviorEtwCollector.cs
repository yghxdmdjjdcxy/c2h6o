using System.Collections.Concurrent;
using System.Net;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace C2H6O.Service.Behavior;

/// <summary>
/// Windows 用户态 ETW 采集器：不依赖内核驱动，服务以 LocalSystem 运行时可用。
/// 覆盖进程、文件写入/删除、注册表写入、网络连接、DNS、PowerShell 脚本块与镜像加载。
///
/// TraceEvent 的内核解析模板只有在访问 Source.Kernel 时才会注册；旧实现只挂了
/// Source.AllEvents 并按 EventName 字符串匹配，内核事件全部落到 UnknownProvider
/// (Task GUID/Opcode) 上，导致映射数为 0。这里改用 Source.Kernel 的强类型回调，
/// 只把少量用户态 Provider（DNS/PowerShell）交给 AllEvents。
/// </summary>
public sealed class BehaviorEtwCollector : IDisposable
{
    public const string SessionName = "C2H6O-Behavior";

    private readonly Action<BehaviorEvent> _onEvent;
    private readonly Action<string> _log;
    private readonly ConcurrentDictionary<uint, string> _processImages = new();
    private TraceEventSession? _session;
    private CancellationTokenSource? _cts;
    private Task? _task;
    private long _seq;
    private long _rawEvents;
    private long _mappedEvents;
    private volatile bool _running;
    private volatile string _lastError = "";

    private static readonly HashSet<string> InterestingFileExt = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".pdf", ".rtf", ".txt", ".csv", ".md",
        ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".psd", ".dwg", ".sql",
        ".zip", ".rar", ".7z", ".bak", ".exe", ".dll", ".scr", ".com", ".pif",
        ".bat", ".cmd", ".ps1", ".vbs", ".js", ".hta", ".jar", ".lnk"
    };

    public bool Running => _running;
    public string LastError => _lastError;
    public long RawEvents => Interlocked.Read(ref _rawEvents);
    public long MappedEvents => Interlocked.Read(ref _mappedEvents);

    public BehaviorEtwCollector(Action<BehaviorEvent> onEvent, Action<string>? log = null)
    {
        _onEvent = onEvent;
        _log = log ?? (_ => { });
    }

    public void Start()
    {
        if (_task != null) return;
        _cts = new CancellationTokenSource();
        _task = Task.Run(Run);
    }

    private void Run()
    {
        try
        {
            var session = new TraceEventSession(SessionName);
            _session = session;
            session.StopOnDispose = true;

            var keywords = KernelTraceEventParser.Keywords.Process |
                           KernelTraceEventParser.Keywords.FileIO |
                           KernelTraceEventParser.Keywords.FileIOInit |
                           KernelTraceEventParser.Keywords.Registry |
                           KernelTraceEventParser.Keywords.NetworkTCPIP |
                           KernelTraceEventParser.Keywords.ImageLoad;
            session.EnableKernelProvider(keywords);

            // 必须访问 Source.Kernel，TraceEvent 才会把内核 Task/Opcode 解析成强类型事件。
            var kernel = session.Source.Kernel;
            WireKernel(kernel);

            session.Source.AllEvents += OnUserModeEvent;

            TryEnableProvider(session, "Microsoft-Windows-DNS-Client", TraceEventLevel.Informational);
            TryEnableProvider(session, "Microsoft-Windows-PowerShell", TraceEventLevel.Informational);

            _running = true;
            _lastError = "";
            _log("behavior etw: session started (typed kernel parser)");
            session.Source.Process();
        }
        catch (Exception ex)
        {
            _lastError = ex.Message;
            _log("behavior etw: failed to start: " + ex.Message);
        }
        finally
        {
            _running = false;
            try { _session?.Dispose(); } catch (Exception) { }
            _session = null;
        }
    }

    private void WireKernel(KernelTraceEventParser kernel)
    {
        kernel.ProcessStart += d =>
        {
            Interlocked.Increment(ref _rawEvents);
            uint pid = (uint)d.ProcessID;
            if (pid <= 4 || pid == (uint)Environment.ProcessId) return;
            uint ppid = (uint)d.ParentID;
            string image = d.ImageFileName ?? "";
            string cmd = d.CommandLine ?? "";
            if (image.Length == 0)
            {
                try { image = ProcessGuard.ImagePath(pid); } catch (Exception) { }
            }
            string parentImage = "";
            if (ppid > 4) _processImages.TryGetValue(ppid, out parentImage!);
            if (image.Length > 0)
            {
                if (_processImages.Count > 8192) _processImages.Clear();
                _processImages[pid] = image;
            }
            Emit(new BehaviorEvent
            {
                Seq = Interlocked.Increment(ref _seq),
                Timestamp = Utc(d.TimeStamp),
                Kind = "process_start",
                Pid = pid,
                Ppid = ppid,
                Image = image,
                ParentImage = parentImage ?? "",
                CommandLine = cmd,
                Target = image,
                Source = "etw",
            });
        };

        kernel.ProcessStop += d =>
        {
            Interlocked.Increment(ref _rawEvents);
            uint pid = (uint)d.ProcessID;
            if (pid <= 4 || pid == (uint)Environment.ProcessId) return;
            _processImages.TryRemove(pid, out _);
            Emit(new BehaviorEvent
            {
                Seq = Interlocked.Increment(ref _seq),
                Timestamp = Utc(d.TimeStamp),
                Kind = "process_exit",
                Pid = pid,
                Source = "etw",
            });
        };

        kernel.ImageLoad += d =>
        {
            Interlocked.Increment(ref _rawEvents);
            uint pid = (uint)d.ProcessID;
            if (pid <= 4 || pid == (uint)Environment.ProcessId) return;
            string image = d.FileName ?? "";
            if (image.Length == 0 || !IsInterestingImage(image)) return;
            Emit(new BehaviorEvent
            {
                Seq = Interlocked.Increment(ref _seq),
                Timestamp = Utc(d.TimeStamp),
                Kind = "image_load",
                Pid = pid,
                Target = image,
                Detail = "imageload",
                Source = "etw",
            });
        };

        kernel.FileIOWrite += d =>
        {
            Interlocked.Increment(ref _rawEvents);
            EmitFile(d.ProcessID, d.FileName, "file_write", "fileio/write", d.TimeStamp);
        };
        kernel.FileIODelete += d =>
        {
            Interlocked.Increment(ref _rawEvents);
            EmitFile(d.ProcessID, d.FileName, "file_delete", "fileio/delete", d.TimeStamp);
        };
        kernel.FileIORename += d =>
        {
            Interlocked.Increment(ref _rawEvents);
            EmitFile(d.ProcessID, d.FileName, "file_rename", "fileio/rename", d.TimeStamp);
        };

        kernel.RegistrySetValue += d =>
        {
            Interlocked.Increment(ref _rawEvents);
            EmitRegistry(d.ProcessID, d.KeyName, d.ValueName, false, "registry/setvalue", d.TimeStamp);
        };
        kernel.RegistryCreate += d =>
        {
            Interlocked.Increment(ref _rawEvents);
            EmitRegistry(d.ProcessID, d.KeyName, "", false, "registry/create", d.TimeStamp);
        };
        kernel.RegistryDelete += d =>
        {
            Interlocked.Increment(ref _rawEvents);
            EmitRegistry(d.ProcessID, d.KeyName, "", true, "registry/delete", d.TimeStamp);
        };

        kernel.TcpIpConnect += d =>
        {
            Interlocked.Increment(ref _rawEvents);
            uint pid = (uint)d.ProcessID;
            if (pid <= 4 || pid == (uint)Environment.ProcessId) return;
            string ip = ToIp(d.daddr);
            int port = 0;
            try { port = Convert.ToInt32(d.dport); } catch (Exception) { }
            if (ip.Length == 0 && port == 0) return;
            Emit(new BehaviorEvent
            {
                Seq = Interlocked.Increment(ref _seq),
                Timestamp = Utc(d.TimeStamp),
                Kind = "network_connect",
                Pid = pid,
                RemoteIp = ip,
                RemotePort = port,
                Target = ip.Length == 0 ? ("port:" + port) : ip + ":" + port,
                Detail = "tcpip/connect",
                Source = "etw",
            });
        };
    }

    private static bool IsNoisyPath(string path)
    {
        string p = path.Replace('/', '\\').ToLowerInvariant();
        if (p.Contains(@"\c2h6o\logs\") || p.Contains(@"\c2h6o\data\") ||
            p.Contains(@"\c2h6o\quarantine\") || p.Contains(@"\c2h6o\cache\") ||
            p.Contains(@"\c2h6o\models\")) return true;
        if (p.Contains(@"\temp\") || p.Contains(@"\cache\") || p.Contains(@"\code cache\") ||
            p.Contains(@"\gpucache\") || p.Contains(@"\logs\") || p.Contains(@"\crashpad\") ||
            p.Contains(@"\inetcache\") || p.Contains(@"\telemetry\")) return true;
        if (p.EndsWith(".etl") || p.EndsWith(".tmp") || p.EndsWith(".lock") ||
            p.EndsWith(".log") || p.EndsWith(".pdb") || p.EndsWith(".db") ||
            p.EndsWith(".db-wal") || p.EndsWith(".sqlite")) return true;
        return false;
    }

    private static bool IsInterestingFile(string path)
    {
        if (string.IsNullOrEmpty(path) || IsNoisyPath(path)) return false;
        string p = path.Replace('/', '\\').ToLowerInvariant();
        if (p.Contains(@"\start menu\startup\")) return true;
        int dot = p.LastIndexOf('.');
        if (dot < 0) return false;
        return InterestingFileExt.Contains(p[dot..]);
    }

    private static bool IsInterestingImage(string path)
    {
        if (string.IsNullOrEmpty(path)) return false;
        string p = path.Replace('/', '\\').ToLowerInvariant();
        // 镜像加载事件量很大，只保留临时目录/AppData 这类可疑加载，用来支撑 image_load_temp 等特征。
        return p.Contains(@"\temp\") || p.Contains(@"\appdata\");
    }

    private static bool IsInterestingRegistry(string key)
    {
        if (string.IsNullOrEmpty(key)) return false;
        string k = ("\\" + key.Replace('/', '\\')).ToLowerInvariant();
        return k.Contains(@"\currentversion\run") || k.Contains(@"\currentversion\runonce") ||
               k.Contains(@"\policies\") || k.Contains(@"\currentcontrolset\services\") ||
               k.Contains(@"\winlogon\") || k.Contains(@"\currentversion\explorer\run");
    }

    private void EmitFile(int rawPid, string? path, string kind, string detail, DateTime timestamp)
    {
        uint pid = rawPid > 4 ? (uint)rawPid : 0;
        if (pid <= 4 || pid == (uint)Environment.ProcessId || string.IsNullOrEmpty(path)) return;
        if (!IsInterestingFile(path)) return;
        Emit(new BehaviorEvent
        {
            Seq = Interlocked.Increment(ref _seq),
            Timestamp = Utc(timestamp),
            Kind = kind,
            Pid = pid,
            Target = path,
            Detail = detail,
            Source = "etw",
        });
    }

    private void EmitRegistry(int rawPid, string? key, string? value, bool delete, string detail, DateTime timestamp)
    {
        uint pid = rawPid > 4 ? (uint)rawPid : 0;
        if (pid <= 4 || pid == (uint)Environment.ProcessId) return;
        key ??= "";
        value ??= "";
        string target = key.Length > 0 ? key : value;
        if (target.Length == 0 || !IsInterestingRegistry(target)) return;
        Emit(new BehaviorEvent
        {
            Seq = Interlocked.Increment(ref _seq),
            Timestamp = Utc(timestamp),
            Kind = delete ? "registry_delete" : "registry_write",
            Pid = pid,
            Target = target,
            Detail = key.Length > 0 && value.Length > 0 ? value : detail,
            Source = "etw",
        });
    }

    private void TryEnableProvider(TraceEventSession session, string name, TraceEventLevel level)
    {
        try
        {
            session.EnableProvider(name, level, 0xFFFFFFFFFFFFFFFFUL);
        }
        catch (Exception ex)
        {
            _log($"behavior etw: provider {name} not enabled: {ex.Message}");
        }
    }

    /// <summary>
    /// 用户态 Provider（DNS/PowerShell）仍走 AllEvents；内核事件已经由强类型回调处理，
    /// 这里直接忽略，避免重复计数或再次落入旧的字符串匹配逻辑。
    /// </summary>
    private void OnUserModeEvent(TraceEvent ev)
    {
        try
        {
            var provider = (ev.ProviderName ?? "").ToLowerInvariant();
            if (!provider.Contains("dns-client") && !provider.Contains("powershell")) return;
            Interlocked.Increment(ref _rawEvents);
            var now = Utc(ev.TimeStamp);

            if (provider.Contains("dns-client"))
            {
                string host = ToStr(GetPayload(ev, "QueryName", "Name", "Query"));
                if (string.IsNullOrEmpty(host)) return;
                Emit(new BehaviorEvent
                {
                    Seq = Interlocked.Increment(ref _seq),
                    Timestamp = now,
                    Kind = "dns_query",
                    Pid = PidOf(ev),
                    Target = host.Trim(),
                    Detail = "dns",
                    Source = "etw",
                });
                return;
            }

            if (provider.Contains("powershell"))
            {
                string script = ToStr(GetPayload(ev, "ScriptBlockText", "ScriptBlock", "CommandLine", "Payload"));
                if (string.IsNullOrEmpty(script)) return;
                if (script.Length > 1024) script = script[..1024];
                Emit(new BehaviorEvent
                {
                    Seq = Interlocked.Increment(ref _seq),
                    Timestamp = now,
                    Kind = "script",
                    Pid = PidOf(ev),
                    Target = "powershell",
                    Detail = script,
                    Source = "etw",
                });
            }
        }
        catch (Exception ex)
        {
            _lastError = ex.Message;
        }
    }

    private static DateTime Utc(DateTime ts) => ts == default ? DateTime.UtcNow : ts.ToUniversalTime();

    private void Emit(BehaviorEvent ev)
    {
        Interlocked.Increment(ref _mappedEvents);
        try { _onEvent(ev); } catch (Exception ex) { _lastError = ex.Message; }
    }

    private static uint PidOf(TraceEvent ev) => ev.ProcessID > 0 ? (uint)ev.ProcessID : 0;

    private static object? GetPayload(TraceEvent ev, params string[] names)
    {
        try
        {
            var props = ev.PayloadNames;
            if (props == null || props.Length == 0) return null;
            foreach (var name in names)
            {
                for (int i = 0; i < props.Length; i++)
                {
                    if (!string.Equals(props[i], name, StringComparison.OrdinalIgnoreCase)) continue;
                    object? v = ev.PayloadValue(i);
                    if (v != null) return v;
                }
            }
        }
        catch (Exception) { }
        return null;
    }

    private static string ToStr(object? v)
    {
        if (v == null) return "";
        if (v is char[] chars) return new string(chars).TrimEnd('\0');
        return Convert.ToString(v)?.TrimEnd('\0') ?? "";
    }

    private static string ToIp(object? v)
    {
        if (v == null) return "";
        if (v is IPAddress ip) return ip.ToString();
        if (v is byte[] bytes && bytes.Length == 4)
        {
            try { return new IPAddress(bytes).ToString(); } catch (Exception) { }
        }
        var s = v.ToString() ?? "";
        return IPAddress.TryParse(s, out var parsed) ? parsed.ToString() : "";
    }

    public void Stop()
    {
        try { _cts?.Cancel(); } catch (Exception) { }
        try { _session?.Source.StopProcessing(); } catch (Exception) { }
        try { _task?.Wait(TimeSpan.FromSeconds(3)); } catch (Exception) { }
        _running = false;
        _task = null;
        _cts?.Dispose();
        _cts = null;
    }

    public void Dispose() => Stop();
}
