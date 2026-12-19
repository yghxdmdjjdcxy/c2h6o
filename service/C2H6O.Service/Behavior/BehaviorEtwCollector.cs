using System.Net;
using Microsoft.Diagnostics.Tracing;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace C2H6O.Service.Behavior;

/// <summary>
/// Windows 用户态 ETW 采集器：不依赖内核驱动，服务以 LocalSystem 运行时可用。
/// 覆盖进程、文件写入/删除、注册表写入、网络连接、DNS、PowerShell 脚本块与镜像加载。
/// 注意：Kernel-File 的 FileIO 关键字事件量很大，这里只做早期过滤；生产化可改用
/// 自定义 ETW Provider 或 Sysmon 补充，接口仍是 BehaviorEvent。
/// </summary>
public sealed class BehaviorEtwCollector : IDisposable
{
    public const string SessionName = "C2H6O-Behavior";

    private readonly Action<BehaviorEvent> _onEvent;
    private readonly Action<string> _log;
    private TraceEventSession? _session;
    private CancellationTokenSource? _cts;
    private Task? _task;
    private long _seq;
    private long _rawEvents;
    private long _mappedEvents;
    private volatile bool _running;
    private volatile string _lastError = "";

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
                           KernelTraceEventParser.Keywords.Registry |
                           KernelTraceEventParser.Keywords.NetworkTCPIP |
                           KernelTraceEventParser.Keywords.ImageLoad;
            session.EnableKernelProvider(keywords);

            TryEnableProvider(session, "Microsoft-Windows-DNS-Client", TraceEventLevel.Informational);
            TryEnableProvider(session, "Microsoft-Windows-PowerShell", TraceEventLevel.Informational);

            session.Source.AllEvents += OnTraceEvent;
            _running = true;
            _lastError = "";
            _log("behavior etw: session started");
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

    private void OnTraceEvent(TraceEvent ev)
    {
        try
        {
            Interlocked.Increment(ref _rawEvents);
            var now = ev.TimeStamp == default ? DateTime.UtcNow : ev.TimeStamp.ToUniversalTime();
            var provider = (ev.ProviderName ?? "").ToLowerInvariant();
            var ename = (ev.EventName ?? "").ToLowerInvariant();
            int id = (int)ev.ID;

            if (provider.Contains("kernel-process") || ename.Contains("process") || ename.Contains("imageload"))
            {
                if (ename.Contains("processstart") || ename == "processstart" || (provider.Contains("kernel-process") && id == 1))
                {
                    uint pid = ToUInt(GetPayload(ev, "ProcessID", "ProcessId", "NewProcessId"), PidOf(ev));
                    if (pid <= 4) return;
                    uint ppid = ToUInt(GetPayload(ev, "ParentProcessID", "ParentProcessId"), 0);
                    string image = ToStr(GetPayload(ev, "ImageName", "Image", "ProcessName"));
                    string cmd = ToStr(GetPayload(ev, "CommandLine", "CommandLineText"));
                    string parentImage = ToStr(GetPayload(ev, "ParentImage", "ParentProcessName"));
                    Emit(new BehaviorEvent
                    {
                        Seq = Interlocked.Increment(ref _seq),
                        Timestamp = now,
                        Kind = "process_start",
                        Pid = pid,
                        Ppid = ppid,
                        Image = image,
                        ParentImage = parentImage,
                        CommandLine = cmd,
                        Target = image,
                        Source = "etw",
                    });
                    return;
                }
                if (ename.Contains("processstop") || (provider.Contains("kernel-process") && id == 2))
                {
                    uint pid = ToUInt(GetPayload(ev, "ProcessID", "ProcessId"), PidOf(ev));
                    if (pid <= 4) return;
                    Emit(new BehaviorEvent
                    {
                        Seq = Interlocked.Increment(ref _seq),
                        Timestamp = now,
                        Kind = "process_exit",
                        Pid = pid,
                        Source = "etw",
                    });
                    return;
                }
                if (ename.Contains("imageload") || ename.Contains("image load") || ename.Contains("imagedcstart"))
                {
                    string image = ToStr(GetPayload(ev, "ImageName", "FileName", "ImageBase"));
                    if (string.IsNullOrEmpty(image)) return;
                    Emit(new BehaviorEvent
                    {
                        Seq = Interlocked.Increment(ref _seq),
                        Timestamp = now,
                        Kind = "image_load",
                        Pid = PidOf(ev),
                        Target = image,
                        Detail = ename,
                        Source = "etw",
                    });
                    return;
                }
            }

            if (provider.Contains("kernel-file") || ename.StartsWith("fileio/"))
            {
                bool write = ename.Contains("write");
                bool delete = ename.Contains("delete") || ename.Contains("rename");
                if (!write && !delete) return;
                uint pid = PidOf(ev);
                if (pid <= 4) return;
                string path = ToStr(GetPayload(ev, "FileName", "FilePath", "Path"));
                if (string.IsNullOrEmpty(path)) return;
                Emit(new BehaviorEvent
                {
                    Seq = Interlocked.Increment(ref _seq),
                    Timestamp = now,
                    Kind = (ename.Contains("rename") && !write) ? "file_rename" : write ? "file_write" : "file_delete",
                    Pid = pid,
                    Target = path,
                    Detail = ename,
                    Source = "etw",
                });
                return;
            }

            if (provider.Contains("kernel-registry"))
            {
                if (!ename.Contains("setvalue") && !ename.Contains("create") && !ename.Contains("delete") &&
                    !ename.Contains("rename")) return;
                uint pid = PidOf(ev);
                if (pid <= 4) return;
                string key = ToStr(GetPayload(ev, "KeyName", "Key", "RelativeName"));
                if (string.IsNullOrEmpty(key)) return;
                string valueName = ToStr(GetPayload(ev, "ValueName", "Value"));
                Emit(new BehaviorEvent
                {
                    Seq = Interlocked.Increment(ref _seq),
                    Timestamp = now,
                    Kind = ename.Contains("delete") ? "registry_delete" : "registry_write",
                    Pid = pid,
                    Target = key,
                    Detail = valueName,
                    Source = "etw",
                });
                return;
            }

            if (provider.Contains("kernel-network"))
            {
                if (!ename.Contains("send") && !ename.Contains("connect") && !ename.Contains("accept")) return;
                uint pid = PidOf(ev);
                if (pid <= 4) return;
                string ip = ToIp(GetPayload(ev, "daddr", "RemoteAddress", "DestAddress", "destAddress", "saddr"));
                int port = (int)ToUInt(GetPayload(ev, "dport", "RemotePort", "DestPort", "sport"), 0);
                if (string.IsNullOrEmpty(ip) && port == 0) return;
                Emit(new BehaviorEvent
                {
                    Seq = Interlocked.Increment(ref _seq),
                    Timestamp = now,
                    Kind = "network_connect",
                    Pid = pid,
                    RemoteIp = ip,
                    RemotePort = port,
                    Target = string.IsNullOrEmpty(ip) ? ("port:" + port) : ip + ":" + port,
                    Detail = ename,
                    Source = "etw",
                });
                return;
            }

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

    private static uint ToUInt(object? v, uint fallback)
    {
        if (v == null) return fallback;
        try { return Convert.ToUInt32(v); } catch (Exception) { }
        try { return unchecked((uint)Convert.ToInt64(v)); } catch (Exception) { }
        return fallback;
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