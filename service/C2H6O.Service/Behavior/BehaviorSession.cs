namespace C2H6O.Service.Behavior;

/// <summary>
/// 单个进程会话：从进程启动到退出/空闲超时的行为聚合。
/// 特征提取与规则评分都基于这里累积的计数和集合，不依赖单条事件直接下结论。
/// </summary>
public sealed class BehaviorSession
{
    private readonly object _gate = new();
    private readonly int _windowSeconds;

    public string SessionId { get; } = Guid.NewGuid().ToString("N");
    public uint Pid { get; }
    public uint Ppid { get; }
    public string Image { get; }
    public string ParentImage { get; }
    public string CommandLine { get; }
    public DateTime StartUtc { get; } = DateTime.UtcNow;
    public DateTime LastActivityUtc { get; private set; } = DateTime.UtcNow;
    public bool Ended { get; private set; }
    public int EventCount { get; private set; } = 1;

    private int _processStarts = 1;
    private int _childCount, _childLolbin, _childScript, _childTemp;
    private int _hasShellChild, _hasEncodedChild;
    private int _fileWrites, _fileDeletes, _fileWriteTemp, _fileWriteProgramdata;
    private int _fileWriteStartup, _fileWriteSystem32, _fileWriteUserDocs;
    private int _regWrites, _regRun, _regService, _regPolicies;
    private int _netCount, _netPublic, _netRarePort;
    private int _dnsCount, _dnsSuspiciousTld, _dnsLongLabel;
    private int _imageLoadCount, _imageLoadTemp;
    private int _scriptEventCount, _scriptSuspiciousTerms;
    private int _networkAfterScript;
    private readonly HashSet<string> _childImages = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _fileWritePaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _netRemotes = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _dnsNames = new(StringComparer.OrdinalIgnoreCase);
    private readonly List<BehaviorEvent> _recent = new(128);

    public IReadOnlyList<BehaviorEvent> Recent
    {
        get { lock (_gate) return _recent.ToList(); }
    }

    public BehaviorSession(BehaviorEvent start, int windowSeconds)
    {
        _windowSeconds = Math.Clamp(windowSeconds, 10, 300);
        Pid = start.Pid;
        Ppid = start.Ppid;
        Image = start.Image ?? "";
        ParentImage = start.ParentImage ?? "";
        if (string.IsNullOrWhiteSpace(ParentImage) && Ppid > 4)
        {
            try { ParentImage = ProcessGuard.ImagePath(Ppid) ?? ""; } catch (Exception) { }
        }
        CommandLine = start.CommandLine ?? "";
        StartUtc = start.Timestamp.ToUniversalTime();
        LastActivityUtc = StartUtc;
        AddRecent(start);
    }

    private void AddRecent(BehaviorEvent ev)
    {
        if (_recent.Count >= 128) _recent.RemoveAt(0);
        _recent.Add(ev);
    }

    public void Touch(BehaviorEvent ev)
    {
        var ts = ev.Timestamp.ToUniversalTime();
        if (ts > LastActivityUtc) LastActivityUtc = ts;
    }

    /// <summary>把子进程启动事件记到父进程会话里（父进程聚合子进程行为）。</summary>
    public void AddChild(BehaviorEvent ev)
    {
        lock (_gate)
        {
            Touch(ev);
            EventCount++;
            _childCount++;
            if (!string.IsNullOrEmpty(ev.Image)) _childImages.Add(ev.Image);
            if (BehaviorFeatures.IsLolbin(ev.Image)) _childLolbin++;
            if (BehaviorFeatures.IsScriptHost(ev.Image))
            {
                _childScript++;
                _hasShellChild = 1;
            }
            if (BehaviorFeatures.FromTemp(ev.Image)) _childTemp++;
            var flags = BehaviorFeatures.AnalyzeCommand(ev.CommandLine);
            if (flags.Encoded > 0 || flags.Cradle > 0) _hasEncodedChild = 1;
            AddRecent(ev);
        }
    }

    public void Add(BehaviorEvent ev)
    {
        lock (_gate)
        {
            Touch(ev);
            EventCount++;
            AddRecent(ev);
            switch (ev.Kind)
            {
                case "process_start":
                    _processStarts++;
                    break;
                case "process_exit":
                    if (ev.Pid == Pid) Ended = true;
                    break;
                case "file_write":
                case "file_rename":
                {
                    var target = ev.Target ?? "";
                    _fileWrites++;
                    if (!string.IsNullOrEmpty(target)) _fileWritePaths.Add(target);
                    if (BehaviorFeatures.FromTemp(target)) _fileWriteTemp++;
                    if (BehaviorFeatures.FromProgramdata(target)) _fileWriteProgramdata++;
                    if (BehaviorFeatures.IsStartupPath(target)) _fileWriteStartup++;
                    if (BehaviorFeatures.FromSystem32(target)) _fileWriteSystem32++;
                    if (BehaviorFeatures.IsUserDocsPath(target) && BehaviorFeatures.IsDocPath(target)) _fileWriteUserDocs++;
                    break;
                }
                case "file_delete":
                    _fileDeletes++;
                    if (BehaviorFeatures.IsStartupPath(ev.Target)) _fileWriteStartup++;
                    break;
                case "registry_write":
                case "registry_delete":
                {
                    var key = ev.Target ?? "";
                    _regWrites++;
                    if (BehaviorFeatures.IsRunKey(key)) _regRun++;
                    if (BehaviorFeatures.IsServiceKey(key)) _regService++;
                    if (BehaviorFeatures.IsPoliciesKey(key)) _regPolicies++;
                    break;
                }
                case "network_connect":
                {
                    _netCount++;
                    string remote = (ev.RemoteIp ?? "").Trim();
                    int port = ev.RemotePort;
                    string endpoint = string.IsNullOrEmpty(remote) ? (ev.Target ?? "") : remote + ":" + port;
                    if (!string.IsNullOrEmpty(endpoint)) _netRemotes.Add(endpoint);
                    if (!string.IsNullOrEmpty(remote) && !BehaviorFeatures.IsPrivateIp(remote)) _netPublic++;
                    if (BehaviorFeatures.IsRarePort(port)) _netRarePort++;
                    if (_scriptEventCount > 0) _networkAfterScript = 1;
                    break;
                }
                case "dns_query":
                {
                    _dnsCount++;
                    var host = (ev.Target ?? "").Trim().TrimEnd('.');
                    if (host.Length > 0) _dnsNames.Add(host);
                    if (BehaviorFeatures.IsSuspiciousTld(host)) _dnsSuspiciousTld++;
                    if (BehaviorFeatures.IsLongDomain(host)) _dnsLongLabel++;
                    break;
                }
                case "image_load":
                    _imageLoadCount++;
                    if (BehaviorFeatures.FromTemp(ev.Target)) _imageLoadTemp++;
                    break;
                case "script":
                    _scriptEventCount++;
                    _scriptSuspiciousTerms += BehaviorFeatures.CountScriptSuspiciousTerms(ev.Detail);
                    break;
            }
        }
    }

    private bool IsChild(BehaviorEvent ev) => ev.Ppid == Pid || ev.Ppid == Ppid && ev.Pid != Pid;

    private void AddChildLocked(BehaviorEvent ev)
    {
        _childCount++;
        if (!string.IsNullOrEmpty(ev.Image)) _childImages.Add(ev.Image);
        if (BehaviorFeatures.IsLolbin(ev.Image)) _childLolbin++;
        if (BehaviorFeatures.IsScriptHost(ev.Image)) { _childScript++; _hasShellChild = 1; }
        if (BehaviorFeatures.FromTemp(ev.Image)) _childTemp++;
        var flags = BehaviorFeatures.AnalyzeCommand(ev.CommandLine);
        if (flags.Encoded > 0 || flags.Cradle > 0) _hasEncodedChild = 1;
    }

    public bool IsExpired(DateTime nowUtc)
    {
        lock (_gate)
        {
            if (Ended) return true;
            return (nowUtc - LastActivityUtc).TotalSeconds > _windowSeconds;
        }
    }

    public Dictionary<string, double> BuildFeatures()
    {
        lock (_gate)
        {
            var f = BehaviorFeatures.Zero();
            void Set(string k, double v) => f[k] = v;

            var cmd = BehaviorFeatures.AnalyzeCommand(CommandLine);
            double duration = Math.Max(0, (LastActivityUtc - StartUtc).TotalSeconds);
            Set("duration_sec", Math.Round(duration, 3));
            Set("event_count", EventCount);
            Set("process_start_count", _processStarts);
            Set("child_process_count", _childCount);
            Set("child_lolbin_count", _childLolbin);
            Set("child_script_host_count", _childScript);
            Set("child_from_temp_count", _childTemp);
            Set("parent_is_office", BehaviorFeatures.IsOffice(ParentImage) ? 1 : 0);
            Set("parent_is_browser", BehaviorFeatures.IsBrowser(ParentImage) ? 1 : 0);
            Set("parent_is_archive", BehaviorFeatures.IsArchive(ParentImage) ? 1 : 0);
            Set("parent_is_script_host", BehaviorFeatures.IsScriptHost(ParentImage) ? 1 : 0);
            Set("image_from_temp", BehaviorFeatures.FromTemp(Image) ? 1 : 0);
            Set("image_from_appdata", BehaviorFeatures.FromAppdata(Image) ? 1 : 0);
            Set("image_from_programdata", BehaviorFeatures.FromProgramdata(Image) ? 1 : 0);
            Set("image_from_system32", BehaviorFeatures.FromSystem32(Image) ? 1 : 0);
            Set("image_is_lolbin", BehaviorFeatures.IsLolbin(Image) ? 1 : 0);
            Set("image_is_script_host", BehaviorFeatures.IsScriptHost(Image) ? 1 : 0);
            Set("image_is_installer", BehaviorFeatures.IsInstaller(Image) ? 1 : 0);
            Set("cmd_len", cmd.Len);
            Set("cmd_encoded", cmd.Encoded);
            Set("cmd_download", cmd.Download);
            Set("cmd_bypass", cmd.Bypass);
            Set("cmd_hidden", cmd.Hidden);
            Set("cmd_cradle", cmd.Cradle);
            Set("cmd_suspicious_count", cmd.SuspiciousCount);
            Set("file_write_count", _fileWrites);
            Set("file_write_unique", _fileWritePaths.Count);
            Set("file_delete_count", _fileDeletes);
            Set("file_write_temp", _fileWriteTemp);
            Set("file_write_programdata", _fileWriteProgramdata);
            Set("file_write_startup", _fileWriteStartup);
            Set("file_write_system32", _fileWriteSystem32);
            Set("file_write_user_docs", _fileWriteUserDocs);
            Set("registry_write_count", _regWrites);
            Set("registry_run_key", _regRun);
            Set("registry_service_key", _regService);
            Set("registry_policies", _regPolicies);
            Set("network_connect_count", _netCount);
            Set("network_unique_remote", _netRemotes.Count);
            Set("network_public_remote", _netPublic);
            Set("network_rare_port", _netRarePort);
            Set("dns_query_count", _dnsCount);
            Set("dns_unique", _dnsNames.Count);
            Set("dns_suspicious_tld", _dnsSuspiciousTld);
            Set("dns_long_label", _dnsLongLabel);
            Set("image_load_count", _imageLoadCount);
            Set("image_load_temp", _imageLoadTemp);
            Set("script_event_count", _scriptEventCount);
            Set("script_suspicious_terms", _scriptSuspiciousTerms);
            Set("has_shell_child", _hasShellChild);
            Set("has_encoded_child", _hasEncodedChild);
            Set("has_persist_write", (_regRun > 0 || _regService > 0 || _fileWriteStartup > 0) ? 1 : 0);
            Set("has_network_after_script", _networkAfterScript);
            return f;
        }
    }
}