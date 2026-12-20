using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using Npgsql;

namespace C2H6O.Cloud;

/// <summary>
/// 异常请求监测：跟随 nginx access.log（Cloudflare realip 已还原真实访客 IP）。
/// 只对真正有影响的异常发邮件：敏感路径/攻击载荷仅在返回 2xx 时告警（4xx/3xx 的背景扫描不打扰），
/// 非法 Host、畸形请求、非常规方法等互联网背景噪声只做静默计数并定期写日志。
/// 同一来源同类异常 30 分钟内去重，然后通过项目自有 SMTP 给超级管理员发告警邮件。
/// 只读日志，不拦截也不改动任何请求；日志文件不可读时自动跳过并记一条警告。
/// </summary>
public sealed class AbnormalRequestMonitor : BackgroundService
{
    private static readonly TimeSpan Cooldown = TimeSpan.FromMinutes(30);
    private static readonly TimeSpan SweepIdle = TimeSpan.FromMinutes(60);
    private static readonly TimeSpan FlushInterval = TimeSpan.FromSeconds(10);
    private static readonly TimeSpan MailMinGap = TimeSpan.FromSeconds(60);
    private const int MaxMailsPerHour = 6;
    private const int FloodPerMinute = 120;
    private const int AuthFailuresPerMinute = 3;

    private static readonly Regex LineRx = new(
        "^(?<ip>\\S+) \\S+ \\S+ \\[(?<ts>[^\\]]+)\\] \"(?<req>(?:[^\"\\\\]|\\\\.)*)\" (?<status>\\d{3}) (?<bytes>\\S+) \"(?<ref>(?:[^\"\\\\]|\\\\.)*)\" \"(?<ua>(?:[^\"\\\\]|\\\\.)*)\"",
        RegexOptions.Compiled);

    private static readonly Regex ScanRx = new(
        @"(?:^|/)(?:\.env(?:\.[a-z0-9_-]+)?|\.git|\.svn|\.hg|\.aws|\.ssh|\.ds_store|\.htaccess|\.htpasswd|\.user\.ini|wp-admin|wp-login\.php|wp-content|wp-includes|wp-json|xmlrpc\.php|phpmyadmin|pma|myadmin|adminer|vendor/|actuator|cgi-bin|server-status|server-info|phpinfo|phpunit|eval-stdin\.php|config\.(?:php|json|ya?ml|bak|inc)|backup|db\.sql|dump\.sql|\.sql|manager/html|host-manager|solr|druid|swagger|api-docs|graphql|_ignition|telescope|composer\.(?:json|lock)|dockerfile|docker-compose|\.vscode|\.idea)(?=/|$|\?)",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly Regex AttackRx = new(
        @"(?:\.\./|%2e%2e|%252e%252e|union(?:\+|%20|%09|\s)+select|select(?:\+|%20|%09|\s)+[a-z0-9_,* ]+(?:\+|%20|%09|\s)+from|information_schema|sleep\(\s*\d|benchmark\(\s*\d|xp_cmdshell|<script|%3cscript|javascript:|onerror=|/etc/passwd|;\s*(?:wget|curl)\b|\$\(|`[a-z])",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private static readonly HashSet<string> NormalMethods = new(StringComparer.OrdinalIgnoreCase)
    {
        "GET", "POST", "HEAD", "OPTIONS", "PUT", "DELETE", "PATCH",
    };

    private static readonly Dictionary<string, string> Labels = new()
    {
        ["scan"] = "敏感路径探测",
        ["attack"] = "疑似攻击载荷",
        ["auth"] = "接口鉴权失败",
        ["ratelimit"] = "触发请求限流",
        ["5xx"] = "服务端错误",
        ["flood"] = "请求频率异常",
        ["badhost"] = "非法 Host",
        ["badmethod"] = "非常规请求方法",
        ["badreq"] = "畸形请求",
    };

    private readonly CloudConfig _cfg;
    private readonly Storage _storage;
    private readonly IMailer _mail;
    private readonly ILogger<AbnormalRequestMonitor> _log;

    // 所有状态只在监测循环线程里读写，不需要加锁
    private readonly Dictionary<string, IpState> _ipStates = new();
    private readonly Dictionary<string, Incident> _incidents = new();
    private readonly List<string> _pending = new();
    private readonly Queue<DateTime> _sendTimes = new();
    private DateTime _lastMailAt = DateTime.MinValue;
    private List<string> _recipients = new();
    private DateTime _recipientsAt = DateTime.MinValue;
    private DateTime _lastWarnAt = DateTime.MinValue;
    private readonly Dictionary<string, int> _suppressed = new();
    private DateTime _lastSuppressLogAt = DateTime.UtcNow;

    public AbnormalRequestMonitor(CloudConfig cfg, Storage storage, IMailer mail, ILogger<AbnormalRequestMonitor> log)
    {
        _cfg = cfg;
        _storage = storage;
        _mail = mail;
        _log = log;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (string.IsNullOrWhiteSpace(_cfg.NginxLog))
        {
            _log.LogInformation("异常请求告警：未配置 C2H6O_NGINX_LOG，已关闭");
            return;
        }

        await Task.Delay(TimeSpan.FromSeconds(3), stoppingToken);
        _log.LogInformation("异常请求告警已启动：读取 {Log}", _cfg.NginxLog);

        long pos = -1;                 // -1 表示还没找到日志文件；首次找到时从文件末尾开始，只监测新请求
        var tail = new StringBuilder();
        var lastFlush = DateTime.UtcNow;

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                foreach (var line in ReadNewLines(_cfg.NginxLog, ref pos, tail))
                    ProcessLine(line);

                if (DateTime.UtcNow - lastFlush >= FlushInterval)
                {
                    lastFlush = DateTime.UtcNow;
                    await FlushAsync(stoppingToken);
                    Sweep();
                    LogSuppressedIfDue();
                }
            }
            catch (OperationCanceledException) { break; }
            catch (Exception ex)
            {
                // 日志不可读时不要把服务打挂，也不要每秒刷屏
                if (DateTime.UtcNow - _lastWarnAt > TimeSpan.FromMinutes(5))
                {
                    _lastWarnAt = DateTime.UtcNow;
                    _log.LogWarning(ex, "异常请求告警本轮读取失败");
                }
            }

            try { await Task.Delay(1000, stoppingToken); }
            catch (OperationCanceledException) { break; }
        }
    }

    /// <summary>从上次偏移继续读日志；处理 logrotate 的改名/截断：新文件变短时从头读。</summary>
    private static List<string> ReadNewLines(string path, ref long pos, StringBuilder tail)
    {
        var lines = new List<string>();
        if (!File.Exists(path)) { pos = -1; tail.Clear(); return lines; }

        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        if (pos < 0) pos = fs.Length;
        if (fs.Length < pos) { pos = 0; tail.Clear(); }
        if (fs.Length == pos) return lines;

        fs.Seek(pos, SeekOrigin.Begin);
        var want = (int)Math.Min(fs.Length - pos, 4 * 1024 * 1024);
        var buf = new byte[want];
        var n = fs.Read(buf, 0, want);
        if (n <= 0) return lines;
        pos += n;

        tail.Append(Encoding.UTF8.GetString(buf, 0, n));
        var text = tail.ToString();
        var start = 0;
        for (var i = 0; i < text.Length; i++)
        {
            if (text[i] != '\n') continue;
            var line = text[start..i].TrimEnd('\r');
            if (line.Length > 0) lines.Add(line);
            start = i + 1;
        }
        tail.Clear();
        if (start < text.Length) tail.Append(text[start..]);
        if (tail.Length > 64 * 1024) tail.Clear();   // 防止异常超长行无限占内存
        return lines;
    }

    private void ProcessLine(string line)
    {
        var m = LineRx.Match(line);
        if (!m.Success) return;

        var ip = m.Groups["ip"].Value;
        if (SkipIp(ip)) return;
        if (!int.TryParse(m.Groups["status"].Value, out var status)) return;

        var req = m.Groups["req"].Value;
        var ua = m.Groups["ua"].Value;
        ParseRequest(req, out var method, out var target);
        if (method.Length == 0 && target.Length == 0)
        {
            Suppress("badreq");
            return;
        }

        var rawPath = target.Split('?', 2)[0];
        var path = rawPath;
        try { path = Uri.UnescapeDataString(rawPath); } catch { /* 保留原样 */ }
        var decodedTarget = target;
        try { decodedTarget = Uri.UnescapeDataString(target); } catch { }
        var now = DateTime.UtcNow;

        // 敏感路径探测：只有真的返回 2xx 才说明可能暴露；互联网上大量 404/400/444 扫描不再发邮件
        if (ScanRx.IsMatch(path) || ScanRx.IsMatch(rawPath))
        {
            if (status is >= 200 and < 300)
                Trigger(ip, "scan", status, method, path, ua, now);
            else
                Suppress("scan");
        }

        if (AttackRx.IsMatch(target) || AttackRx.IsMatch(decodedTarget))
        {
            if (status is >= 200 and < 300)
                Trigger(ip, "attack", status, method, path, ua, now);
            else
                Suppress("attack");
        }

        // 非法 Host、畸形请求、非常规方法绝大多数是背景扫描器/协议探测；只静默计数，不发邮件
        if (status == 444) Suppress("badhost");
        if (status == 400) Suppress("badreq");
        if (status == 429) Trigger(ip, "ratelimit", status, method, path, ua, now);
        if (status >= 500) Trigger(ip, "5xx", status, method, path, ua, now);
        if (!NormalMethods.Contains(method)) Suppress("badmethod");

        var st = GetIpState(ip, now);
        while (st.Hits.Count > 0 && (now - st.Hits.Peek()).TotalSeconds > 60) st.Hits.Dequeue();
        st.Hits.Enqueue(now);
        if (st.Hits.Count >= FloodPerMinute)
            Trigger(ip, "flood", status, method, path, ua, now);

        // 接口鉴权失败：1 分钟内 3 次 401，或对后端接口的 403（被禁 IP 反复试探也走这里）
        if (status == 401 || (status == 403 && IsBackendPath(path)))
        {
            while (st.AuthFails.Count > 0 && (now - st.AuthFails.Peek()).TotalSeconds > 60) st.AuthFails.Dequeue();
            st.AuthFails.Enqueue(now);
            if (st.AuthFails.Count >= AuthFailuresPerMinute)
                Trigger(ip, "auth", status, method, path, ua, now);
        }
    }

    private static void ParseRequest(string req, out string method, out string target)
    {
        method = ""; target = "";
        var parts = req.Split(' ', 3);
        if (parts.Length >= 2)
        {
            method = parts[0];
            target = parts[1];
        }
    }

    private static bool IsBackendPath(string path) =>
        path.StartsWith("/admin/api", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/studio/api", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/workshop/api", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/account/", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/captcha/", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/v1/", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/notice/", StringComparison.OrdinalIgnoreCase) ||
        path.StartsWith("/status/api/", StringComparison.OrdinalIgnoreCase);

    /// <summary>本机/内网/源站自身请求不算异常访客（gatus 探针、健康检查等）。</summary>
    private static bool SkipIp(string ip)
    {
        if (!IPAddress.TryParse(ip, out var addr)) return false;
        if (IPAddress.IsLoopback(addr)) return true;
        if (ip == "154.219.110.51") return true;
        var b = addr.GetAddressBytes();
        if (addr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            if (b[0] == 10 || b[0] == 127) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 169 && b[1] == 254) return true;
            return false;
        }
        if (addr.IsIPv6LinkLocal || addr.IsIPv6SiteLocal || addr.IsIPv6Multicast) return true;
        if ((b[0] & 0xFE) == 0xFC) return true;   // fc00::/7 唯一本地地址
        return false;
    }

    private IpState GetIpState(string ip, DateTime now)
    {
        if (!_ipStates.TryGetValue(ip, out var st))
        {
            st = new IpState();
            _ipStates[ip] = st;
        }
        st.LastSeen = now;
        return st;
    }

    private void Trigger(string ip, string cat, int status, string method, string path, string ua, DateTime now)
    {
        var key = ip + "|" + cat;
        if (_incidents.TryGetValue(key, out var inc))
        {
            if (inc.NotifiedAt is { } notified)
            {
                if (now - notified < Cooldown) { inc.Count++; inc.Last = now; return; }
                inc.Created = inc.Last = now;   // 冷却结束，重新开一条事件
                inc.Count = 1;
                inc.NotifiedAt = null;
                inc.Status = status;
                inc.Method = method;
                inc.Path = path;
                inc.UserAgent = ua;
                if (!_pending.Contains(key)) _pending.Add(key);
                return;
            }

            // 还没发出去的一批：合并计数，保留第一条作为代表性请求
            inc.Count++;
            inc.Last = now;
            if (string.IsNullOrEmpty(inc.UserAgent) && !string.IsNullOrEmpty(ua)) inc.UserAgent = ua;
            return;
        }

        _incidents[key] = new Incident
        {
            Ip = ip, Category = cat, Count = 1, Created = now, Last = now,
            Status = status, Method = method, Path = path, UserAgent = ua,
        };
        _pending.Add(key);
    }

    private async Task FlushAsync(CancellationToken ct)
    {
        if (_pending.Count == 0) return;
        var now = DateTime.UtcNow;
        if (now - _lastMailAt < MailMinGap) return;

        var batch = new List<Incident>();
        foreach (var k in _pending)
            if (_incidents.TryGetValue(k, out var inc) && inc.NotifiedAt is null) batch.Add(inc);
        batch = batch.OrderByDescending(inc => inc.Last).Take(15).ToList();

        if (batch.Count == 0) { _pending.Clear(); return; }

        var recipients = await GetRecipientsAsync(ct);
        if (recipients.Count == 0) return;

        while (_sendTimes.Count > 0 && now - _sendTimes.Peek() > TimeSpan.FromHours(1)) _sendTimes.Dequeue();
        if (_sendTimes.Count >= MaxMailsPerHour)
        {
            if (DateTime.UtcNow - _lastWarnAt > TimeSpan.FromMinutes(5))
                _log.LogWarning("异常请求告警：一小时内已发满 {Max} 封，本轮跳过 {N} 条", MaxMailsPerHour, batch.Count);
            foreach (var inc in batch) inc.NotifiedAt = now;
            _pending.RemoveAll(k => _incidents.TryGetValue(k, out var inc) && inc.NotifiedAt != null);
            return;
        }

        var totalHits = batch.Sum(x => x.Count);
        var ipCount = batch.Select(x => x.Ip).Distinct().Count();
        var lead = $"检测到异常请求：共 {batch.Count} 项，合计 {totalHits} 次，涉及 {ipCount} 个来源 IP。以下为代表性记录：";
        var facts = new List<(string Key, string Value)>();
        foreach (var i in batch)
        {
            facts.Add(("来源 IP", WebUtility.HtmlEncode(i.Ip)));
            facts.Add(("异常类型", WebUtility.HtmlEncode(Label(i.Category))));
            facts.Add(("命中次数", i.Count.ToString()));
            facts.Add(("代表请求", WebUtility.HtmlEncode(
                $"{Trunc(i.Method, 16)} {Trunc(i.Path, 180)} → {i.Status}")));
            facts.Add(("设备类型", WebUtility.HtmlEncode(DeviceType(i.UserAgent))));
            facts.Add(("User-Agent", WebUtility.HtmlEncode(Trunc(i.UserAgent, 120))));
            facts.Add(("最近时间", new DateTimeOffset(i.Last, TimeSpan.Zero)
                .ToOffset(TimeSpan.FromHours(8)).ToString("yyyy-MM-dd HH:mm:ss") + " (UTC+8)"));
        }

        var title = "检测到异常请求";
        var href = _cfg.PublicUrl.TrimEnd('/') + "/admin";
        var tail = "同一来源的同类异常 30 分钟内不重复提醒；如果确认是攻击，可以在后台「IP 封禁」中直接拉黑。";
        var (html, text) = MailTemplates.Notice(title, lead, facts.ToArray(), href, "打开管理后台", tail);
        var topCats = string.Join("、", batch.Select(x => Label(x.Category)).Distinct().Take(3));
        var subject = $"[C2H6O] 异常请求告警：{topCats}（{batch.Count} 项）";

        var sent = false;
        foreach (var to in recipients)
        {
            try
            {
                await _mail.SendAsync(to, subject, html, text);
                sent = true;
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "异常请求告警邮件发送失败：{To}", to);
            }
        }

        if (sent)
        {
            _lastMailAt = now;
            _sendTimes.Enqueue(now);
        }

        // 无论是否成功都标记为已处理，避免 SMTP 故障时每 15 秒重试刷日志
        foreach (var inc in batch) inc.NotifiedAt = now;
        _pending.RemoveAll(k => _incidents.TryGetValue(k, out var inc) && inc.NotifiedAt != null);
    }

    private async Task<List<string>> GetRecipientsAsync(CancellationToken ct)
    {
        if (_recipients.Count > 0 && DateTime.UtcNow - _recipientsAt < TimeSpan.FromMinutes(5))
            return _recipients;

        var list = new List<string>();
        if (!string.IsNullOrWhiteSpace(_cfg.AlertEmail))
        {
            foreach (var part in _cfg.AlertEmail.Split(new[] { ',', ';', ' ' }, StringSplitOptions.RemoveEmptyEntries))
                if (part.Contains('@')) list.Add(part.Trim());
        }

        if (list.Count == 0)
        {
            try
            {
                await using var cmd = _storage.Ds.CreateCommand(
                    "select email from admins where role = 'super' and status = 'active'");
                await using var rd = await cmd.ExecuteReaderAsync(ct);
                while (await rd.ReadAsync(ct)) list.Add(rd.GetString(0));
            }
            catch (Exception ex)
            {
                _log.LogWarning(ex, "读取超级管理员邮箱失败，使用预置地址");
            }
        }

        if (list.Count == 0) list.Add(AdminApi.SuperEmail);
        _recipients = list.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        _recipientsAt = DateTime.UtcNow;
        return _recipients;
    }

    private void Suppress(string cat)
    {
        _suppressed[cat] = _suppressed.TryGetValue(cat, out var n) ? n + 1 : 1;
    }

    private void LogSuppressedIfDue()
    {
        var now = DateTime.UtcNow;
        if (now - _lastSuppressLogAt < TimeSpan.FromMinutes(30)) return;
        if (_suppressed.Count > 0)
        {
            var summary = string.Join("，", _suppressed
                .OrderByDescending(kv => kv.Value)
                .Select(kv => $"{Label(kv.Key)} {kv.Value} 次"));
            _log.LogInformation("异常请求告警：近 30 分钟静默忽略低风险扫描噪声（{Summary}）", summary);
            _suppressed.Clear();
        }
        _lastSuppressLogAt = now;
    }

    private void Sweep()
    {
        var cutoff = DateTime.UtcNow - SweepIdle;
        foreach (var k in _incidents.Where(kv => kv.Value.Last < cutoff).Select(kv => kv.Key).ToList())
            _incidents.Remove(k);
        foreach (var k in _ipStates.Where(kv => kv.Value.LastSeen < cutoff).Select(kv => kv.Key).ToList())
            _ipStates.Remove(k);
        _pending.RemoveAll(k => !_incidents.ContainsKey(k));
    }

    private static string Label(string cat) => Labels.TryGetValue(cat, out var v) ? v : cat;

    private static string Trunc(string s, int max) =>
        string.IsNullOrEmpty(s) ? "-" : (s.Length <= max ? s : s[..max] + "…");

    /// <summary>从 User-Agent 粗略识别设备和客户端类型；请求在解析阶段被拒时没有 UA，只能标记未知。</summary>
    private static string DeviceType(string ua)
    {
        if (string.IsNullOrWhiteSpace(ua) || ua == "-") return "未知（无 User-Agent）";
        bool Has(string x) => ua.Contains(x, StringComparison.OrdinalIgnoreCase);

        if (Has("curl/")) return "命令行工具 curl";
        if (Has("Wget")) return "命令行工具 Wget";
        if (Has("python-requests") || Has("Python-urllib") || Has("aiohttp") || Has("httpx")) return "Python 脚本";
        if (Has("Go-http-client")) return "Go 程序";
        if (Has("sqlmap") || Has("Nikto") || Has("nmap") || Has("masscan") || Has("zgrab") || Has("Nuclei")) return "扫描器";
        if (Has("C2H6O-Service")) return "C2H6O 客户端服务";

        string os;
        if (Has("Android")) os = Has("Mobile") ? "Android 手机" : "Android 平板";
        else if (Has("iPhone")) os = "iPhone";
        else if (Has("iPad")) os = "iPad";
        else if (Has("Windows NT 10.0")) os = "Windows 10/11 桌面";
        else if (Has("Windows NT")) os = "Windows 桌面";
        else if (Has("Macintosh")) os = "macOS 桌面";
        else if (Has("Linux")) os = "Linux 设备";
        else if (Has("bot") || Has("spider") || Has("crawler")) return "爬虫/机器人";
        else os = "未知系统";

        string browser;
        if (Has("Edg/")) browser = "Edge";
        else if (Has("QQEX/") || Has("QQ/")) browser = "QQ 浏览器/QQ 内置";
        else if (Has("Electron/")) browser = "Electron 应用";
        else if (Has("Firefox/")) browser = "Firefox";
        else if (Has("Chrome/")) browser = "Chrome";
        else if (Has("Safari/")) browser = "Safari";
        else browser = "";
        return browser.Length > 0 ? os + " · " + browser : os;
    }

    private sealed class IpState
    {
        public Queue<DateTime> Hits { get; } = new();
        public Queue<DateTime> AuthFails { get; } = new();
        public DateTime LastSeen { get; set; }
    }

    private sealed class Incident
    {
        public string Ip = "";
        public string Category = "";
        public int Count;
        public DateTime Created;
        public DateTime Last;
        public DateTime? NotifiedAt;
        public int Status;
        public string Method = "";
        public string Path = "";
        public string UserAgent = "";
    }
}