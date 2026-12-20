using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;

namespace C2H6O.Cloud;

/// <summary>
/// 管理后台的网站安全体检。只做被动检查：爬同源页面、读响应头、探测常见泄露路径，
/// 不发送注入/爆破类 payload，避免把"体检"变成攻击。
/// </summary>
public sealed class SecurityScanService
{
    private static readonly SemaphoreSlim Gate = new(1, 1);
    private static readonly Regex LinkRx = new(
        @"(?:href|src)\s*=\s*[""']([^""']+)[""']",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex FormRx = new(
        @"<form\b[\s\S]*?</form>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex ScriptRx = new(
        @"<script\b[^>]*\bsrc\s*=\s*[""']([^""']+)[""'][^>]*>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex InlineScriptRx = new(
        @"<script\b(?![^>]*\bsrc\s*=)[^>]*>",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex TitleRx = new(
        @"<title[^>]*>(.*?)</title>",
        RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.Compiled);
    private static readonly Regex SourceMapRx = new(
        @"sourceMappingURL\s*=\s*([^\s*]+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex SecretRx = new(
        @"AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:api[_-]?key|secret|password|passwd)\s*[:=]\s*[""'][^""']{8,}[""']",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex CommentRx = new(
        @"<!--([\s\S]*?)-->",
        RegexOptions.Compiled);
    private static readonly Regex InternalRx = new(
        @"(?:https?://(?:127\.0\.0\.1|localhost|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})(?::\d+)?|(?:127\.0\.0\.1|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}):\d+)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private readonly CloudConfig _cfg;
    private readonly object _jobGate = new();
    private ScanJob? _job;

    public SecurityScanService(CloudConfig cfg) => _cfg = cfg;

    public string DefaultTarget => _cfg.PublicUrl.TrimEnd('/');
    public string FriendTarget => string.IsNullOrWhiteSpace(_cfg.FriendSiteUrl)
        ? "https://game.justpassingby.us.ci"
        : _cfg.FriendSiteUrl.TrimEnd('/');

    public object[] Targets =>
    [
        new { id = "self", label = "C2H6O 官网（本站）", baseUrl = DefaultTarget },
        new { id = "friend", label = "同学网站 · 小游戏合集", baseUrl = FriendTarget },
    ];

    /// <summary>同一时间只允许一个扫描，避免管理员连点把站点打出流量峰值。</summary>
    public bool TryEnter() => Gate.Wait(0);
    public void Exit() => Gate.Release();

    /// <summary>后台跑扫描，HTTP 立即返回 jobId，前端轮询状态，避开 nginx 30s 超时。</summary>
    public bool Start(string? requestedTarget, out string error)
    {
        string target;
        try { target = NormalizeTarget(requestedTarget); }
        catch (Exception ex) { error = ex.Message; return false; }

        if (!Gate.Wait(0))
        {
            error = "上一次扫描还没结束，等它跑完再点。";
            return false;
        }

        var job = new ScanJob
        {
            Id = Guid.NewGuid().ToString("N")[..12],
            Target = target,
            Running = true,
            StartedAt = DateTimeOffset.Now,
        };
        lock (_jobGate) _job = job;

        _ = Task.Run(async () =>
        {
            try
            {
                using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(180));
                var report = await ScanAsync(target, cts.Token);
                lock (_jobGate)
                {
                    job.Report = report;
                    job.Running = false;
                    job.FinishedAt = DateTimeOffset.Now;
                }
            }
            catch (Exception ex)
            {
                lock (_jobGate)
                {
                    job.Error = ex.GetType().Name + ": " + ex.Message;
                    job.Running = false;
                    job.FinishedAt = DateTimeOffset.Now;
                }
            }
            finally
            {
                Gate.Release();
            }
        });

        error = "";
        return true;
    }

    public object Status()
    {
        lock (_jobGate)
        {
            if (_job is null)
                return new { ok = true, running = false, hasReport = false, target = DefaultTarget };
            return new
            {
                ok = true,
                running = _job.Running,
                hasReport = _job.Report is not null,
                jobId = _job.Id,
                target = _job.Target,
                startedAt = _job.StartedAt,
                finishedAt = _job.FinishedAt,
                elapsedMs = (long)((_job.FinishedAt ?? DateTimeOffset.Now) - _job.StartedAt).TotalMilliseconds,
                error = _job.Error,
                report = _job.Report,
            };
        }
    }

    private sealed class ScanJob
    {
        public string Id { get; set; } = "";
        public string Target { get; set; } = "";
        public bool Running { get; set; }
        public DateTimeOffset StartedAt { get; set; }
        public DateTimeOffset? FinishedAt { get; set; }
        public string? Error { get; set; }
        public ScanReport? Report { get; set; }
    }

    public async Task<ScanReport> ScanAsync(string? requestedTarget, CancellationToken ct)
    {
        var baseUrl = NormalizeTarget(requestedTarget);
        var started = DateTimeOffset.Now;
        var sw = System.Diagnostics.Stopwatch.StartNew();

        var report = new ScanReport
        {
            BaseUrl = baseUrl,
            StartedAt = started,
        };

        using var http = new HttpClient(new HttpClientHandler
        {
            AllowAutoRedirect = false,
            UseCookies = false,
            AutomaticDecompression = DecompressionMethods.All,
        })
        {
            Timeout = TimeSpan.FromSeconds(15),
        };
        http.DefaultRequestHeaders.UserAgent.ParseAdd("C2H6O-SecurityScanner/1.0 (+admin security review)");
        http.DefaultRequestHeaders.Accept.ParseAdd("text/html,application/xhtml+xml,application/json;q=0.8,*/*;q=0.5");

        var baseUri = new Uri(baseUrl + "/");
        var queue = new Queue<(Uri Url, int Depth)>();
        var queued = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var findings = new FindingBag();
        var scriptUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var headersChecked = false;
        var cookiesChecked = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var inlineScriptSeen = false;

        void Enqueue(Uri uri, int depth)
        {
            if (depth > 2) return;
            if (!SameHost(uri, baseUri)) return;
            if (IsApiPath(uri)) return;
            var clean = new UriBuilder(uri) { Fragment = "" }.Uri;
            if (!queued.Add(clean.AbsoluteUri)) return;
            queue.Enqueue((clean, depth));
        }

        // 首页一起入队；已知页面只对本站预热，外部站点按首页实际链接爬取，避免把本站路由当成死链误报。
        Enqueue(baseUri, 0);
        if (IsDefaultTarget(baseUri))
        {
            foreach (var page in new[]
                     {
                         // 站点对外是无后缀 URL（见 cloud/deploy/ops/nginx-proxy.conf），
                         // 这里按真实对外地址入队；带 .html 的旧地址由 nginx 301 到这些路径。
                         "features", "download", "changelog",
                         "docs", "open", "console", "admin",
                         "thanks", "things", "workshop", "admin-workshop",
                         "memorial", "banned", "blocked",
                     })
            {
                Enqueue(new Uri(baseUri, page), 0);
            }
        }

        while (queue.Count > 0 && report.PagesScanned < 70 && !ct.IsCancellationRequested)
        {
            var (url, depth) = queue.Dequeue();
            var pageSw = System.Diagnostics.Stopwatch.StartNew();
            try
            {
                using var resp = await http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
                report.Requests++;
                var contentType = resp.Content.Headers.ContentType?.MediaType ?? "";
                var status = (int)resp.StatusCode;

                if (status is >= 300 and < 400 &&
                    resp.Headers.Location is { } location)
                {
                    var target = location.IsAbsoluteUri ? location : new Uri(url, location);
                    if (target.Scheme.Equals("http", StringComparison.OrdinalIgnoreCase))
                        findings.Add("medium", "传输安全", "页面重定向到 HTTP",
                            url.AbsoluteUri, $"Location: {target}", "全站强制 HTTPS，并把 301 的 Location 固定到 https。");
                    else if (!SameHost(target, baseUri))
                        findings.Add("medium", "开放重定向", "页面重定向到站外域名",
                            url.AbsoluteUri, $"Location: {target}", "检查跳转参数，只允许白名单内的站内路径。");
                    else
                        Enqueue(target, depth + 1);

                    report.Pages.Add(new PageScan
                    {
                        Url = url.AbsoluteUri, Status = status, Title = "", Bytes = 0,
                        Ms = (int)pageSw.ElapsedMilliseconds, Type = "redirect",
                    });
                    continue;
                }

                string body = "";
                long length = 0;
                if (resp.Content.Headers.ContentLength is { } cl) length = cl;
                if (contentType.Contains("text", StringComparison.OrdinalIgnoreCase) ||
                    contentType.Contains("json", StringComparison.OrdinalIgnoreCase) ||
                    contentType.Contains("javascript", StringComparison.OrdinalIgnoreCase) ||
                    contentType.Contains("html", StringComparison.OrdinalIgnoreCase))
                {
                    body = await ReadTextAsync(resp, 2_500_000, ct);
                    length = Math.Max(length, body.Length);
                }

                var title = "";
                if (contentType.Contains("html", StringComparison.OrdinalIgnoreCase))
                {
                    var m = TitleRx.Match(body);
                    if (m.Success) title = WebUtility.HtmlDecode(m.Groups[1].Value).Trim();
                    if (title.Length > 120) title = title[..120];
                }

                report.Pages.Add(new PageScan
                {
                    Url = url.AbsoluteUri, Status = status, Title = title, Bytes = length,
                    Ms = (int)pageSw.ElapsedMilliseconds,
                    Type = contentType.Contains("html", StringComparison.OrdinalIgnoreCase) ? "html" : "other",
                });

                if (status >= 400)
                {
                    findings.Add("low", "可用性", "页面返回错误状态",
                        url.AbsoluteUri, $"HTTP {status}", "修掉死链，或者把入口从导航里移除。",
                        dedupe: "status|" + url.AbsoluteUri);
                }

                if (contentType.Contains("html", StringComparison.OrdinalIgnoreCase))
                {
                    if (!headersChecked)
                    {
                        headersChecked = true;
                        CheckHeaders(resp, url, findings);
                    }

                    CheckCookies(resp, url, findings, cookiesChecked);
                    CheckHtml(url, body, findings, scriptUrls, ref inlineScriptSeen);

                    foreach (Match m in LinkRx.Matches(body))
                    {
                        var href = WebUtility.HtmlDecode(m.Groups[1].Value.Trim());
                        if (href.Length == 0 || href.StartsWith('#') ||
                            href.StartsWith("mailto:", StringComparison.OrdinalIgnoreCase) ||
                            href.StartsWith("tel:", StringComparison.OrdinalIgnoreCase) ||
                            href.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase) ||
                            href.StartsWith("data:", StringComparison.OrdinalIgnoreCase)) continue;
                        if (!Uri.TryCreate(url, href, out var next)) continue;
                        if (!SameHost(next, baseUri)) continue;

                        var path = next.AbsolutePath;
                        if (path.EndsWith(".js", StringComparison.OrdinalIgnoreCase) ||
                            path.Contains("bundle", StringComparison.OrdinalIgnoreCase))
                            scriptUrls.Add(next.AbsoluteUri);
                        if (IsCrawlablePage(path)) Enqueue(next, depth + 1);
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                findings.Add("medium", "可用性", "页面无法访问",
                    url.AbsoluteUri, ex.GetType().Name + ": " + ex.Message,
                    "确认 DNS、TLS 与 nginx 是否正常；这条也会影响搜索引擎与用户。");
                report.Pages.Add(new PageScan
                {
                    Url = url.AbsoluteUri, Status = 0, Title = "", Bytes = 0,
                    Ms = (int)pageSw.ElapsedMilliseconds, Type = "error",
                });
            }
        }

        // 脚本 source map 泄露：前端源码可被还原，常带内部接口/注释。
        foreach (var js in scriptUrls.Take(12))
        {
            try
            {
                using var resp = await http.GetAsync(js, ct);
                report.Requests++;
                if (!resp.IsSuccessStatusCode) continue;
                var text = await ReadTextAsync(resp, 2_500_000, ct);
                var m = SourceMapRx.Match(text);
                if (!m.Success) continue;
                if (!Uri.TryCreate(new Uri(js), m.Groups[1].Value.Trim(), out var map)) continue;
                using var mapResp = await http.GetAsync(map, ct);
                report.Requests++;
                if (!mapResp.IsSuccessStatusCode) continue;
                var mapText = await ReadTextAsync(mapResp, 2_500_000, ct);
                if (mapText.Contains("\"mappings\"", StringComparison.Ordinal) &&
                    mapText.Contains("\"sources\"", StringComparison.Ordinal))
                {
                    findings.Add("medium", "源码泄露", "生产环境暴露 Source Map",
                        js, map.AbsoluteUri, "生产构建关闭 sourcemap，或把 .map 文件从站点目录删掉。",
                        dedupe: "sourcemap|" + map.AbsoluteUri);
                }
            }
            catch (Exception)
            {
                // 单个脚本拉取失败不影响主报告
            }
        }

        await CheckAuthAsync(http, baseUri, findings, ct, () => report.Requests++);
        await CheckCorsAsync(http, baseUri, findings, ct, () => report.Requests++);
        await CheckExposuresAsync(http, baseUri, findings, ct, () => report.Requests++);
        await CheckTlsAsync(baseUri, findings, ct);

        if (inlineScriptSeen)
        {
            findings.Add("info", "内容安全策略", "页面包含内联脚本，严格 CSP 需要改造",
                baseUrl + "/", "检测到 <script> 内联代码；目前若上 CSP 只能先放 'unsafe-inline'。",
                "逐步把内联脚本改成外部文件，或使用 nonce/hash 的 CSP。",
                dedupe: "csp-inline");
        }

        if (report.Pages.Count == 0)
        {
            findings.Add("high", "可用性", "一个页面都没扫到",
                baseUrl + "/", "爬虫没有拿到任何响应。", "先确认站点可从服务器本机访问，再重试。");
        }

        var ordered = findings.Items
            .OrderBy(f => SeverityRank(f.Severity))
            .ThenBy(f => f.Page, StringComparer.OrdinalIgnoreCase)
            .ToList();
        for (var i = 0; i < ordered.Count; i++) ordered[i].Id = $"SEC-{i + 1:000}";

        report.Findings = ordered;
        report.Counts = new Dictionary<string, int>
        {
            ["critical"] = ordered.Count(f => f.Severity == "critical"),
            ["high"] = ordered.Count(f => f.Severity == "high"),
            ["medium"] = ordered.Count(f => f.Severity == "medium"),
            ["low"] = ordered.Count(f => f.Severity == "low"),
            ["info"] = ordered.Count(f => f.Severity == "info"),
        };
        report.Score = Math.Max(0, 100
            - report.Counts["critical"] * 30
            - report.Counts["high"] * 15
            - report.Counts["medium"] * 6
            - report.Counts["low"] * 2);
        report.Pages = report.Pages
            .OrderBy(p => p.Url, StringComparer.OrdinalIgnoreCase)
            .ToList();
        report.FinishedAt = DateTimeOffset.Now;
        sw.Stop();
        report.DurationMs = sw.ElapsedMilliseconds;
        report.Note = "被动体检：只爬同源页面、读响应头、探测常见泄露路径；不发送注入或爆破 payload。";
        return report;
    }

    private string NormalizeTarget(string? requested)
    {
        if (string.IsNullOrWhiteSpace(requested)) return DefaultTarget;
        if (!Uri.TryCreate(requested.Trim(), UriKind.Absolute, out var uri))
            throw new ArgumentException("目标地址不合法");
        var allowedHosts = new[] { new Uri(DefaultTarget).Host, new Uri(FriendTarget).Host };
        var host = allowedHosts.FirstOrDefault(h => h.Equals(uri.Host, StringComparison.OrdinalIgnoreCase));
        if (host is null)
            throw new ArgumentException("只允许扫描本站或同学网站：" + string.Join("、", allowedHosts));
        return "https://" + host;
    }

    private bool IsDefaultTarget(Uri uri) =>
        uri.Host.Equals(new Uri(DefaultTarget).Host, StringComparison.OrdinalIgnoreCase);

    private static bool SameHost(Uri a, Uri b) =>
        a.Host.Equals(b.Host, StringComparison.OrdinalIgnoreCase) &&
        (a.Scheme == "https" || a.Scheme == "http");

    private static bool IsApiPath(Uri uri) =>
        uri.AbsolutePath.StartsWith("/admin/api", StringComparison.OrdinalIgnoreCase) ||
        uri.AbsolutePath.StartsWith("/cdn-cgi/", StringComparison.OrdinalIgnoreCase) ||
        uri.AbsolutePath.StartsWith("/v1/", StringComparison.OrdinalIgnoreCase) ||
        uri.AbsolutePath.StartsWith("/account/", StringComparison.OrdinalIgnoreCase) ||
        uri.AbsolutePath.StartsWith("/captcha/", StringComparison.OrdinalIgnoreCase) ||
        uri.AbsolutePath.StartsWith("/download/", StringComparison.OrdinalIgnoreCase) ||
        uri.AbsolutePath.StartsWith("/scan", StringComparison.OrdinalIgnoreCase) ||
        uri.AbsolutePath.StartsWith("/healthz", StringComparison.OrdinalIgnoreCase);

    private static bool IsCrawlablePage(string path)
    {
        if (path.StartsWith("/dl/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/assets/", StringComparison.OrdinalIgnoreCase) ||
            path.StartsWith("/defs/", StringComparison.OrdinalIgnoreCase)) return false;
        var ext = Path.GetExtension(path);
        return ext.Length == 0 || ext.Equals(".html", StringComparison.OrdinalIgnoreCase) ||
               ext.Equals(".htm", StringComparison.OrdinalIgnoreCase);
    }

    private static async Task<string> ReadTextAsync(HttpResponseMessage resp, int maxBytes, CancellationToken ct)
    {
        await using var stream = await resp.Content.ReadAsStreamAsync(ct);
        using var ms = new MemoryStream();
        var buffer = new byte[64 * 1024];
        var total = 0;
        while (total < maxBytes)
        {
            var n = await stream.ReadAsync(buffer.AsMemory(0, Math.Min(buffer.Length, maxBytes - total)), ct);
            if (n <= 0) break;
            ms.Write(buffer, 0, n);
            total += n;
        }
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static string? Header(HttpResponseMessage resp, string name)
    {
        if (resp.Headers.TryGetValues(name, out var values)) return string.Join(", ", values);
        if (resp.Content.Headers.TryGetValues(name, out values)) return string.Join(", ", values);
        return null;
    }

    private static void CheckHeaders(HttpResponseMessage resp, Uri page, FindingBag findings)
    {
        var csp = Header(resp, "Content-Security-Policy");
        var xfo = Header(resp, "X-Frame-Options");
        var hsts = Header(resp, "Strict-Transport-Security");
        var nosniff = Header(resp, "X-Content-Type-Options");
        var referrer = Header(resp, "Referrer-Policy");
        var permissions = Header(resp, "Permissions-Policy");

        if (string.IsNullOrWhiteSpace(csp))
            findings.Add("medium", "安全响应头", "缺少 Content-Security-Policy",
                page.AbsoluteUri, "响应头中没有 CSP。",
                "加 CSP：default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'。先把 inline 脚本外置后可去掉 unsafe-inline。",
                dedupe: "header-csp");
        if (string.IsNullOrWhiteSpace(xfo) && !(csp ?? "").Contains("frame-ancestors", StringComparison.OrdinalIgnoreCase))
            findings.Add("medium", "安全响应头", "缺少点击劫持防护",
                page.AbsoluteUri, "既没有 X-Frame-Options，也没有 CSP frame-ancestors。",
                "加 X-Frame-Options: SAMEORIGIN，或在 CSP 里写 frame-ancestors 'self'。",
                dedupe: "header-xfo");
        if (string.IsNullOrWhiteSpace(hsts) && page.Scheme == "https")
            findings.Add("medium", "安全响应头", "缺少 HSTS",
                page.AbsoluteUri, "没有 Strict-Transport-Security，首次访问仍可能被降级。",
                "加 Strict-Transport-Security: max-age=31536000; includeSubDomains（确认全站 HTTPS 后再上 preload）。",
                dedupe: "header-hsts");
        if (string.IsNullOrWhiteSpace(nosniff))
            findings.Add("medium", "安全响应头", "缺少 X-Content-Type-Options",
                page.AbsoluteUri, "浏览器可能按内容嗅探类型，上传目录尤其危险。",
                "加 X-Content-Type-Options: nosniff。", dedupe: "header-nosniff");
        if (string.IsNullOrWhiteSpace(referrer))
            findings.Add("low", "安全响应头", "缺少 Referrer-Policy",
                page.AbsoluteUri, "跨站跳转时可能带出完整 URL。",
                "加 Referrer-Policy: strict-origin-when-cross-origin。", dedupe: "header-referrer");
        if (string.IsNullOrWhiteSpace(permissions))
            findings.Add("low", "安全响应头", "缺少 Permissions-Policy",
                page.AbsoluteUri, "没有限制摄像头/麦克风/定位等浏览器能力。",
                "加 Permissions-Policy: geolocation=(), microphone=(), camera=()。", dedupe: "header-permissions");

        var server = Header(resp, "Server");
        if (!string.IsNullOrWhiteSpace(server) && Regex.IsMatch(server, @"\d"))
            findings.Add("low", "信息泄露", "Server 头暴露版本号",
                page.AbsoluteUri, "Server: " + server, "nginx 开 server_tokens off，或反代层统一改 Server。",
                dedupe: "server-version");
        var powered = Header(resp, "X-Powered-By");
        if (!string.IsNullOrWhiteSpace(powered))
            findings.Add("low", "信息泄露", "X-Powered-By 暴露技术栈",
                page.AbsoluteUri, "X-Powered-By: " + powered, "在应用/反代层移除该响应头。",
                dedupe: "x-powered-by");
    }

    private static void CheckCookies(HttpResponseMessage resp, Uri page, FindingBag findings, HashSet<string> seen)
    {
        if (!resp.Headers.TryGetValues("Set-Cookie", out var values)) return;
        foreach (var cookie in values)
        {
            var name = cookie.Split('=', 2)[0].Trim();
            if (!seen.Add(name)) continue;
            var lower = cookie.ToLowerInvariant();
            if (!(name.Contains("sid", StringComparison.OrdinalIgnoreCase) ||
                  name.Contains("session", StringComparison.OrdinalIgnoreCase) ||
                  name.Contains("auth", StringComparison.OrdinalIgnoreCase) ||
                  name.Contains("token", StringComparison.OrdinalIgnoreCase) ||
                  name.StartsWith("c2h6o", StringComparison.OrdinalIgnoreCase))) continue;

            if (!lower.Contains("httponly"))
                findings.Add("high", "会话安全", "会话 Cookie 缺少 HttpOnly",
                    page.AbsoluteUri, name + " 未设置 HttpOnly。", "设置 HttpOnly，避免 XSS 直接读走会话。",
                    dedupe: "cookie-httponly-" + name);
            if (!lower.Contains("secure") && page.Scheme == "https")
                findings.Add("medium", "会话安全", "会话 Cookie 缺少 Secure",
                    page.AbsoluteUri, name + " 未设置 Secure。", "设置 Secure，禁止明文回传。",
                    dedupe: "cookie-secure-" + name);
            if (!lower.Contains("samesite"))
                findings.Add("low", "会话安全", "会话 Cookie 缺少 SameSite",
                    page.AbsoluteUri, name + " 未声明 SameSite。", "设置 SameSite=Lax 或 Strict。",
                    dedupe: "cookie-samesite-" + name);
        }
    }

    private static void CheckHtml(Uri page, string body, FindingBag findings,
        HashSet<string> scripts, ref bool inlineScriptSeen)
    {
        // 去掉 script/style 后再查表单、链接、注释，避免把 JS 模板字符串里的
        // "<a target=_blank>" 误报成真实 DOM。
        var visible = Regex.Replace(body,
            @"<script\b[\s\S]*?</script>|<style\b[\s\S]*?</style>",
            "", RegexOptions.IgnoreCase);

        if (page.Scheme == "https")
        {
            foreach (Match m in Regex.Matches(visible,
                         @"(?:src|href)\s*=\s*[""']http://[^""']+[""']",
                         RegexOptions.IgnoreCase))
            {
                findings.Add("medium", "混合内容", "HTTPS 页面引用 HTTP 资源",
                    page.AbsoluteUri, Trim(m.Value, 180),
                    "把资源改成 https，或改成站内相对路径。", dedupe: "mixed|" + page.AbsoluteUri);
                break;
            }
        }

        foreach (Match m in FormRx.Matches(visible))
        {
            var block = m.Value;
            var open = block[..Math.Min(block.Length, block.IndexOf('>') + 1)];
            if (!Regex.IsMatch(open, @"method\s*=\s*[""']?post", RegexOptions.IgnoreCase)) continue;
            if (Regex.IsMatch(block, @"csrf|xsrf|token|authenticity|nonce", RegexOptions.IgnoreCase)) continue;
            findings.Add("medium", "请求伪造", "POST 表单没有 CSRF 令牌",
                page.AbsoluteUri, Trim(open, 180),
                "给表单加一次性 CSRF token，服务端校验；或者改成 SameSite=Strict 的接口调用。",
                dedupe: "csrf|" + page.AbsoluteUri);
        }

        foreach (Match m in Regex.Matches(visible, @"<a\b[^>]*target\s*=\s*[""']_blank[""'][^>]*>",
                     RegexOptions.IgnoreCase))
        {
            if (Regex.IsMatch(m.Value, @"rel\s*=\s*[""'][^""']*noopener", RegexOptions.IgnoreCase)) continue;
            findings.Add("low", "钓鱼防护", "新窗口链接缺少 rel=noopener",
                page.AbsoluteUri, Trim(m.Value, 160),
                "外链统一加 rel=\"noopener noreferrer\"。", dedupe: "blank|" + page.AbsoluteUri);
            break;
        }

        if (!inlineScriptSeen && InlineScriptRx.IsMatch(body))
            inlineScriptSeen = true;

        var secret = SecretRx.Match(body);
        if (secret.Success)
            findings.Add("high", "敏感信息", "页面里疑似有硬编码密钥/口令",
                page.AbsoluteUri, Trim(secret.Value, 120),
                "立即轮换该密钥，改成服务端环境变量；前端只保留公开配置。",
                dedupe: "secret|" + page.AbsoluteUri);

        var internalHit = InternalRx.Match(body);
        if (internalHit.Success)
            findings.Add("low", "信息泄露", "页面出现内网地址/本机地址",
                page.AbsoluteUri, internalHit.Value,
                "生产页面不要输出内网 IP、localhost 或调试地址。",
                dedupe: "internal|" + page.AbsoluteUri);

        foreach (Match m in CommentRx.Matches(visible))
        {
            if (!Regex.IsMatch(m.Groups[1].Value, @"TODO|FIXME|HACK|内网|临时", RegexOptions.IgnoreCase)) continue;
            findings.Add("info", "代码注释", "HTML 注释含开发者备注",
                page.AbsoluteUri, Trim(m.Value, 160),
                "生产构建去掉开发注释，免得暴露内部计划。",
                dedupe: "comment|" + page.AbsoluteUri);
            break;
        }

        foreach (Match m in ScriptRx.Matches(body))
        {
            var src = WebUtility.HtmlDecode(m.Groups[1].Value.Trim());
            if (Uri.TryCreate(page, src, out var js) && SameHost(js, page)) scripts.Add(js.AbsoluteUri);
        }
    }

    private static async Task CheckAuthAsync(HttpClient http, Uri baseUri, FindingBag findings,
        CancellationToken ct, Action count)
    {
        foreach (var (path, label) in new[]
                 {
                     ("/admin/api/me", "管理员身份接口"),
                     ("/admin/api/overview/kpi", "后台概览接口"),
                     ("/admin/api/feedback", "反馈列表接口"),
                 })
        {
            try
            {
                using var req = new HttpRequestMessage(HttpMethod.Get, new Uri(baseUri, path));
                using var resp = await http.SendAsync(req, ct);
                count();
                if (resp.StatusCode is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden) continue;
                // 外部站点没有这些后台接口时通常是 404/405，不等于“未登录可访问”
                if (!resp.IsSuccessStatusCode) continue;
                var body = await ReadTextAsync(resp, 400, ct);
                findings.Add("critical", "访问控制", $"{label}未登录可访问",
                    new Uri(baseUri, path).AbsoluteUri,
                    $"HTTP {(int)resp.StatusCode} {Trim(body, 120)}",
                    "立刻给后台接口加鉴权；确认 nginx 没有把 /admin/api/ 暴露成静态目录。",
                    dedupe: "auth|" + path);
            }
            catch (Exception ex)
            {
                findings.Add("low", "可用性", "鉴权探测失败",
                    new Uri(baseUri, path).AbsoluteUri, ex.Message,
                    "确认接口可达；如果接口本身返回 5xx，也要修。", dedupe: "authfail|" + path);
            }
        }
    }

    private static async Task CheckCorsAsync(HttpClient http, Uri baseUri, FindingBag findings,
        CancellationToken ct, Action count)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, new Uri(baseUri, "/admin/api/me"));
            req.Headers.TryAddWithoutValidation("Origin", "https://evil.example");
            using var resp = await http.SendAsync(req, ct);
            count();
            var allow = Header(resp, "Access-Control-Allow-Origin");
            var creds = Header(resp, "Access-Control-Allow-Credentials");
            if (string.IsNullOrWhiteSpace(allow)) return;
            if (allow == "*" || allow.Contains("evil.example", StringComparison.OrdinalIgnoreCase))
            {
                var high = string.Equals(creds, "true", StringComparison.OrdinalIgnoreCase);
                findings.Add(high ? "high" : "medium", "跨域", "后台接口 CORS 允许任意来源",
                    new Uri(baseUri, "/admin/api/me").AbsoluteUri,
                    $"Access-Control-Allow-Origin: {allow}; Allow-Credentials: {creds ?? "—"}",
                    "后台接口只允许本站 Origin；不要对带 Cookie 的接口返回 *。",
                    dedupe: "cors-admin");
            }
        }
        catch (Exception)
        {
            // CORS 探测失败不单独报，避免和主站不可达重复
        }
    }

    private static async Task CheckExposuresAsync(HttpClient http, Uri baseUri, FindingBag findings,
        CancellationToken ct, Action count)
    {
        var probes = new (string Path, string Title, string Severity, string Pattern)[]
        {
            ("/.git/config", "Git 配置暴露", "critical", @"\[core\]|repositoryformatversion"),
            ("/.git/HEAD", "Git 元数据暴露", "high", @"^ref:\s+refs/"),
            ("/.env", "环境变量文件暴露", "critical", @"(?m)^[A-Z0-9_]{3,}="),
            ("/cloud/.env", "云端环境变量文件暴露", "critical", @"(?m)^[A-Z0-9_]{3,}="),
            ("/appsettings.json", "应用配置文件暴露", "high", @"""ConnectionStrings""|""Logging"""),
            ("/web.config", "IIS 配置文件暴露", "high", @"<configuration"),
            ("/backup.zip", "备份压缩包暴露", "high", @"^PK"),
            ("/www.zip", "站点压缩包暴露", "high", @"^PK"),
            ("/site.zip", "站点压缩包暴露", "high", @"^PK"),
            ("/server-status", "Apache 状态页暴露", "medium", @"Apache Server Status"),
            ("/nginx_status", "nginx 状态页暴露", "medium", @"Active connections"),
            ("/phpinfo.php", "phpinfo 暴露", "high", @"PHP Version"),
            ("/download.html.bak", "下载页备份文件暴露", "medium", @"<html|C2H6O"),
        };

        foreach (var (path, title, severity, pattern) in probes)
        {
            try
            {
                using var resp = await http.GetAsync(new Uri(baseUri, path), ct);
                count();
                if (!resp.IsSuccessStatusCode) continue;
                var text = await ReadTextAsync(resp, 200_000, ct);
                if (!Regex.IsMatch(text, pattern,
                        RegexOptions.IgnoreCase | RegexOptions.Multiline)) continue;
                findings.Add(severity, "文件泄露", title,
                    new Uri(baseUri, path).AbsoluteUri,
                    $"HTTP {(int)resp.StatusCode}，{text.Length} 字节，命中特征 {pattern}",
                    "从站点根目录删除该文件；备份/配置放到 webroot 之外，并加 deny 规则。",
                    dedupe: "expose|" + path);
            }
            catch (Exception)
            {
                // 单个探测失败忽略
            }
        }
    }

    private static async Task CheckTlsAsync(Uri baseUri, FindingBag findings, CancellationToken ct)
    {
        try
        {
            using var tcp = new TcpClient();
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeout.CancelAfter(TimeSpan.FromSeconds(8));
            await tcp.ConnectAsync(baseUri.Host, 443, timeout.Token);
            using var ssl = new SslStream(tcp.GetStream(), false, (_, _, _, errors) =>
            {
                if (errors != SslPolicyErrors.None)
                {
                    findings.Add("high", "传输安全", "TLS 证书校验失败",
                        "https://" + baseUri.Host + "/", errors.ToString(),
                        "检查证书链、域名 SAN 与到期时间；不要在生产忽略证书错误。",
                        dedupe: "tls-errors");
                }
                return true;
            });
            await ssl.AuthenticateAsClientAsync(new SslClientAuthenticationOptions
            {
                TargetHost = baseUri.Host,
            }, timeout.Token);

            if (ssl.SslProtocol != SslProtocols.Tls12 && ssl.SslProtocol != SslProtocols.Tls13)
                findings.Add("high", "传输安全", "TLS 协议版本过低",
                    "https://" + baseUri.Host + "/", ssl.SslProtocol.ToString(),
                    "只保留 TLS 1.2 / 1.3。", dedupe: "tls-version");

            if (ssl.RemoteCertificate is { } raw)
            {
                using var cert = new X509Certificate2(raw);
                var days = (cert.NotAfter - DateTime.Now).TotalDays;
                if (days < 0)
                    findings.Add("critical", "传输安全", "TLS 证书已过期",
                        "https://" + baseUri.Host + "/", cert.NotAfter.ToString("yyyy-MM-dd"),
                        "立即续期证书。", dedupe: "tls-expiry");
                else if (days < 21)
                    findings.Add(days < 7 ? "high" : "medium", "传输安全", "TLS 证书即将到期",
                        "https://" + baseUri.Host + "/",
                        $"{cert.NotAfter:yyyy-MM-dd}（剩 {days:F0} 天）",
                        "检查 certbot 自动续期，或手动 renew。", dedupe: "tls-expiry");
            }
        }
        catch (Exception ex)
        {
            findings.Add("medium", "传输安全", "TLS 探测失败",
                "https://" + baseUri.Host + "/", ex.Message,
                "确认 443 可达、证书链完整；如果只是扫描机出网受限，可忽略。", dedupe: "tls-fail");
        }
    }

    private static int SeverityRank(string severity) => severity switch
    {
        "critical" => 0,
        "high" => 1,
        "medium" => 2,
        "low" => 3,
        _ => 4,
    };

    private static string Trim(string value, int max) =>
        value.Length <= max ? value : value[..max] + "…";

    private sealed class FindingBag
    {
        private readonly List<SecurityFinding> _items = new();
        private readonly HashSet<string> _keys = new(StringComparer.OrdinalIgnoreCase);

        public IReadOnlyList<SecurityFinding> Items => _items;

        public void Add(string severity, string category, string title, string page,
            string evidence, string fix, string? dedupe = null)
        {
            var key = dedupe ?? $"{category}|{title}|{page}";
            if (!_keys.Add(key)) return;
            _items.Add(new SecurityFinding
            {
                Severity = severity,
                Category = category,
                Title = title,
                Page = page,
                Evidence = evidence,
                Fix = fix,
            });
        }
    }
}

public sealed class SecurityFinding
{
    public string Id { get; set; } = "";
    public string Severity { get; set; } = "info";
    public string Category { get; set; } = "";
    public string Title { get; set; } = "";
    public string Page { get; set; } = "";
    public string Evidence { get; set; } = "";
    public string Fix { get; set; } = "";
}

public sealed class PageScan
{
    public string Url { get; set; } = "";
    public int Status { get; set; }
    public string Title { get; set; } = "";
    public long Bytes { get; set; }
    public int Ms { get; set; }
    public string Type { get; set; } = "";
}

public sealed class ScanReport
{
    public bool Ok { get; set; } = true;
    public string BaseUrl { get; set; } = "";
    public DateTimeOffset StartedAt { get; set; }
    public DateTimeOffset FinishedAt { get; set; }
    public long DurationMs { get; set; }
    public int PagesScanned => Pages.Count;
    public int Requests { get; set; }
    public int Score { get; set; }
    public Dictionary<string, int> Counts { get; set; } = new();
    public List<SecurityFinding> Findings { get; set; } = new();
    public List<PageScan> Pages { get; set; } = new();
    public string Note { get; set; } = "";
}

public sealed record SecurityScanReq(string? BaseUrl);
