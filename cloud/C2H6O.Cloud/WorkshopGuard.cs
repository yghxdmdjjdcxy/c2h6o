using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

namespace C2H6O.Cloud;

/// <summary>
/// 协作修改的“第一道闸”：内容还没进数据库/云盘之前先做静态检查。
/// 真正的语法校验在独立 systemd 沙箱 worker 里跑，这里只拒绝明显危险的结构，
/// 让恶意内容连草稿都存不进去。
/// </summary>
public static class WorkshopGuard
{
    public const int MaxBytes = 512 * 1024;

    private static readonly Regex ExternalScript = new(
        @"<script\b[^>]*\bsrc\s*=\s*[""'](?<u>[^""']+)[""']",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex EventHandler = new(
        @"\bon[a-z]{3,}\s*=",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex JsUri = new(
        @"javascript\s*:",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex DynamicCode = new(
        @"\beval\s*\(|\bnew\s+Function\s*\(|\bFunction\s*\(\s*[""']",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ServerCode = new(
        @"<\?php|<%[\s=@]|<!--#include|\bRuntime\.getRuntime\s*\(",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex Secrets = new(
        @"AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:api[_-]?key|secret|password|passwd)\s*[:=]\s*[""'][^""']{12,}[""']",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ExternalFetch = new(
        @"\b(?:fetch|XMLHttpRequest\.open)\s*\(\s*[""']https?://",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex WebSocket = new(
        @"\bnew\s+WebSocket\s*\(",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex Miner = new(
        @"(?:coinhive|coin-hive|minero|stratum\+tcp|cryptonight)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public sealed record Check(string Name, bool Ok, string Detail);

    public static IReadOnlyList<Check> Validate(string filePath, string content)
    {
        var ext = Path.GetExtension(filePath).ToLowerInvariant();
        var checks = new List<Check>();

        void Add(string name, bool ok, string detail) => checks.Add(new Check(name, ok, detail));

        var bytes = Encoding.UTF8.GetByteCount(content);
        Add("大小", bytes <= MaxBytes, bytes <= MaxBytes
            ? $"{bytes:N0} / {MaxBytes:N0} 字节"
            : $"超过 {MaxBytes / 1024} KB 上限");
        Add("编码", !content.Contains('\0') && content.IsNormalized(NormalizationForm.FormC),
            content.Contains('\0') ? "内容里包含 NUL 字节" : "UTF-8 文本");
        Add("文件类型", WorkshopFiles.IsAllowed(filePath),
            WorkshopFiles.IsAllowed(filePath) ? filePath : "只允许编辑站点白名单文件");

        if (!WorkshopFiles.IsAllowed(filePath))
            return checks;

        var server = ServerCode.IsMatch(content);
        Add("服务端代码", !server, server ? "检测到 PHP/JSP/SSI 等服务端执行标记" : "没有服务端执行标记");

        var secrets = Secrets.Match(content);
        Add("密钥泄露", !secrets.Success, secrets.Success ? "疑似私钥/云密钥/口令" : "没有发现私钥或云密钥");

        var miner = Miner.IsMatch(content);
        Add("挖矿特征", !miner, miner ? "检测到挖矿脚本或矿池协议特征" : "没有挖矿特征");

        if (ext is ".html" or ".htm")
        {
            var iframe = Regex.IsMatch(content, @"<\s*(?:iframe|object|embed|base)\b", RegexOptions.IgnoreCase);
            Add("主动内容", !iframe, iframe ? "禁止 iframe/object/embed/base" : "没有嵌入外部主动内容");

            // 现有站点（download/open）本身使用了 onclick；内联事件不是恶意代码的同义词。
            // 这里保留提示，但由沙箱结构与人工复核决定是否接受，避免把既有页面一刀切锁死。
            var handler = EventHandler.Match(content);
            Add("内联事件", true, handler.Success
                ? $"检测到既有内联事件：{handler.Value.Trim()}（交给沙箱与人工复核）"
                : "没有 on* 内联事件");

            var jsUri = JsUri.Match(content);
            Add("javascript: URI", !jsUri.Success, jsUri.Success ? "检测到 javascript: 链接" : "没有 javascript: 链接");

            var badScript = false;
            var scriptDetail = "脚本都走站内路径";
            foreach (Match m in ExternalScript.Matches(content))
            {
                var u = m.Groups["u"].Value.Trim();
                if (u.StartsWith("/", StringComparison.Ordinal) && !u.StartsWith("//", StringComparison.Ordinal))
                    continue;
                badScript = true;
                scriptDetail = "禁止外链脚本：" + (u.Length > 80 ? u[..80] : u);
                break;
            }
            Add("外链脚本", !badScript, scriptDetail);
        }

        if (ext is ".html" or ".htm" or ".js" or ".mjs")
        {
            var dyn = DynamicCode.Match(content);
            Add("动态执行", !dyn.Success, dyn.Success ? $"检测到 {dyn.Value.Trim()}" : "没有 eval / new Function");

            var fetch = ExternalFetch.Match(content);
            Add("外联请求", !fetch.Success, fetch.Success ? "禁止在页面里直接请求外部 HTTP 地址" : "没有外部 HTTP 请求");

            var ws = WebSocket.Match(content);
            Add("WebSocket", !ws.Success, ws.Success ? "协作页面暂不允许 WebSocket" : "没有 WebSocket");
        }

        if (ext == ".css")
        {
            var import = Regex.IsMatch(content, @"@import\s+(?:url\()?\s*[""']?https?://", RegexOptions.IgnoreCase);
            Add("外链样式", !import, import ? "禁止 @import 外部样式" : "没有外部 @import");
        }

        return checks;
    }

    public static bool AllOk(IReadOnlyList<Check> checks) => checks.Count > 0 && checks.All(x => x.Ok);

    public static string Sha256Hex(string content) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(content))).ToLowerInvariant();
}

/// <summary>可编辑的生产站点文件白名单。路径只能是这些固定值，杜绝目录穿越。</summary>
public static class WorkshopFiles
{
    public static readonly IReadOnlyDictionary<string, string> All =
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
        {
            ["index.html"] = "首页",
            ["features.html"] = "能力",
            ["download.html"] = "下载",
            ["docs.html"] = "云查文档",
            ["open.html"] = "开放平台",
            ["changelog.html"] = "更新日志",
            ["thanks.html"] = "鸣谢",
            ["things.html"] = "服务状态",
            ["assets/site.css"] = "全站样式",
            ["assets/status.js"] = "状态条脚本",
        };

    public static bool IsAllowed(string path) =>
        !string.IsNullOrWhiteSpace(path) && All.ContainsKey(path);
}
