using System.IO;
using System.Linq;
using System.Text;

namespace C2H6O.Detection;

/// <summary>
/// 威胁命名规则 v1：<c>Win32:C2H6O.&lt;类别&gt;.&lt;证据&gt;!&lt;源&gt;</c>
///
/// 规则只有一条最要紧：名字必须能反查到引擎里的某条真实证据——签名条目名、
/// 哈希库条目名、YARA 规则 ID、模型版本与分数、云查返回的判定。
/// 反查不到就不给名字，让上层老实说“没有签名字样”，不编家族名，也不借别家厂商的词。
///
/// 类别：Hash 哈希库 / Sig 字节签名与特征串 / Rule 规则 / Cloud 云查 / ML 模型 / Deny 本地黑名单。
/// 源后缀：!h / !s / !r / !c / !m / !x，跟界面上的“检测程序”一一对应。
/// Defender 给出的名字是微软自己的命名，原样透传，前面不加 C2H6O 前缀。
/// </summary>
public static class ThreatNaming
{
    public const string Scheme = "v1";

    public static (string Name, string Source) Describe(string path, string sha256, string summary,
        IReadOnlyList<string>? ruleHits = null, int mlScore = 0)
    {
        string platform = PlatformOf(path);
        var providers = SplitProviders(summary);

        // Defender 亲口给的名字直接用，那是它自己的命名体系
        if (providers.TryGetValue("defender", out var defender) && IsVendorName(defender))
            return (defender, "Defender");

        if (providers.TryGetValue("hash", out var hash))
            return (Compose(platform, "Hash", Evidence(hash, sha256), "h"), "哈希库");

        if (providers.TryGetValue("signature", out var signature))
            return (Compose(platform, "Sig", Evidence(Strip(signature, "local_signature:"), sha256), "s"), "内置签名");

        if (providers.TryGetValue("pattern", out var pattern))
            return (Compose(platform, "Sig", Evidence(pattern, sha256), "s"), "特征串");

        string? rule = ruleHits?.FirstOrDefault(h => !string.IsNullOrWhiteSpace(h));
        if (string.IsNullOrWhiteSpace(rule) && providers.TryGetValue("rule", out var summaryRule))
        {
            // 摘要里的规则是 "RULEID (severity) 说明"，名字只取 ID 那一段
            int cut = summaryRule.IndexOf(" (", StringComparison.Ordinal);
            rule = cut > 0 ? summaryRule[..cut] : summaryRule;
        }
        if (!string.IsNullOrWhiteSpace(rule))
            return (Compose(platform, "Rule", Evidence(Strip(rule, "C2H6O_"), sha256), "r"), "规则");

        if (providers.TryGetValue("cloud", out var cloud) && cloud.Contains("malicious", StringComparison.OrdinalIgnoreCase))
            return (Compose(platform, "Cloud", ShortHash(sha256), "c"), "云查");

        if (mlScore > 0)
        {
            string version = "";
            if (providers.TryGetValue("ml", out var ml))
            {
                string first = ml.Split(' ', StringSplitOptions.RemoveEmptyEntries).FirstOrDefault() ?? "";
                if (first.Length is > 0 and <= 6 && first.All(c => char.IsLetterOrDigit(c) || c == '.'))
                    version = first.TrimStart('v', 'V');
            }
            string variant = version.Length > 0 ? $"v{version}.p{mlScore}" : $"p{mlScore}";
            return (Compose(platform, "ML", variant, "m"), "模型");
        }

        return ("", "");
    }

    /// <summary>本地黑名单命中：证据就是用户自己写进 config 的哈希。</summary>
    public static string Deny(string path, string sha256) =>
        Compose(PlatformOf(path), "Deny", ShortHash(sha256), "x");

    private static string Compose(string platform, string category, string evidence, string source) =>
        $"{platform}:C2H6O.{category}.{evidence}!{source}";

    private static string ShortHash(string sha256) =>
        string.IsNullOrWhiteSpace(sha256) ? "Unknown" : sha256[..Math.Min(8, sha256.Length)].ToUpperInvariant();

    /// <summary>证据名归一化：非 ASCII 字母数字一律折成下划线，太长的截断。</summary>
    private static string Evidence(string raw, string sha256)
    {
        if (string.IsNullOrWhiteSpace(raw)) return ShortHash(sha256);

        var sb = new StringBuilder(raw.Length);
        foreach (char c in raw.Trim())
        {
            if (c < 128 && char.IsLetterOrDigit(c)) sb.Append(c);
            else if (sb.Length > 0 && sb[^1] != '_') sb.Append('_');
        }

        string slug = sb.ToString().Trim('_');
        if (slug.Length == 0) return ShortHash(sha256);
        if (slug.Length > 28) slug = slug[..28].TrimEnd('_');
        return slug;
    }

    private static string Strip(string value, string prefix)
    {
        string trimmed = value.Trim();
        return trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            ? trimmed[prefix.Length..].Trim()
            : trimmed;
    }

    /// <summary>微软风格的名字长这样：Virus:DOS/EICAR_Test_File、Trojan:Win32/Wacatac.B!ml。</summary>
    private static bool IsVendorName(string value) =>
        value.Contains(':') && value.Contains('/') && !value.Contains(' ');

    private static Dictionary<string, string> SplitProviders(string summary)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        if (string.IsNullOrWhiteSpace(summary)) return map;

        foreach (var part in summary.Split("; ", StringSplitOptions.RemoveEmptyEntries))
        {
            int colon = part.IndexOf(':');
            int paren = part.IndexOf(')');
            if (colon <= 0 || paren <= colon) continue;

            string provider = part[..colon].Trim();
            string detail = part[(paren + 1)..].Trim();
            if (detail.Length == 0) continue;
            if (detail is "clean" or "unsupported" or "unavailable" or "file_missing" or "timeout" or "error") continue;
            map.TryAdd(provider, detail);
        }
        return map;
    }

    private static string PlatformOf(string path)
    {
        string ext = Path.GetExtension(path ?? "").ToLowerInvariant();
        return ext switch
        {
            ".exe" or ".dll" or ".sys" or ".scr" or ".com" or ".pif" or ".ocx" or ".cpl" => "Win32",
            ".ps1" or ".vbs" or ".js" or ".jse" or ".wsf" or ".hta" or ".bat" or ".cmd" or ".jar" => "Script",
            ".doc" or ".docx" or ".xls" or ".xlsx" or ".ppt" or ".pptx" or ".pdf" or ".rtf" or ".one" => "Doc",
            ".zip" or ".rar" or ".7z" or ".tar" or ".gz" or ".cab" or ".iso" => "Archive",
            ".elf" or ".so" => "ELF",
            _ => "Win32"
        };
    }
}
