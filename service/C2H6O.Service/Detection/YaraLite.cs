using System.Text;
using System.Text.RegularExpressions;

namespace C2H6O.Service.Detection;

public sealed class RuleHit
{
    public string Rule { get; set; } = "";
    public string Severity { get; set; } = "medium";
    public int Score { get; set; } = 50;
    public string Detail { get; set; } = "";
    public string Description { get; set; } = "";
}

/// <summary>
/// A deliberately small YARA subset: text/hex strings (with ascii/wide/nocase),
/// and a condition built from `any/all/N of them`, `$id`, `not`, `and`, `or`,
/// `filesize`, `uint16(0)`. Enough for hand-written triage rules without
/// pulling in libyara; every rule file is re-read when its timestamp changes.
/// </summary>
public static class YaraLite
{
    public static readonly string RulesDir =
        Environment.GetEnvironmentVariable("C2H6O_RULES_DIR") ?? @"C:\C2H6O\rules";

    /// <summary>Editable rules win; the shipped copy stays as an immutable base.</summary>
    public static readonly string[] CandidateDirs =
    {
        RulesDir,
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "rules")),
        Path.Combine(AppContext.BaseDirectory, "rules")
    };
    private const int MaxScanBytes = 16 * 1024 * 1024;

    private sealed class RuleString
    {
        public string Id = "";
        public byte[] Pattern = Array.Empty<byte>();
        public byte[] Mask = Array.Empty<byte>(); // 0 = wildcard
        public List<(byte[] Pattern, byte[] Mask)> Alternates = new();
        public bool Wide;
        public bool Nocase;
    }

    private sealed class Rule
    {
        public string Name = "";
        public string Severity = "medium";
        public string Description = "";
        public List<RuleString> Strings = new();
        public string Condition = "";
        public int Score => Severity switch
        {
            "high" => 95,
            "low" => 25,
            _ => 55
        };
    }

    private static readonly object Gate = new();
    private static List<Rule> _rules = new();
    private static DateTime _stamp = DateTime.MinValue;

    public static int RuleCount
    {
        get { EnsureLoaded(); lock (Gate) return _rules.Count; }
    }

    public static string RulesVersion
    {
        get { EnsureLoaded(); lock (Gate) return _stamp == DateTime.MinValue ? "none" : _stamp.ToString("yyyy.MM.dd.HHmm"); }
    }

    /// <summary>
    /// Copies the shipped rules into the writable data directory once, so a
    /// user can add or tune rules without touching Program Files.
    /// </summary>
    public static void SeedEditable()
    {
        try
        {
            var shippedDirs = new[]
            {
                Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "rules")),
                Path.Combine(AppContext.BaseDirectory, "rules")
            };
            if (!shippedDirs.Any(System.IO.Directory.Exists)) return;
            System.IO.Directory.CreateDirectory(RulesDir);
            foreach (var shipped in shippedDirs.Where(System.IO.Directory.Exists))
            {
                foreach (var f in System.IO.Directory.EnumerateFiles(shipped, "*.yar"))
                {
                    string dest = Path.Combine(RulesDir, Path.GetFileName(f));
                    if (!File.Exists(dest)) File.Copy(f, dest);
                }
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log($"yara seed failed: {ex.Message}");
        }
    }

    public static List<RuleHit> Match(string path)
    {
        var hits = new List<RuleHit>();
        try
        {
            EnsureLoaded();
            List<Rule> rules;
            lock (Gate) rules = _rules;
            if (rules.Count == 0) return hits;

            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            int size = (int)Math.Min(fs.Length, MaxScanBytes);
            byte[] data = new byte[size];
            int read = 0;
            while (read < size)
            {
                int chunk = fs.Read(data, read, size - read);
                if (chunk <= 0) break;
                read += chunk;
            }
            if (read == 0) return hits;
            data = read == size ? data : data[..read];

            foreach (var rule in rules)
            {
                var matched = new HashSet<string>();
                foreach (var s in rule.Strings)
                {
                    if (s.Pattern.Length == 0) continue;
                    if (Contains(data, s)) matched.Add(s.Id);
                }
                if (Evaluate(rule.Condition, matched, rule.Strings, data.Length, data))
                {
                    hits.Add(new RuleHit
                    {
                        Rule = rule.Name,
                        Severity = rule.Severity,
                        Score = rule.Score,
                        Description = rule.Description,
                        Detail = rule.Description.Length > 0 ? rule.Description : string.Join(",", matched)
                    });
                }
            }
        }
        catch
        {
            // Unreadable file: rule matching simply yields nothing.
        }
        return hits;
    }

    private static bool Contains(byte[] data, RuleString s)
    {
        if (ContainsOne(data, s.Pattern, s.Mask, s.Nocase)) return true;
        foreach (var alt in s.Alternates)
            if (ContainsOne(data, alt.Pattern, alt.Mask, s.Nocase)) return true;
        return false;
    }

    private static bool ContainsOne(byte[] data, byte[] pattern, byte[] mask, bool nocase)
    {
        int n = pattern.Length;
        if (n == 0 || n > data.Length) return false;
        for (int i = 0; i <= data.Length - n; i++)
        {
            bool ok = true;
            for (int j = 0; j < n; j++)
            {
                if (mask[j] == 0) continue;
                byte got = data[i + j];
                byte want = pattern[j];
                if (nocase)
                {
                    got = (byte)char.ToLowerInvariant((char)got);
                    want = (byte)char.ToLowerInvariant((char)want);
                }
                if (got != want) { ok = false; break; }
            }
            if (ok) return true;
        }
        return false;
    }

    private static bool Evaluate(string condition, HashSet<string> matched, List<RuleString> strings, int fileSize, byte[] head)
    {
        string c = condition.Trim().TrimEnd('{', '}').Trim();
        if (c.Length == 0) return false;

        // "or" binds looser than "and", matching YARA's own precedence for the
        // subset we accept here.
        foreach (var part in Regex.Split(c, @"\s+or\s+"))
            if (EvaluateAnd(part, matched, strings, fileSize, head)) return true;
        return false;
    }

    private static bool EvaluateAnd(string expr, HashSet<string> matched, List<RuleString> strings, int fileSize, byte[] head)
    {
        foreach (var part in Regex.Split(expr, @"\s+and\s+"))
            if (!EvaluateAtom(part.Trim().Trim('(', ')'), matched, strings, fileSize, head)) return false;
        return true;
    }

    private static bool EvaluateAtom(string atom, HashSet<string> matched, List<RuleString> strings, int fileSize, byte[] head)
    {
        if (atom.Length == 0) return false;
        bool negate = false;
        if (atom.StartsWith("not ", StringComparison.Ordinal))
        {
            negate = true;
            atom = atom[4..].Trim();
        }

        bool result;
        if (atom.Equals("any of them", StringComparison.OrdinalIgnoreCase))
        {
            result = matched.Count > 0;
        }
        else if (atom.Equals("all of them", StringComparison.OrdinalIgnoreCase))
        {
            result = strings.Count > 0 && matched.Count == strings.Count;
        }
        else if (Regex.IsMatch(atom, @"^\d+\s+of\s+them$", RegexOptions.IgnoreCase))
        {
            int need = int.Parse(Regex.Match(atom, @"\d+").Value);
            result = matched.Count >= need;
        }
        else if (Regex.IsMatch(atom, @"^filesize\s*[<>]=?\s*\d+(KB|MB)?$", RegexOptions.IgnoreCase))
        {
            var m = Regex.Match(atom, @"^filesize\s*([<>]=?)\s*(\d+)(KB|MB)?$", RegexOptions.IgnoreCase);
            long limit = long.Parse(m.Groups[2].Value);
            string unit = m.Groups[3].Value.ToUpperInvariant();
            if (unit == "KB") limit *= 1024;
            if (unit == "MB") limit *= 1024 * 1024;
            result = m.Groups[1].Value switch
            {
                "<" => fileSize < limit,
                "<=" => fileSize <= limit,
                ">" => fileSize > limit,
                ">=" => fileSize >= limit,
                _ => false
            };
        }
        else if (Regex.IsMatch(atom, @"^uint(16|32)\(0\)\s*[=!]=\s*0x[0-9A-Fa-f]+$", RegexOptions.IgnoreCase))
        {
            result = false; // resolved by the caller-supplied header bytes below
            var m = Regex.Match(atom, @"^uint(16|32)\(0\)\s*([=!]=)\s*(0x[0-9A-Fa-f]+)$", RegexOptions.IgnoreCase);
            result = HeaderCompare(m.Groups[1].Value, m.Groups[2].Value, m.Groups[3].Value, head);
        }
        else if (atom.StartsWith('$'))
        {
            result = matched.Contains(atom);
        }
        else
        {
            result = false;
        }
        return negate ? !result : result;
    }

    private static bool HeaderCompare(string bits, string op, string hex, byte[] head)
    {
        if (head.Length < 4) return false;
        long value = bits == "16"
            ? BitConverter.ToUInt16(head, 0)
            : BitConverter.ToUInt32(head, 0);
        long want = Convert.ToInt64(hex, 16);
        return op == "==" ? value == want : value != want;
    }

    private static void EnsureLoaded()
    {
        lock (Gate)
        {
            DateTime stamp = DateTime.MinValue;
            try
            {
                foreach (var dir in CandidateDirs)
                {
                    if (!System.IO.Directory.Exists(dir)) continue;
                    foreach (var f in System.IO.Directory.EnumerateFiles(dir, "*.yar"))
                    {
                        var t = File.GetLastWriteTimeUtc(f);
                        if (t > stamp) stamp = t;
                    }
                }
            }
            catch { }

            if (stamp == _stamp && _rules.Count > 0) return;
            var rules = new List<Rule>();
            try
            {
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var dir in CandidateDirs)
                {
                    if (!System.IO.Directory.Exists(dir)) continue;
                    foreach (var f in System.IO.Directory.EnumerateFiles(dir, "*.yar"))
                    {
                        foreach (var rule in ParseFile(f))
                            if (names.Add(rule.Name)) rules.Add(rule);
                    }
                }
            }
            catch (Exception ex)
            {
                DriverClient.Log($"yara load failed: {ex.Message}");
            }
            _rules = rules;
            _stamp = stamp;
            DriverClient.Log($"yara rules loaded: {rules.Count} from {string.Join(",", CandidateDirs.Where(System.IO.Directory.Exists))}");
        }
    }

    private static IEnumerable<Rule> ParseFile(string path)
    {
        string text = File.ReadAllText(path, Encoding.UTF8);
        var results = new List<Rule>();
        var decl = new Regex(@"rule\s+([A-Za-z0-9_]+)\s*(?::[^{]*)?\{", RegexOptions.Multiline);
        foreach (Match m in decl.Matches(text))
        {
            int start = m.Index + m.Length;
            int depth = 1;
            int i = start;
            while (i < text.Length && depth > 0)
            {
                if (text[i] == '{') depth++;
                else if (text[i] == '}') depth--;
                i++;
            }
            string body = text[start..Math.Max(start, i - 1)];
            var rule = new Rule { Name = m.Groups[1].Value };

            int condIdx = body.IndexOf("condition:", StringComparison.OrdinalIgnoreCase);
            int strIdx = body.IndexOf("strings:", StringComparison.OrdinalIgnoreCase);
            string meta = condIdx > 0 ? body[..(strIdx > 0 ? strIdx : condIdx)] : body[..Math.Min(body.Length, 300)];

            foreach (Match mm in Regex.Matches(meta, @"(severity|description)\s*=\s*""([^""]*)"""))
            {
                if (mm.Groups[1].Value == "severity") rule.Severity = mm.Groups[2].Value.ToLowerInvariant();
                else rule.Description = mm.Groups[2].Value;
            }

            if (strIdx > 0)
            {
                string strBlock = condIdx > strIdx ? body[(strIdx + 8)..condIdx] : body[(strIdx + 8)..];
                foreach (Match sm in Regex.Matches(strBlock, @"\$([A-Za-z0-9_]+)\s*=\s*(""([^""]*)""|\{([^}]*)\})([^\r\n]*)"))
                {
                    var rs = new RuleString { Id = "$" + sm.Groups[1].Value };
                    string flags = sm.Groups[5].Value.ToLowerInvariant();
                    if (flags.Contains("nocase")) rs.Nocase = true;
                    if (sm.Groups[3].Success)
                    {
                        rs.Pattern = Encoding.Latin1.GetBytes(sm.Groups[3].Value);
                        rs.Mask = Enumerable.Repeat((byte)1, rs.Pattern.Length).ToArray();
                    }
                    else
                    {
                        var tokens = sm.Groups[4].Value.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries);
                        var bytes = new List<byte>();
                        var mask = new List<byte>();
                        foreach (var tk in tokens)
                        {
                            if (tk == "??" || tk == "?")
                            {
                                bytes.Add(0);
                                mask.Add(0);
                            }
                            else if (tk.Length == 2 && byte.TryParse(tk, System.Globalization.NumberStyles.HexNumber, null, out byte b))
                            {
                                bytes.Add(b);
                                mask.Add(1);
                            }
                        }
                        rs.Pattern = bytes.ToArray();
                        rs.Mask = mask.ToArray();
                    }
                    if (flags.Contains("wide"))
                    {
                        var wide = new List<byte>();
                        var wmask = new List<byte>();
                        foreach (var b in rs.Pattern) { wide.Add(b); wide.Add(0); }
                        foreach (var mk in rs.Mask) { wmask.Add(mk); wmask.Add(mk); }
                        rs.Alternates.Add((wide.ToArray(), wmask.ToArray()));
                        rs.Wide = true;
                    }
                    if (rs.Pattern.Length > 0) rule.Strings.Add(rs);
                }
            }

            if (condIdx > 0) rule.Condition = body[(condIdx + 10)..].Trim();
            if (rule.Condition.Length > 0 && rule.Strings.Count > 0) results.Add(rule);
        }
        return results;
    }
}
