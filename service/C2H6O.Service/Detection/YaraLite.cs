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
/// Compiled, bounded YARA subset used by the local scanner. Supported conditions:
/// boolean parentheses/not/and/or, any/all/N of them, N of ($id*), filesize and
/// uint16/uint32(0). Literal strings are searched together with two Aho-Corasick
/// automatons (case-sensitive and ASCII-insensitive); wildcard hex strings use a
/// fixed anchor followed by full mask verification.
/// </summary>
public static class YaraLite
{
    public static readonly string RulesDir =
        Environment.GetEnvironmentVariable("C2H6O_RULES_DIR") ?? @"C:\C2H6O\rules";

    public static readonly string[] CandidateDirs =
    {
        RulesDir,
        Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "rules")),
        Path.Combine(AppContext.BaseDirectory, "rules")
    };

    private sealed class RuleString
    {
        public string Id = "";
        public bool Nocase;
        public List<(byte[] Pattern, byte[] Mask)> Variants = new();
    }

    private sealed class Rule
    {
        public string Name = "";
        public string Severity = "medium";
        public string Description = "";
        public List<RuleString> Strings = new();
        public Func<ConditionContext, bool> Condition = _ => false;
        public int Score => Severity switch { "high" => 95, "low" => 25, _ => 55 };
    }

    private sealed class SearchEntry
    {
        public RuleString Owner = null!;
        public byte[] Pattern = Array.Empty<byte>();
        public byte[] Mask = Array.Empty<byte>();
        public byte[] Anchor = Array.Empty<byte>();
        public int AnchorOffset;
    }

    private sealed class Node
    {
        public int[] Next = CreateTransitions();
        public int Fail;
        public List<SearchEntry>? Outputs;
        private static int[] CreateTransitions()
        {
            var next = new int[256];
            Array.Fill(next, -1);
            return next;
        }
    }

    private sealed class Machine
    {
        private readonly List<Node> _nodes = new() { new Node() };
        private readonly bool _foldCase;

        public Machine(bool foldCase) { _foldCase = foldCase; }
        private byte Fold(byte b) => _foldCase ? AsciiLower(b) : b;

        public void Add(byte[] anchor, SearchEntry entry)
        {
            int state = 0;
            foreach (byte raw in anchor)
            {
                byte b = Fold(raw);
                int next = _nodes[state].Next[b];
                if (next < 0)
                {
                    next = _nodes.Count;
                    _nodes.Add(new Node());
                    _nodes[state].Next[b] = next;
                }
                state = next;
            }
            (_nodes[state].Outputs ??= new List<SearchEntry>()).Add(entry);
        }

        public void Build()
        {
            var queue = new Queue<int>();
            for (int b = 0; b < 256; b++)
            {
                int next = _nodes[0].Next[b];
                if (next >= 0) queue.Enqueue(next);
            }
            while (queue.Count > 0)
            {
                int state = queue.Dequeue();
                var node = _nodes[state];
                for (int b = 0; b < 256; b++)
                {
                    int next = node.Next[b];
                    if (next < 0) continue;
                    queue.Enqueue(next);
                    int fail = node.Fail;
                    while (fail > 0 && _nodes[fail].Next[b] < 0) fail = _nodes[fail].Fail;
                    int fallback = _nodes[fail].Next[b];
                    _nodes[next].Fail = fallback >= 0 && fallback != next ? fallback : 0;
                    var inherited = _nodes[_nodes[next].Fail].Outputs;
                    if (inherited is { Count: > 0 })
                        (_nodes[next].Outputs ??= new List<SearchEntry>()).AddRange(inherited);
                }
            }
        }

        public void Scan(ReadOnlySpan<byte> data, HashSet<RuleString> matched)
        {
            int state = 0;
            for (int i = 0; i < data.Length; i++)
            {
                byte b = Fold(data[i]);
                while (state > 0 && _nodes[state].Next[b] < 0) state = _nodes[state].Fail;
                int next = _nodes[state].Next[b];
                state = next >= 0 ? next : 0;
                var outputs = _nodes[state].Outputs;
                if (outputs == null) continue;
                foreach (var entry in outputs)
                {
                    if (matched.Contains(entry.Owner)) continue;
                    int end = i + 1;
                    // AnchorOffset stores anchorStart + anchorLength - 1.
                    int start = end - entry.AnchorOffset - 1;
                    if (start >= 0 && Verify(data, start, entry)) matched.Add(entry.Owner);
                }
            }
        }

        private bool Verify(ReadOnlySpan<byte> data, int start, SearchEntry entry)
        {
            if (start < 0 || start + entry.Pattern.Length > data.Length) return false;
            for (int j = 0; j < entry.Pattern.Length; j++)
            {
                if (entry.Mask[j] == 0) continue;
                if (Fold(data[start + j]) != Fold(entry.Pattern[j])) return false;
            }
            return true;
        }
    }

    private sealed class ConditionContext
    {
        public HashSet<RuleString> Matched = new();
        public long FileSize;
        public byte[] Head = Array.Empty<byte>();
        public List<RuleString> Strings = new();
        public int Count(string id)
        {
            if (id.EndsWith('*'))
            {
                string prefix = id[..^1];
                return Strings.Count(s => s.Id.StartsWith(prefix, StringComparison.Ordinal) && Matched.Contains(s));
            }
            return Strings.Count(s => s.Id == id && Matched.Contains(s));
        }
    }

    private sealed class ConditionParser
    {
        private readonly List<string> _tokens;
        private int _at;

        public ConditionParser(string text)
        {
            _tokens = Tokenize(text);
        }

        public Func<ConditionContext, bool> Parse()
        {
            var result = Or();
            if (_at != _tokens.Count) throw new FormatException("unexpected token " + Peek());
            return result;
        }

        private Func<ConditionContext, bool> Or()
        {
            var left = And();
            while (Take("or"))
            {
                var right = And();
                var previous = left;
                left = c => previous(c) || right(c);
            }
            return left;
        }

        private Func<ConditionContext, bool> And()
        {
            var left = Unary();
            while (Take("and"))
            {
                var right = Unary();
                var previous = left;
                left = c => previous(c) && right(c);
            }
            return left;
        }

        private Func<ConditionContext, bool> Unary()
        {
            if (Take("not"))
            {
                var inner = Unary();
                return c => !inner(c);
            }
            return Primary();
        }

        private Func<ConditionContext, bool> Primary()
        {
            if (Take("("))
            {
                var inner = Or();
                Expect(")");
                return inner;
            }
            if (Take("any"))
            {
                Expect("of"); Expect("them");
                return c => c.Strings.Any(s => c.Matched.Contains(s));
            }
            if (Take("all"))
            {
                Expect("of"); Expect("them");
                return c => c.Strings.Count > 0 && c.Strings.All(s => c.Matched.Contains(s));
            }
            if (Take("filesize"))
            {
                string op = Next();
                long limit = Number(Next());
                if (Take("kb")) limit *= 1024;
                else if (Take("mb")) limit *= 1024 * 1024;
                return c => Compare(c.FileSize, op, limit);
            }
            if (Peek() is "uint16" or "uint32")
            {
                int bits = Next() == "uint16" ? 16 : 32;
                Expect("("); Expect("0"); Expect(")");
                string op = Next();
                long want = Number(Next());
                return c => Header(c.Head, bits, op, want);
            }
            if (long.TryParse(Peek(), out long count))
            {
                Next(); Expect("of");
                if (Take("them")) return c => c.Matched.Count(s => c.Strings.Contains(s)) >= count;
                Expect("(");
                var ids = new List<string>();
                while (!Take(")"))
                {
                    string id = Next();
                    if (!id.StartsWith('$')) throw new FormatException("expected string id");
                    ids.Add(id);
                    Take(",");
                }
                return c => ids.Sum(c.Count) >= count;
            }
            string atom = Next();
            if (atom.StartsWith('$')) return c => c.Count(atom) > 0;
            throw new FormatException("unsupported atom " + atom);
        }

        private string Peek() => _at < _tokens.Count ? _tokens[_at].ToLowerInvariant() : "<eof>";
        private string Next() => _at < _tokens.Count ? _tokens[_at++].ToLowerInvariant() : throw new FormatException("unexpected eof");
        private bool Take(string value)
        {
            if (_at >= _tokens.Count || !_tokens[_at].Equals(value, StringComparison.OrdinalIgnoreCase)) return false;
            _at++;
            return true;
        }
        private void Expect(string value)
        {
            if (!Take(value)) throw new FormatException($"expected {value}, got {Peek()}");
        }
        private static long Number(string token) => token.StartsWith("0x")
            ? Convert.ToInt64(token, 16)
            : long.Parse(token);
        private static bool Compare(long value, string op, long want) => op switch
        {
            "<" => value < want, "<=" => value <= want, ">" => value > want,
            ">=" => value >= want, "==" => value == want, "!=" => value != want, _ => false
        };
        private static bool Header(byte[] data, int bits, string op, long want)
        {
            if (data.Length < bits / 8) return false;
            long value = bits == 16 ? BitConverter.ToUInt16(data, 0) : BitConverter.ToUInt32(data, 0);
            return Compare(value, op, want);
        }

        private static List<string> Tokenize(string text)
        {
            var tokens = new List<string>();
            var regex = new Regex(@"\s*(0x[0-9A-Fa-f]+|\d+|\$[A-Za-z0-9_]+\*?|\(|\)|,|==|!=|<=|>=|<|>|[A-Za-z_][A-Za-z0-9_]*)", RegexOptions.Compiled);
            int at = 0;
            while (at < text.Length)
            {
                if (string.IsNullOrWhiteSpace(text[at..])) break;
                var match = regex.Match(text, at);
                if (!match.Success || match.Index != at) throw new FormatException("bad condition token");
                tokens.Add(match.Groups[1].Value);
                at = match.Index + match.Length;
            }
            return tokens;
        }
    }

    private static readonly object Gate = new();
    private static List<Rule> _rules = new();
    private static Machine _exact = new(false);
    private static Machine _nocase = new(true);
    private static string _fingerprint = "";
    private static DateTime _stamp = DateTime.MinValue;
    private static DateTime _nextCheck = DateTime.MinValue;

    public static int RuleCount { get { EnsureLoaded(); lock (Gate) return _rules.Count; } }
    public static string RulesVersion
    {
        get { EnsureLoaded(); lock (Gate) return _stamp == DateTime.MinValue ? "none" : _stamp.ToString("yyyy.MM.dd.HHmm"); }
    }

    private static bool FilesEqual(string a, string b)
    {
        try
        {
            var fa = new FileInfo(a);
            var fb = new FileInfo(b);
            if (fa.Length != fb.Length) return false;
            return File.ReadAllBytes(a).AsSpan().SequenceEqual(File.ReadAllBytes(b));
        }
        catch (Exception) { return false; }
    }

    public static void SeedEditable()
    {
        try
        {
            var shippedDirs = new[]
            {
                Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "rules")),
                Path.Combine(AppContext.BaseDirectory, "rules")
            };
            if (!shippedDirs.Any(Directory.Exists)) return;
            Directory.CreateDirectory(RulesDir);
            foreach (var shipped in shippedDirs.Where(Directory.Exists))
                foreach (var file in Directory.EnumerateFiles(shipped, "*.yar"))
                {
                    string dest = Path.Combine(RulesDir, Path.GetFileName(file));
                    // 安装包内随版本更新的规则要覆盖旧副本；C:\\C2H6O\\rules 里用户自建的
                    // 额外 .yar 仍会保留（只覆盖安装包自带的同名文件）。
                    if (!File.Exists(dest) || !FilesEqual(file, dest))
                        File.Copy(file, dest, overwrite: true);
                }
        }
        catch (Exception ex) { DriverClient.Log($"yara seed failed: {ex.Message}"); }
    }

    public static List<RuleHit> Match(string path)
    {
        try { return Match(ScanContent.Load(path, computeHash: false)); }
        catch { return new List<RuleHit>(); }
    }

    public static List<RuleHit> Match(ScanContent content)
    {
        var hits = new List<RuleHit>();
        try
        {
            EnsureLoaded();
            List<Rule> rules;
            Machine exact, nocase;
            lock (Gate) { rules = _rules; exact = _exact; nocase = _nocase; }
            if (rules.Count == 0 || content.Bytes.Length == 0) return hits;

            var matched = new HashSet<RuleString>();
            exact.Scan(content.Bytes, matched);
            nocase.Scan(content.Bytes, matched);
            foreach (var rule in rules)
            {
                var context = new ConditionContext
                {
                    Matched = matched,
                    FileSize = content.Length,
                    Head = content.Bytes,
                    Strings = rule.Strings
                };
                if (!rule.Condition(context)) continue;
                var names = rule.Strings.Where(s => matched.Contains(s)).Select(s => s.Id);
                hits.Add(new RuleHit
                {
                    Rule = rule.Name,
                    Severity = rule.Severity,
                    Score = rule.Score,
                    Description = rule.Description,
                    Detail = rule.Description.Length > 0 ? rule.Description : string.Join(",", names)
                });
            }
        }
        catch (Exception ex) { DriverClient.Log("yara match failed: " + ex.Message); }
        return hits;
    }

    private static byte AsciiLower(byte b) => b is >= 65 and <= 90 ? (byte)(b + 32) : b;

    private static void EnsureLoaded()
    {
        if (DateTime.UtcNow < _nextCheck) return;
        string fingerprint = "";
        DateTime stamp = DateTime.MinValue;
        try
        {
            var parts = new List<string>();
            foreach (var dir in CandidateDirs)
            {
                if (!Directory.Exists(dir)) continue;
                foreach (var file in Directory.EnumerateFiles(dir, "*.yar").OrderBy(x => x, StringComparer.OrdinalIgnoreCase))
                {
                    var info = new FileInfo(file);
                    stamp = stamp > info.LastWriteTimeUtc ? stamp : info.LastWriteTimeUtc;
                    parts.Add($"{file}:{info.Length}:{info.LastWriteTimeUtc.Ticks}");
                }
            }
            fingerprint = string.Join(";", parts);
        }
        catch { }

        lock (Gate)
        {
            _nextCheck = DateTime.UtcNow.AddSeconds(2);
            if (fingerprint == _fingerprint && _rules.Count > 0) return;
            var rules = new List<Rule>();
            try
            {
                var names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (var dir in CandidateDirs)
                {
                    if (!Directory.Exists(dir)) continue;
                    foreach (var file in Directory.EnumerateFiles(dir, "*.yar"))
                        foreach (var rule in ParseFile(file))
                            if (names.Add(rule.Name)) rules.Add(rule);
                }
            }
            catch (Exception ex) { DriverClient.Log($"yara load failed: {ex.Message}"); }

            var exact = new Machine(false);
            var nocase = new Machine(true);
            foreach (var rule in rules)
                foreach (var ruleString in rule.Strings)
                    foreach (var variant in ruleString.Variants)
                    {
                        var entry = CreateEntry(ruleString, variant.Pattern, variant.Mask);
                        if (entry == null) continue;
                        var machine = ruleString.Nocase ? nocase : exact;
                        machine.Add(entry.Anchor, entry);
                    }
            exact.Build(); nocase.Build();
            _rules = rules; _exact = exact; _nocase = nocase;
            _fingerprint = fingerprint; _stamp = stamp;
            DriverClient.Log($"yara rules compiled: {rules.Count} from {string.Join(",", CandidateDirs.Where(Directory.Exists))}");
        }
    }

    private static SearchEntry? CreateEntry(RuleString owner, byte[] pattern, byte[] mask)
    {
        int bestStart = -1, bestLength = 0, start = -1, length = 0;
        for (int i = 0; i <= pattern.Length; i++)
        {
            if (i < pattern.Length && mask[i] != 0)
            {
                if (start < 0) start = i;
                length++;
                if (length > bestLength) { bestStart = start; bestLength = length; }
            }
            else { start = -1; length = 0; }
        }
        if (bestLength <= 0) return null;
        // Store anchorStart + anchorLength - 1. At runtime i is the anchor's last
        // byte, so full pattern start = i - storedOffset.
        var anchor = new byte[bestLength];
        Array.Copy(pattern, bestStart, anchor, 0, bestLength);
        return new SearchEntry
        {
            Owner = owner, Pattern = pattern, Mask = mask, Anchor = anchor,
            AnchorOffset = bestStart + bestLength - 1
        };
    }

    private static IEnumerable<Rule> ParseFile(string path)
    {
        string text = File.ReadAllText(path, Encoding.UTF8);
        var results = new List<Rule>();
        var declarations = new Regex(@"rule\s+([A-Za-z0-9_]+)\s*(?::[^{]*)?\{", RegexOptions.Multiline);
        foreach (Match declaration in declarations.Matches(text))
        {
            int start = declaration.Index + declaration.Length;
            int depth = 1, at = start;
            while (at < text.Length && depth > 0)
            {
                if (text[at] == '{') depth++;
                else if (text[at] == '}') depth--;
                at++;
            }
            string body = text[start..Math.Max(start, at - 1)];
            var rule = new Rule { Name = declaration.Groups[1].Value };
            int conditionAt = body.IndexOf("condition:", StringComparison.OrdinalIgnoreCase);
            int stringsAt = body.IndexOf("strings:", StringComparison.OrdinalIgnoreCase);
            string meta = conditionAt > 0 ? body[..(stringsAt > 0 ? stringsAt : conditionAt)] : body[..Math.Min(body.Length, 300)];
            foreach (Match item in Regex.Matches(meta, @"(severity|description)\s*=\s*""([^""]*)"""))
            {
                if (item.Groups[1].Value == "severity") rule.Severity = item.Groups[2].Value.ToLowerInvariant();
                else rule.Description = item.Groups[2].Value;
            }
            if (stringsAt > 0)
            {
                string block = conditionAt > stringsAt ? body[(stringsAt + 8)..conditionAt] : body[(stringsAt + 8)..];
                foreach (Match item in Regex.Matches(block, @"\$([A-Za-z0-9_]+)\s*=\s*(""([^""]*)""|\{([^}]*)\})([^\r\n]*)"))
                {
                    var ruleString = new RuleString { Id = "$" + item.Groups[1].Value };
                    string flags = item.Groups[5].Value.ToLowerInvariant();
                    ruleString.Nocase = flags.Contains("nocase");
                    byte[] pattern;
                    byte[] mask;
                    if (item.Groups[3].Success)
                    {
                        pattern = Encoding.Latin1.GetBytes(Unescape(item.Groups[3].Value));
                        mask = Enumerable.Repeat((byte)1, pattern.Length).ToArray();
                    }
                    else
                    {
                        var bytes = new List<byte>(); var bits = new List<byte>();
                        foreach (string token in item.Groups[4].Value.Split(new[] { ' ', '\t', '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                        {
                            if (token is "??" or "?") { bytes.Add(0); bits.Add(0); }
                            else if (token.Length == 2 && byte.TryParse(token, System.Globalization.NumberStyles.HexNumber, null, out byte b))
                            { bytes.Add(b); bits.Add(1); }
                        }
                        pattern = bytes.ToArray(); mask = bits.ToArray();
                    }
                    if (pattern.Length == 0) continue;
                    bool wide = flags.Contains("wide");
                    bool ascii = flags.Contains("ascii") || !wide;
                    if (ascii) ruleString.Variants.Add((pattern, mask));
                    if (wide)
                    {
                        var widePattern = new List<byte>(); var wideMask = new List<byte>();
                        for (int i = 0; i < pattern.Length; i++)
                        {
                            widePattern.Add(pattern[i]); widePattern.Add(0);
                            wideMask.Add(mask[i]); wideMask.Add(mask[i]);
                        }
                        ruleString.Variants.Add((widePattern.ToArray(), wideMask.ToArray()));
                    }
                    if (ruleString.Variants.Count > 0) rule.Strings.Add(ruleString);
                }
            }
            if (conditionAt <= 0 || rule.Strings.Count == 0) continue;
            string condition = body[(conditionAt + 10)..].Trim();
            try { rule.Condition = new ConditionParser(condition).Parse(); }
            catch (Exception ex)
            {
                DriverClient.Log($"yara rule rejected: {rule.Name}: {ex.Message}");
                continue;
            }
            results.Add(rule);
        }
        return results;
    }

    private static string Unescape(string text)
    {
        var output = new StringBuilder(text.Length);
        for (int i = 0; i < text.Length; i++)
        {
            if (text[i] != '\\' || i + 1 >= text.Length) { output.Append(text[i]); continue; }
            char next = text[++i];
            if (next == 'x' && i + 2 < text.Length && byte.TryParse(text.AsSpan(i + 1, 2), System.Globalization.NumberStyles.HexNumber, null, out byte b))
            { output.Append((char)b); i += 2; }
            else output.Append(next switch { 'n' => '\n', 'r' => '\r', 't' => '\t', _ => next });
        }
        return output.ToString();
    }
}

