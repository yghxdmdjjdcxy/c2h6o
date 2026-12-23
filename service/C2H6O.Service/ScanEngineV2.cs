using System.Diagnostics;
using System.Text;
using C2H6O.Service.Detection;

namespace C2H6O.Service;

/// <summary>Static engine v2: shared-content pipeline and evidence-aware early exits.</summary>
public static partial class ScanEngine
{
    public const string EngineVersion = "static-v2.0";
    private static SignaturePack? _indexedPack;
    private static IReadOnlyDictionary<string, HashSignature> _hashIndex =
        new Dictionary<string, HashSignature>(StringComparer.OrdinalIgnoreCase);

    public static ScanReport ScanFile(string path, string? knownHash = null, bool includeDefender = true,
        bool includeMl = true, bool includeRules = true)
    {
        var watch = Stopwatch.StartNew();
        var pack = GetPack();
        var report = new ScanReport
        {
            Path = path,
            Sha256 = knownHash ?? "",
            SignatureVersion = pack.Version,
            EngineVersion = EngineVersion,
            FallbackActive = true
        };

        ScanReport Done()
        {
            report.LocalScanMs = Math.Round(watch.Elapsed.TotalMilliseconds, 3);
            DriverClient.Log($"local scan {path} sha256={report.Sha256} verdict={report.Verdict} score={report.Score} ml={report.MlScore} rules={report.RuleHits.Count} sig={pack.Version} engine={EngineVersion} ms={report.LocalScanMs:F2} defender={_defenderStatus}");
            return report;
        }

        if (!File.Exists(path))
        {
            report.Verdict = ScanVerdict.Unknown;
            report.Results.Add(new ScanProviderResult { Provider = "file", Verdict = ScanVerdict.Unknown, Detail = "file_missing" });
            return Done();
        }

        try
        {
            // One pass computes an absent hash and fills the common buffer. If the
            // caller already has a hash, only the bounded provider prefix is read.
            var content = ScanContent.Load(path, knownHash, computeHash: true);
            report.Sha256 = content.Sha256;
            report.ContentBytes = content.Bytes.LongLength;
            var hashes = GetHashIndex(pack);
            if (hashes.TryGetValue(report.Sha256, out var hashHit))
            {
                report.Results.Add(new ScanProviderResult
                {
                    Provider = "hash", Verdict = ToVerdict(hashHit.Verdict),
                    Score = hashHit.Score, Detail = hashHit.Name
                });
                if (hashHit.Verdict.Equals("malicious", StringComparison.OrdinalIgnoreCase) ||
                    hashHit.Verdict.Equals("clean", StringComparison.OrdinalIgnoreCase))
                {
                    report.Score = hashHit.Score;
                    report.Verdict = ToVerdict(hashHit.Verdict);
                    return Done();
                }
            }

            // Exact built-in strings do not need cloud, Defender or model support.
            string? builtin = BuiltInSignatureScan(content);
            if (builtin != null)
            {
                report.Results.Add(new ScanProviderResult
                {
                    Provider = "signature", Verdict = ScanVerdict.Malicious, Score = 100, Detail = builtin
                });
                report.Score = 100;
                report.Verdict = ScanVerdict.Malicious;
                return Done();
            }

            var patternHit = PatternScan(content, pack.Patterns);
            if (patternHit != null) report.Results.Add(patternHit);

            // PE and model share both bytes and the parsed feature object.
            var features = PeReader.Read(content.Bytes, content.Length);
            var peHit = PeScan(features, content.Length, pack.Pe);
            if (peHit != null) report.Results.Add(peHit);

            if (includeRules)
            {
                report.RulesVersion = YaraLite.RulesVersion;
                foreach (var hit in YaraLite.Match(content))
                {
                    report.RuleHits.Add(hit.Rule);
                    report.Results.Add(new ScanProviderResult
                    {
                        Provider = "rule",
                        Verdict = hit.Severity == "high" ? ScanVerdict.Malicious
                            : hit.Severity == "low" ? ScanVerdict.Clean
                            : ScanVerdict.Suspicious,
                        Score = hit.Score,
                        Detail = $"{hit.Rule} ({hit.Severity}) {hit.Detail}"
                    });
                }
            }

            if (includeMl)
            {
                var ml = MlModel.Score(features);
                report.MlScore = ml.Score;
                report.MlModel = ml.ModelVersion;
                report.Results.Add(new ScanProviderResult
                {
                    Provider = "ml", Verdict = ml.Score >= 65 ? ScanVerdict.Suspicious : ScanVerdict.Clean,
                    Score = ml.Score,
                    Detail = $"{ml.ModelVersion} p={ml.Probability:F2} top={string.Join("+", ml.TopFeatures)} {ml.Features}"
                });
            }

            var cloud = CloudLookup.TryLookup(report.Sha256);
            if (cloud != null)
                report.Results.Add(new ScanProviderResult
                {
                    Provider = "cloud", Verdict = ToVerdict(cloud.Verdict), Score = cloud.Score,
                    Detail = cloud.Detail, Analysis = cloud.Analysis
                });

            RefreshHealth();
            report.DefenderAvailable = _defenderAvailable;
            if (includeDefender && _defenderAvailable && !EnvironmentVariableOff("C2H6O_DEFENDER_ENABLED"))
            {
                string defender = DefenderScanRaw(path);
                report.Results.Add(new ScanProviderResult
                {
                    Provider = "defender",
                    Verdict = IsThreatText(defender) ? ScanVerdict.Malicious : defender == "clean" ? ScanVerdict.Clean : ScanVerdict.Unknown,
                    Score = IsThreatText(defender) ? 100 : 0,
                    Detail = defender
                });
            }

            report.Score = report.Results.Count == 0 ? 0 : report.Results.Max(r => r.Score);
            bool malicious = report.Results.Any(r => r.Verdict == ScanVerdict.Malicious);
            bool peSuspicious = report.Results.Any(r => r.Provider == "pe" && r.Score >= pack.Pe.SuspiciousThreshold);
            bool suspicious = report.Results.Any(r => r.Verdict == ScanVerdict.Suspicious) || peSuspicious;
            bool clean = report.Results.Any(r => r.Verdict == ScanVerdict.Clean);
            report.Verdict = malicious ? ScanVerdict.Malicious : suspicious ? ScanVerdict.Suspicious : clean ? ScanVerdict.Clean : ScanVerdict.Unknown;
            return Done();
        }
        catch (Exception ex)
        {
            DriverClient.Log($"local scan failed {path}: {ex.Message}");
            report.Verdict = ScanVerdict.Unknown;
            report.Results.Add(new ScanProviderResult { Provider = "engine", Verdict = ScanVerdict.Unknown, Detail = "scan_error: " + ex.Message });
            return Done();
        }
    }

    private static IReadOnlyDictionary<string, HashSignature> GetHashIndex(SignaturePack pack)
    {
        if (ReferenceEquals(_indexedPack, pack)) return _hashIndex;
        lock (PackGate)
        {
            if (ReferenceEquals(_indexedPack, pack)) return _hashIndex;
            var index = new Dictionary<string, HashSignature>(StringComparer.OrdinalIgnoreCase);
            foreach (var hash in pack.Hashes)
                if (!string.IsNullOrWhiteSpace(hash.Sha256)) index[hash.Sha256] = hash;
            _hashIndex = index;
            _indexedPack = pack;
            return _hashIndex;
        }
    }

    private static string? BuiltInSignatureScan(ScanContent content)
    {
        var head = content.Bytes.AsSpan(0, Math.Min(8192, content.Bytes.Length));
        if (ContainsIgnoreCase(head, "EICAR-STANDARD-ANTIVIRUS-TEST-FILE") ||
            ContainsIgnoreCase(head, "E\0I\0C\0A\0R\0-\0S\0T\0A\0N\0D\0A\0R\0D\0-\0A\0N\0T\0I\0V\0I\0R\0U\0S\0-\0T\0E\0S\0T\0-\0F\0I\0L\0E\0"))
            return "local_signature: EICAR test string";
        return null;
    }

    private static ScanProviderResult? PatternScan(ScanContent content, List<PatternSignature> patterns)
    {
        var weak = new List<PatternSignature>();
        foreach (var pattern in patterns)
        {
            if (string.IsNullOrEmpty(pattern.Ascii)) continue;
            int cap = Math.Max(1, Math.Min(pattern.MaxBytes, content.Bytes.Length));
            var span = content.Bytes.AsSpan(0, cap);
            if (!ContainsIgnoreCase(span, pattern.Ascii) && !ContainsIgnoreCase(span, ToWide(pattern.Ascii))) continue;
            var verdict = ToVerdict(pattern.Verdict);
            if (verdict == ScanVerdict.Malicious || pattern.Score > 35)
                return new ScanProviderResult { Provider = "pattern", Verdict = verdict, Score = pattern.Score, Detail = pattern.Name };
            if (verdict == ScanVerdict.Suspicious) weak.Add(pattern);
        }

        // EncodedCommand, DownloadString and Invoke-Expression are common in
        // documentation and administration. One token is telemetry, not a verdict;
        // two independent tokens form a useful low-severity combination.
        if (weak.Count >= 2)
            return new ScanProviderResult
            {
                Provider = "pattern", Verdict = ScanVerdict.Suspicious,
                Score = Math.Min(45, weak.Max(p => p.Score) + 5 * (weak.Count - 1)),
                Detail = "combined script indicators: " + string.Join(" + ", weak.Select(p => p.Name))
            };
        return null;
    }

    private static ScanProviderResult? PeScan(PeFeatures f, long fileLength, PePolicy policy)
    {
        if (!f.IsPe) return null;
        int score = 0;
        var reasons = new List<string>();
        if (f.EntryPointZero) { score += 5; reasons.Add("entry=0"); }
        if (f.SizeOfImageZero) { score += 10; reasons.Add("SizeOfImage=0"); }
        if (f.TimestampZero) { score += 3; reasons.Add("timestamp=0"); }
        if (f.SectionCount > 96) { score += 10; reasons.Add($"sections={f.SectionCount}"); }
        if (f.WritableExecutableSections > 0)
        {
            score += policy.RwxSectionScore * Math.Min(2, f.WritableExecutableSections);
            reasons.Add($"RWX sections={f.WritableExecutableSections}");
        }
        if (f.MaxSectionEntropy >= 7.2) { score += policy.HighEntropyScore; reasons.Add($"high entropy={f.MaxSectionEntropy:F2}"); }
        if (f.EntryOutsideSection) { score += policy.EntryOutsideSectionScore; reasons.Add("entry outside sections"); }
        if (f.OverlayRatio * fileLength > 1024 * 1024)
        {
            score += policy.OverlayScore;
            reasons.Add($"overlay={f.OverlayRatio:P0}");
        }
        if (score < 1) return null;
        return new ScanProviderResult
        {
            Provider = "pe", Verdict = score >= policy.SuspiciousThreshold ? ScanVerdict.Suspicious : ScanVerdict.Unknown,
            Score = Math.Min(100, score), Detail = $"machine=0x{f.Machine:x}; " + string.Join(", ", reasons.Take(6))
        };
    }

    private static bool EnvironmentVariableOff(string name) =>
        Environment.GetEnvironmentVariable(name) is "0" or "false" or "off";

    private static string ToWide(string text) => string.Concat(text.Select(c => c + "\0"));

    private static bool ContainsIgnoreCase(ReadOnlySpan<byte> data, string text) =>
        ContainsIgnoreCase(data, Encoding.Latin1.GetBytes(text));

    private static bool ContainsIgnoreCase(ReadOnlySpan<byte> data, ReadOnlySpan<byte> pattern)
    {
        if (pattern.Length == 0 || data.Length < pattern.Length) return false;
        byte first = pattern[0];
        byte lower = first is >= 65 and <= 90 ? (byte)(first + 32) : first;
        byte upper = first is >= 97 and <= 122 ? (byte)(first - 32) : first;
        int offset = 0;
        while (offset <= data.Length - pattern.Length)
        {
            int found = data[offset..].IndexOfAny(lower, upper);
            if (found < 0) return false;
            int start = offset + found;
            bool match = true;
            for (int j = 1; j < pattern.Length; j++)
            {
                byte a = data[start + j], b = pattern[j];
                if (a is >= 65 and <= 90) a += 32;
                if (b is >= 65 and <= 90) b += 32;
                if (a != b) { match = false; break; }
            }
            if (match) return true;
            offset = start + 1;
        }
        return false;
    }
}
