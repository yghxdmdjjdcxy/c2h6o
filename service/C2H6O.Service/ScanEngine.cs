using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using C2H6O.Service.Detection;

namespace C2H6O.Service;

public enum ScanVerdict
{
    Unknown = 0,
    Clean = 1,
    Suspicious = 2,
    Malicious = 3
}

public sealed class ScanProviderResult
{
    public string Provider { get; set; } = "";
    public ScanVerdict Verdict { get; set; }
    public int Score { get; set; }
    public string Detail { get; set; } = "";
    /// <summary>云端静态分析摘要（仅 provider=cloud 时有值）。</summary>
    public CloudAnalysis? Analysis { get; set; }
}

public sealed class ScanReport
{
    public string Path { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public ScanVerdict Verdict { get; set; }
    public int Score { get; set; }
    public bool DefenderAvailable { get; set; }
    public bool FallbackActive { get; set; }
    public string SignatureVersion { get; set; } = "";
    public string RulesVersion { get; set; } = "";
    public string MlModel { get; set; } = "";
    public int MlScore { get; set; }
    public List<string> RuleHits { get; set; } = new();
    public List<ScanProviderResult> Results { get; set; } = new();

    public string Summary
    {
        get
        {
            var parts = new List<string>();
            if (!DefenderAvailable) parts.Add("defender=unavailable");
            parts.AddRange(Results.Select(r => $"{r.Provider}:{r.Verdict.ToString().ToLowerInvariant()}({r.Score}) {r.Detail}"));
            if (MlScore > 0) parts.Add($"ml:{MlModel}={MlScore}");
            if (RuleHits.Count > 0) parts.Add("rules=" + string.Join("+", RuleHits));
            string text = string.Join("; ", parts);
            if (text.Length > 1400) text = text[..1400];
            return text;
        }
    }
}

public sealed class SignaturePack
{
    public int Format { get; set; } = 1;
    public string Version { get; set; } = "embedded";
    public string Generated { get; set; } = "";
    public List<HashSignature> Hashes { get; set; } = new();
    public List<PatternSignature> Patterns { get; set; } = new();
    public PePolicy Pe { get; set; } = new();
}

public sealed class HashSignature
{
    public string Sha256 { get; set; } = "";
    public string Name { get; set; } = "";
    public string Verdict { get; set; } = "malicious";
    public int Score { get; set; } = 100;
}

public sealed class PatternSignature
{
    public string Name { get; set; } = "";
    public string Ascii { get; set; } = "";
    public string Verdict { get; set; } = "suspicious";
    public int Score { get; set; } = 20;
    public int MaxBytes { get; set; } = 1048576;
}

public sealed class PePolicy
{
    public int RwxSectionScore { get; set; } = 30;
    public int HighEntropyScore { get; set; } = 20;
    public int EntryOutsideSectionScore { get; set; } = 20;
    public int OverlayScore { get; set; } = 15;
    public int SuspiciousThreshold { get; set; } = 30;
    public int MaliciousThreshold { get; set; } = 70;
}

public static class ScanEngine
{
    private const string PublicKeyPem = """
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAl3TXbni0cvQLaQ+lCoDf
Qhwji2arzXeNIUEazCy4X3E83FS+bTpN/9yQhf+VSNoWg1vdmEBOXZMQRv2o+nxL
A8+JPZGXkzVBUjy/LfS5zjnL/9WlnG0yXTcqB/F/o9lkARsK1iX+8YyDZnhYPcME
cJDHyw6oJoVdS6KLktpYCbimMZ03HK4DghJcAvFjsTPKgJZ0F9A5UB21yeCwBpi0
wu56GbRe368Q1yvfUsyYUw4ZOuVFnIM1Bb6jn0lPWE7qK76p1x+8hpoqaPbC3n9g
0hh215s2UKgWh4r0gDkHU68w7sLLRr3kJDulCSInxBAAQIqTu+X9TKUxF7a94VyV
uwIDAQAB
-----END PUBLIC KEY-----
""";

    private static readonly object PackGate = new();
    private static SignaturePack? _pack;
    private static string _defenderStatus = "unchecked";
    private static bool _defenderAvailable;
    private static DateTime _healthAt = DateTime.MinValue;

    public static string SignatureVersion
    {
        get { GetPack(); return _pack!.Version; }
    }

    public static bool DefenderAvailable
    {
        get { RefreshHealth(); return _defenderAvailable; }
    }

    public static string DefenderStatus
    {
        get { RefreshHealth(); return _defenderStatus; }
    }

    public static ScanReport ScanFile(string path, string? knownHash = null, bool includeDefender = true,
        bool includeMl = true, bool includeRules = true)
    {
        var report = new ScanReport { Path = path, Sha256 = knownHash ?? ComputeSha256(path) };
        var pack = GetPack();
        report.SignatureVersion = pack.Version;

        if (!File.Exists(path))
        {
            report.Verdict = ScanVerdict.Unknown;
            report.Results.Add(new ScanProviderResult { Provider = "file", Verdict = ScanVerdict.Unknown, Detail = "file_missing" });
            return report;
        }

        try
        {
            var hashHit = pack.Hashes.FirstOrDefault(h =>
                string.Equals(h.Sha256, report.Sha256, StringComparison.OrdinalIgnoreCase));
            if (hashHit != null)
            {
                report.Results.Add(new ScanProviderResult
                {
                    Provider = "hash",
                    Verdict = ToVerdict(hashHit.Verdict),
                    Score = hashHit.Score,
                    Detail = hashHit.Name
                });
            }

            var patternHit = PatternScan(path, pack.Patterns);
            if (patternHit != null) report.Results.Add(patternHit);

            var peHit = PeScan(path, pack.Pe);
            if (peHit != null) report.Results.Add(peHit);

            report.RulesVersion = YaraLite.RulesVersion;
            if (includeRules)
            {
                foreach (var hit in YaraLite.Match(path))
                {
                    report.RuleHits.Add(hit.Rule);
                    report.Results.Add(new ScanProviderResult
                    {
                        Provider = "rule",
                        Verdict = hit.Severity == "high" ? ScanVerdict.Malicious : ScanVerdict.Suspicious,
                        Score = hit.Score,
                        Detail = $"{hit.Rule} ({hit.Severity}) {hit.Detail}"
                    });
                }
            }

            if (includeMl)
            {
                var ml = MlModel.Score(path);
                report.MlScore = ml.Score;
                report.MlModel = ml.ModelVersion;
                report.Results.Add(new ScanProviderResult
                {
                    Provider = "ml",
                    Verdict = ml.Score >= 65 ? ScanVerdict.Suspicious : ScanVerdict.Clean,
                    Score = ml.Score,
                    Detail = $"{ml.ModelVersion} p={ml.Probability:F2} top={string.Join("+", ml.TopFeatures)} {ml.Features}"
                });
            }

            // 云查（哈希库）放在本地规则/模型之后、Defender 之前：
            // 它是"已知样本"的权威证据，但断网时 TryLookup 返回 null，等于没接入。
            var cloud = CloudLookup.TryLookup(report.Sha256);
            if (cloud != null)
            {
                report.Results.Add(new ScanProviderResult
                {
                    Provider = "cloud",
                    Verdict = ToVerdict(cloud.Verdict),
                    Score = cloud.Score,
                    Detail = cloud.Detail,
                    Analysis = cloud.Analysis
                });
            }

            // 内置字节签名必须独立于 Defender：Defender 关掉时它也要能认 EICAR 这类测试串
            string? builtin = BuiltInSignatureScan(path);
            if (builtin != null)
            {
                report.Results.Add(new ScanProviderResult
                {
                    Provider = "signature",
                    Verdict = ScanVerdict.Malicious,
                    Score = 100,
                    Detail = builtin
                });
            }

            RefreshHealth();
            report.DefenderAvailable = _defenderAvailable;
            report.FallbackActive = true;
            if (includeDefender && _defenderAvailable)
            {
                string defender = DefenderScanRaw(path);
                if (IsThreatText(defender))
                {
                    report.Results.Add(new ScanProviderResult
                    {
                        Provider = "defender",
                        Verdict = ScanVerdict.Malicious,
                        Score = 100,
                        Detail = defender
                    });
                }
                else if (defender == "clean")
                {
                    report.Results.Add(new ScanProviderResult
                    {
                        Provider = "defender",
                        Verdict = ScanVerdict.Clean,
                        Score = 0,
                        Detail = "clean"
                    });
                }
                else
                {
                    report.Results.Add(new ScanProviderResult
                    {
                        Provider = "defender",
                        Verdict = ScanVerdict.Unknown,
                        Score = 0,
                        Detail = defender
                    });
                }
            }

            report.Score = report.Results.Count == 0 ? 0 : report.Results.Max(r => r.Score);
            bool hasMalicious = report.Results.Any(r => r.Verdict == ScanVerdict.Malicious);
            // 阈值只对 PE 结构分生效。以前拿全局最高分去比 30，ML 概率 54 的正常
            // DLL（WebView2、obs-hook）全被标成可疑，一次快扫能扫出几十个假阳性。
            bool peSuspicious = report.Results.Any(r => r.Provider == "pe" && r.Score >= pack.Pe.SuspiciousThreshold);
            bool hasSuspicious = report.Results.Any(r => r.Verdict == ScanVerdict.Suspicious) || peSuspicious;
            bool anyClean = report.Results.Any(r => r.Verdict == ScanVerdict.Clean);

            report.Verdict = hasMalicious
                ? ScanVerdict.Malicious
                : hasSuspicious
                    ? ScanVerdict.Suspicious
                    : anyClean
                        ? ScanVerdict.Clean
                        : ScanVerdict.Unknown;

            DriverClient.Log($"local scan {path} sha256={report.Sha256} verdict={report.Verdict} score={report.Score} ml={report.MlScore} rules={report.RuleHits.Count} sig={pack.Version} defender={_defenderStatus}");
            return report;
        }
        catch (Exception ex)
        {
            DriverClient.Log($"local scan failed {path}: {ex.Message}");
            report.Verdict = ScanVerdict.Unknown;
            report.Results.Add(new ScanProviderResult
            {
                Provider = "engine", Verdict = ScanVerdict.Unknown, Detail = "scan_error: " + ex.Message
            });
            return report;
        }
    }

    public static string DefenderScan(string path) => DefenderScanRaw(path);

    public static string? BuiltInSignatureScan(string path)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            byte[] head = new byte[8192];
            int read = fs.Read(head, 0, head.Length);
            string ascii = Encoding.Latin1.GetString(head, 0, read);
            string unicode = Encoding.Unicode.GetString(head, 0, read % 2 == 0 ? read : read - 1);
            if (ascii.Contains("EICAR-STANDARD-ANTIVIRUS-TEST-FILE", StringComparison.OrdinalIgnoreCase) ||
                unicode.Contains("EICAR-STANDARD-ANTIVIRUS-TEST-FILE", StringComparison.OrdinalIgnoreCase))
                return "local_signature: EICAR test string";
        }
        catch { }
        return null;
    }

    public static bool IsThreatText(string result)
    {
        if (string.IsNullOrWhiteSpace(result)) return false;
        string lower = result.ToLowerInvariant();
        return lower == "threat" ||
               lower.Contains("exit=2") ||
               lower.Contains("found threat") ||
               lower.Contains("malware") ||
               lower.Contains("eicar") ||
               lower.Contains("local_signature");
    }

    public static void RefreshHealth()
    {
        if (DateTime.Now - _healthAt < TimeSpan.FromSeconds(30)) return;
        _healthAt = DateTime.Now;

        // 先看引擎本体在不在跑。0.5.4 只看 MpCmdRun.exe 存在且签名正确，
        // 于是在"Defender 被关掉但文件还在"的机器上谎报可用。
        string serviceState = DefenderServiceState();
        if (serviceState != "running")
        {
            _defenderAvailable = false;
            _defenderStatus = "WinDefend " + serviceState;
            return;
        }

        string? mp = FindMpCmdRun();
        if (mp == null)
        {
            _defenderAvailable = false;
            _defenderStatus = "MpCmdRun.exe not found";
            return;
        }

        try
        {
            var cert = X509Certificate.CreateFromSignedFile(mp);
            string subject = cert.Subject ?? "";
            if (!subject.Contains("Microsoft", StringComparison.OrdinalIgnoreCase))
            {
                _defenderAvailable = false;
                _defenderStatus = "MpCmdRun.exe is not Microsoft-signed";
                return;
            }
            _defenderAvailable = true;
            _defenderStatus = "available (" + Path.GetFileName(mp) + ")";
        }
        catch (Exception ex)
        {
            _defenderAvailable = false;
            _defenderStatus = "MpCmdRun signature check failed: " + ex.Message;
        }
    }

    private static string DefenderServiceState()
    {
        try
        {
            using var sc = new System.ServiceProcess.ServiceController("WinDefend");
            return sc.Status switch
            {
                System.ServiceProcess.ServiceControllerStatus.Running => "running",
                System.ServiceProcess.ServiceControllerStatus.Stopped => "stopped",
                System.ServiceProcess.ServiceControllerStatus.StartPending => "starting",
                System.ServiceProcess.ServiceControllerStatus.StopPending => "stopping",
                var other => other.ToString().ToLowerInvariant()
            };
        }
        catch (Exception ex)
        {
            return "unavailable: " + ex.Message;
        }
    }

    private static string DefenderScanRaw(string path)
    {
        try
        {
            if (!File.Exists(path)) return "file_missing";
            string? local = BuiltInSignatureScan(path);
            if (local != null) return local;

            RefreshHealth();
            if (!_defenderAvailable) return "defender_unavailable: " + _defenderStatus;
            string? mp = FindMpCmdRun();
            if (mp == null) return "defender_not_found";

            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = mp,
                Arguments = $"-Scan -ScanType 3 -File \"{path}\"",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (p == null) return "defender_start_failed";
            if (!p.WaitForExit(120000))
            {
                try { p.Kill(entireProcessTree: true); } catch { }
                return "defender_timeout";
            }
            string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            return p.ExitCode == 0 ? "clean" : $"threat_or_error exit={p.ExitCode} {Trim(output, 1200)}";
        }
        catch (Exception ex)
        {
            return "defender_error: " + ex.Message;
        }
    }

    private static ScanProviderResult? PatternScan(string path, List<PatternSignature> patterns)
    {
        if (patterns.Count == 0) return null;
        int readLimit = Math.Min(4 * 1024 * 1024, Math.Max(8192, patterns.Max(p => p.MaxBytes)));
        byte[] head;
        using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
        {
            head = new byte[(int)Math.Min(fs.Length, readLimit)];
            int read = fs.Read(head, 0, head.Length);
            if (read < 1) return null;
            string ascii = Encoding.Latin1.GetString(head, 0, read);
            string unicode = Encoding.Unicode.GetString(head, 0, read % 2 == 0 ? read : read - 1);
            foreach (var pattern in patterns)
            {
                if (string.IsNullOrEmpty(pattern.Ascii)) continue;
                if (!ascii.Contains(pattern.Ascii, StringComparison.OrdinalIgnoreCase) &&
                    !unicode.Contains(pattern.Ascii, StringComparison.OrdinalIgnoreCase)) continue;
                return new ScanProviderResult
                {
                    Provider = "pattern",
                    Verdict = ToVerdict(pattern.Verdict),
                    Score = pattern.Score,
                    Detail = pattern.Name
                };
            }
        }
        return null;
    }

    private static ScanProviderResult? PeScan(string path, PePolicy policy)
    {
        try
        {
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            if (fs.Length < 64) return null;
            byte[]? dos = ReadAt(fs, 0, 64);
            if (dos == null || dos[0] != (byte)'M' || dos[1] != (byte)'Z') return null;
            int peOffset = BitConverter.ToInt32(dos, 0x3c);
            if (peOffset < 64 || peOffset > fs.Length - 24) return null;
            byte[]? nt = ReadAt(fs, peOffset, 4 + 20 + 2);
            if (nt == null || nt[0] != (byte)'P' || nt[1] != (byte)'E' || nt[2] != 0 || nt[3] != 0) return null;

            ushort machine = BitConverter.ToUInt16(nt, 4);
            ushort sectionCount = BitConverter.ToUInt16(nt, 6);
            uint timestamp = BitConverter.ToUInt32(nt, 8);
            ushort optSize = BitConverter.ToUInt16(nt, 20);
            if (sectionCount == 0 || sectionCount > 512) return null;

            byte[]? opt = ReadAt(fs, peOffset + 24, optSize);
            if (opt == null || opt.Length < 64) return null;
            ushort magic = BitConverter.ToUInt16(opt, 0);
            if (magic != 0x10b && magic != 0x20b) return null;
            uint entry = BitConverter.ToUInt32(opt, 16);
            uint sizeOfImage = BitConverter.ToUInt32(opt, 56);

            long sectionTableOffset = peOffset + 24 + optSize;
            int score = 0;
            var reasons = new List<string>();
            if (entry == 0) { score += 5; reasons.Add("entry=0"); }
            if (sizeOfImage == 0) { score += 10; reasons.Add("SizeOfImage=0"); }
            if (timestamp == 0) { score += 3; reasons.Add("timestamp=0"); }
            if (sectionCount > 96) { score += 10; reasons.Add($"sections={sectionCount}"); }

            uint maxSectionEnd = 0;
            uint maxRawEnd = 0;
            bool entryInside = false;
            for (int i = 0; i < sectionCount; i++)
            {
                byte[]? sh = ReadAt(fs, sectionTableOffset + i * 40, 40);
                if (sh == null) break;
                string name = Encoding.ASCII.GetString(sh, 0, 8).TrimEnd('\0');
                uint virtualSize = BitConverter.ToUInt32(sh, 8);
                uint virtualAddress = BitConverter.ToUInt32(sh, 12);
                uint rawSize = BitConverter.ToUInt32(sh, 16);
                uint rawPointer = BitConverter.ToUInt32(sh, 20);
                uint characteristics = BitConverter.ToUInt32(sh, 36);
                uint span = Math.Max(virtualSize, rawSize);
                maxSectionEnd = Math.Max(maxSectionEnd, virtualAddress + span);
                maxRawEnd = Math.Max(maxRawEnd, rawPointer + rawSize);
                if (entry >= virtualAddress && entry < virtualAddress + span) entryInside = true;

                bool executable = (characteristics & 0x20000000) != 0;
                bool writable = (characteristics & 0x80000000) != 0;
                if (executable && writable)
                {
                    score += policy.RwxSectionScore;
                    reasons.Add($"RWX section {name}");
                }
                if (executable && rawSize > 0 && rawPointer < fs.Length)
                {
                    int sample = (int)Math.Min(rawSize, 1024 * 1024);
                    byte[]? data = ReadAt(fs, rawPointer, sample);
                    if (data != null && data.Length > 0 && Entropy(data) >= 7.2)
                    {
                        score += policy.HighEntropyScore;
                        reasons.Add($"high entropy {name}");
                    }
                }
            }

            if (entry != 0 && !entryInside)
            {
                score += policy.EntryOutsideSectionScore;
                reasons.Add("entry outside sections");
            }

            long overlay = fs.Length - maxRawEnd;
            if (overlay > 1024 * 1024)
            {
                score += policy.OverlayScore;
                reasons.Add($"overlay={overlay}");
            }

            if (score < 1) return null;
            return new ScanProviderResult
            {
                Provider = "pe",
                Verdict = score >= policy.SuspiciousThreshold ? ScanVerdict.Suspicious : ScanVerdict.Unknown,
                Score = Math.Min(100, score),
                Detail = $"machine=0x{machine:x}; " + string.Join(", ", reasons.Take(6))
            };
        }
        catch
        {
            return null;
        }
    }

    /// <summary>病毒库落盘后调用：丢掉缓存，下一次判定重新读盘。</summary>
    public static void ReloadSignatures()
    {
        lock (PackGate) { _pack = null; }
        DriverClient.Log("signature pack reload requested");
    }

    private static SignaturePack GetPack()
    {
        if (_pack != null) return _pack;
        lock (PackGate)
        {
            if (_pack != null) return _pack;
            _pack = LoadPack();
            return _pack;
        }
    }

    private static SignaturePack LoadPack()
    {
        foreach (string dir in SignatureDirs())
        {
            string json = Path.Combine(dir, "c2h6o-signatures.json");
            string sig = Path.Combine(dir, "c2h6o-signatures.sig");
            if (!File.Exists(json) || !File.Exists(sig)) continue;
            try
            {
                byte[] data = File.ReadAllBytes(json);
                byte[] signature = Convert.FromBase64String(File.ReadAllText(sig).Trim());
                using var rsa = RSA.Create();
                rsa.ImportFromPem(PublicKeyPem);
                bool verified = rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                if (!verified)
                {
                    // Git/Windows can check out CRLF; the pack is signed over LF bytes.
                    string normalizedText = Encoding.UTF8.GetString(data).Replace("\r\n", "\n");
                    byte[] normalized = Encoding.UTF8.GetBytes(normalizedText);
                    verified = rsa.VerifyData(normalized, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                    if (verified) data = normalized;
                }
                if (!verified && DefsUpdater.VerifyDetached(data, signature))
                    verified = true;
                if (!verified)
                {
                    DriverClient.Log($"signature pack rejected (bad signature): {json}");
                    continue;
                }
                var pack = JsonSerializer.Deserialize<SignaturePack>(data, new JsonSerializerOptions
                {
                    PropertyNameCaseInsensitive = true
                });
                if (pack == null) continue;
                pack.Hashes ??= new List<HashSignature>();
                pack.Patterns ??= new List<PatternSignature>();
                if (pack.Hashes.Count == 0 && pack.Patterns.Count == 0) continue;
                DriverClient.Log($"signature pack loaded: {pack.Version} from {json}");
                return pack;
            }
            catch (Exception ex)
            {
                DriverClient.Log($"signature pack load failed {json}: {ex.Message}");
            }
        }

        DriverClient.Log("signature pack: using embedded EICAR fallback");
        return EmbeddedPack();
    }

    private static IEnumerable<string> SignatureDirs()
    {
        yield return @"C:\C2H6O\signatures";
        string exeDir = AppContext.BaseDirectory;
        yield return Path.GetFullPath(Path.Combine(exeDir, "..", "signatures"));
        yield return Path.Combine(exeDir, "signatures");
    }

    private static SignaturePack EmbeddedPack() => new()
    {
        Version = "embedded-2026.11.22",
        Generated = "2026-11-22",
        Hashes = new List<HashSignature>
        {
            new()
            {
                Sha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                Name = "EICAR test file", Verdict = "malicious", Score = 100
            }
        },
        Patterns = new List<PatternSignature>
        {
            new()
            {
                Name = "EICAR test string", Ascii = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE",
                Verdict = "malicious", Score = 100, MaxBytes = 8192
            }
        }
    };

    private static ScanVerdict ToVerdict(string value) => value.ToLowerInvariant() switch
    {
        "malicious" => ScanVerdict.Malicious,
        "suspicious" => ScanVerdict.Suspicious,
        "clean" => ScanVerdict.Clean,
        _ => ScanVerdict.Unknown
    };

    private static string? FindMpCmdRun()
    {
        string[] fixedPaths =
        {
            @"C:\Program Files\Windows Defender\MpCmdRun.exe",
            @"C:\Program Files\Windows Defender Platform\MpCmdRun.exe",
            @"C:\ProgramData\Microsoft\Windows Defender\MpCmdRun.exe"
        };
        foreach (string path in fixedPaths)
            if (File.Exists(path)) return path;

        foreach (string root in new[]
                 {
                     @"C:\ProgramData\Microsoft\Windows Defender\Platform",
                     @"C:\Program Files\Windows Defender\Platform"
                 })
        {
            try
            {
                if (!Directory.Exists(root)) continue;
                string? found = Directory.GetDirectories(root)
                    .OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase)
                    .Select(d => Path.Combine(d, "MpCmdRun.exe"))
                    .FirstOrDefault(File.Exists);
                if (found != null) return found;
            }
            catch { }
        }
        return null;
    }

    private static byte[]? ReadAt(FileStream fs, long offset, int count)
    {
        if (offset < 0 || offset >= fs.Length || count < 1) return null;
        int readCount = (int)Math.Min(count, fs.Length - offset);
        byte[] buffer = new byte[readCount];
        fs.Position = offset;
        int read = fs.Read(buffer, 0, readCount);
        return read == readCount ? buffer : buffer[..read];
    }

    private static double Entropy(byte[] data)
    {
        if (data.Length == 0) return 0;
        int[] counts = new int[256];
        foreach (byte b in data) counts[b]++;
        double entropy = 0;
        foreach (int count in counts)
        {
            if (count == 0) continue;
            double p = (double)count / data.Length;
            entropy -= p * Math.Log2(p);
        }
        return entropy;
    }

    private static string ComputeSha256(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var sha = SHA256.Create();
        return Convert.ToHexString(sha.ComputeHash(fs));
    }

    private static string Trim(string value, int max) =>
        string.IsNullOrEmpty(value) ? value : value.Length <= max ? value : value[..max];
}
