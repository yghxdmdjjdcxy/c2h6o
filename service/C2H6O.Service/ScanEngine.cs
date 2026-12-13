using System.Diagnostics;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using C2H6O.Service.Detection;

namespace C2H6O.Service;

public enum ScanVerdict { Unknown = 0, Clean = 1, Suspicious = 2, Malicious = 3 }

public sealed class ScanProviderResult
{
    public string Provider { get; set; } = "";
    public ScanVerdict Verdict { get; set; } = ScanVerdict.Unknown;
    public int Score { get; set; }
    public string Detail { get; set; } = "";
    public CloudAnalysis? Analysis { get; set; }
}

public sealed class ScanReport
{
    public string Path { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public ScanVerdict Verdict { get; set; } = ScanVerdict.Unknown;
    public int Score { get; set; }
    public List<ScanProviderResult> Results { get; set; } = new();
    public string SignatureVersion { get; set; } = "";
    public bool DefenderAvailable { get; set; }
    public bool FallbackActive { get; set; } = true;
    public string RulesVersion { get; set; } = "";
    public List<string> RuleHits { get; set; } = new();
    public int MlScore { get; set; }
    public string MlModel { get; set; } = "";
    public string EngineVersion { get; set; } = ScanEngine.EngineVersion;
    public long ContentBytes { get; set; }
    public double LocalScanMs { get; set; }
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
    [JsonPropertyName("sha256")] public string Sha256 { get; set; } = "";
    public string Name { get; set; } = "";
    public string Verdict { get; set; } = "malicious";
    public int Score { get; set; } = 100;
}

public sealed class PatternSignature
{
    public string Name { get; set; } = "";
    public string Ascii { get; set; } = "";
    public string Verdict { get; set; } = "suspicious";
    public int Score { get; set; } = 30;
    public int MaxBytes { get; set; } = 1024 * 1024;
}

public sealed class PePolicy
{
    public int RwxSectionScore { get; set; } = 30;
    public int HighEntropyScore { get; set; } = 20;
    public int EntryOutsideSectionScore { get; set; } = 15;
    public int OverlayScore { get; set; } = 15;
    public int SuspiciousThreshold { get; set; } = 50;
}

/// <summary>
/// Provider-independent pack loading and Defender integration. The actual static
/// pipeline lives in ScanEngineV2.cs; providers share ScanContent and one PE parse.
/// </summary>
public static partial class ScanEngine
{
    private static bool _defenderAvailable;
    private static string _defenderStatus = "unchecked";
    private static DateTime _healthAt = DateTime.MinValue;
    private static readonly object PackGate = new();
    private static SignaturePack? _pack;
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

    public static string SignatureVersion => GetPack().Version;
    public static bool DefenderAvailable { get { RefreshHealth(); return _defenderAvailable; } }
    public static string DefenderStatus { get { RefreshHealth(); return _defenderStatus; } }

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
                if (!verified && DefsUpdater.VerifyDetached(data, signature)) verified = true;
                if (!verified)
                {
                    DriverClient.Log($"signature pack rejected (bad signature): {json}");
                    continue;
                }
                var pack = JsonSerializer.Deserialize<SignaturePack>(data, new JsonSerializerOptions { PropertyNameCaseInsensitive = true });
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
        string? overridePath = Environment.GetEnvironmentVariable("C2H6O_SIGNATURE_PATH");
        if (!string.IsNullOrWhiteSpace(overridePath))
            yield return File.Exists(overridePath) ? Path.GetDirectoryName(Path.GetFullPath(overridePath))! : overridePath;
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

    public static void RefreshHealth()
    {
        if (DateTime.Now - _healthAt < TimeSpan.FromSeconds(30)) return;
        _healthAt = DateTime.Now;

        // Checking only MpCmdRun.exe would report a stopped Defender as healthy.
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

    public static string? BuiltInSignatureScan(string path)
    {
        try { return BuiltInSignatureScan(ScanContent.Load(path, computeHash: false)); }
        catch { return null; }
    }

    public static string DefenderScan(string path) => DefenderScanRaw(path);

    public static bool IsThreatText(string result) =>
        result.StartsWith("threat:", StringComparison.OrdinalIgnoreCase) ||
        result.StartsWith("local_signature:", StringComparison.OrdinalIgnoreCase);

    private static string DefenderScanRaw(string path)
    {
        try
        {
            if (!File.Exists(path)) return "file_missing";
            // DefenderScanRaw is also used by policy paths. Preserve the exact
            // built-in EICAR short-circuit without loading a second shared buffer.
            byte[] head = new byte[8192];
            int read;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete))
                read = fs.Read(head, 0, head.Length);
            if (ContainsExactText(head.AsSpan(0, read), "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"))
                return "local_signature: EICAR test string";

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
            if (p.ExitCode == 0) return "clean";
            // Exit 2 also covers stopped engines and access errors. Require an
            // actual threat name rather than treating every error as malware.
            string? threat = ExtractThreatName(output);
            if (threat != null) return "threat: " + threat;
            return $"defender_error exit={p.ExitCode} {Trim(output, 1200)}";
        }
        catch (Exception ex)
        {
            return "defender_error: " + ex.Message;
        }
    }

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

    private static string? ExtractThreatName(string output)
    {
        if (string.IsNullOrWhiteSpace(output)) return null;
        var match = Regex.Match(output, @"(?im)^\s*(?:threat(?:\s+name)?|virus|威胁(?:名称)?)\s*[:：]\s*(?<name>[^\r\n]+)");
        if (!match.Success) return null;
        string name = match.Groups["name"].Value.Trim();
        return name.Length == 0 || name.Equals("none", StringComparison.OrdinalIgnoreCase) ? null : name;
    }

    private static bool ContainsExactText(ReadOnlySpan<byte> data, string text)
    {
        byte[] ascii = Encoding.ASCII.GetBytes(text);
        if (data.IndexOf(ascii) >= 0) return true;
        var wide = new byte[ascii.Length * 2];
        for (int i = 0; i < ascii.Length; i++) wide[i * 2] = ascii[i];
        return data.IndexOf(wide) >= 0;
    }

    private static string Trim(string value, int max) =>
        string.IsNullOrEmpty(value) ? value : value.Length <= max ? value : value[..max];
}
