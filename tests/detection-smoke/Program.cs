using System.Text;
using C2H6O.Service;
using C2H6O.Service.Detection;

namespace C2H6O.Service
{
    // The detection layer logs through the service; the harness only needs the seam.
    public static class DriverClient
    {
        public static void Log(string message) => Console.WriteLine("[log] " + message);
    }
}

internal static class Smoke
{
    private static int _failed;

    private static void Check(string name, bool ok, string detail = "")
    {
        Console.WriteLine($"{(ok ? "PASS" : "FAIL")} {name} {detail}");
        if (!ok) _failed++;
    }

    private static int Main()
    {
        string dir = Path.Combine(Path.GetTempPath(), "c2h6o-smoke");
        Directory.CreateDirectory(dir);
        Environment.SetEnvironmentVariable("C2H6O_CLOUD_ENABLED", "0");

        // Isolate rule reloads and add parser-only fixtures without changing the
        // shipped rule directory. CandidateDirs reads this variable on first use.
        string? shippedRules = Environment.GetEnvironmentVariable("C2H6O_RULES_DIR");
        string testRules = Path.Combine(dir, "rules");
        Directory.CreateDirectory(testRules);
        if (!string.IsNullOrWhiteSpace(shippedRules) && Directory.Exists(shippedRules))
            foreach (string rule in Directory.EnumerateFiles(shippedRules, "*.yar"))
                File.Copy(rule, Path.Combine(testRules, Path.GetFileName(rule)), true);
        File.WriteAllText(Path.Combine(testRules, "parser-fixtures.yar"), """
rule Parser_Hex_Wildcard { strings: $h = { 4D 5A ?? BB } condition: $h }
rule Parser_Large_File { strings: $m = "LARGE-MARKER" condition: filesize > 20MB and $m }
rule Parser_Wide_Only { strings: $w = "ONLYWIDE" wide condition: $w }
""");
        Environment.SetEnvironmentVariable("C2H6O_RULES_DIR", testRules);
        if (!string.IsNullOrWhiteSpace(shippedRules))
        {
            string signature = Path.GetFullPath(Path.Combine(shippedRules, "..", "signatures", "c2h6o-signatures.json"));
            if (File.Exists(signature)) Environment.SetEnvironmentVariable("C2H6O_SIGNATURE_PATH", signature);
        }

        string eicar = Path.Combine(dir, "eicar.exe");
        File.WriteAllText(eicar, "MZ" + new string('A', 100) + "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*");

        string benign = Path.Combine(dir, "benign.dat");
        File.WriteAllBytes(benign, Enumerable.Range(0, 4000).Select(i => (byte)(i % 251)).ToArray());

        string packed = Path.Combine(dir, "packed.bin");
        var buf = new List<byte>();
        buf.AddRange(new byte[] { 0x4D, 0x5A, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00 });
        buf.AddRange(Encoding.ASCII.GetBytes("UPX!"));
        buf.AddRange(Enumerable.Repeat((byte)0xE9, 4096));
        File.WriteAllBytes(packed, buf.ToArray());

        var eicarHits = YaraLite.Match(eicar);
        Check("eicar rule fires", eicarHits.Any(h => h.Rule == "C2H6O_EICAR_Test_String"), string.Join(",", eicarHits.Select(h => h.Rule)));

        var packedHits = YaraLite.Match(packed);
        Check("tiny packed pe matches header+size rule",
            packedHits.Any(h => h.Rule == "C2H6O_Tiny_Packed_Pe"),
            string.Join(",", packedHits.Select(h => h.Rule)));

        var benignHits = YaraLite.Match(benign);
        Check("benign file hits nothing", benignHits.Count == 0, string.Join(",", benignHits.Select(h => h.Rule)));

        var benignMl = MlModel.Score(benign);
        Check("benign ml below threshold", benignMl.Score < 65, $"score={benignMl.Score} {benignMl.Features}");

        var packedMl = MlModel.Score(packed);
        Check("non-PE packer text does not affect PE model", !PeReader.Read(packed).PackerMarker && packedMl.Score < 35,
            $"score={packedMl.Score} {packedMl.Features}");

        static void U16(byte[] b, int at, ushort v) => BitConverter.GetBytes(v).CopyTo(b, at);
        static void U32(byte[] b, int at, uint v) => BitConverter.GetBytes(v).CopyTo(b, at);
        var validPe = new byte[1024];
        validPe[0] = (byte)'M'; validPe[1] = (byte)'Z';
        U32(validPe, 0x3c, 0x80);
        Encoding.ASCII.GetBytes("PE\0\0").CopyTo(validPe, 0x80);
        U16(validPe, 0x84, 0x14c); U16(validPe, 0x86, 1);
        U32(validPe, 0x88, 0x65ffffff); U16(validPe, 0x94, 0xE0);
        U16(validPe, 0x98, 0x10b); U32(validPe, 0x98 + 16, 0x1000);
        U32(validPe, 0x98 + 56, 0x3000); U32(validPe, 0x98 + 60, 0x200);
        U32(validPe, 0x98 + 92, 16); U32(validPe, 0x98 + 96 + 6 * 8, 0x1234);
        Encoding.ASCII.GetBytes("UPX0\0\0\0\0").CopyTo(validPe, 0x178);
        U32(validPe, 0x178 + 8, 0x1000); U32(validPe, 0x178 + 12, 0x1000);
        U32(validPe, 0x178 + 16, 0x200); U32(validPe, 0x178 + 20, 0x200);
        U32(validPe, 0x178 + 36, 0xE0000020);
        string validPePath = Path.Combine(dir, "valid-packed.exe");
        File.WriteAllBytes(validPePath, validPe);
        var peFeatures = PeReader.Read(validPePath);
        Check("real PE32 sections packer and debug directory parsed",
            peFeatures.IsPe && peFeatures.SectionCount == 1 && peFeatures.PackerMarker && peFeatures.HasDebugDirectory,
            $"sections={peFeatures.SectionCount} packer={peFeatures.PackerName} debug={peFeatures.HasDebugDirectory}");

        // Fusion: a single model score must never block, a trusted publisher must
        // never be blocked for structure alone.
        var trustedClean = new FileTrust { Status = "trusted", Trusted = true, Publisher = "Microsoft" };
        var plain = new FileTrust { Status = "unsigned" };
        var mlOnly = new ScanReport { MlScore = 78, Score = 78 };
        mlOnly.Results.Add(new ScanProviderResult { Provider = "ml", Verdict = ScanVerdict.Suspicious, Score = 78 });
        var d1 = RiskFusion.Evaluate(mlOnly, plain, false, "", "block");
        Check("model alone does not block", d1.Tier != RiskTier.Block, d1.Tier + "/" + d1.Confidence);

        var highRule = new ScanReport { MlScore = 80, Score = 95 };
        highRule.RuleHits.Add("C2H6O_Ps_Download_Cradle");
        highRule.Results.Add(new ScanProviderResult { Provider = "rule", Verdict = ScanVerdict.Malicious, Score = 95 });
        highRule.Results.Add(new ScanProviderResult { Provider = "ml", Verdict = ScanVerdict.Suspicious, Score = 80 });
        var d2 = RiskFusion.Evaluate(highRule, plain, false, "", "block");
        Check("high rule + model blocks", d2.Tier == RiskTier.Block && d2.Confidence >= 86, d2.Tier + "/" + d2.Confidence);

        var d3 = RiskFusion.Evaluate(highRule, trustedClean, false, "", "block");
        Check("signed vendor downgraded to sandbox", d3.Tier == RiskTier.Sandbox, d3.Tier + "/" + d3.Confidence);

        var d4 = RiskFusion.Evaluate(highRule, plain, true, "user allowed always", "block");
        Check("known-good cache wins", d4.Tier == RiskTier.Clean, d4.Tier + "/" + d4.Confidence);

        var d5 = RiskFusion.Evaluate(highRule, plain, false, "", "audit");
        Check("audit mode never blocks", d5.Tier == RiskTier.Observe, d5.Tier + "/" + d5.Confidence);

        var d6 = RiskFusion.Evaluate(new ScanReport { MlScore = 20, Score = 20 }, trustedClean, false, "", "block");
        Check("trusted signer clean", d6.Tier == RiskTier.Clean, d6.Tier + "/" + d6.Confidence);

        // ---- 云查接入后的融合口径 ----
        var cloudOnly = new ScanReport { Score = 90 };
        cloudOnly.Results.Add(new ScanProviderResult
        {
            Provider = "cloud", Verdict = ScanVerdict.Malicious, Score = 90, Detail = "云端 malicious/block 90"
        });
        var c1 = RiskFusion.Evaluate(cloudOnly, plain, false, "", "block");
        Check("cloud malicious without local model -> sandbox(78)", c1.Tier == RiskTier.Sandbox && c1.Confidence == 78,
            c1.Tier + "/" + c1.Confidence);

        var cloudPlusMl = new ScanReport { MlScore = 55, Score = 90 };
        cloudPlusMl.Results.Add(cloudOnly.Results[0]);
        cloudPlusMl.Results.Add(new ScanProviderResult
        {
            Provider = "ml", Verdict = ScanVerdict.Suspicious, Score = 55
        });
        var c2 = RiskFusion.Evaluate(cloudPlusMl, plain, false, "", "block");
        Check("cloud malicious + model>=30 -> block", c2.Tier == RiskTier.Block && c2.Confidence == 93,
            c2.Tier + "/" + c2.Confidence);

        // 最要紧的一条：断网（没有 cloud 结果）时行为必须和之前一模一样
        var offline = RiskFusion.Evaluate(cloudPlusMl, plain, false, "", "block");
        var noCloud = new ScanReport { MlScore = 55, Score = 90 };
        noCloud.Results.Add(new ScanProviderResult { Provider = "ml", Verdict = ScanVerdict.Suspicious, Score = 55 });
        var c3 = RiskFusion.Evaluate(noCloud, plain, false, "", "block");
        Check("no cloud result -> behaves as before, never block", c3.Tier != RiskTier.Block,
            c3.Tier + "/" + c3.Confidence + " (online was " + offline.Tier + ")");

        var cloudClean = new ScanReport { Score = 95 };
        cloudClean.Results.Add(new ScanProviderResult
        {
            Provider = "cloud", Verdict = ScanVerdict.Clean, Score = 95, Detail = "云端 clean/clean 95"
        });
        var c4 = RiskFusion.Evaluate(cloudClean, plain, false, "", "block");
        Check("cloud clean short-circuits to clean", c4.Tier == RiskTier.Clean && c4.Confidence == 86,
            c4.Tier + "/" + c4.Confidence);

        // ---- Engine v2 accuracy regressions: weak signals and real rule syntax ----
        string weakDownload = Path.Combine(dir, "download-example.ps1");
        File.WriteAllText(weakDownload, "# API documentation example only\n$client.DownloadString($uri)\n");
        var weakDownloadReport = ScanEngine.ScanFile(weakDownload);
        Check("single DownloadString is not a detection", weakDownloadReport.Verdict == ScanVerdict.Clean,
            weakDownloadReport.Summary);

        string weakIex = Path.Combine(dir, "iex-example.ps1");
        File.WriteAllText(weakIex, "# training material\nInvoke-Expression $userProvidedExpression\n");
        Check("single Invoke-Expression is not a detection", ScanEngine.ScanFile(weakIex).Verdict == ScanVerdict.Clean);

        string weakEncoded = Path.Combine(dir, "encoded-example.ps1");
        File.WriteAllText(weakEncoded, "powershell -EncodedCommand $text\n");
        Check("single EncodedCommand is not a detection", ScanEngine.ScanFile(weakEncoded).Verdict == ScanVerdict.Clean);

        string weakPair = Path.Combine(dir, "weak-pair.ps1");
        File.WriteAllText(weakPair, "powershell -EncodedCommand $text; Invoke-Expression $decoded");
        var weakPairReport = ScanEngine.ScanFile(weakPair);
        Check("weak pattern pair is suspicious but not authoritative",
            weakPairReport.Verdict == ScanVerdict.Suspicious &&
            weakPairReport.Results.Any(r => r.Provider == "pattern") &&
            RiskFusion.Evaluate(weakPairReport, new FileTrust(), false, "", "block").Tier != RiskTier.Block);

        var eicarReport = ScanEngine.ScanFile(eicar);
        Check("EICAR exact signature short-circuits to malicious",
            eicarReport.Verdict == ScanVerdict.Malicious && eicarReport.Results.Any(r => r.Provider == "signature"));

        string cradle = Path.Combine(dir, "cradle.ps1");
        File.WriteAllText(cradle, "$c=New-Object Net.WebClient; $d=$c.DownloadString($u); IEX($d); FromBase64String($d)");
        Check("download-execute cradle detected", YaraLite.Match(cradle).Any(h => h.Rule == "C2H6O_Ps_Download_Cradle"));

        string locker = Path.Combine(dir, "locker.exe");
        File.WriteAllText(locker, "MZ Your computer is not working right now STOP: Null");
        Check("wildcard string-set condition detected", YaraLite.Match(locker).Any(h => h.Rule == "Fake_BSOD_ScreenLocker"),
            string.Join(",", YaraLite.Match(locker).Select(h => h.Rule)));

        string rawDisk = Path.Combine(dir, "raw-disk.exe");
        File.WriteAllText(rawDisk, "MZ PhysicalDrive bootkit");
        Check("nested raw-disk condition detected", YaraLite.Match(rawDisk).Any(h => h.Rule == "Raw_Disk_Bootkit_Writer"));

        var compoundCases = new[]
        {
            ("bits.exe", "Start-BitsTransfer -Destination payload.exe; Start-Process payload.exe", "C2H6O_Ps_Bits_Drop_Execute"),
            ("certutil.cmd", "certutil -urlcache -decode https://host/payload.exe payload.exe", "C2H6O_CertUtil_Remote_Decode"),
            ("macro.txt", "Sub AutoOpen(): CreateObject(\"WScript.Shell\"); stream.WriteLine(): End Sub", "C2H6O_Macro_Autoexec_Drop"),
            ("dropper.js", "ActiveXObject WScript.Shell ADODB.Stream payload.exe", "C2H6O_Js_ActiveX_Dropper"),
            ("mshta.cmd", "mshta javascript:RunHTMLApplication", "C2H6O_Mshta_Script_Protocol"),
            ("hollow.exe", "MZ NtUnmapViewOfSection WriteProcessMemory SetThreadContext ResumeThread", "C2H6O_Process_Hollowing_Sequence"),
            ("tamper.ps1", "Set-MpPreference -DisableRealtimeMonitoring $true -ExclusionPath C:\\x", "C2H6O_Defender_Tamper_Command")
        };
        foreach (var test in compoundCases)
        {
            string path = Path.Combine(dir, test.Item1);
            File.WriteAllText(path, test.Item2);
            Check("compound rule " + test.Item3, YaraLite.Match(path).Any(h => h.Rule == test.Item3),
                string.Join(",", YaraLite.Match(path).Select(h => h.Rule)));
        }

        string bootUtility = Path.Combine(dir, "boot-utility.exe");
        File.WriteAllText(bootUtility, "MZ bootmgr boot sector MBR");
        Check("boot terms without raw access stay clean", !YaraLite.Match(bootUtility).Any(h => h.Rule == "Raw_Disk_Bootkit_Writer"));
        string debugTool = Path.Combine(dir, "debug-tool.exe");
        File.WriteAllText(debugTool, "MiniDumpWriteDump lsass.exe");
        Check("two weak credential terms stay clean", !YaraLite.Match(debugTool).Any(h => h.Rule == "C2H6O_Credential_Dump_Strings"));
        string downloadDoc = Path.Combine(dir, "download-doc.ps1");
        File.WriteAllText(downloadDoc, "DownloadString FromBase64String");
        Check("download plus base64 without execution is not high rule",
            !YaraLite.Match(downloadDoc).Any(h => h.Rule == "C2H6O_Ps_Download_Cradle"));

        string hex = Path.Combine(dir, "hex.bin");
        File.WriteAllBytes(hex, new byte[] { 0x4D, 0x5A, 0xCC, 0xBB });
        Check("hex wildcard matches", YaraLite.Match(hex).Any(h => h.Rule == "Parser_Hex_Wildcard"));

        string large = Path.Combine(dir, "large.bin");
        using (var fs = File.Create(large))
        {
            byte[] marker = Encoding.ASCII.GetBytes("LARGE-MARKER");
            fs.Write(marker);
            fs.SetLength(21L * 1024 * 1024);
        }
        Check("filesize uses actual length beyond scan cap", YaraLite.Match(large).Any(h => h.Rule == "Parser_Large_File"));

        string asciiWide = Path.Combine(dir, "wide-ascii.bin");
        File.WriteAllText(asciiWide, "ONLYWIDE");
        Check("wide-only string does not match ascii", !YaraLite.Match(asciiWide).Any(h => h.Rule == "Parser_Wide_Only"));
        string utf16Wide = Path.Combine(dir, "wide-utf16.bin");
        File.WriteAllText(utf16Wide, "ONLYWIDE", Encoding.Unicode);
        Check("wide-only string matches UTF-16LE", YaraLite.Match(utf16Wide).Any(h => h.Rule == "Parser_Wide_Only"));

        int concurrentFailures = 0;
        Parallel.For(0, 24, _ =>
        {
            if (!YaraLite.Match(locker).Any(h => h.Rule == "Fake_BSOD_ScreenLocker") ||
                !YaraLite.Match(cradle).Any(h => h.Rule == "C2H6O_Ps_Download_Cradle"))
                Interlocked.Increment(ref concurrentFailures);
        });
        Check("compiled rules are thread-safe", concurrentFailures == 0, $"failures={concurrentFailures}");

        var exactHash = new ScanReport { Score = 100 };
        exactHash.Results.Add(new ScanProviderResult { Provider = "hash", Verdict = ScanVerdict.Malicious, Score = 100 });
        var exactDecision = RiskFusion.Evaluate(exactHash, plain, false, "", "block");
        Check("exact malicious hash blocks without ML support", exactDecision.Tier == RiskTier.Block, exactDecision.Short);

        var builtinThreat = new ScanReport { Score = 100 };
        builtinThreat.Results.Add(new ScanProviderResult { Provider = "signature", Verdict = ScanVerdict.Malicious, Score = 100 });
        Check("built-in exact threat blocks without ML support",
            RiskFusion.Evaluate(builtinThreat, plain, false, "", "block").Tier == RiskTier.Block);

        Console.WriteLine($"rule count = {YaraLite.RuleCount}, version = {YaraLite.RulesVersion}");
        Console.WriteLine(_failed == 0 ? "ALL PASS" : $"{_failed} FAILED");
        return _failed == 0 ? 0 : 1;
    }
}
