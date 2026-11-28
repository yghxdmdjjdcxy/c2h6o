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
        Check("packed ml reports features", packedMl.FeatureCount == 10 && packedMl.ModelVersion.Length > 0, $"score={packedMl.Score} {packedMl.Features}");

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

        Console.WriteLine($"rule count = {YaraLite.RuleCount}, version = {YaraLite.RulesVersion}");
        Console.WriteLine(_failed == 0 ? "ALL PASS" : $"{_failed} FAILED");
        return _failed == 0 ? 0 : 1;
    }
}
