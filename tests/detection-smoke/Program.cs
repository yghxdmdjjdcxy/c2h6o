using System.Text;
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

        Console.WriteLine($"rule count = {YaraLite.RuleCount}, version = {YaraLite.RulesVersion}");
        Console.WriteLine(_failed == 0 ? "ALL PASS" : $"{_failed} FAILED");
        return _failed == 0 ? 0 : 1;
    }
}
