using System.Diagnostics;
using System.Security.Cryptography;
using System.Text.Json;
using C2H6O.Service;
using C2H6O.Service.Detection;

Environment.SetEnvironmentVariable("C2H6O_CLOUD_ENABLED", "0");
Environment.SetEnvironmentVariable("C2H6O_DEFENDER_ENABLED", "0");

int count = args.Length > 0 ? int.Parse(args[0]) : 24;
int size = args.Length > 1 ? int.Parse(args[1]) : 256 * 1024;
int rounds = args.Length > 2 ? int.Parse(args[2]) : 3;
string dir = Path.Combine(Path.GetTempPath(), "c2h6o-engine-bench");
Directory.CreateDirectory(dir);
var files = new List<(string Path, string Hash)>();
for (int i = 0; i < count; i++)
{
    string path = Path.Combine(dir, $"fixture-{i:D3}.exe");
    var data = new byte[size];
    new Random(20261213 + i).NextBytes(data);
    // Deterministic low-entropy areas make the corpus representative of both
    // code and data without executing or downloading any sample.
    Array.Clear(data, 0, Math.Min(4096, data.Length));
    File.WriteAllBytes(path, data);
    files.Add((path, Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant()));
}

void RunRound()
{
    foreach (var file in files)
        _ = ScanEngine.ScanFile(file.Path, file.Hash, false, true, true);
}

RunRound();
long allocatedBefore = GC.GetAllocatedBytesForCurrentThread();
var sw = Stopwatch.StartNew();
for (int i = 0; i < rounds; i++) RunRound();
sw.Stop();
long allocated = GC.GetAllocatedBytesForCurrentThread() - allocatedBefore;
long totalBytes = (long)count * size * rounds;
var result = new
{
    engine = "current",
    files = count,
    file_bytes = size,
    rounds,
    rule_count = YaraLite.RuleCount,
    elapsed_ms = Math.Round(sw.Elapsed.TotalMilliseconds, 3),
    files_per_second = Math.Round(count * rounds / sw.Elapsed.TotalSeconds, 3),
    mib_per_second = Math.Round(totalBytes / 1048576.0 / sw.Elapsed.TotalSeconds, 3),
    allocated_mib = Math.Round(allocated / 1048576.0, 3)
};
Console.WriteLine(JsonSerializer.Serialize(result));
