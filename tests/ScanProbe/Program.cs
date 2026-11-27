using System.Reflection;

if (args.Length != 1)
{
    Console.Error.WriteLine("usage: ScanProbe <eicar-file>");
    return 2;
}

string path = Path.GetFullPath(args[0]);
string serviceDll = Path.Combine(AppContext.BaseDirectory, "C2H6O.Service.dll");
if (!File.Exists(serviceDll))
{
    Console.Error.WriteLine("C2H6O.Service.dll not found next to probe");
    return 3;
}

Console.WriteLine("base=" + AppContext.BaseDirectory);
Console.WriteLine("sigdir_exists=" + Directory.Exists(Path.Combine(AppContext.BaseDirectory, "signatures")));
var asm = Assembly.LoadFrom(serviceDll);
var type = asm.GetType("C2H6O.Service.PolicyEngine", throwOnError: true)!;
var scan = type.GetMethod("DefenderScan", BindingFlags.NonPublic | BindingFlags.Static)!;
var threat = type.GetMethod("IsThreatResult", BindingFlags.NonPublic | BindingFlags.Static)!;
var builtIn = type.GetMethod("BuiltInSignatureScan", BindingFlags.NonPublic | BindingFlags.Static)!;
var scanEngine = asm.GetType("C2H6O.Service.ScanEngine", throwOnError: true)!;
var scanFile = scanEngine.GetMethod("ScanFile")!;

string? builtInResult = (string?)builtIn.Invoke(null, new object[] { path });
string? scanResult = (string?)scan.Invoke(null, new object[] { path });
bool isThreat = (bool)threat.Invoke(null, new object[] { scanResult! })!;
bool errorIsThreat = (bool)threat.Invoke(null, new object[] { "threat_or_error exit=3" })!;

Console.WriteLine($"built_in={builtInResult}");
Console.WriteLine($"scan={scanResult}");
Console.WriteLine($"is_threat={isThreat}");
Console.WriteLine($"error_is_threat={errorIsThreat}");

var report = scanFile.Invoke(null, new object?[] { path, null, false, true, true });
var verdict = report!.GetType().GetProperty("Verdict")!.GetValue(report)!.ToString();
var summary = report.GetType().GetProperty("Summary")!.GetValue(report)!.ToString();
var sigVersion = scanEngine.GetProperty("SignatureVersion")!.GetValue(null)!.ToString();
Console.WriteLine($"local_scan_verdict={verdict}");
Console.WriteLine($"local_scan_summary={summary}");
Console.WriteLine($"signature_version={sigVersion}");

bool pass = builtInResult != null &&
            scanResult != null &&
            scanResult.Contains("EICAR", StringComparison.OrdinalIgnoreCase) &&
            isThreat &&
            !errorIsThreat &&
            string.Equals(verdict, "Malicious", StringComparison.OrdinalIgnoreCase) &&
            sigVersion != null && !sigVersion.Contains("embedded", StringComparison.OrdinalIgnoreCase);
Console.WriteLine(pass ? "PASS" : "FAIL");
return pass ? 0 : 1;
