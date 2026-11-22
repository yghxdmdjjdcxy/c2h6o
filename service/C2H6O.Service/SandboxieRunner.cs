using System.Diagnostics;
using System.Text;

namespace C2H6O.Service;

public sealed class SandboxChange
{
    public string Path { get; set; } = "";
    public string Kind { get; set; } = "created";
    public long Size { get; set; }
}

public sealed class SandboxResult
{
    public bool Available { get; set; }
    public bool TimedOut { get; set; }
    public int ExitCode { get; set; }
    public string Output { get; set; } = "";
    public List<SandboxChange> Changes { get; set; } = new();
    public List<string> ProcessNames { get; set; } = new();
}

public sealed class SandboxieRunner
{
    private readonly string _boxName;

    public SandboxieRunner(string boxName)
    {
        _boxName = boxName;
    }

    public static string? FindStartExe()
    {
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Sandboxie-Plus", "Start.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Sandboxie", "Start.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Sandboxie-Plus", "Start.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "Sandboxie", "Start.exe")
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    public static string? FindSbieIni()
    {
        var start = FindStartExe();
        if (start == null) return null;
        string? dir = Path.GetDirectoryName(start);
        if (dir == null) return null;
        string candidate = Path.Combine(dir, "SbieIni.exe");
        return File.Exists(candidate) ? candidate : null;
    }

    private static string? BoxRoot(string boxName)
    {
        string? profile = InteractiveProcessRunner.ServiceMode
            ? InteractiveProcessRunner.GetActiveUserProfile()
            : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        if (string.IsNullOrWhiteSpace(profile)) return null;
        string user = Path.GetFileName(profile.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (string.IsNullOrWhiteSpace(user)) return null;
        return Path.Combine(@"C:\Sandbox", user, boxName);
    }

    public bool EnsureBox(out string message)
    {
        message = "";
        var sbieIni = FindSbieIni();
        if (sbieIni == null)
        {
            message = "SbieIni.exe not found";
            return false;
        }

        if (InteractiveProcessRunner.ServiceMode)
        {
            // SbieIni edits the machine-wide Sandboxie configuration. Run it as
            // the service account (SYSTEM) so it can write the config; the
            // sandbox process itself is still launched as the console user.
            try
            {
                using var p = Process.Start(new ProcessStartInfo
                {
                    FileName = sbieIni,
                    Arguments = $"set {_boxName} Enabled y",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                });
                p?.WaitForExit(5000);
                message = (p?.StandardOutput.ReadToEnd() ?? "") + (p?.StandardError.ReadToEnd() ?? "");
                if (p != null && p.ExitCode != 0)
                {
                    message += $" (exit={p.ExitCode})";
                    return false;
                }
                return true;
            }
            catch (Exception ex)
            {
                message = ex.Message;
                return false;
            }
        }

        try
        {
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = sbieIni,
                Arguments = $"set {_boxName} Enabled y",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            p?.WaitForExit(5000);
            message = (p?.StandardOutput.ReadToEnd() ?? "") + (p?.StandardError.ReadToEnd() ?? "");
            if (p != null && p.ExitCode != 0)
            {
                message += $" (exit={p.ExitCode})";
                return false;
            }
            return true;
        }
        catch (Exception ex)
        {
            message = ex.Message;
            return false;
        }
    }

    public SandboxResult Run(string samplePath, int timeoutSeconds, CancellationToken ct)
    {
        var result = new SandboxResult();
        var startExe = FindStartExe();
        if (startExe == null)
        {
            result.Output = "Sandboxie-Plus Start.exe not found";
            return result;
        }
        result.Available = true;

        string ensureMessage;
        if (!EnsureBox(out ensureMessage))
        {
            result.Output = "ensure box failed: " + ensureMessage;
            return result;
        }

        string? boxRoot = BoxRoot(_boxName);
        if (boxRoot == null)
        {
            result.Available = false;
            result.Output = "no active console user session for Sandboxie";
            return result;
        }
        var before = Snapshot(boxRoot);

        try
        {
            if (InteractiveProcessRunner.ServiceMode)
            {
                var ir = InteractiveProcessRunner.Run(
                    startExe,
                    $"/box:{_boxName} /silent /wait \"{samplePath}\"",
                    checked(timeoutSeconds * 1000), ct);
                result.ExitCode = ir.ExitCode;
                result.TimedOut = ir.TimedOut;
                result.Output = ir.Error;
            }
            else
            {
                var psi = new ProcessStartInfo
                {
                    FileName = startExe,
                    Arguments = $"/box:{_boxName} /silent /wait \"{samplePath}\"",
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                var output = new StringBuilder();
                using var p = new Process { StartInfo = psi };
                p.OutputDataReceived += (_, e) => { if (e.Data != null) output.AppendLine(e.Data); };
                p.ErrorDataReceived += (_, e) => { if (e.Data != null) output.AppendLine(e.Data); };
                p.Start();
                p.BeginOutputReadLine();
                p.BeginErrorReadLine();

                var deadline = DateTime.UtcNow.AddSeconds(timeoutSeconds);
                while (!p.WaitForExit(500))
                {
                    if (ct.IsCancellationRequested || DateTime.UtcNow >= deadline)
                    {
                        result.TimedOut = !ct.IsCancellationRequested;
                        try { p.Kill(entireProcessTree: true); } catch { }
                        TerminateBox(startExe, _boxName);
                        break;
                    }
                }
                if (!p.HasExited)
                {
                    try { p.Kill(entireProcessTree: true); } catch { }
                }
                result.ExitCode = p.HasExited ? p.ExitCode : -1;
                result.Output = output.ToString();
            }
        }
        catch (Exception ex)
        {
            result.Output = ex.Message;
        }
        finally
        {
            try
            {
                var after = Snapshot(boxRoot);
                result.Changes = Diff(before, after, boxRoot);
            }
            catch (Exception ex)
            {
                result.Output += "\nsnapshot failed: " + ex.Message;
            }
            Cleanup(startExe);
        }

        return result;
    }

    private static Dictionary<string, (long Size, DateTime Write)> Snapshot(string root)
    {
        var map = new Dictionary<string, (long, DateTime)>(StringComparer.OrdinalIgnoreCase);
        if (!Directory.Exists(root)) return map;
        try
        {
            foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
            {
                try
                {
                    var info = new FileInfo(file);
                    map[file] = (info.Length, info.LastWriteTimeUtc);
                }
                catch { }
                if (map.Count >= 20000) break;
            }
        }
        catch { }
        return map;
    }

    private static List<SandboxChange> Diff(
        Dictionary<string, (long Size, DateTime Write)> before,
        Dictionary<string, (long Size, DateTime Write)> after,
        string boxRoot)
    {
        var changes = new List<SandboxChange>();
        foreach (var kv in after)
        {
            var display = PathMapper.ToSandboxDisplayPath(kv.Key, boxRoot);
            if (!before.TryGetValue(kv.Key, out var old))
            {
                changes.Add(new SandboxChange { Path = display, Kind = "created", Size = kv.Value.Size });
            }
            else if (old.Size != kv.Value.Size || old.Write != kv.Value.Write)
            {
                changes.Add(new SandboxChange { Path = display, Kind = "modified", Size = kv.Value.Size });
            }
        }
        return changes.Take(2000).ToList();
    }

    private static void TerminateBox(string startExe, string boxName)
    {
        try
        {
            if (InteractiveProcessRunner.ServiceMode)
            {
                InteractiveProcessRunner.Run(startExe, $"/box:{boxName} /terminate", 3000, CancellationToken.None);
                return;
            }
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = startExe,
                Arguments = $"/box:{boxName} /terminate",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            p?.WaitForExit(3000);
        }
        catch { }
    }

    private void Cleanup(string startExe)
    {
        try
        {
            if (InteractiveProcessRunner.ServiceMode)
            {
                InteractiveProcessRunner.Run(startExe, $"/box:{_boxName} delete_sandbox_silent", 5000, CancellationToken.None);
                return;
            }
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = startExe,
                Arguments = $"/box:{_boxName} delete_sandbox_silent",
                UseShellExecute = false,
                CreateNoWindow = true
            });
            p?.WaitForExit(5000);
        }
        catch { }
    }
}
