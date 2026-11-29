using System.Diagnostics;
using System.Management;
using System.Runtime.Versioning;
using System.Security.Principal;
using System.Text.RegularExpressions;

namespace C2H6O.Service.Recovery;

public sealed class SnapshotException : Exception
{
    public SnapshotException(string message) : base(message) { }
    public SnapshotException(string message, Exception inner) : base(message, inner) { }
}

/// <summary>
/// 卷影副本提供者：WMI 为主（结构化返回，可靠拿到 DeviceObject），vssadmin 为备。
/// 只在 Windows 上可用，且必须管理员/SYSTEM 权限。
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class VssSnapshotProvider
{
    private static readonly Regex ShadowIdPattern = new(
        @"\{[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\}",
        RegexOptions.Compiled);

    private static readonly Regex DevicePattern = new(
        @"\\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy\d+",
        RegexOptions.Compiled | RegexOptions.IgnoreCase);

    private readonly SnapshotStore _store;
    private readonly string _volume;
    private readonly int _keep;

    public VssSnapshotProvider(SnapshotStore store, string volume = "C:", int keep = 3)
    {
        _store = store ?? throw new ArgumentNullException(nameof(store));
        _volume = volume.TrimEnd('\\');
        _keep = Math.Max(1, keep);
    }

    public static bool IsElevated
    {
        get
        {
            if (!OperatingSystem.IsWindows()) return false;
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    public SnapshotRecord Create(string reason)
    {
        if (!OperatingSystem.IsWindows())
            throw new SnapshotException("卷影副本只在 Windows 上可用。");
        if (!IsElevated)
            throw new SnapshotException("创建卷影副本需要管理员权限，请以管理员身份运行。");

        var (id, device) = TryCreateViaWmi();
        if (id is null || device is null)
        {
            (id, device) = TryCreateViaVssAdmin();
        }

        if (string.IsNullOrEmpty(id) || string.IsNullOrEmpty(device))
            throw new SnapshotException("创建卷影副本失败：WMI 与 vssadmin 均未返回可用的影子卷。");

        string probe = Path.Combine(device, "Windows", "System32", "ntdll.dll");
        if (!File.Exists(probe))
        {
            // 有的卷没有 Windows 目录（比如数据盘），退一步只验证根目录可访问
            if (!Directory.Exists(device))
                throw new SnapshotException($"卷影副本已创建但不可访问：{device}");
        }

        var record = new SnapshotRecord
        {
            Id = id,
            DeviceObject = device,
            Volume = _volume,
            CreatedAt = DateTimeOffset.Now,
            Reason = reason,
            Usable = true
        };

        _store.Add(record);

        foreach (var old in _store.Trim(_keep))
        {
            Delete(old.Id);
        }

        return record;
    }

    public IReadOnlyList<SnapshotRecord> List() => _store.Load();

    /// <summary>删除本产品创建的卷影副本。失败不抛异常（可能被系统占用或已被删除）。</summary>
    public bool Delete(string id)
    {
        if (string.IsNullOrWhiteSpace(id)) return false;
        try
        {
            var psi = new ProcessStartInfo("vssadmin.exe", $"delete shadows /shadow={id} /quiet")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var process = Process.Start(psi);
            if (process is null) return false;
            var errorTask = process.StandardError.ReadToEndAsync();
            string output = process.StandardOutput.ReadToEnd();
            string error = errorTask.GetAwaiter().GetResult();
            process.WaitForExit(60_000);
            bool ok = process.ExitCode == 0;
            if (ok) _store.Remove(id);
            Debug.WriteLine($"[VSS] delete {id} exit={process.ExitCode} out={output} err={error}");
            return ok;
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[VSS] delete {id} 失败: {ex.Message}");
            return false;
        }
    }

    private (string? Id, string? Device) TryCreateViaWmi()
    {
        try
        {
            using var shadowClass = new ManagementClass(@"root\cimv2", "Win32_ShadowCopy", null);
            using var inParams = shadowClass.GetMethodParameters("Create");
            inParams["Volume"] = _volume + "\\";
            inParams["Context"] = "ClientAccessible";

            using var outParams = shadowClass.InvokeMethod("Create", inParams, null);
            uint returnCode = (uint)(outParams?["Return"] ?? 1u);
            if (returnCode != 0) return (null, null);

            string shadowId = outParams?["ShadowID"]?.ToString() ?? "";
            if (string.IsNullOrEmpty(shadowId)) return (null, null);

            using var searcher = new ManagementObjectSearcher(
                @"root\cimv2",
                $"SELECT ShadowID, DeviceObject FROM Win32_ShadowCopy WHERE ShadowID='{shadowId}'");
            foreach (ManagementBaseObject item in searcher.Get())
            {
                using (item)
                {
                    string device = item["DeviceObject"]?.ToString() ?? "";
                    if (!string.IsNullOrEmpty(device)) return (shadowId, device);
                }
            }

            return (shadowId, null);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[VSS] WMI 创建失败: {ex.Message}");
            return (null, null);
        }
    }

    private (string? Id, string? Device) TryCreateViaVssAdmin()
    {
        try
        {
            var (exitCode, stdout, stderr) = RunVssAdmin($"create shadow /for={_volume} /quiet");
            if (exitCode != 0)
            {
                Debug.WriteLine($"[VSS] vssadmin create exit={exitCode} err={stderr}");
                return (null, null);
            }

            var idMatch = ShadowIdPattern.Match(stdout + "\n" + stderr);
            if (!idMatch.Success) return (null, null);
            string id = idMatch.Value;

            var (_, listOut, listErr) = RunVssAdmin($"list shadows /shadow={id}");
            var deviceMatch = DevicePattern.Match(listOut + "\n" + listErr);
            return (id, deviceMatch.Success ? deviceMatch.Value : null);
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"[VSS] vssadmin 失败: {ex.Message}");
            return (null, null);
        }
    }

    private static (int ExitCode, string StdOut, string StdErr) RunVssAdmin(string arguments)
    {
        var psi = new ProcessStartInfo("vssadmin.exe", arguments)
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using var process = Process.Start(psi) ?? throw new SnapshotException("无法启动 vssadmin.exe");
        var errorTask = process.StandardError.ReadToEndAsync();
        string stdout = process.StandardOutput.ReadToEnd();
        string stderr = errorTask.GetAwaiter().GetResult();
        process.WaitForExit(120_000);
        return (process.ExitCode, stdout, stderr);
    }
}
