using System.Net;
using System.Text.Json;

namespace C2H6O.Service.Behavior;

/// <summary>
/// 行为特征定义与指标原语。特征顺序由 shared/behavior-features.json 唯一约束，
/// C# 采集端与 Python 训练脚本读同一份 schema，避免“训练一套、线上另一套”。
/// </summary>
public static class BehaviorFeatures
{
    private static readonly string[] Fallback =
    {
        "duration_sec", "event_count", "process_start_count", "child_process_count",
        "child_lolbin_count", "child_script_host_count", "child_from_temp_count",
        "parent_is_office", "parent_is_browser", "parent_is_archive", "parent_is_script_host",
        "image_from_temp", "image_from_appdata", "image_from_programdata", "image_from_system32",
        "image_is_lolbin", "image_is_script_host", "image_is_installer",
        "cmd_len", "cmd_encoded", "cmd_download", "cmd_bypass", "cmd_hidden", "cmd_cradle",
        "cmd_suspicious_count", "file_write_count", "file_write_unique", "file_delete_count",
        "file_write_temp", "file_write_programdata", "file_write_startup", "file_write_system32",
        "file_write_user_docs", "registry_write_count", "registry_run_key", "registry_service_key",
        "registry_policies", "network_connect_count", "network_unique_remote",
        "network_public_remote", "network_rare_port", "dns_query_count", "dns_unique",
        "dns_suspicious_tld", "dns_long_label", "image_load_count", "image_load_temp",
        "script_event_count", "script_suspicious_terms", "has_shell_child", "has_encoded_child",
        "has_persist_write", "has_network_after_script"
    };

    public static readonly string[] Names = LoadSchema();

    private static string[] LoadSchema()
    {
        try
        {
            string path = Path.Combine(AppContext.BaseDirectory, "behavior-features.json");
            if (File.Exists(path))
            {
                var names = JsonSerializer.Deserialize<string[]>(File.ReadAllText(path));
                if (names is { Length: > 0 }) return names;
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log("behavior feature schema load failed, using fallback: " + ex.Message);
        }
        return Fallback;
    }

    public static Dictionary<string, double> Zero() => Names.ToDictionary(n => n, _ => 0.0);

    public static double[] ToVector(IReadOnlyDictionary<string, double> features)
    {
        var vec = new double[Names.Length];
        for (int i = 0; i < Names.Length; i++)
            vec[i] = features.TryGetValue(Names[i], out var v) ? v : 0.0;
        return vec;
    }

    public static string Lower(string? s) => (s ?? "").Trim().ToLowerInvariant();

    public static string BaseName(string? path)
    {
        var p = Lower(path).Replace('/', '\\');
        int i = p.LastIndexOf('\\');
        return i >= 0 ? p[(i + 1)..] : p;
    }

    public static string NormPath(string? path) => Lower(path).Replace('/', '\\');

    private static readonly HashSet<string> Lolbins = new(StringComparer.OrdinalIgnoreCase)
    {
        "mshta.exe", "regsvr32.exe", "rundll32.exe", "wmic.exe", "certutil.exe",
        "installutil.exe", "msbuild.exe", "bitsadmin.exe", "forfiles.exe", "pcalua.exe",
        "odbcad32.exe", "ieexec.exe", "msiexec.exe"
    };

    private static readonly HashSet<string> ScriptHosts = new(StringComparer.OrdinalIgnoreCase)
    {
        "powershell.exe", "pwsh.exe", "cmd.exe", "wscript.exe", "cscript.exe",
        "mshta.exe", "bash.exe", "wsl.exe"
    };

    private static readonly HashSet<string> Installers = new(StringComparer.OrdinalIgnoreCase)
    {
        "msiexec.exe", "installutil.exe", "regsvr32.exe", "rundll32.exe"
    };

    private static readonly HashSet<string> OfficeParents = new(StringComparer.OrdinalIgnoreCase)
    {
        "winword.exe", "excel.exe", "powerpnt.exe", "outlook.exe", "msaccess.exe",
        "wps.exe", "acrobat.exe", "acrord32.exe", "foxitreader.exe"
    };

    private static readonly HashSet<string> Browsers = new(StringComparer.OrdinalIgnoreCase)
    {
        "chrome.exe", "msedge.exe", "firefox.exe", "iexplore.exe", "opera.exe", "brave.exe"
    };

    private static readonly HashSet<string> Archives = new(StringComparer.OrdinalIgnoreCase)
    {
        "7zfm.exe", "winrar.exe", "winzip32.exe", "winzip64.exe", "bandizip.exe", "360zip.exe"
    };

    private static readonly HashSet<string> DocExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".pdf",
        ".txt", ".csv", ".md", ".jpg", ".jpeg", ".png", ".bmp", ".psd", ".ai",
        ".zip", ".rar", ".7z", ".mp4", ".mp3", ".sql", ".db", ".bak"
    };

    public static bool IsLolbin(string? path) => Lolbins.Contains(BaseName(path));
    public static bool IsScriptHost(string? path) => ScriptHosts.Contains(BaseName(path));
    public static bool IsInstaller(string? path) => Installers.Contains(BaseName(path));
    public static bool IsOffice(string? path) => OfficeParents.Contains(BaseName(path));
    public static bool IsBrowser(string? path) => Browsers.Contains(BaseName(path));
    public static bool IsArchive(string? path) => Archives.Contains(BaseName(path));

    public static bool FromTemp(string? path)
    {
        var p = NormPath(path);
        return p.Contains("\\temp\\") || p.Contains("\\tmp\\") || p.Contains("\\downloads\\") ||
               p.Contains("\\users\\public\\") || p.StartsWith("/tmp/") || p.StartsWith("/var/tmp/");
    }

    public static bool FromAppdata(string? path) => NormPath(path).Contains("\\appdata\\");
    public static bool FromProgramdata(string? path) => NormPath(path).Contains("\\programdata\\");
    public static bool FromSystem32(string? path)
    {
        var p = NormPath(path);
        return p.Contains("\\windows\\system32\\") || p.Contains("\\windows\\syswow64\\");
    }

    public static bool IsStartupPath(string? path)
    {
        var p = NormPath(path);
        return p.Contains("\\start menu\\programs\\startup\\") || p.Contains("\\startup\\");
    }

    public static bool IsUserDocsPath(string? path)
    {
        var p = NormPath(path);
        return p.Contains("\\documents\\") || p.Contains("\\desktop\\") || p.Contains("\\pictures\\") ||
               p.Contains("\\downloads\\") || p.Contains("\\videos\\") || p.Contains("\\music\\");
    }

    public static bool IsDocPath(string? path) => DocExtensions.Contains(Path.GetExtension(NormPath(path)));

    public static bool IsRunKey(string? key)
    {
        var k = Lower(key);
        return k.Contains("\\currentversion\\run") || k.Contains("\\currentversion\\runonce") ||
               k.Contains("\\currentversion\\runservices");
    }

    private static readonly string[] NoiseServiceKeys =
    {
        "\\services\\tcpip\\", "\\services\\dnscache\\", "\\services\\bam\\", "\\services\\dam\\",
        "\\services\\vss\\", "\\services\\swprv\\", "\\services\\dhcp\\", "\\services\\dnsclient\\",
        "\\services\\nlasvc\\", "\\services\\bfe\\", "\\services\\mpssvc\\", "\\services\\wuauserv\\"
    };

    public static bool IsServiceKey(string? key)
    {
        var k = Lower(key);
        if (!k.Contains("\\services\\")) return false;
        foreach (var n in NoiseServiceKeys)
            if (k.Contains(n)) return false;
        return true;
    }

    public static bool IsPoliciesKey(string? key) => Lower(key).Contains("\\policies\\");

    public sealed record CommandFlags(int Len, int Encoded, int Download, int Bypass, int Hidden, int Cradle, int SuspiciousCount);

    public static CommandFlags AnalyzeCommand(string? command)
    {
        var c = Lower(command);
        if (c.Length == 0) return new CommandFlags(0, 0, 0, 0, 0, 0, 0);

        bool encoded = c.Contains("-enc") || c.Contains("-encodedcommand") || c.Contains("frombase64string");
        bool download = c.Contains("downloadstring") || c.Contains("downloadfile") ||
                        c.Contains("invoke-webrequest") || c.Contains("start-bitstransfer") ||
                        c.Contains("bitsadmin /transfer") || c.Contains(" iwr ") ||
                        c.Contains(" wget ") || c.Contains(" curl ");
        bool bypass = c.Contains("-exec bypass") || c.Contains("-executionpolicy bypass") ||
                     c.Contains("-ep bypass") || c.Contains("executionpolicy unrestricted");
        bool hidden = c.Contains("-w hidden") || c.Contains("-windowstyle hidden") ||
                     c.Contains(" /hidden") || c.Contains("windowstyle hidden");
        bool cradle = c.Contains("frombase64string") || c.Contains("net.webclient") ||
                      c.Contains("invoke-expression") || c.Contains(" iex ") ||
                      c.Contains("downloadstring");
        bool extra = c.Contains("certutil -urlcache") || c.Contains("regsvr32 /s /u /i:") ||
                     c.Contains("rundll32 javascript:") || c.Contains("mshta http") ||
                     c.Contains("vssadmin delete shadows") || c.Contains("wmic shadowcopy delete") ||
                     c.Contains("bcdedit") || c.Contains("mimikatz") || c.Contains("lsass");

        int count = (encoded ? 1 : 0) + (download ? 1 : 0) + (bypass ? 1 : 0) +
                    (hidden ? 1 : 0) + (cradle ? 1 : 0) + (extra ? 1 : 0);
        return new CommandFlags(c.Length, encoded ? 1 : 0, download ? 1 : 0, bypass ? 1 : 0,
            hidden ? 1 : 0, cradle ? 1 : 0, count);
    }

    private static readonly string[] ScriptTerms =
    {
        "frombase64string", "invoke-expression", " iex ", "downloadstring", "downloadfile",
        "net.webclient", "invoke-webrequest", "bypass", "hidden", "amsi", "mimikatz",
        "lsass", "vssadmin delete shadows", "bcdedit", "shadowcopy delete"
    };

    public static int CountScriptSuspiciousTerms(string? text)
    {
        var t = Lower(text);
        if (t.Length == 0) return 0;
        int n = 0;
        foreach (var term in ScriptTerms)
            if (t.Contains(term)) n++;
        return n;
    }

    public static bool IsPrivateIp(string? ip)
    {
        if (string.IsNullOrWhiteSpace(ip)) return true;
        if (!IPAddress.TryParse(ip.Trim(), out var addr)) return true;
        if (IPAddress.IsLoopback(addr)) return true;
        if (addr.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            var b = addr.GetAddressBytes();
            if (b[0] == 0 || b[0] == 10 || b[0] == 127) return true;
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return true;
            if (b[0] == 192 && b[1] == 168) return true;
            if (b[0] == 169 && b[1] == 254) return true;
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return true;
            return false;
        }
        return addr.IsIPv6LinkLocal || addr.IsIPv6SiteLocal || addr.IsIPv6UniqueLocal;
    }

    private static readonly HashSet<int> RarePorts = new()
    {
        4444, 1337, 31337, 6667, 6666, 9001, 5555, 8888, 4443, 2222
    };

    public static bool IsRarePort(int port) => RarePorts.Contains(port);

    private static readonly string[] SuspiciousTlds =
    {
        ".top", ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".icu", ".buzz",
        ".cyou", ".rest", ".fit", ".shop", ".monster"
    };

    public static bool IsSuspiciousTld(string? host)
    {
        var h = Lower(host).TrimEnd('.');
        foreach (var tld in SuspiciousTlds)
            if (h.EndsWith(tld, StringComparison.Ordinal)) return true;
        return false;
    }

    public static bool IsLongDomain(string? host)
    {
        var h = Lower(host).Trim('.');
        if (h.Length == 0) return false;
        var label = h.Split('.')[0];
        return label.Length >= 12;
    }
}