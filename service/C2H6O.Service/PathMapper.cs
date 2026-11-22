using System.Runtime.InteropServices;
using System.Text;

namespace C2H6O.Service;

public static class PathMapper
{
    private static readonly Dictionary<string, string> DeviceToDrive = BuildMap();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern uint QueryDosDevice(string lpDeviceName, StringBuilder lpTargetPath, uint ucchMax);

    private static Dictionary<string, string> BuildMap()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (char c in "ABCDEFGHIJKLMNOPQRSTUVWXYZ")
        {
            var sb = new StringBuilder(1024);
            if (QueryDosDevice(c + ":", sb, (uint)sb.Capacity) != 0)
            {
                string target = sb.ToString();
                if (!string.IsNullOrEmpty(target) && !map.ContainsKey(target))
                    map[target] = c + ":";
            }
        }
        return map;
    }

    public static string ToDosPath(string ntPath)
    {
        if (string.IsNullOrWhiteSpace(ntPath)) return ntPath;
        string p = ntPath;
        if (p.StartsWith(@"\??\", StringComparison.OrdinalIgnoreCase))
            p = p.Substring(4);
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal))
            p = p.Substring(4);

        foreach (var kv in DeviceToDrive.OrderByDescending(k => k.Key.Length))
        {
            if (p.StartsWith(kv.Key + @"\", StringComparison.OrdinalIgnoreCase))
                return kv.Value + p.Substring(kv.Key.Length);
            if (p.Equals(kv.Key, StringComparison.OrdinalIgnoreCase))
                return kv.Value;
        }
        return p;
    }

    public static string ToNtPath(string dosPath)
    {
        if (string.IsNullOrWhiteSpace(dosPath)) return dosPath;
        string p = dosPath;
        if (p.StartsWith(@"\\?\", StringComparison.Ordinal))
            p = p.Substring(4);
        if (p.Length >= 2 && char.IsLetter(p[0]) && p[1] == ':')
        {
            string drive = p.Substring(0, 2);
            foreach (var kv in DeviceToDrive)
            {
                if (string.Equals(kv.Value, drive, StringComparison.OrdinalIgnoreCase))
                    return kv.Key + p.Substring(2);
            }
        }
        return p;
    }

    public static string ToSandboxDisplayPath(string sandboxPath, string boxRoot)
    {
        string normalized = sandboxPath;
        if (normalized.StartsWith(boxRoot, StringComparison.OrdinalIgnoreCase))
            normalized = normalized.Substring(boxRoot.Length).TrimStart('\\');
        if (normalized.StartsWith(@"drive\", StringComparison.OrdinalIgnoreCase))
        {
            string rest = normalized.Substring(6);
            if (rest.Length >= 2 && char.IsLetter(rest[0]) && rest[1] == '\\')
                return rest[0] + ":" + rest.Substring(1);
        }
        return normalized;
    }
}
