using System.Collections.Concurrent;
using System.Security.Cryptography.X509Certificates;
using System.Text.Json;

namespace C2H6O.Service.Detection;

public sealed class FileTrust
{
    public string Status { get; set; } = "unsigned";
    public string Publisher { get; set; } = "";
    public string Subject { get; set; } = "";
    public bool Trusted { get; set; }
    public string Detail { get; set; } = "";

    public string Label => Status switch
    {
        "trusted" => "已签名 " + Publisher,
        "signed" => "已签名 " + Publisher,
        "unsigned" => "无签名",
        _ => Status
    };
}

/// <summary>
/// Publisher-level trust. We only read the embedded certificate; chain
/// validation is deliberately conservative - a certificate that merely
/// parses is not "trusted", the publisher has to be on the list.
/// </summary>
public static class TrustStore
{
    private static readonly string[] TrustedPublishers =
    {
        "Microsoft", "Google", "Mozilla", "Apple", "Valve", "JetBrains", "Adobe",
        "NVIDIA", "Intel", "AMD", "Realtek", "Logitech", "Cisco", "Oracle", "IBM",
        "Tencent", "Alibaba", "Bytedance", "ByteDance", "Huawei", "Xiaomi", "Baidu",
        // 常见国产桌面软件的新签发主体（证书 O/CN 往往直接写公司名）
        "春田知韵", "Chuntian", "飞书", "Feishu", "安徽浪徒", "GTWall"
    };

    public static FileTrust Inspect(string path)
    {
        var trust = new FileTrust();
        try
        {
            var cert = X509Certificate.CreateFromSignedFile(path);
            string subject = cert.Subject ?? "";
            trust.Subject = subject;
            trust.Detail = subject;
            foreach (var part in subject.Split(','))
            {
                string trimmed = part.Trim();
                if (trimmed.StartsWith("O=", StringComparison.OrdinalIgnoreCase))
                    trust.Publisher = trimmed[2..].Trim('"');
                else if (trimmed.StartsWith("CN=", StringComparison.OrdinalIgnoreCase) && trust.Publisher.Length == 0)
                    trust.Publisher = trimmed[3..].Trim('"');
            }

            // 有证书不等于签名有效：尾巴上贴过字节的文件证书还在，但哈希对不上
            if (!SignatureTrust.IsValid(path))
            {
                trust.Status = "invalid";
                trust.Trusted = false;
                trust.Detail = subject + " · digest mismatch";
                return trust;
            }

            trust.Status = "signed";
            foreach (var known in TrustedPublishers)
            {
                if (trust.Publisher.Contains(known, StringComparison.OrdinalIgnoreCase))
                {
                    trust.Trusted = true;
                    trust.Status = "trusted";
                    break;
                }
            }
        }
        catch (Exception ex)
        {
            trust.Status = "unsigned";
            trust.Detail = ex.GetType().Name;
        }
        return trust;
    }
}

public sealed class GoodCacheEntry
{
    public string Sha256 { get; set; } = "";
    public string Path { get; set; } = "";
    public string Reason { get; set; } = "";
    public DateTime SeenAt { get; set; } = DateTime.Now;
    public int TimesSeen { get; set; } = 1;
}

/// <summary>
/// Hash-keyed reputation for files that already proved harmless (trusted
/// publisher at a trusted path, or a user's explicit "always allow"). It
/// removes both repeat scans and repeat prompts, which is the main source of
/// friendly fire complaints in an execution gate.
/// </summary>
public static class GoodCache
{
    public static readonly string CacheDir =
        Environment.GetEnvironmentVariable("C2H6O_CACHE_DIR") ?? @"C:\C2H6O\cache";
    public static readonly string CachePath = Path.Combine(CacheDir, "known-good.json");
    private const int MaxEntries = 20000;

    private static readonly ConcurrentDictionary<string, GoodCacheEntry> Entries = new(StringComparer.OrdinalIgnoreCase);
    private static readonly object Gate = new();
    private static DateTime _loadedAt = DateTime.MinValue;
    private static DateTime _dirtyAt = DateTime.MinValue;

    public static int Count
    {
        get { EnsureLoaded(); return Entries.Count; }
    }

    public static bool TryGet(string sha256, out GoodCacheEntry entry)
    {
        EnsureLoaded();
        return Entries.TryGetValue(sha256, out entry!);
    }

    public static void MarkGood(string sha256, string path, string reason)
    {
        EnsureLoaded();
        Entries.AddOrUpdate(sha256,
            _ => new GoodCacheEntry { Sha256 = sha256, Path = path, Reason = reason },
            (_, old) =>
            {
                old.TimesSeen++;
                old.SeenAt = DateTime.Now;
                old.Path = path;
                return old;
            });
        if (Entries.Count > MaxEntries)
        {
            var oldest = Entries.Values.OrderBy(e => e.SeenAt).Take(Entries.Count - MaxEntries).ToList();
            foreach (var e in oldest) Entries.TryRemove(e.Sha256, out _);
        }
        Save();
    }

    public static void Forget(string sha256)
    {
        EnsureLoaded();
        if (Entries.TryRemove(sha256, out _)) Save();
    }

    private static void EnsureLoaded()
    {
        lock (Gate)
        {
            if (DateTime.Now - _loadedAt < TimeSpan.FromSeconds(30)) return;
            _loadedAt = DateTime.Now;
            try
            {
                if (!File.Exists(CachePath)) return;
                using var fs = File.OpenRead(CachePath);
                var list = JsonSerializer.Deserialize<List<GoodCacheEntry>>(fs);
                if (list == null) return;
                foreach (var e in list.Where(x => !string.IsNullOrWhiteSpace(x.Sha256)))
                    Entries.TryAdd(e.Sha256, e);
            }
            catch (Exception ex)
            {
                DriverClient.Log($"good cache load failed: {ex.Message}");
            }
        }
    }

    private static void Save()
    {
        lock (Gate)
        {
            if (DateTime.Now - _dirtyAt < TimeSpan.FromSeconds(30)) return;
            _dirtyAt = DateTime.Now;
            try
            {
                Directory.CreateDirectory(CacheDir);
                string tmp = CachePath + ".tmp";
                File.WriteAllText(tmp, JsonSerializer.Serialize(Entries.Values.ToList(),
                    new JsonSerializerOptions { WriteIndented = false }));
                File.Move(tmp, CachePath, true);
                DriverClient.Log($"good cache saved: {Entries.Count} entries");
            }
            catch (Exception ex)
            {
                DriverClient.Log($"good cache save failed: {ex.Message}");
            }
        }
    }
}
