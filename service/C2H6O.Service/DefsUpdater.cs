using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace C2H6O.Service;

public sealed class DefsDto
{
    public string Version { get; set; } = "";
    public string Generated { get; set; } = "";
    public int Hashes { get; set; }
    public int Patterns { get; set; }
    public int Rules { get; set; }
    public string InstalledAt { get; set; } = "";
    public string Source { get; set; } = "";
    public string State { get; set; } = "idle";
    public string Message { get; set; } = "";
    public bool UpdateAvailable { get; set; }
    public string LatestVersion { get; set; } = "";
    public long LatestSize { get; set; }
    public string LastCheck { get; set; } = "";
}

/// <summary>
/// 病毒库：和火绒那种离线库一个思路——服务器上放一份压缩包 + 清单，
/// 客户端只把数据拉下来替换，绝不执行库里的任何东西。
///
/// 信任链：defs.json 由 RSA-2048 私钥签名（defs.sig），公钥钉在这个文件里；
/// 包本身再对 sha256，两者都对上才落盘。私钥只在打包机上，客户端拿不到。
/// </summary>
public static class DefsUpdater
{
    public const string ManifestUrl = "https://c2h6o-antivirus.ccwu.cc/defs/defs.json";
    public const string ManifestSigUrl = "https://c2h6o-antivirus.ccwu.cc/defs/defs.sig";
    private const string TrustedHost = "c2h6o-antivirus.ccwu.cc";
    private const long MaxZipBytes = 32L * 1024 * 1024;

    private const string PublicKeyPem = """
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2dp8TVUkC82whR8fSsHj
S30Sd8xrmGkxWiRYYOnCaTOtgrdvGlCkG1scK8hU9Cl4fRofb3YdT6vdfyKW126Q
eh4LXgC/ccm/sBiMdUYhw73NBQpHLs5rbsRxYhxHOCK6bhRnn0ksm/XZ0h3vdO8D
pmyrmQ2+rF7JirXBnLKWGfUJvJl6TZPc4pXVEJCDHUcYjwRdGCz4hej114RB8zQI
Jh5JxQ/rhGBm5bgVcIYlgSX+D9G0jGqA/gh7HzAb9G97qqFblwJzU/a6HrSxRYBN
/6TSTvk/gGqEHPJMSVVYZb++35Y4jqb9Ipk42itnZSkdzj8yC/wP275HZNAZKyip
ewIDAQAB
-----END PUBLIC KEY-----
""";

    /// <summary>数据根：默认 C:\C2H6O，可用 C2H6O_DATA_ROOT 指到别处（便携部署 / 自测）。</summary>
    public static string Root =>
        Environment.GetEnvironmentVariable("C2H6O_DATA_ROOT") is { Length: > 0 } root ? root : @"C:\C2H6O";
    public static string SigDir => Path.Combine(Root, "signatures");
    public static string RulesDir => Path.Combine(Root, "rules");
    public static string StateDir => Path.Combine(Root, "data");
    private static string RecordPath => Path.Combine(StateDir, "defs.json");
    private static string StagingRoot => Path.Combine(StateDir, "defs-staging");

    private static readonly object Gate = new();
    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNameCaseInsensitive = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    private static readonly HttpClient Http = CreateClient();

    private static HttpClient CreateClient()
    {
        var c = new HttpClient { Timeout = TimeSpan.FromSeconds(20) };
        c.DefaultRequestHeaders.UserAgent.ParseAdd("C2H6O-Defs/1.0");
        return c;
    }

    /// <summary>给 ScanEngine 用：病毒库用自己的公钥，和内置包的老公钥并列。</summary>
    public static bool VerifyDetached(byte[] data, byte[] signature)
    {
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportFromPem(PublicKeyPem);
            return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch
        {
            return false;
        }
    }

    public static DefsDto Status()
    {
        var dto = new DefsDto();
        try
        {
            var rec = ReadRecord();
            if (rec != null)
            {
                dto.Version = rec.Version;
                dto.Generated = rec.Generated;
                dto.Hashes = rec.Hashes;
                dto.Patterns = rec.Patterns;
                dto.Rules = rec.Rules;
                dto.InstalledAt = rec.InstalledAt;
                dto.Source = rec.Source;
                dto.State = "installed";
                dto.Message = $"已装 {rec.Version}";
            }
            else
            {
                dto.Version = ScanEngine.SignatureVersion;
                dto.State = "builtin";
                dto.Message = "内置库";
                try
                {
                    string builtin = Path.Combine(SigDir, "c2h6o-signatures.json");
                    if (File.Exists(builtin))
                    {
                        var pack = JsonSerializer.Deserialize<SignaturePack>(File.ReadAllBytes(builtin), Json);
                        dto.Hashes = pack?.Hashes?.Count ?? 0;
                        dto.Patterns = pack?.Patterns?.Count ?? 0;
                    }
                }
                catch { }
            }
            dto.Rules = dto.Rules == 0 ? Detection.YaraLite.RuleCount : dto.Rules;
        }
        catch (Exception ex)
        {
            dto.State = "error";
            dto.Message = ex.Message;
        }
        return dto;
    }

    public static DefsDto Check()
    {
        var dto = Status();
        try
        {
            var manifest = FetchManifest(out byte[] raw);
            dto.LatestVersion = manifest.Version;
            dto.LatestSize = manifest.Size;
            dto.LastCheck = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss");
            dto.UpdateAvailable = !string.Equals(manifest.Version, dto.Version, StringComparison.OrdinalIgnoreCase);
            dto.State = dto.UpdateAvailable ? "update" : "current";
            dto.Message = dto.UpdateAvailable
                ? $"发现 {manifest.Version}（{Fmt(manifest.Size)}，哈希 {manifest.Hashes} / 特征 {manifest.Patterns} / 规则 {manifest.Rules}）"
                : $"{manifest.Version} 已是最新";
            return dto;
        }
        catch (Exception ex)
        {
            dto.State = "error";
            dto.Message = "检查失败：" + ex.Message;
            return dto;
        }
    }

    /// <summary>下载 → 验签名/哈希 → 解包 → 原子替换 → 热重载。全程同步，调用方在管道线程里跑。</summary>
    public static DefsDto Install()
    {
        lock (Gate)
        {
            var dto = Status();
            dto.State = "working";
            try
            {
                var manifest = FetchManifest(out _);
                var uri = new Uri(manifest.Url);
                if (uri.Scheme != Uri.UriSchemeHttps || !uri.Host.Equals(TrustedHost, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException("清单里的下载地址不是本站");

                string staging = Path.Combine(StagingRoot, Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(staging);
                string zipPath = Path.Combine(staging, "defs.zip");

                using (var resp = Http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult())
                {
                    resp.EnsureSuccessStatusCode();
                    long? len = resp.Content.Headers.ContentLength;
                    if (len is > MaxZipBytes) throw new InvalidOperationException($"包太大：{len} 字节");
                    using var src = resp.Content.ReadAsStream();
                    using var dst = File.Create(zipPath);
                    src.CopyTo(dst);
                }

                var fi = new FileInfo(zipPath);
                if (fi.Length <= 0 || fi.Length > MaxZipBytes)
                    throw new InvalidOperationException($"包大小异常：{fi.Length}");
                if (manifest.Size > 0 && fi.Length != manifest.Size)
                    throw new InvalidOperationException($"大小不符：{fi.Length} != {manifest.Size}");

                string sha = Sha256File(zipPath);
                if (!string.IsNullOrWhiteSpace(manifest.Sha256) &&
                    !sha.Equals(manifest.Sha256, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidOperationException($"哈希不符：{sha}");

                string unpack = Path.Combine(staging, "unpacked");
                Directory.CreateDirectory(unpack);
                ExtractSafe(zipPath, unpack);

                string json = Path.Combine(unpack, "c2h6o-signatures.json");
                string sig = Path.Combine(unpack, "c2h6o-signatures.sig");
                if (!File.Exists(json) || !File.Exists(sig))
                    throw new InvalidOperationException("包里缺少签名文件");

                byte[] packBytes = File.ReadAllBytes(json);
                byte[] packSig = Convert.FromBase64String(File.ReadAllText(sig).Trim());
                if (!VerifyDetached(packBytes, packSig) &&
                    !VerifyDetached(Lf(packBytes), packSig))
                    throw new InvalidOperationException("病毒库签名无效");

                var pack = JsonSerializer.Deserialize<SignaturePack>(packBytes, Json)
                           ?? throw new InvalidOperationException("病毒库解析失败");
                if ((pack.Hashes?.Count ?? 0) == 0 && (pack.Patterns?.Count ?? 0) == 0)
                    throw new InvalidOperationException("病毒库是空的");

                // 备份旧库，落盘失败能退回去。
                string backup = Path.Combine(StagingRoot, "backup-" + DateTime.Now.ToString("yyyyMMddHHmmss"));
                Directory.CreateDirectory(backup);
                foreach (string f in new[] { "c2h6o-signatures.json", "c2h6o-signatures.sig" })
                {
                    string old = Path.Combine(SigDir, f);
                    if (File.Exists(old)) File.Copy(old, Path.Combine(backup, f), true);
                }

                Directory.CreateDirectory(SigDir);
                Directory.CreateDirectory(RulesDir);
                File.Copy(json, Path.Combine(SigDir, "c2h6o-signatures.json"), true);
                File.Copy(sig, Path.Combine(SigDir, "c2h6o-signatures.sig"), true);

                int rules = 0;
                string unpackedRules = Path.Combine(unpack, "rules");
                if (Directory.Exists(unpackedRules))
                {
                    foreach (string f in Directory.EnumerateFiles(unpackedRules, "*.yar"))
                    {
                        File.Copy(f, Path.Combine(RulesDir, Path.GetFileName(f)), true);
                        rules++;
                    }
                }

                Directory.CreateDirectory(StateDir);
                var rec = new DefsRecord
                {
                    Version = string.IsNullOrWhiteSpace(pack.Version) ? manifest.Version : pack.Version,
                    Generated = pack.Generated,
                    Hashes = pack.Hashes?.Count ?? 0,
                    Patterns = pack.Patterns?.Count ?? 0,
                    Rules = rules,
                    InstalledAt = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss"),
                    Source = uri.ToString(),
                    Sha256 = sha
                };
                File.WriteAllText(RecordPath, JsonSerializer.Serialize(rec, new JsonSerializerOptions { WriteIndented = true }));

                ScanEngine.ReloadSignatures();
                try { Directory.Delete(staging, true); } catch { }

                dto = Status();
                dto.State = "installed";
                dto.UpdateAvailable = false;
                dto.LatestVersion = rec.Version;
                dto.Message = $"已更新到 {rec.Version}：哈希 {rec.Hashes} 条 / 特征 {rec.Patterns} 条 / 规则 {rec.Rules} 条";
                DriverClient.Log($"defs installed: {rec.Version} hashes={rec.Hashes} patterns={rec.Patterns} rules={rec.Rules} sha={sha}");
                return dto;
            }
            catch (Exception ex)
            {
                DriverClient.Log("defs install failed: " + ex);
                dto = Status();
                dto.State = "error";
                dto.Message = "更新失败：" + ex.Message;
                return dto;
            }
        }
    }

    private sealed class DefsManifest
    {
        public int Format { get; set; } = 1;
        public string Version { get; set; } = "";
        public string Generated { get; set; } = "";
        public long Size { get; set; }
        public string Sha256 { get; set; } = "";
        public string Url { get; set; } = "";
        public int Hashes { get; set; }
        public int Patterns { get; set; }
        public int Rules { get; set; }
        public string Notes { get; set; } = "";
    }

    private sealed class DefsRecord
    {
        public string Version { get; set; } = "";
        public string Generated { get; set; } = "";
        public int Hashes { get; set; }
        public int Patterns { get; set; }
        public int Rules { get; set; }
        public string InstalledAt { get; set; } = "";
        public string Source { get; set; } = "";
        public string Sha256 { get; set; } = "";
    }

    private static DefsRecord? ReadRecord()
    {
        try
        {
            if (!File.Exists(RecordPath)) return null;
            return JsonSerializer.Deserialize<DefsRecord>(File.ReadAllText(RecordPath), Json);
        }
        catch
        {
            return null;
        }
    }

    private static DefsManifest FetchManifest(out byte[] raw)
    {
        raw = Http.GetByteArrayAsync(ManifestUrl).GetAwaiter().GetResult();
        byte[] sigBytes = Encoding.ASCII.GetBytes(Http.GetStringAsync(ManifestSigUrl).GetAwaiter().GetResult().Trim());
        byte[] signature = Convert.FromBase64String(Encoding.ASCII.GetString(sigBytes));
        if (!VerifyDetached(raw, signature))
            throw new InvalidOperationException("清单签名无效（可能被劫持或改过）");

        var m = JsonSerializer.Deserialize<DefsManifest>(raw, Json)
                ?? throw new InvalidOperationException("清单解析失败");
        if (string.IsNullOrWhiteSpace(m.Version) || string.IsNullOrWhiteSpace(m.Url))
            throw new InvalidOperationException("清单字段缺失");
        return m;
    }

    private static void ExtractSafe(string zipPath, string dest)
    {
        using var zip = ZipFile.OpenRead(zipPath);
        foreach (var e in zip.Entries)
        {
            if (string.IsNullOrEmpty(e.Name)) continue; // 目录
            string name = e.FullName.Replace('\\', '/');
            bool packFile = name is "c2h6o-signatures.json" or "c2h6o-signatures.sig" or "meta.json";
            bool ruleFile = name.StartsWith("rules/", StringComparison.OrdinalIgnoreCase) &&
                            name.EndsWith(".yar", StringComparison.OrdinalIgnoreCase) &&
                            name.Count(c => c == '/') == 1;
            if (!packFile && !ruleFile) continue;
            if (name.Contains("..", StringComparison.Ordinal)) continue;

            string target = Path.Combine(dest, name.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            e.ExtractToFile(target, true);
        }
    }

    private static string Sha256File(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }

    private static byte[] Lf(byte[] data) => Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(data).Replace("\r\n", "\n"));

    private static string Fmt(long bytes) =>
        bytes >= 1024 * 1024 ? $"{bytes / 1024.0 / 1024.0:0.0} MB" : $"{Math.Max(1, bytes / 1024)} KB";
}
