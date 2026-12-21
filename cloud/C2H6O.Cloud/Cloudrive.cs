using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Npgsql;

namespace C2H6O.Cloud;

public sealed record CloudriveEntry(string Name, int Type, long Size, string Path, string UpdatedAt);
public sealed record CloudriveListing(bool Ok, string? Error, int Code, string Path, string Parent,
    long Used, long Total, bool Truncated, List<CloudriveEntry> Files);
public sealed record CloudriveDownload(HttpResponseMessage Response, string ContentType, long Length);

/// <summary>
/// Cloudreve（开源自建云盘）客户端。样本按危险等级存进云盘：
///   vault/{malicious|suspicious|clean}/{sha256}.bin
///
/// 口径：v4 的会话是「账号密码换 JWT」，上传是「建会话 + 分块 POST」，下载是
/// 「/file/url 换签名地址再 GET」。令牌 4 小时过期，这里按 50 分钟主动刷新。
/// 云盘没配就整体降级为 no-op，打包仍走本地盘，不会因为云盘挂了把接口拖死。
/// </summary>
public static class Cloudrive
{
    private static readonly HttpClient Http;
    private static readonly SemaphoreSlim TokenLock = new(1, 1);
    private static string? _token;
    private static DateTime _tokenAt = DateTime.MinValue;

    private static readonly TimeSpan TokenTtl = TimeSpan.FromMinutes(50);

    public static string BaseUrl =>
        (Environment.GetEnvironmentVariable("C2H6O_CDRIVE_URL") ?? "").TrimEnd('/');

    private static string User => Environment.GetEnvironmentVariable("C2H6O_CDRIVE_USER") ?? "";
    private static string Pass => Environment.GetEnvironmentVariable("C2H6O_CDRIVE_PASS") ?? "";

    /// <summary>配置齐全才算启用；地址、账号、密码三样缺一不可。</summary>
    public static bool Enabled =>
        BaseUrl.Length > 0 && User.Length > 0 && Pass.Length > 0;

    static Cloudrive()
    {
        var handler = new HttpClientHandler
        {
            // 云盘挂在自签证书的 IP 入口上，后端是内网直连，这里不校验链
            ServerCertificateCustomValidationCallback = (_, _, _, _) => true,
            AllowAutoRedirect = true,
        };
        Http = new HttpClient(handler) { Timeout = TimeSpan.FromMinutes(10) };
    }

    private static async Task<string?> TokenAsync()
    {
        if (!Enabled) return null;
        if (_token is not null && DateTime.UtcNow - _tokenAt < TokenTtl) return _token;

        await TokenLock.WaitAsync();
        try
        {
            if (_token is not null && DateTime.UtcNow - _tokenAt < TokenTtl) return _token;

            // 先换 session_id，再拿 JWT —— 直接打 /session/token 在部分版本上会要求带上会话
            var authn = await PostJsonAsync("/api/v4/session/authn",
                new { email = User, password = Pass }, null, HttpMethod.Put);
            var sid = authn is null ? null : Str(authn.RootElement, "data", "session_id");

            var token = await PostJsonAsync("/api/v4/session/token",
                new { email = User, password = Pass }, sid, HttpMethod.Post);
            var jwt = token is null ? null : Str(token.RootElement, "data", "token", "access_token");

            if (jwt is null) return null;
            _token = jwt;
            _tokenAt = DateTime.UtcNow;
            return _token;
        }
        finally
        {
            TokenLock.Release();
        }
    }

    /// <summary>建目录；已存在不算错。</summary>
    public static async Task<bool> EnsureFolderAsync(string drivePath)
    {
        var token = await TokenAsync();
        if (token is null) return false;
        var r = await PostJsonAsync("/api/v4/file/create",
            new { type = "folder", uri = "cloudreve://my/" + drivePath.Trim('/'), err_on_conflict = false },
            null, HttpMethod.Post, token);
        if (r is null) return false;
        var code = Num(r.RootElement, "code");
        return code is 0 or 40004;
    }

    /// <summary>上传一个本地文件到云盘指定路径。已存在时按成功处理（镜像幂等）。</summary>
    public static async Task<string> PutFileAsync(string drivePath, string localPath)
    {
        if (!Enabled) return "disabled";
        var token = await TokenAsync();
        if (token is null) return "auth-failed";

        var fi = new FileInfo(localPath);
        if (!fi.Exists) return "local-missing";

        var uri = "cloudreve://my/" + drivePath.Trim('/');
        var sess = await PostJsonAsync("/api/v4/file/upload",
            new
            {
                uri,
                size = fi.Length,
                last_modified = DateTimeOffset.UtcNow.ToUnixTimeMilliseconds(),
                mime_type = "application/octet-stream",
            },
            null, HttpMethod.Put, token);

        if (sess is null) return "session-error";
        var code = Num(sess.RootElement, "code");
        if (code == 40004) return "exists";   // Object existed
        if (code != 0) return "session-" + code;

        var sid = Str(sess.RootElement, "data", "session_id");
        if (sid is null) return "no-session";
        var chunkSize = Num(sess.RootElement, "data", "chunk_size") ?? 26_214_400;
        if (chunkSize <= 0) chunkSize = 26_214_400;

        await using var fs = new FileStream(localPath, FileMode.Open, FileAccess.Read, FileShare.Read,
            1 << 20, FileOptions.Asynchronous | FileOptions.SequentialScan);

        var buf = new byte[chunkSize];
        var index = 0;
        while (true)
        {
            var read = await fs.ReadAsync(buf.AsMemory(0, buf.Length));
            if (read == 0) break;

            using var content = new ByteArrayContent(buf, 0, read);
            content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            using var req = new HttpRequestMessage(HttpMethod.Post,
                BaseUrl + $"/api/v4/file/upload/{sid}/{index}") { Content = content };
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);

            using var resp = await Http.SendAsync(req);
            if (!resp.IsSuccessStatusCode) return "chunk-" + (int)resp.StatusCode;
            index++;
        }

        // 0 字节文件也要发一次空块，否则服务端不会落盘
        if (index == 0)
        {
            using var empty = new ByteArrayContent(Array.Empty<byte>());
            using var req = new HttpRequestMessage(HttpMethod.Post,
                BaseUrl + $"/api/v4/file/upload/{sid}/0") { Content = empty };
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var resp = await Http.SendAsync(req);
            if (!resp.IsSuccessStatusCode) return "chunk-" + (int)resp.StatusCode;
        }

        return "ok";
    }

    /// <summary>从云盘取文件字节；没有就返回 null。</summary>
    public static async Task<byte[]?> GetFileAsync(string drivePath)
    {
        if (!Enabled) return null;
        var token = await TokenAsync();
        if (token is null) return null;

        var r = await PostJsonAsync("/api/v4/file/url",
            new { uris = new[] { "cloudreve://my/" + drivePath.Trim('/') }, download = true },
            null, HttpMethod.Post, token);
        if (r is null) return null;
        if (Num(r.RootElement, "code") != 0) return null;

        string? signed = null;
        if (r.RootElement.TryGetProperty("data", out var d) &&
            d.TryGetProperty("urls", out var arr) && arr.ValueKind == JsonValueKind.Array &&
            arr.GetArrayLength() > 0)
        {
            var first = arr[0];
            // 兼容两种形态：纯字符串，或 {url: "..."}
            signed = first.ValueKind == JsonValueKind.String
                ? first.GetString()
                : first.TryGetProperty("url", out var u) ? u.GetString() : null;
        }
        if (string.IsNullOrWhiteSpace(signed)) return null;

        // Cloudreve 生成的签名地址带的是站点公网地址；后端直连要走内网 BaseUrl（127.0.0.1:8443）
        signed = LocalSignedUrl(signed);

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, signed);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            using var resp = await Http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead);
            if (!resp.IsSuccessStatusCode) return null;
            return await resp.Content.ReadAsByteArrayAsync();
        }
        catch (Exception)
        {
            return null;
        }
    }

    /// <summary>删除云盘上的一个镜像文件。不存在也按成功处理（可重复调用）。</summary>
    public static async Task<string> DeleteFileAsync(string drivePath)
    {
        if (!Enabled) return "disabled";
        var token = await TokenAsync();
        if (token is null) return "auth-failed";

        var uri = "cloudreve://my/" + drivePath.Trim('/');
        var r = await PostJsonAsync("/api/v4/file",
            new { uris = new[] { uri }, skip_soft_delete = true },
            null, HttpMethod.Delete, token);
        if (r is null) return "error";
        var code = Num(r.RootElement, "code");
        if (code == 0) return "ok";
        if (code is 40081 or 404) return "missing";   // 目标已不存在
        return "err-" + (code?.ToString() ?? "?") + ":" + (Str(r.RootElement, "msg") ?? "");
    }

    /// <summary>移除一条镜像索引记录（不删除云端或本地文件）。</summary>
    public static async Task<int> ForgetAsync(NpgsqlDataSource ds, string sha)
    {
        await using var cmd = ds.CreateCommand("delete from vault_mirror where sha256 = $1");
        cmd.Parameters.AddWithValue(sha.ToLowerInvariant());
        return await cmd.ExecuteNonQueryAsync();
    }

    public sealed record PruneResult(int Removed, int Failed, int Missing, long Bytes, List<string> Errors);

    /// <summary>
    /// 清理已经不在样本库里的孤儿镜像：先删云端文件，再删 vault_mirror 记录和本地样本库视图链接。
    /// 云端删除失败的行会保留，下次还能重试。
    /// </summary>
    public static async Task<PruneResult> PruneOrphansAsync(NpgsqlDataSource ds, string vaultRoot)
    {
        await using (var cmd = ds.CreateCommand(MirrorSchema))
            await cmd.ExecuteNonQueryAsync();

        var rows = new List<(string Sha, string Level, long Bytes)>();
        await using (var cmd = ds.CreateCommand(
            """
            select m.sha256, m.level, m.bytes
              from vault_mirror m
             where not exists (select 1 from samples s where s.sha256 = m.sha256)
             order by m.at
            """))
        await using (var rd = await cmd.ExecuteReaderAsync())
        {
            while (await rd.ReadAsync())
                rows.Add((rd.GetString(0), rd.GetString(1), rd.GetInt64(2)));
        }

        int removed = 0, failed = 0, missing = 0;
        long bytes = 0;
        var errors = new List<string>();
        foreach (var (sha, level, size) in rows)
        {
            if (size > 0)
            {
                if (!Enabled)
                {
                    failed++;
                    errors.Add($"{sha[..Math.Min(12, sha.Length)]}: 云盘未配置");
                    continue;
                }
                var r = await DeleteFileAsync(PathOf(level, sha));
                if (r is not ("ok" or "missing"))
                {
                    failed++;
                    errors.Add($"{sha[..Math.Min(12, sha.Length)]}: {r}");
                    continue;
                }
                if (r == "missing") missing++;
            }

            await ForgetAsync(ds, sha);
            foreach (var lv in new[] { "malicious", "suspicious", "clean" })
            {
                try
                {
                    var link = Path.Combine(vaultRoot, lv, sha + ".bin");
                    if (File.Exists(link) || new FileInfo(link).LinkTarget is not null)
                        File.Delete(link);
                }
                catch (Exception) { }
            }
            removed++;
            bytes += size;
        }
        return new PruneResult(removed, failed, missing, bytes, errors);
    }

    // ---- 云端快速管理（超管专用文件管理） ---------------------------------

/// <summary>把用户传入的云盘相对路径规范化；含 . 或 .. 的路径直接拒绝，避免越出 cloudreve://my/。</summary>
    public static string? NormPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return "";
        var raw = path.Trim().Replace('\\', '/').Trim('/');
        if (raw.Length == 0) return "";
        if (raw.Length > 1024) return null;
        var segs = raw.Split('/', StringSplitOptions.RemoveEmptyEntries);
        foreach (var seg in segs)
        {
            if (seg is "." or ".." || seg.IndexOf('\0') >= 0) return null;
        }
        return string.Join('/', segs);
    }

    public static string? NormName(string? name)
    {
        if (string.IsNullOrWhiteSpace(name)) return null;
        var n = name.Trim();
        if (n.Length > 200 || n is "." or "..") return null;
        if (n.IndexOfAny(new[] { '/', '\\', '\0' }) >= 0) return null;
        return n;
    }

    private static string ParentOf(string path)
    {
        var i = path.LastIndexOf('/');
        return i < 0 ? "" : path[..i];
    }

    private static string RelPath(string? uri)
    {
        if (string.IsNullOrEmpty(uri)) return "";
        const string prefix = "cloudreve://my/";
        var p = uri.StartsWith(prefix, StringComparison.OrdinalIgnoreCase) ? uri[prefix.Length..] : uri;
        return p.Trim('/');
    }

    private static async Task<JsonDocument?> GetJsonAsync(string path, string? bearer = null)
    {
        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, BaseUrl + path);
            if (bearer is not null) req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            using var resp = await Http.SendAsync(req);
            var text = await resp.Content.ReadAsStringAsync();
            if (string.IsNullOrWhiteSpace(text)) return null;
            return JsonDocument.Parse(text);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static long LongNum(JsonElement root, params string[] path)
    {
        var cur = root;
        foreach (var key in path)
        {
            if (cur.ValueKind != JsonValueKind.Object || !cur.TryGetProperty(key, out cur)) return 0;
        }
        if (cur.ValueKind == JsonValueKind.Number && cur.TryGetInt64(out var v)) return v;
        if (cur.ValueKind == JsonValueKind.String && long.TryParse(cur.GetString(), out var s)) return s;
        return 0;
    }

    /// <summary>列出云盘某个目录（根目录用空字符串），同时带回容量信息。</summary>
    public static async Task<CloudriveListing> ListAsync(string path, int pageSize = 500)
    {
        var parent = ParentOf(path);
        if (!Enabled)
            return new CloudriveListing(false, "云盘未配置，检查 C2H6O_CDRIVE_URL / USER / PASS", 0, path, parent, 0, 0, false, new());
        var token = await TokenAsync();
        if (token is null)
            return new CloudriveListing(false, "云盘认证失败", -1, path, parent, 0, 0, false, new());

        var files = new List<CloudriveEntry>();
        string? next = null;
        var page = 0;
        var truncated = false;
        var code = 0;
        string? err = null;
        var baseUri = "cloudreve://my/" + path;

        for (var guard = 0; guard < 20; guard++)
        {
            var q = "/api/v4/file?uri=" + Uri.EscapeDataString(baseUri) +
                    "&page_size=" + pageSize + "&order_by=name&order_direction=asc" +
                    (next is null ? "&page=" + page : "&next_page_token=" + Uri.EscapeDataString(next));
            using var doc = await GetJsonAsync(q, token);
            if (doc is null) { err = "连接云盘失败"; break; }
            var root = doc.RootElement;
            code = Num(root, "code") ?? -1;
            if (code != 0)
            {
                err = Str(root, "msg") is { Length: > 0 } msg ? msg : "云盘返回错误 " + code;
                break;
            }
            if (root.TryGetProperty("data", out var data))
            {
                if (data.TryGetProperty("files", out var fa) && fa.ValueKind == JsonValueKind.Array)
                {
                    foreach (var f in fa.EnumerateArray())
                    {
                        var name = Str(f, "name") ?? "";
                        if (name.Length == 0) continue;
                        files.Add(new CloudriveEntry(
                            name,
                            Num(f, "type") ?? 0,
                            LongNum(f, "size"),
                            RelPath(Str(f, "path")),
                            Str(f, "updated_at") ?? ""));
                    }
                }
                next = Str(data, "pagination", "next_token");
                if (string.IsNullOrEmpty(next)) next = null;
            }
            else next = null;
            if (next is null) break;
            page++;
            if (guard == 19) truncated = true;
        }

        long used = 0, total = 0;
        if (err is null)
        {
            try
            {
                using var cap = await GetJsonAsync("/api/v4/user/capacity", token);
                if (cap is not null && Num(cap.RootElement, "code") == 0)
                {
                    used = LongNum(cap.RootElement, "data", "used");
                    total = LongNum(cap.RootElement, "data", "total");
                }
            }
            catch (Exception) { }
        }

        return new CloudriveListing(err is null, err, code, path, parent, used, total, truncated, files);
    }

    public static async Task<(bool Ok, string? Error)> CreateFolderAsync(string parentPath, string name)
    {
        if (!Enabled) return (false, "云盘未配置");
        var token = await TokenAsync();
        if (token is null) return (false, "云盘认证失败");
        var uri = "cloudreve://my/" + (parentPath.Length == 0 ? name : parentPath + "/" + name);
        using var r = await PostJsonAsync("/api/v4/file/create",
            new { type = "folder", uri, err_on_conflict = false }, null, HttpMethod.Post, token);
        if (r is null) return (false, "连接云盘失败");
        var code = Num(r.RootElement, "code");
        if (code == 0) return (true, null);
        if (code == 40004) return (false, "同名文件夹已存在");
        return (false, Str(r.RootElement, "msg") is { Length: > 0 } msg ? msg : "云盘返回错误 " + code);
    }

    public static async Task<(bool Ok, string? Error)> RenameAsync(string path, string newName)
    {
        if (!Enabled) return (false, "云盘未配置");
        var token = await TokenAsync();
        if (token is null) return (false, "云盘认证失败");
        using var r = await PostJsonAsync("/api/v4/file/rename",
            new { uri = "cloudreve://my/" + path, new_name = newName }, null, HttpMethod.Post, token);
        if (r is null) return (false, "连接云盘失败");
        var code = Num(r.RootElement, "code");
        if (code == 0) return (true, null);
        if (code == 40004) return (false, "同名文件已存在");
        return (false, Str(r.RootElement, "msg") is { Length: > 0 } msg ? msg : "云盘返回错误 " + code);
    }

    public static async Task<(bool Ok, string? Error)> DeleteManyAsync(IReadOnlyList<string> paths)
    {
        if (!Enabled) return (false, "云盘未配置");
        if (paths.Count == 0) return (true, null);
        var token = await TokenAsync();
        if (token is null) return (false, "云盘认证失败");
        using var r = await PostJsonAsync("/api/v4/file",
            new { uris = paths.Select(p => "cloudreve://my/" + p).ToArray(), skip_soft_delete = true },
            null, HttpMethod.Delete, token);
        if (r is null) return (false, "连接云盘失败");
        var code = Num(r.RootElement, "code");
        if (code == 0) return (true, null);
        return (false, Str(r.RootElement, "msg") is { Length: > 0 } msg ? msg : "云盘返回错误 " + code);
    }

    public static async Task<(bool Ok, string? Error)> EmptyTrashAsync()
    {
        if (!Enabled) return (false, "云盘未配置");
        var token = await TokenAsync();
        if (token is null) return (false, "云盘认证失败");
        using var r = await PostJsonAsync("/api/v4/file/trash", new { }, null, HttpMethod.Delete, token);
        if (r is null) return (false, "连接云盘失败");
        var code = Num(r.RootElement, "code");
        if (code == 0) return (true, null);
        return (false, Str(r.RootElement, "msg") is { Length: > 0 } msg ? msg : "云盘返回错误 " + code);
    }

    /// <summary>打开云端文件下载流；调用方负责 Dispose Response。</summary>
    public static async Task<(CloudriveDownload? Download, string? Error)> OpenDownloadAsync(string path)
    {
        if (!Enabled) return (null, "云盘未配置");
        var token = await TokenAsync();
        if (token is null) return (null, "云盘认证失败");
        using var r = await PostJsonAsync("/api/v4/file/url",
            new { uris = new[] { "cloudreve://my/" + path }, download = true }, null, HttpMethod.Post, token);
        if (r is null) return (null, "连接云盘失败");
        var code = Num(r.RootElement, "code");
        if (code != 0) return (null, Str(r.RootElement, "msg") is { Length: > 0 } msg ? msg : "云端文件不存在");

        string? signed = null;
        if (r.RootElement.TryGetProperty("data", out var d) &&
            d.TryGetProperty("urls", out var arr) && arr.ValueKind == JsonValueKind.Array &&
            arr.GetArrayLength() > 0)
        {
            var first = arr[0];
            signed = first.ValueKind == JsonValueKind.String
                ? first.GetString()
                : first.TryGetProperty("url", out var u) ? u.GetString() : null;
        }
        if (string.IsNullOrWhiteSpace(signed)) return (null, "云端未返回下载地址");
        signed = LocalSignedUrl(signed);

        try
        {
            var req = new HttpRequestMessage(HttpMethod.Get, signed);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
            var resp = await Http.SendAsync(req, HttpCompletionOption.ResponseHeadersRead);
            if (!resp.IsSuccessStatusCode)
            {
                var status = (int)resp.StatusCode;
                resp.Dispose();
                req.Dispose();
                return (null, "云端下载失败 HTTP " + status);
            }
            req.Dispose();
            var ct = resp.Content.Headers.ContentType?.ToString() ?? "application/octet-stream";
            var len = resp.Content.Headers.ContentLength ?? -1;
            return (new CloudriveDownload(resp, ct, len), null);
        }
        catch (Exception ex)
        {
            return (null, "云端下载异常：" + ex.Message);
        }
    }

    /// <summary>样本在云盘里的规范路径。</summary>
    public static string PathOf(string level, string sha) => $"vault/{level}/{sha}.bin";

    // ---- 镜像任务 -------------------------------------------------------

    private const string MirrorSchema = """
        create table if not exists vault_mirror (
            sha256  char(64)    primary key,
            level   text        not null,
            bytes   bigint      not null default 0,
            at      timestamptz not null default now()
        );
        """;

    /// <summary>后台镜像：每 90 秒补一批，单个进程只有一个循环。</summary>
    public static void StartMirror(NpgsqlDataSource ds, string dataDir)
    {
        if (!Enabled)
        {
            Console.WriteLine("[cloudrive] 未配置，跳过镜像任务");
            return;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await using (var cmd = ds.CreateCommand(MirrorSchema))
                    await cmd.ExecuteNonQueryAsync();
                Console.WriteLine($"[cloudrive] 镜像任务已启动：{BaseUrl}");
            }
            catch (Exception ex)
            {
                Console.WriteLine("[cloudrive] 建表失败：" + ex.Message);
                return;
            }

            while (true)
            {
                try { await MirrorOnceAsync(ds, dataDir, 4); }
                catch (Exception ex) { Console.WriteLine("[cloudrive] 镜像异常：" + ex.Message); }
                await Task.Delay(TimeSpan.FromSeconds(90));
            }
        });
    }

    /// <summary>补一批尚未镜像的样本，返回 (成功, 失败, 本地缺文件)。</summary>
    public static async Task<(int Ok, int Fail, int Skip)> MirrorOnceAsync(NpgsqlDataSource ds, string dataDir, int max = 6)
    {
        if (!Enabled) return (0, 0, 0);

        var rows = new List<(string Sha, string Level)>();
        await using (var cmd = ds.CreateCommand(
            """
            select s.sha256, s.verdict
              from samples s
              left join vault_mirror m on m.sha256 = s.sha256
             where m.sha256 is null
               and s.status = 'done'
               and s.verdict in ('malicious','suspicious','clean')
             order by case s.verdict when 'malicious' then 0 when 'suspicious' then 1 else 2 end,
                      s.last_seen desc
             limit $1
            """))
        {
            cmd.Parameters.AddWithValue(max);
            await using var rd = await cmd.ExecuteReaderAsync();
            while (await rd.ReadAsync())
                rows.Add((rd.GetString(0), rd.GetString(1)));
        }

        int ok = 0, fail = 0, skip = 0;
        foreach (var (sha, level) in rows)
        {
            var local = Path.Combine(dataDir, "samples", sha[..2], sha + ".bin");
            if (!File.Exists(local))
            {
                // 本地都没有就别反复重试，记一条空占位让队列往前走
                await MarkAsync(ds, sha, level, 0);
                skip++;
                continue;
            }

            var r = await PutFileAsync(PathOf(level, sha), local);
            if (r is "ok" or "exists")
            {
                await MarkAsync(ds, sha, level, new FileInfo(local).Length);
                ok++;
            }
            else
            {
                fail++;
                Console.WriteLine($"[cloudrive] {sha[..12]} 上传失败：{r}");
            }
        }
        return (ok, fail, skip);
    }

    private static async Task MarkAsync(NpgsqlDataSource ds, string sha, string level, long bytes)
    {
        await using var cmd = ds.CreateCommand(
            """
            insert into vault_mirror (sha256, level, bytes) values ($1, $2, $3)
            on conflict (sha256) do update set level = excluded.level, bytes = excluded.bytes, at = now()
            """);
        cmd.Parameters.AddWithValue(sha);
        cmd.Parameters.AddWithValue(level);
        cmd.Parameters.AddWithValue(bytes);
        await cmd.ExecuteNonQueryAsync();
    }

    /// <summary>镜像进度快照，给后台页面看。</summary>
    public static async Task<object> StatusAsync(NpgsqlDataSource ds)
    {
        await using (var cmd = ds.CreateCommand(MirrorSchema))
            await cmd.ExecuteNonQueryAsync();

        long mirrored = 0, total = 0, bytes = 0, retained = 0, retainedBytes = 0;
        await using (var cmd = ds.CreateCommand(
            """
            select
              (select count(*) from vault_mirror m
                 join samples s on s.sha256 = m.sha256
                where m.bytes > 0 and s.status = 'done'
                  and s.verdict in ('malicious','suspicious','clean')),
              (select count(*) from samples
                where status = 'done'
                  and verdict in ('malicious','suspicious','clean')),
              (select coalesce(sum(m.bytes),0) from vault_mirror m
                 join samples s on s.sha256 = m.sha256
                where m.bytes > 0 and s.status = 'done'
                  and s.verdict in ('malicious','suspicious','clean')),
              (select count(*) from vault_mirror m
                where m.bytes > 0
                  and not exists (select 1 from samples s where s.sha256 = m.sha256)),
              (select coalesce(sum(m.bytes),0) from vault_mirror m
                where m.bytes > 0
                  and not exists (select 1 from samples s where s.sha256 = m.sha256))
            """))
        await using (var rd = await cmd.ExecuteReaderAsync())
        {
            if (await rd.ReadAsync())
            {
                mirrored = rd.GetInt64(0);
                total = rd.GetInt64(1);
                bytes = rd.GetInt64(2);
                retained = rd.GetInt64(3);
                retainedBytes = rd.GetInt64(4);
            }
        }

        var levelCounts = new Dictionary<string, long>();
        await using (var cmd = ds.CreateCommand(
            """
            select m.level, count(*)
              from vault_mirror m
              join samples s on s.sha256 = m.sha256
             where m.bytes > 0 and s.status = 'done'
               and s.verdict in ('malicious','suspicious','clean')
             group by m.level
            """))
        await using (var rd = await cmd.ExecuteReaderAsync())
        {
            while (await rd.ReadAsync()) levelCounts[rd.GetString(0)] = rd.GetInt64(1);
        }

        return new
        {
            enabled = Enabled,
            url = BaseUrl,
            mirrored,
            total,
            pending = Math.Max(0, total - mirrored),
            bytes,
            retained,
            retainedBytes,
            levels = levelCounts,
        };
    }

    // ---- 小工具 ---------------------------------------------------------

    /// <summary>把 Cloudreve 签名下载地址的 host 换成后端直连的 BaseUrl。</summary>
    private static string LocalSignedUrl(string signed)
    {
        try
        {
            var su = new Uri(signed);
            var bu = new Uri(BaseUrl);
            var b = new UriBuilder(su)
            {
                Scheme = bu.Scheme,
                Host = bu.Host,
                Port = bu.Port == -1 ? (bu.Scheme == Uri.UriSchemeHttps ? 443 : 80) : bu.Port,
            };
            return b.Uri.ToString();
        }
        catch (Exception)
        {
            return signed;
        }
    }

    private static async Task<JsonDocument?> PostJsonAsync(string path, object body,
        string? sessionId = null, HttpMethod? method = null, string? bearer = null)
    {
        try
        {
            var json = JsonSerializer.Serialize(body, Json.Web);
            using var req = new HttpRequestMessage(method ?? HttpMethod.Post, BaseUrl + path)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json"),
            };
            if (bearer is not null)
                req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
            if (sessionId is not null)
                req.Headers.Add("Cookie", "cloudreve_session=" + sessionId);

            using var resp = await Http.SendAsync(req);
            var text = await resp.Content.ReadAsStringAsync();
            if (string.IsNullOrWhiteSpace(text)) return null;
            return JsonDocument.Parse(text);
        }
        catch (Exception)
        {
            return null;
        }
    }

    private static string? Str(JsonElement root, params string[] path)
    {
        var cur = root;
        foreach (var key in path)
        {
            if (cur.ValueKind != JsonValueKind.Object || !cur.TryGetProperty(key, out cur)) return null;
        }
        return cur.ValueKind == JsonValueKind.String ? cur.GetString() : null;
    }

    private static int? Num(JsonElement root, params string[] path)
    {
        var cur = root;
        foreach (var key in path)
        {
            if (cur.ValueKind != JsonValueKind.Object || !cur.TryGetProperty(key, out cur)) return null;
        }
        return cur.ValueKind == JsonValueKind.Number && cur.TryGetInt32(out var v) ? v : null;
    }
}
