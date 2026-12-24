using System.IO;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;

namespace C2H6O.UI;

/// <summary>
/// 客户端内置的误报上报通道：把隔离区里的样本原文件直接上传到 C2H6O 云端，
/// 由云端计算 SHA-256，并进入静态分析 + 沙箱实际运行复核队列。
/// </summary>
public static class FalsePositiveClient
{
    public const string PublicBaseUrl = "https://c2h6o-antivirus.ccwu.cc";
    public const long MaxUploadBytes = 64L * 1024 * 1024;

    private static readonly HttpClient Http = new(new HttpClientHandler())
    {
        Timeout = TimeSpan.FromMinutes(5)
    };

    public sealed record UploadResult(
        bool Ok,
        string? Token,
        string? Sha256,
        string? FileName,
        long FileSize,
        string? ReportUrl,
        bool Existing,
        string? Error);

    public static async Task<UploadResult> SubmitAsync(
        string filePath,
        string fileName,
        string reason,
        string detail,
        string email,
        IProgress<(long Sent, long Total)>? progress,
        CancellationToken ct)
    {
        try
        {
            var fi = new FileInfo(filePath);
            if (!fi.Exists) return Fail("找不到隔离区里的样本文件，可能已被恢复或清理");
            if (fi.Length <= 0) return Fail("样本文件是空的，无法分析");
            if (fi.Length > MaxUploadBytes) return Fail("样本文件超过 64 MB，无法通过误报通道上传");

            var qs = new StringBuilder();
            qs.Append("fileName=").Append(Uri.EscapeDataString(string.IsNullOrWhiteSpace(fileName) ? fi.Name : fileName));
            qs.Append("&reason=").Append(Uri.EscapeDataString(reason));
            qs.Append("&detail=").Append(Uri.EscapeDataString(detail ?? ""));
            qs.Append("&email=").Append(Uri.EscapeDataString(email ?? ""));
            qs.Append("&source=app");
            var url = PublicBaseUrl + "/fp/api/submit-file?" + qs;

            await using var fs = new FileStream(filePath, FileMode.Open, FileAccess.Read, FileShare.Read, 65536, true);
            using var req = new HttpRequestMessage(HttpMethod.Post, url)
            {
                Content = new ProgressStreamContent(fs, fi.Length, progress)
            };
            req.Headers.UserAgent.ParseAdd("C2H6O-App/0.6.6");
            req.Headers.Accept.ParseAdd("application/json");

            using var resp = await Http.SendAsync(req, HttpCompletionOption.ResponseContentRead, ct);
            var text = await resp.Content.ReadAsStringAsync(ct);
            JsonDocument? doc = null;
            try { doc = JsonDocument.Parse(text); } catch { }
            using (doc)
            {
                var root = doc?.RootElement;
                if (!resp.IsSuccessStatusCode)
                {
                    string? err = null;
                    if (root.HasValue && root.Value.ValueKind == JsonValueKind.Object &&
                        root.Value.TryGetProperty("error", out var e) && e.ValueKind == JsonValueKind.String)
                        err = e.GetString();
                    return Fail(err ?? $"上传失败（HTTP {(int)resp.StatusCode}）");
                }
                if (root.HasValue && root.Value.ValueKind == JsonValueKind.Object)
                {
                    var r = root.Value;
                    var token = Str(r, "t");
                    if (string.IsNullOrWhiteSpace(token)) return Fail("云端没有返回报告凭证，请稍后再试");
                    return new UploadResult(
                        true,
                        token,
                        Str(r, "sha256"),
                        Str(r, "fileName") ?? fileName,
                        Long(r, "fileSize") ?? fi.Length,
                        Str(r, "reportUrl") ?? ("/fp?t=" + token),
                        r.TryGetProperty("existing", out var ex) && ex.ValueKind == JsonValueKind.True,
                        null);
                }
            }
            return Fail("云端返回了无法识别的结果");
        }
        catch (OperationCanceledException)
        {
            return Fail("已取消上传");
        }
        catch (HttpRequestException ex)
        {
            return Fail("连接云端失败：" + ex.Message);
        }
        catch (Exception ex)
        {
            return Fail("上传失败：" + ex.Message);
        }
    }

    private static UploadResult Fail(string msg) =>
        new(false, null, null, null, 0, null, false, msg);

    private static string? Str(JsonElement r, string name) =>
        r.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.String ? v.GetString() : null;

    private static long? Long(JsonElement r, string name) =>
        r.TryGetProperty(name, out var v) && v.ValueKind == JsonValueKind.Number && v.TryGetInt64(out var n) ? n : null;

    private sealed class ProgressStreamContent : HttpContent
    {
        private readonly Stream _stream;
        private readonly long _length;
        private readonly IProgress<(long Sent, long Total)>? _progress;

        public ProgressStreamContent(Stream stream, long length, IProgress<(long Sent, long Total)>? progress)
        {
            _stream = stream;
            _length = length;
            _progress = progress;
            Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
        }

        protected override bool TryComputeLength(out long length)
        {
            length = _length;
            return true;
        }

        protected override async Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context)
        {
            var buffer = new byte[65536];
            long sent = 0;
            _progress?.Report((0, _length));
            int read;
            while ((read = await _stream.ReadAsync(buffer).ConfigureAwait(false)) > 0)
            {
                await stream.WriteAsync(buffer.AsMemory(0, read)).ConfigureAwait(false);
                sent += read;
                _progress?.Report((sent, _length));
            }
        }

        protected override Task SerializeToStreamAsync(Stream stream, System.Net.TransportContext? context,
            CancellationToken cancellationToken)
        {
            return SerializeToStreamAsync(stream, context);
        }
    }
}