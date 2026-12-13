using System.Security.Cryptography;

namespace C2H6O.Service.Detection;

/// <summary>
/// One consistent view of a file for all static providers. The reader hashes and
/// retains bytes in the same pass; pattern, rule, PE and model providers no longer
/// open the file independently. Files larger than the buffer cap are still hashed
/// to EOF while providers receive a bounded prefix and the real file length.
/// </summary>
public sealed class ScanContent
{
    public const int MaxBufferedBytes = 32 * 1024 * 1024;
    private const int IoBufferBytes = 128 * 1024;

    public byte[] Bytes { get; private init; } = Array.Empty<byte>();
    public long Length { get; private init; }
    public string Sha256 { get; private init; } = "";
    public bool IsComplete => Length == Bytes.LongLength;
    public ReadOnlySpan<byte> Span => Bytes;

    public static ScanContent Load(string path, string? suppliedHash = null, bool computeHash = true)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read,
            FileShare.ReadWrite | FileShare.Delete, IoBufferBytes, FileOptions.SequentialScan);
        long length = fs.Length;
        int retained = (int)Math.Min(length, MaxBufferedBytes);
        using var ms = new MemoryStream(retained);
        using var hasher = computeHash && string.IsNullOrWhiteSpace(suppliedHash)
            ? IncrementalHash.CreateHash(HashAlgorithmName.SHA256)
            : null;
        var buffer = new byte[IoBufferBytes];
        long copied = 0;
        while (true)
        {
            int wanted = hasher == null
                ? Math.Min(buffer.Length, Math.Max(0, retained - (int)copied))
                : buffer.Length;
            if (wanted == 0) break;
            int read = fs.Read(buffer, 0, wanted);
            if (read <= 0) break;
            hasher?.AppendData(buffer, 0, read);
            if (copied < retained)
            {
                int take = Math.Min(read, retained - (int)copied);
                ms.Write(buffer, 0, take);
                copied += take;
            }
            if (hasher == null && copied >= retained) break;
        }

        byte[] bytes = ms.GetBuffer().Length == ms.Length ? ms.GetBuffer() : ms.ToArray();
        string hash = !string.IsNullOrWhiteSpace(suppliedHash)
            ? suppliedHash.Trim().ToLowerInvariant()
            : hasher != null
                ? Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant()
                : "";
        return new ScanContent { Bytes = bytes, Length = length, Sha256 = hash };
    }
}
