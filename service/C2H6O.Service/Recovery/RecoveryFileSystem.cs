using System.Security.Cryptography;

namespace C2H6O.Service.Recovery;

/// <summary>
/// 恢复流程用到的文件系统操作。抽出来是为了让计划器/执行器能在没有管理员权限、
/// 没有 Windows 的机器上被单元测试覆盖（真实卷影卷只在 Windows 上存在）。
/// </summary>
public interface IRecoveryFileSystem
{
    bool FileExists(string path);
    long GetLength(string path);
    string ComputeSha256(string path);
    void Copy(string source, string destination, bool overwrite);
    void CreateDirectory(string path);
    IEnumerable<string> EnumerateFiles(string path);
}

public sealed class PhysicalRecoveryFileSystem : IRecoveryFileSystem
{
    public bool FileExists(string path) => File.Exists(path);

    public long GetLength(string path) => new FileInfo(path).Length;

    public string ComputeSha256(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        using var sha = SHA256.Create();
        return Convert.ToHexString(sha.ComputeHash(stream));
    }

    public void Copy(string source, string destination, bool overwrite) => File.Copy(source, destination, overwrite);

    public void CreateDirectory(string path)
    {
        if (!string.IsNullOrEmpty(path)) Directory.CreateDirectory(path);
    }

    public IEnumerable<string> EnumerateFiles(string path)
        => Directory.Exists(path) ? Directory.EnumerateFiles(path, "*", SearchOption.AllDirectories) : Array.Empty<string>();
}
