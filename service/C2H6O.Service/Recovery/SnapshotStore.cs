using System.Text.Json;

namespace C2H6O.Service.Recovery;

/// <summary>
/// 快照台账。只记录本产品自己创建的卷影副本，避免误删系统还原点或别的软件的快照。
/// </summary>
public sealed class SnapshotStore
{
    private readonly string _path;
    private readonly object _gate = new();
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

    public string DataRoot { get; }

    public SnapshotStore(string dataRoot)
    {
        Directory.CreateDirectory(dataRoot);
        DataRoot = Path.GetFullPath(dataRoot);
        _path = Path.Combine(DataRoot, "snapshots.json");
    }

    public IReadOnlyList<SnapshotRecord> Load()
    {
        lock (_gate)
        {
            return LoadUnsafe();
        }
    }

    public void Add(SnapshotRecord record)
    {
        lock (_gate)
        {
            var list = LoadUnsafe().ToList();
            list.Insert(0, record);
            Save(list);
        }
    }

    public void Remove(string id)
    {
        lock (_gate)
        {
            var list = LoadUnsafe().Where(r => !string.Equals(r.Id, id, StringComparison.OrdinalIgnoreCase)).ToList();
            Save(list);
        }
    }

    /// <summary>按保留数量裁剪，返回需要物理删除的快照。</summary>
    public IReadOnlyList<SnapshotRecord> Trim(int keep)
    {
        lock (_gate)
        {
            var list = LoadUnsafe().OrderByDescending(r => r.CreatedAt).ToList();
            if (list.Count <= keep) return Array.Empty<SnapshotRecord>();
            var removed = list.Skip(keep).ToList();
            Save(list.Take(keep).ToList());
            return removed;
        }
    }

    private List<SnapshotRecord> LoadUnsafe()
    {
        try
        {
            if (!File.Exists(_path)) return new List<SnapshotRecord>();
            string json = File.ReadAllText(_path);
            return JsonSerializer.Deserialize<List<SnapshotRecord>>(json) ?? new List<SnapshotRecord>();
        }
        catch
        {
            return new List<SnapshotRecord>();
        }
    }

    private void Save(List<SnapshotRecord> list)
    {
        string tmp = _path + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(list, JsonOptions));
        File.Move(tmp, _path, true);
    }
}
