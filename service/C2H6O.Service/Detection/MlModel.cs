using System.Text.Json;

namespace C2H6O.Service.Detection;

public sealed class MlVerdict
{
    public int Score { get; set; }
    public double Probability { get; set; }
    public string ModelVersion { get; set; } = MlModel.BaselineVersion;
    public int FeatureCount { get; set; }
    public List<string> TopFeatures { get; set; } = new();
    public string Features { get; set; } = "";
    public bool WeightsLoadedFromDisk { get; set; }
}

/// <summary>
/// Baseline logistic-regression scorer over static PE features.
/// The weights below are hand-set from public AV heuristics, not trained on a
/// corpus - the class intentionally reports that so the UI never claims more
/// than it can back up. Drop a weights.json in C:\C2H6O\ml to override them
/// once there is real sample data to fit.
/// </summary>
public static class MlModel
{
    public const string BaselineVersion = "heuristic-static-v2";
    public const string WeightsDir = @"C:\C2H6O\ml";
    public const string WeightsPath = WeightsDir + @"\weights.json";

    private static readonly string[] FeatureNames =
    {
        "size_log10", "file_entropy", "max_section_entropy", "rwx_sections",
        "suspicious_api", "packer_marker", "overlay_ratio", "old_linker",
        "no_debug_dir", "section_sparse"
    };

    private static readonly double[] DefaultWeights =
    {
        0.05,   // size_log10: large files are not inherently suspicious
        0.85,   // file_entropy: compressed/encrypted data is common
        1.00,   // max_section_entropy
        1.60,   // rwx_sections
        1.10,   // suspicious_api
        0.65,   // packer_marker: UPX/packers alone are weak evidence
        0.35,   // overlay_ratio: installers commonly carry overlays
        0.15,   // old_linker
        0.10,   // no_debug_dir
        0.25    // section_sparse
    };

    private static readonly double DefaultBias = -3.45;
    private static readonly object Gate = new();
    private static double[] _weights = DefaultWeights;
    private static double _bias = DefaultBias;
    private static string _version = BaselineVersion;
    private static DateTime _loadedAt = DateTime.MinValue;
    private static bool _fromDisk;

    public static string ModelVersion
    {
        get { EnsureLoaded(); return _version; }
    }

    public static bool WeightsLoadedFromDisk
    {
        get { EnsureLoaded(); return _fromDisk; }
    }

    public static int FeatureCount => FeatureNames.Length;

    public static MlVerdict Score(string path) => Score(PeReader.Read(path));

    public static MlVerdict Score(PeFeatures f)
    {
        EnsureLoaded();
        var x = new double[FeatureNames.Length];
        x[0] = Math.Min(1.0, Math.Log10(Math.Max(1, f.FileSize)) / 7.0);
        x[1] = f.FileEntropy / 8.0;
        x[2] = f.MaxSectionEntropy / 8.0;
        x[3] = Math.Min(1.0, f.WritableExecutableSections / 2.0);
        x[4] = Math.Min(1.0, f.ApiStringHits / 6.0);
        x[5] = f.PackerMarker ? 1 : 0;
        x[6] = Math.Min(1.0, f.OverlayRatio * 2);
        x[7] = f.LinkerYear > 0 && f.LinkerYear < 2000 ? 1 : 0;
        x[8] = f.IsPe && !f.HasDebugDirectory ? 1 : 0;
        x[9] = f.IsPe && f.SectionCount > 0 && f.SectionCount <= 3 ? 1 : 0;

        if (!f.IsPe)
        {
            // Script/text files must not inherit PE-only packing, overlay or
            // section evidence. Their content rules remain authoritative.
            x[2] = x[3] = x[5] = x[6] = x[7] = x[8] = x[9] = 0;
        }

        double z = _bias;
        for (int i = 0; i < x.Length; i++) z += _weights[i] * x[i];
        double p = 1.0 / (1.0 + Math.Exp(-z));

        var top = new List<(string Name, double Weighted)>();
        for (int i = 0; i < x.Length; i++)
            if (x[i] > 0) top.Add((FeatureNames[i], _weights[i] * x[i]));
        var ordered = top.OrderByDescending(t => t.Weighted).Take(3).Select(t => t.Name).ToList();

        return new MlVerdict
        {
            Score = (int)Math.Round(p * 100),
            Probability = p,
            ModelVersion = _version,
            FeatureCount = FeatureNames.Length,
            TopFeatures = ordered,
            Features = $"entropy={f.FileEntropy:F2} rwx={f.WritableExecutableSections} api={f.ApiStringHits} packer={(f.PackerMarker ? f.PackerName : "none")} overlay={f.OverlayRatio:F2}",
            WeightsLoadedFromDisk = _fromDisk
        };
    }

    private static void EnsureLoaded()
    {
        lock (Gate)
        {
            if (DateTime.Now - _loadedAt < TimeSpan.FromSeconds(60)) return;
            _loadedAt = DateTime.Now;
            _weights = DefaultWeights;
            _bias = DefaultBias;
            _version = BaselineVersion;
            _fromDisk = false;
            try
            {
                if (!File.Exists(WeightsPath)) return;
                using var fs = File.OpenRead(WeightsPath);
                var doc = JsonDocument.Parse(fs);
                var root = doc.RootElement;
                if (root.TryGetProperty("bias", out var biasEl)) _bias = biasEl.GetDouble();
                if (root.TryGetProperty("weights", out var wEl))
                {
                    var w = new double[FeatureNames.Length];
                    Array.Copy(DefaultWeights, w, DefaultWeights.Length);
                    foreach (var prop in wEl.EnumerateObject())
                    {
                        int idx = Array.IndexOf(FeatureNames, prop.Name);
                        if (idx >= 0) w[idx] = prop.Value.GetDouble();
                    }
                    _weights = w;
                }
                _version = root.TryGetProperty("version", out var vEl) ? vEl.GetString() ?? BaselineVersion : BaselineVersion;
                _fromDisk = true;
            }
            catch
            {
                _weights = DefaultWeights;
                _bias = DefaultBias;
                _version = BaselineVersion;
                _fromDisk = false;
            }
        }
    }
}
