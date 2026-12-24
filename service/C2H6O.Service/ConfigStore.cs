using System.Text.Json;
using C2H6O.Service.Detection;

namespace C2H6O.Service;

public sealed class ConfigStore
{
    public const string DataDir = @"C:\C2H6O\data";
    public const string ConfigPath = @"C:\C2H6O\config.json";
    private readonly object _gate = new();
    private ServiceConfig _config;

    public ConfigStore()
    {
        Directory.CreateDirectory(DataDir);
        _config = Load();
        ApplyCloud(_config);
    }

    public ServiceConfig Current
    {
        get { lock (_gate) return Clone(_config); }
    }

    public void Update(Action<ServiceConfig> mutate)
    {
        lock (_gate)
        {
            mutate(_config);
            Save(_config);
            ApplyCloud(_config);
        }
    }

    private static ServiceConfig Load()
    {
        try
        {
            if (File.Exists(ConfigPath))
            {
                var text = File.ReadAllText(ConfigPath);
                var cfg = JsonSerializer.Deserialize<ServiceConfig>(text);
                if (cfg != null) return Normalize(cfg);
            }
        }
        catch (Exception ex)
        {
            DriverClient.Log($"config load failed: {ex.Message}");
        }
        return Normalize(new ServiceConfig());
    }

    private static ServiceConfig Normalize(ServiceConfig cfg)
    {
        cfg.Mode = string.Equals(cfg.Mode, "block", StringComparison.OrdinalIgnoreCase) ? "block" : "audit";
        cfg.PromptTimeoutSeconds = Math.Clamp(cfg.PromptTimeoutSeconds, 5, 300);
        cfg.SandboxTimeoutSeconds = Math.Clamp(cfg.SandboxTimeoutSeconds, 10, 600);
        if (string.IsNullOrWhiteSpace(cfg.SandboxBox)) cfg.SandboxBox = "C2H6O_Analysis";
        cfg.RollbackKeep = Math.Clamp(cfg.RollbackKeep, 1, 10);
        if (string.IsNullOrWhiteSpace(cfg.CloudBaseUrl)) cfg.CloudBaseUrl = "https://154.219.110.51";
        cfg.BehaviorWindowSeconds = Math.Clamp(cfg.BehaviorWindowSeconds <= 0 ? 60 : cfg.BehaviorWindowSeconds, 10, 300);
        if (string.IsNullOrWhiteSpace(cfg.BehaviorLogDir)) cfg.BehaviorLogDir = @"C:\C2H6O\logs\behavior";
        if (string.IsNullOrWhiteSpace(cfg.BehaviorModelPath)) cfg.BehaviorModelPath = @"C:\C2H6O\models\behavior-model.json";
        cfg.CloudToken ??= "";
        cfg.CloudTimeoutMs = Math.Clamp(cfg.CloudTimeoutMs <= 0 ? 2500 : cfg.CloudTimeoutMs, 500, 10000);
        cfg.AllowHashes ??= new List<string>();
        cfg.DenyHashes ??= new List<string>();
        cfg.AllowPaths ??= new List<string>();
        cfg.AllowHashes = cfg.AllowHashes.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        cfg.DenyHashes = cfg.DenyHashes.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        cfg.AllowPaths = cfg.AllowPaths.Where(x => !string.IsNullOrWhiteSpace(x)).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        return cfg;
    }

    private void Save(ServiceConfig cfg)
    {
        try
        {
            string tmp = ConfigPath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(cfg, new JsonSerializerOptions { WriteIndented = true }));
            File.Move(tmp, ConfigPath, true);
        }
        catch (Exception ex)
        {
            DriverClient.Log($"config save failed: {ex.Message}");
        }
    }

    private static void ApplyCloud(ServiceConfig c) =>
        CloudLookup.Configure(c.CloudLookupEnabled, c.CloudBaseUrl, c.CloudToken, c.CloudTimeoutMs);

    private static ServiceConfig Clone(ServiceConfig c) =>
        new()
        {
            Mode = c.Mode,
            LegacyDriver = c.LegacyDriver,
            AutoSandbox = c.AutoSandbox,
            FailClosed = c.FailClosed,
            PromptTimeoutSeconds = c.PromptTimeoutSeconds,
            SandboxTimeoutSeconds = c.SandboxTimeoutSeconds,
            PreScanWithDefender = c.PreScanWithDefender,
            MlEnabled = c.MlEnabled,
            RuleEngineEnabled = c.RuleEngineEnabled,
            SandboxBox = c.SandboxBox,
            CloudLookupEnabled = c.CloudLookupEnabled,
            CloudBaseUrl = c.CloudBaseUrl,
            CloudToken = c.CloudToken,
            CloudTimeoutMs = c.CloudTimeoutMs,
            CloudAutoUpload = c.CloudAutoUpload,
            CloudUploadMaxMb = c.CloudUploadMaxMb,
            CloudUploadWaitMs = c.CloudUploadWaitMs,
            RansomGuardEnabled = c.RansomGuardEnabled,
            RansomBurstFiles = c.RansomBurstFiles,
            RansomBurstSeconds = c.RansomBurstSeconds,
            RollbackEnabled = c.RollbackEnabled,
            RollbackOnStart = c.RollbackOnStart,
            RollbackKeep = c.RollbackKeep,
            BootGuardEnabled = c.BootGuardEnabled,
            BootGuardIntervalMinutes = c.BootGuardIntervalMinutes,
            BootGuardRestoreMbr = c.BootGuardRestoreMbr,
            BehaviorEngineEnabled = c.BehaviorEngineEnabled,
            BehaviorEtwEnabled = c.BehaviorEtwEnabled,
            BehaviorWindowSeconds = c.BehaviorWindowSeconds,
            BehaviorAutoResponse = c.BehaviorAutoResponse,
            BehaviorLogDir = c.BehaviorLogDir,
            BehaviorModelPath = c.BehaviorModelPath,
            AllowHashes = new List<string>(c.AllowHashes),
            DenyHashes = new List<string>(c.DenyHashes),
            AllowPaths = new List<string>(c.AllowPaths)
        };
}
