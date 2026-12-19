using System.Text.Json;

namespace C2H6O.Service.Behavior;

public sealed record BehaviorRuleResult(int Score, string Verdict, List<string> Reasons);

/// <summary>
/// 行为规则链：给可解释的规则分，用于 AI 尚未训练/模型文件缺失时的基线，
/// 也作为模型输出的独立证据分支。阈值与现有用户态防护一致：只提示/审计，
/// 不在这里直接杀进程（BehaviorAutoResponse 默认关闭）。
/// </summary>
public static class BehaviorRules
{
    public static BehaviorRuleResult Evaluate(IReadOnlyDictionary<string, double> f)
    {
        int score = 0;
        var reasons = new List<string>();
        double Get(string k) => f.TryGetValue(k, out var v) ? v : 0;

        void Hit(int weight, string reason)
        {
            score += weight;
            reasons.Add(reason);
        }

        bool officeParent = Get("parent_is_office") > 0;
        bool browserParent = Get("parent_is_browser") > 0;
        bool archiveParent = Get("parent_is_archive") > 0;
        bool scriptParent = Get("parent_is_script_host") > 0;
        bool shellChild = Get("has_shell_child") > 0 || Get("child_script_host_count") > 0;
        bool lolbinChild = Get("child_lolbin_count") > 0;

        if (officeParent && (shellChild || lolbinChild))
            Hit(25, "办公软件派生了脚本宿主或可疑子进程");
        else if (browserParent && (shellChild || lolbinChild))
            Hit(15, "浏览器派生了脚本宿主或可疑子进程");
        else if (archiveParent && (shellChild || lolbinChild))
            Hit(12, "压缩软件派生了脚本宿主或可疑子进程");

        if (Get("cmd_encoded") > 0) Hit(15, "命令行使用编码/隐藏参数");
        if (Get("cmd_download") > 0) Hit(12, "命令行包含下载执行特征");
        if (Get("cmd_bypass") > 0) Hit(10, "命令行尝试绕过执行策略");
        if (Get("cmd_hidden") > 0) Hit(8, "命令行隐藏窗口运行");
        if (Get("cmd_cradle") > 0) Hit(15, "命令行包含内存加载/脚本执行特征");
        if (Get("cmd_suspicious_count") > 0 && !officeParent)
            Hit(Math.Min(15, (int)Get("cmd_suspicious_count") * 3), "命令行包含多项可疑参数");

        if (Get("image_from_temp") > 0 && (Get("image_is_lolbin") > 0 || shellChild))
            Hit(15, "临时目录程序执行可疑子进程");
        if (Get("image_from_appdata") > 0 && Get("has_shell_child") > 0)
            Hit(10, "AppData 目录程序派生脚本宿主");
        if (Get("image_is_lolbin") > 0 && Get("cmd_suspicious_count") > 0)
            Hit(15, "LOLBin 被用于可疑命令行");

        if (Get("registry_run_key") > 0) Hit(15, "写入开机启动项");
        if (Get("registry_service_key") > 0) Hit(15, "修改/创建服务注册表项");
        if (Get("registry_policies") > 0) Hit(8, "修改策略注册表项");
        if (Get("file_write_startup") > 0) Hit(15, "写入启动目录");
        if (Get("file_write_system32") > 0) Hit(10, "向系统目录写入文件");
        if (Get("file_write_user_docs") >= 20) Hit(25, "短时间批量改写用户文档");
        else if (Get("file_write_user_docs") >= 8) Hit(12, "对用户文档有密集写入");
        if (Get("file_delete_count") >= 10 && Get("file_write_user_docs") >= 5)
            Hit(10, "伴随大量删除与文档改写");

        if (Get("script_event_count") > 0 && Get("script_suspicious_terms") > 0)
            Hit(Math.Min(25, 12 + (int)Math.Min(13, Get("script_suspicious_terms") * 2)), "脚本包含可疑执行/下载/免杀特征");

        if (Get("network_public_remote") > 0 && Get("has_network_after_script") > 0)
            Hit(10, "脚本执行后连接外网地址");
        if (Get("dns_suspicious_tld") > 0) Hit(5, "解析高风险后缀域名");
        if (Get("network_rare_port") > 0 && Get("network_public_remote") > 0) Hit(8, "外联常见恶意端口");

        score = Math.Clamp(score, 0, 100);
        string verdict = score >= 75 ? "malicious" : score >= 40 ? "suspicious" : "clean";
        return new BehaviorRuleResult(score, verdict, reasons);
    }
}

/// <summary>
/// 本地轻量模型：逻辑回归权重由 tools/behavior-train/train_behavior_model.py 训练导出，
/// 纯 C# 计算，不依赖 Python/ONNX 运行时，加载失败时自动退化为纯规则。
/// </summary>
public sealed class BehaviorModel
{
    public string Version { get; set; } = "";
    public string InputSchema { get; set; } = "";
    public double Bias { get; set; }
    public double Threshold { get; set; } = 0.5;
    public Dictionary<string, double> Weights { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, double> Mean { get; set; } = new(StringComparer.OrdinalIgnoreCase);
    public Dictionary<string, double> Scale { get; set; } = new(StringComparer.OrdinalIgnoreCase);

    public string SourcePath { get; private set; } = "";
    public string LoadError { get; private set; } = "";

    public bool Loaded => Weights.Count > 0 && string.IsNullOrEmpty(LoadError);

    public static BehaviorModel TryLoad(string path)
    {
        var model = new BehaviorModel { SourcePath = path };
        try
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                model.LoadError = "model_not_found";
                return model;
            }
            var opts = new JsonSerializerOptions { PropertyNameCaseInsensitive = true };
            var loaded = JsonSerializer.Deserialize<BehaviorModel>(File.ReadAllText(path), opts);
            if (loaded is null || loaded.Weights.Count == 0)
            {
                model.LoadError = "model_empty";
                return model;
            }
            model.Version = loaded.Version;
            model.InputSchema = loaded.InputSchema;
            model.Bias = loaded.Bias;
            model.Threshold = loaded.Threshold <= 0 ? 0.5 : loaded.Threshold;
            model.Weights = loaded.Weights;
            model.Mean = loaded.Mean;
            model.Scale = loaded.Scale;
            return model;
        }
        catch (Exception ex)
        {
            model.LoadError = ex.Message;
            return model;
        }
    }

    /// <summary>返回 0~1 的可疑概率；模型未加载时返回 -1。</summary>
    public double Score(IReadOnlyDictionary<string, double> features)
    {
        if (!Loaded) return -1;
        double z = Bias;
        foreach (var (name, weight) in Weights)
        {
            features.TryGetValue(name, out var raw);
            double mean = Mean.TryGetValue(name, out var m) ? m : 0;
            double scale = Scale.TryGetValue(name, out var s) && Math.Abs(s) > 1e-9 ? s : 1;
            z += weight * ((raw - mean) / scale);
        }
        if (z > 35) return 1.0;
        if (z < -35) return 0.0;
        return 1.0 / (1.0 + Math.Exp(-z));
    }
}