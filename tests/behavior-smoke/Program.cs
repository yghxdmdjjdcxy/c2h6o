using System.Text.Json;
using C2H6O.Service.Behavior;

namespace C2H6O.Service
{
    internal static class DriverClient
    {
        public static void Log(string message) => Console.Error.WriteLine(message);
    }
}

internal static class Program
{
    private static void Assert(bool cond, string name)
    {
        if (!cond) throw new Exception("FAIL: " + name);
        Console.WriteLine("ok " + name);
    }

    private static void Main()
    {
        Assert(BehaviorFeatures.Names.Length == 53, "schema_has_53_features");
        Assert(BehaviorFeatures.Names.Contains("has_encoded_child"), "schema_contains_expected_feature");

        var benign = BehaviorFeatures.Zero();
        benign["event_count"] = 4;
        benign["parent_is_browser"] = 1;
        benign["child_process_count"] = 2;
        var r0 = BehaviorRules.Evaluate(benign);
        Assert(r0.Verdict == "clean" && r0.Score == 0, "benign_rules_clean");

        var malicious = BehaviorFeatures.Zero();
        malicious["parent_is_office"] = 1;
        malicious["has_shell_child"] = 1;
        malicious["child_script_host_count"] = 1;
        malicious["cmd_encoded"] = 1;
        malicious["cmd_hidden"] = 1;
        malicious["cmd_cradle"] = 1;
        malicious["cmd_suspicious_count"] = 4;
        malicious["image_is_script_host"] = 1;
        malicious["registry_run_key"] = 1;
        malicious["file_write_startup"] = 1;
        malicious["file_write_user_docs"] = 25;
        malicious["script_event_count"] = 1;
        malicious["script_suspicious_terms"] = 3;
        malicious["network_public_remote"] = 1;
        malicious["network_rare_port"] = 1;
        malicious["has_network_after_script"] = 1;
        var r1 = BehaviorRules.Evaluate(malicious);
        Assert(r1.Verdict == "malicious" && r1.Score >= 75, "malicious_rules_score");
        Assert(r1.Reasons.Any(x => x.Contains("办公软件")), "malicious_rules_reason");

        var doc = BehaviorFeatures.Zero();
        doc["file_write_user_docs"] = 20;
        var r2 = BehaviorRules.Evaluate(doc);
        Assert(r2.Score == 25 && r2.Reasons.Any(x => x.Contains("用户文档")), "ransom_burst_indicator");

        var missing = BehaviorModel.TryLoad("/nonexistent/behavior-model.json");
        Assert(!missing.Loaded && missing.Score(malicious) < 0, "missing_model_degrades");

        string tmp = Path.Combine(Path.GetTempPath(), "c2h6o-behavior-model-" + Guid.NewGuid().ToString("N") + ".json");
        try
        {
            File.WriteAllText(tmp, JsonSerializer.Serialize(new
            {
                version = "test-v1",
                threshold = 0.5,
                bias = 0.0,
                weights = new Dictionary<string, double> { ["cmd_encoded"] = 4.0 },
                mean = new Dictionary<string, double> { ["cmd_encoded"] = 0.0 },
                scale = new Dictionary<string, double> { ["cmd_encoded"] = 1.0 },
            }));
            var model = BehaviorModel.TryLoad(tmp);
            Assert(model.Loaded && model.Score(malicious) > 0.9, "model_scores_positive");
            Assert(model.Score(benign) == 0.5, "model_bias_only");
        }
        finally
        {
            try { File.Delete(tmp); } catch (Exception) { }
        }
        Console.WriteLine("behavior smoke passed");
    }
}
