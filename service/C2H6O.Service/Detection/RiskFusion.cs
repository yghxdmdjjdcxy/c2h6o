using C2H6O.Service;
namespace C2H6O.Service.Detection;

public enum RiskTier
{
    Clean = 0,
    Observe = 1,
    Sandbox = 2,
    Block = 3
}

public sealed class RiskDecision
{
    public RiskTier Tier { get; set; } = RiskTier.Observe;
    public int Score { get; set; }
    public int Confidence { get; set; }
    public string TrustLabel { get; set; } = "无签名";
    public string Publisher { get; set; } = "";
    public List<string> Reasons { get; set; } = new();
    public List<string> Guards { get; set; } = new();

    public string TierText => Tier switch
    {
        RiskTier.Clean => "clean",
        RiskTier.Observe => "observe",
        RiskTier.Sandbox => "sandbox",
        RiskTier.Block => "block",
        _ => "unknown"
    };

    public string Short => $"{TierText}/{Confidence}";
}

/// <summary>
/// Fuses rule hits, the model score, PE structure and publisher trust into a
/// single action. Two rules are non-negotiable here:
///
/// 1. Only a high-confidence combination may block without asking. Rules
///    alone (or a model score alone) can no longer produce an automatic
///    "dangerous" verdict.
/// 2. Anything signed by a known publisher, or already proven harmless by
///    hash, is downgraded - that is the "not friendly fire" half of the design.
/// </summary>
public static class RiskFusion
{
    public static RiskDecision Evaluate(ScanReport scan, FileTrust trust, bool cachedGood,
        string cacheReason, string mode)
    {
        var d = new RiskDecision { TrustLabel = trust.Label, Publisher = trust.Publisher };

        int ruleScore = scan.Results.Where(r => r.Provider == "rule").Select(r => r.Score).DefaultIfEmpty(0).Max();
        bool highRule = scan.Results.Any(r => r.Provider == "rule" && r.Score >= 85);
        int peScore = scan.Results.Where(r => r.Provider == "pe").Select(r => r.Score).DefaultIfEmpty(0).Max();
        int ml = scan.MlScore;
        // 云端哈希库：known=true 才有意义，known=false 只是"没见过"，不参与打分
        var cloudHit = scan.Results.FirstOrDefault(r => r.Provider == "cloud");
        int cloudScore = cloudHit?.Score ?? 0;
        var exactLocal = scan.Results.FirstOrDefault(r =>
            r.Verdict == ScanVerdict.Malicious && r.Score >= 95 &&
            (r.Provider == "hash" || r.Provider == "signature" || r.Provider == "defender"));
        bool cloudMalicious = cloudHit?.Verdict == ScanVerdict.Malicious && cloudScore >= 85;
        bool cloudSuspicious = cloudHit?.Verdict == ScanVerdict.Suspicious;
        bool cloudClean = cloudHit?.Verdict == ScanVerdict.Clean && cloudScore >= 85;
        bool weakSignal = scan.Results.Any(r =>
            (r.Provider == "pattern" || r.Provider == "rule") && r.Verdict == ScanVerdict.Suspicious);

        d.Score = Math.Max(ruleScore, Math.Max(ml, Math.Max(peScore, cloudScore)));
        d.Reasons.AddRange(scan.RuleHits.Select(r => "规则命中 " + r));
        if (ml > 0) d.Reasons.Add($"模型分 {ml}");
        if (peScore > 0) d.Reasons.Add($"PE 结构分 {peScore}");
        if (cloudScore > 0 && cloudHit != null) d.Reasons.Add(cloudHit.Detail);
        // 云端静态分析给出的具体理由（注入/加壳/下载执行等），直接呈现给用户
        if (cloudHit?.Analysis is { } ca)
            foreach (var r in ca.Reasons.Take(3)) d.Reasons.Add("云端分析：" + r);
        if (trust.Trusted) d.Reasons.Add("可信发布者 " + trust.Publisher);

        if (cachedGood)
        {
            d.Tier = RiskTier.Clean;
            d.Confidence = 99;
            d.Guards.Add("已知良好缓存" + (string.IsNullOrEmpty(cacheReason) ? "" : "（" + cacheReason + "）"));
            return d;
        }

        // Exact hashes, built-in exact signatures and Defender detections are
        // terminal threat evidence, not heuristic votes. They must not fall
        // through to Clean merely because a script has no PE/model score.
        if (exactLocal != null)
        {
            d.Score = Math.Max(d.Score, exactLocal.Score);
            d.Reasons.Add("精确威胁证据：" + exactLocal.Detail);
            if (trust.Trusted && exactLocal.Provider == "hash")
            {
                d.Tier = RiskTier.Sandbox;
                d.Confidence = 82;
                d.Guards.Add("可信签名与已知恶意哈希冲突，隔离执行并复核");
            }
            else
            {
                d.Tier = RiskTier.Block;
                d.Confidence = exactLocal.Provider == "defender" ? 96 : 99;
            }
            goto tail;
        }

        // 云端证据排在可信发布者之前：哈希级"已知恶意"优先级最高；
        // 云端"已知干净"也能直接收工，但只在不冲突（无高危规则、模型不高分）时生效。
        // Trusted publisher with no high-severity rule: stop here, no sandbox,
        // no prompt. This is what keeps Windows updates and vendor installers
        // from being treated as malware.
        if (cloudMalicious && trust.Trusted)
        {
            d.Reasons.Add("云端命中已知恶意，但文件带可信签名");
            d.Tier = RiskTier.Sandbox;
            d.Confidence = 62;
            d.Guards.Add("可信签名与云端恶意库冲突，先沙箱复核再决定");
            goto tail;
        }
        else if (cloudMalicious)
        {
            d.Reasons.Add("云端已知恶意样本");
            d.Tier = ml >= 30 ? RiskTier.Block : RiskTier.Sandbox;
            d.Confidence = ml >= 30 ? 93 : 78;
            if (d.Tier == RiskTier.Sandbox)
                d.Guards.Add("云端命中但本地模型不认同，先进沙箱");
            goto tail;
        }
        else if (cloudSuspicious && cloudScore >= 55 && (ml >= 40 || peScore >= 20))
        {
            d.Reasons.Add("云端可疑 + 本地特征");
            d.Tier = RiskTier.Sandbox;
            d.Confidence = 55;
            goto tail;
        }
        else if (cloudClean && !highRule && ml < 65)
        {
            d.Reasons.Add("云端已判定干净");
            d.Tier = RiskTier.Clean;
            d.Confidence = 86;
            d.Guards.Add("云端哈希库已收录为干净样本");
            goto tail;
        }
        else if (trust.Trusted && !highRule)
        {
            // 可信发布者 + 无高危规则：模型分/结构分单独不足以拦截或降级。
            d.Tier = RiskTier.Clean;
            d.Confidence = 88;
            d.Guards.Add("可信发布者签名，无高置信命中");
            goto tail;
        }

        if (highRule && trust.Trusted)
        {
            d.Tier = RiskTier.Sandbox;
            d.Confidence = 60;
            d.Guards.Add("已签名但命中高危规则，先沙箱复核而不是直接阻断");
        }
        else if (highRule && ml >= 60)
        {
            d.Tier = RiskTier.Block;
            d.Confidence = 94;
        }
        else if (highRule && ml >= 30)
        {
            d.Tier = RiskTier.Block;
            d.Confidence = 86;
        }
        else if (highRule)
        {
            d.Tier = RiskTier.Sandbox;
            d.Confidence = 64;
            d.Guards.Add("规则命中但模型不认同，先进沙箱");
        }
        else if (ml >= 85 && peScore >= 30)
        {
            d.Tier = RiskTier.Sandbox;
            d.Confidence = 58;
            d.Guards.Add("模型与 PE 同时高分，但没有规则证据");
        }
        else if (ml >= 65)
        {
            d.Tier = RiskTier.Sandbox;
            d.Confidence = 45;
            d.Guards.Add($"仅模型分 {ml}，不阻断");
        }
        else if (peScore >= 30)
        {
            d.Tier = RiskTier.Observe;
            d.Confidence = 30;
            d.Guards.Add("仅结构特征异常，只记录");
        }
        else if (weakSignal)
        {
            d.Tier = RiskTier.Observe;
            d.Confidence = 35;
            d.Guards.Add("弱特征组合只记录，不直接隔离或阻断");
        }
        else
        {
            d.Tier = RiskTier.Clean;
            d.Confidence = 80;
        }

    tail:
        if (mode == "audit" && d.Tier == RiskTier.Block)
        {
            d.Tier = RiskTier.Observe;
            d.Guards.Add("audit 模式，阻断降级为记录");
        }
        if (d.Tier == RiskTier.Observe && d.Confidence < 40)
            d.Guards.Add("低置信度，不打断用户");

        return d;
    }
}
