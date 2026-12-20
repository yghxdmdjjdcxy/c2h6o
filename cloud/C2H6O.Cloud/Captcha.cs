using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace C2H6O.Cloud;

/// <summary>
/// 人机验证题库。五种题型轮换：
///   search  仿搜索结果页，从山寨下载站里点出真官网（默认主力题型）
///   files   9 个文件里找出双扩展名的伪装样本
///   procs   9 个进程里找出和基准拼写对不上的
///   domains 6 个地址里找出真正的官网
///   seq     看一遍 4 步的行为链，按顺序点回来
///
/// 答案一律存服务端。search 只给标题/描述/URL，前端拿不到哪条是真的，只能靠常识判断；
/// files / procs 的规则是公开常识，前端可做即时反馈，交卷后服务端仍独立核对。
/// </summary>
public sealed class Captcha
{
    public sealed record Item(int Id, string Name, string? Kind);
    public sealed record SearchResult(int Id, string Title, string Desc, string Url);
    public sealed record ChallengeDto(
        string Id,
        string Mode,
        Item[]? Items,
        string? Baseline,
        int[]? Sequence,
        int Need,
        int Seconds,
        string? Query = null,
        SearchResult[]? Results = null,
        PowDto? Pow = null,
        string? Img = null);
    /// <summary>工作量证明：客户端从 seed 起串行做 rounds 次 SHA-256，交卷时把终值带回来。</summary>
    public sealed record PowDto(string Seed, int Rounds);
    public sealed record Verdict(bool Ok, string? Ticket, string? Error, bool Blocked = false);

    private sealed record Challenge(string Mode, int[] Answers, string[] Names,
        string Seed, int Rounds, DateTime IssuedAt, DateTime Expires);
    private sealed record Ticket(DateTime Expires);

    private readonly ConcurrentDictionary<string, Challenge> _challenges = new();
    private readonly ConcurrentDictionary<string, Ticket> _tickets = new();
    private readonly ConcurrentDictionary<string, IpStat> _ipStats = new();

    /// <summary>串行哈希链轮数：浏览器约 0.2~0.6s，服务端校验约 6ms。串行不可并行，GPU 也摊不薄。</summary>
    private const int PowRounds = 16000;

    /// <summary>人类从看到题到点完，物理上不可能低于这个时间。</summary>
    private const int MinAnswerMs = 1200;
    /// <summary>风控门槛：够多次、够准、够快、够稳，四者同时满足才动手。</summary>
    private const int RiskMinAttempts = 12;
    private const int RiskPassPercent = 95;
    private const long RiskAvgMs = 2500;
    private const long RiskJitterMs = 900;

    /// <summary>可疑度门槛：答错 +1、提交过快 +2、PoW 失败 +2，攒到 4 就上传统验证。</summary>
    private const int SuspectAt = 4;

    private sealed class IpStat
    {
        public int Attempts;
        public int Suspicion;
        public int Passes;
        public long TotalMs;
        public long MinMs = long.MaxValue;
        public long MaxMs;
        public DateTime BlockedUntil = DateTime.MinValue;
        public DateTime LastSeen = DateTime.UtcNow;
    }
    private readonly ILogger<Captcha> _log;

    public Captcha(ILogger<Captcha> log) => _log = log;

    public ChallengeDto New(string? ip = null, bool practice = false)
    {
        Sweep();

        // 可疑度攒够了就不再出趣味题，直接上传统数字验证
        // 游乐场（practice）只出趣味题，不消耗可疑度，也不触发传统数字验证
        var key = ip?.Trim();
        if (!practice && key is not null && _ipStats.TryGetValue(key, out var sus) && sus.Suspicion >= SuspectAt)
        {
            lock (sus) sus.Suspicion -= SuspectAt;
            _log.LogInformation("IP {Ip} 可疑度触发传统验证", key);
            return Image();
        }
        // search 权重高一些：它最贴近"下软件被山寨站坑"的真实经验，也最好懂
        return Random.Shared.Next(8) switch
        {
            0 or 1 or 2 => Search(),
            3 => Files(),
            4 => Procs(),
            5 => Domains(),
            _ => Seq(),
        };
    }

    /// <summary>这个 IP 是否已被风控拉黑。</summary>
    public bool IsBlocked(string? ip) =>
        !string.IsNullOrWhiteSpace(ip) &&
        _ipStats.TryGetValue(ip.Trim(), out var s) && s.BlockedUntil > DateTime.UtcNow;

    public Verdict Answer(string? id, int[]? picks, string? ip = null, string? proof = null, bool practice = false)
    {
        var key = string.IsNullOrWhiteSpace(ip) ? null : ip.Trim();
        if (IsBlocked(key))
            return new Verdict(false, null, "这个网络环境暂时不能验证，换网络或过几小时再试", true);

        if (string.IsNullOrWhiteSpace(id) || !_challenges.TryRemove(id, out var ch))
            return new Verdict(false, null, "题目过期了，重新来一次");
        if (ch.Expires < DateTime.UtcNow)
            return new Verdict(false, null, "题目过期了，重新来一次");

        var elapsed = (long)(DateTime.UtcNow - ch.IssuedAt).TotalMilliseconds;
        // 游乐场模式不计入反自动化风控统计，避免玩得快/连续通关被误封
        var stat = (key is null || practice) ? null : _ipStats.GetOrAdd(key, _ => new IpStat());
        if (stat is not null)
            lock (stat)
            {
                stat.Attempts++;
                stat.TotalMs += elapsed;
                if (elapsed < stat.MinMs) stat.MinMs = elapsed;
                if (elapsed > stat.MaxMs) stat.MaxMs = elapsed;
                stat.LastSeen = DateTime.UtcNow;
            }

        // 200ms 就交卷的只能是脚本：人类还没看完题目
        // 游乐场（practice）只是图一乐，答得飞快也不拦截，避免一题秒过却被判“太快”
        if (!practice && elapsed < MinAnswerMs)
        {
            _log.LogInformation("提交过快 {Ms}ms（{Mode}）判失败 ip={Ip}", elapsed, ch.Mode, key ?? "?");
            Suspect(stat, 2);
            return new Verdict(false, null, "点得太快了，重新来一次");
        }

        var picked = (picks ?? Array.Empty<int>()).Where(i => i is >= 0 and < 10).ToArray();

        bool ok;
        if (ch.Mode is "seq" or "image")
            ok = picked.Length == ch.Answers.Length && picked.SequenceEqual(ch.Answers);
        else
            ok = picked.Length == ch.Answers.Length &&
                 picked.Distinct().OrderBy(x => x).SequenceEqual(ch.Answers.OrderBy(x => x));

        if (!ok)
        {
            _log.LogInformation("验证码答错（{Mode}）：给的 [{Picked}]，正确 [{Correct}]",
                ch.Mode, string.Join(',', picked), string.Join(',', ch.Answers));
            // 本题已经销毁，把正确答案告诉用户不会降低强度，但能让人知道错在哪
            var hint = ch.Mode == "seq"
                ? "顺序不对，再看一遍"
                : ch.Names.Length > 0
                    ? "选错了，正确的是 " + string.Join("、", ch.Names)
                    : "选错了，再来一次";
            return new Verdict(false, null, hint);
        }

        // 答案对了才验算力票据：错的提交不该让服务端白算一万六千次哈希
        if (!VerifyProof(ch, proof))
        {
            _log.LogInformation("PoW 校验未通过（{Mode}）ip={Ip}", ch.Mode, key ?? "?");
            Suspect(stat, 2);
            return new Verdict(false, null, "浏览器校验没通过，重新来一次");
        }

        if (practice) return new Verdict(true, null, null);

        if (stat is not null) NotePass(stat, key!);

        var ticket = Hex(24);
        _tickets[ticket] = new Ticket(DateTime.UtcNow.AddMinutes(5));
        return new Verdict(true, ticket, null);
    }

    private static void Suspect(IpStat? stat, int weight)
    {
        if (stat is null) return;
        lock (stat) stat.Suspicion += weight;
    }

    private static byte[] Chain(byte[] seed, int rounds)
    {
        var a = (byte[])seed.Clone();
        var b = new byte[32];
        for (var i = 0; i < rounds; i++)
        {
            SHA256.HashData(a, b);
            (a, b) = (b, a);
        }
        return a;
    }

    private static bool VerifyProof(Challenge ch, string? proof)
    {
        var got = proof?.Trim().ToLowerInvariant();
        if (got is null || got.Length != 64) return false;
        foreach (var c in got)
            if (!Uri.IsHexDigit(c)) return false;

        var expect = Chain(Convert.FromHexString(ch.Seed), ch.Rounds);
        return CryptographicOperations.FixedTimeEquals(Convert.FromHexString(got), expect);
    }

    /// <summary>
    /// 又准、又快、又稳——人类答题时间必然上下浮动，机器才会每次卡在同一个数上。
    /// 四条同时满足才拉黑，避免把 NAT 出口后面的正常用户误伤。
    /// </summary>
    private void NotePass(IpStat stat, string ip)
    {
        lock (stat)
        {
            stat.Passes++;
            if (stat.Attempts < RiskMinAttempts) return;

            var avg = stat.TotalMs / stat.Attempts;
            var passRate = stat.Passes * 100 / stat.Attempts;
            var jitter = stat.MaxMs - stat.MinMs;
            if (passRate < RiskPassPercent || avg >= RiskAvgMs || jitter >= RiskJitterMs) return;

            stat.BlockedUntil = DateTime.UtcNow.AddHours(24);
            _log.LogWarning("IP {Ip} 判为脚本：{Pass}/{Att} 通过，均 {Avg}ms，抖动 {Jitter}ms，封 24h",
                ip, stat.Passes, stat.Attempts, avg, jitter);
        }
    }

    public bool ConsumeTicket(string? ticket)
    {
        if (string.IsNullOrWhiteSpace(ticket)) return false;
        if (!_tickets.TryRemove(ticket.Trim(), out var t)) return false;
        return t.Expires >= DateTime.UtcNow;
    }

    // ---------------- image：传统数字验证码（可疑时兜底） ----------------

    private ChallengeDto Image()
    {
        var digits = new int[4];
        for (var i = 0; i < 4; i++) digits[i] = Random.Shared.Next(10);
        var bmp = Digits.Render(digits);
        return Make("image", null, digits, null, null, 4,
            img: "data:image/bmp;base64," + Convert.ToBase64String(bmp));
    }

    // ---------------- search：从山寨下载站里点出真官网 ----------------

    private static readonly (string Query, string Brand, string Real, string[] Fakes)[] SearchSets =
    {
        ("火绒安全软件官方下载", "火绒安全", "huorong.cn", new[]
        {
            "huorong-download.com", "huorong.net.cn", "huorong-safe.cn", "huorong.cn.soft-down.net",
        }),
        ("鲁大师官方下载", "鲁大师", "ludashi.com", new[]
        {
            "ludashi-download.com", "ludashi.net.cn", "ludashi-safe.com", "ludashi.com.cn.download-soft.net",
        }),
        ("腾讯电脑管家官方下载", "腾讯电脑管家", "guanjia.qq.com", new[]
        {
            "guanjia-qq.com", "pcguanjia.com", "guanjia.qq.com.download.cn", "tencent-guanjia.cn",
        }),
        ("金山毒霸官方下载", "金山毒霸", "ijinshan.com", new[]
        {
            "ijinshan-download.com", "jinshanduba.cn", "ijinshan.net.cn", "ijinshan.com.soft-dl.net",
        }),
        ("360安全卫士官方下载", "360安全卫士", "360.cn", new[]
        {
            "360-safe.cn", "360.cn.download-soft.net", "360weishi.com", "360-anquan.com",
        }),
    };

    private static readonly string[] FakeTitles =
    {
        "{0}官方下载_{1}最新版",
        "{0}下载 - 高速下载站",
        "{0}官网_正版免费下载",
        "{0}官方版下载_一键安装",
    };

    private static readonly string[] FakeDescs =
    {
        "高速下载，无捆绑无广告，绿色免安装版，兼容 Win10/Win11。",
        "{1} 最新正式版，一键安装，永久免费，已通过安全检测。",
        "官方正版下载站，极速安装通道，支持离线包与在线更新。",
        "安全下载通道，安装包已签名，附带驱动修复工具。",
    };

    private ChallengeDto Search()
    {
        var set = SearchSets[Random.Shared.Next(SearchSets.Length)];
        var rows = new List<(string Title, string Desc, string Url, bool Real)>();

        rows.Add(($"{set.Brand} - 官方网站",
            $"{set.Brand}官方网站，提供最新版本下载、产品说明与技术支持。",
            set.Real, true));

        var titles = FakeTitles.OrderBy(_ => Random.Shared.Next()).ToArray();
        var descs = FakeDescs.OrderBy(_ => Random.Shared.Next()).ToArray();
        var fakes = set.Fakes.OrderBy(_ => Random.Shared.Next()).Take(3).ToArray();
        var year = 2026;
        for (var i = 0; i < fakes.Length; i++)
        {
            rows.Add((
                string.Format(titles[i % titles.Length], set.Brand, year),
                string.Format(descs[i % descs.Length], set.Brand, set.Brand),
                fakes[i], false));
        }

        rows = rows.OrderBy(_ => Random.Shared.Next()).ToList();

        var answers = new List<int>(1);
        var results = new SearchResult[rows.Count];
        for (var i = 0; i < rows.Count; i++)
        {
            if (rows[i].Real) answers.Add(i);
            results[i] = new SearchResult(i, rows[i].Title, rows[i].Desc, rows[i].Url);
        }

        var realUrls = rows.Where(r => r.Real).Select(r => r.Url).ToArray();
        return Make("search", null, answers.ToArray(), null, null, 1, set.Query, results, realUrls);
    }

    // ---------------- files：双扩展名 ----------------

    private static readonly (string Name, string Kind)[] BenignFiles =
    {
        ("季度报告.docx", "doc"), ("客户名单.xlsx", "xls"), ("会议记录.pdf", "pdf"),
        ("产品截图.png", "img"), ("发布说明.txt", "txt"), ("驱动包.zip", "zip"),
        ("setup.exe", "exe"), ("预算表.xlsx", "xls"), ("logo.svg", "img"),
        ("备份.7z", "zip"), ("清单.csv", "txt"), ("更新日志.md", "txt"),
    };

    private static readonly string[] DecoyFiles =
    {
        "发票.pdf.exe", "毕业照.jpg.scr", "简历.docx.vbs", "银行流水.xls.bat",
        "成绩单.pdf.exe", "合同.docx.scr", "体检报告.jpg.exe", "快递单.pdf.bat",
        "工资条.xlsx.scr", "截图.png.com", "报表.pdf.ps1", "附件.doc.js",
    };

    private ChallengeDto Files()
    {
        var good = BenignFiles.OrderBy(_ => Random.Shared.Next()).Take(7).ToArray();
        var bad = DecoyFiles.OrderBy(_ => Random.Shared.Next()).Take(2).ToArray();

        var cells = new List<(string Name, string Kind, bool Threat)>(9);
        foreach (var g in good) cells.Add((g.Name, g.Kind, false));
        // 威胁的图标按"可执行"给，不能标成 bad——那等于把答案写进响应
        foreach (var b in bad) cells.Add((b, "exe", true));
        cells = cells.OrderBy(_ => Random.Shared.Next()).ToList();

        var answers = new List<int>(2);
        var items = new Item[9];
        for (var i = 0; i < 9; i++)
        {
            if (cells[i].Threat) answers.Add(i);
            items[i] = new Item(i, cells[i].Name, cells[i].Kind);
        }

        return Make("files", items, answers.ToArray(), null, null, 2);
    }

    // ---------------- procs：和基准拼写对不上的 ----------------

    private static readonly string[] SysProcs =
        { "svchost.exe", "explorer.exe", "lsass.exe", "services.exe", "winlogon.exe", "csrss.exe", "dwm.exe" };

    private static readonly string[] FakeProcs =
    {
        "svch0st.exe", "expl0rer.exe", "lsas.exe", "winlog0n.exe",
        "scvhost.exe", "csrsss.exe", "servlces.exe", "winlogon.exe.dll",
    };

    private ChallengeDto Procs()
    {
        var good = SysProcs.OrderBy(_ => Random.Shared.Next()).ToArray();
        var bad = FakeProcs.OrderBy(_ => Random.Shared.Next()).Take(2).ToArray();

        var cells = new List<(string Name, bool Threat)>(9);
        foreach (var g in good) cells.Add((g, false));
        foreach (var b in bad) cells.Add((b, true));
        cells = cells.OrderBy(_ => Random.Shared.Next()).ToList();

        var answers = new List<int>(2);
        var items = new Item[9];
        for (var i = 0; i < 9; i++)
        {
            if (cells[i].Threat) answers.Add(i);
            items[i] = new Item(i, cells[i].Name, "proc");
        }

        const string baseline = "svchost.exe · explorer.exe · lsass.exe · services.exe · winlogon.exe · csrss.exe · dwm.exe";
        return Make("procs", items, answers.ToArray(), baseline, null, 2);
    }

    // ---------------- domains：找出真正的官网 ----------------

    private static readonly (string Brand, string Real, string[] Fakes)[] DomainSets =
    {
        ("微软", "microsoft.com", new[]
        {
            "rnicrosoft.com", "micros0ft.com", "microsofl.com", "microsoft.com.verify.cn", "micro-soft.com",
        }),
        ("苹果", "apple.com", new[]
        {
            "app1e.com", "appIe.com", "apple.com.account.cn", "applle.com", "aplle.com",
        }),
        ("GitHub", "github.com", new[]
        {
            "githuh.com", "g1thub.com", "github.com.login.cn", "githnb.com", "github.com.cn",
        }),
    };

    private ChallengeDto Domains()
    {
        var set = DomainSets[Random.Shared.Next(DomainSets.Length)];
        var cells = new List<(string Name, bool Real)>(6) { (set.Real, true) };
        foreach (var f in set.Fakes) cells.Add((f, false));
        cells = cells.OrderBy(_ => Random.Shared.Next()).ToList();

        var answers = new List<int>(1);
        var items = new Item[6];
        for (var i = 0; i < 6; i++)
        {
            if (cells[i].Real) answers.Add(i);
            items[i] = new Item(i, cells[i].Name, "domain");
        }

        return Make("domains", items, answers.ToArray(), set.Brand, null, 1);
    }

    // ---------------- seq：行为链复现 ----------------

    private ChallengeDto Seq()
    {
        var seq = Enumerable.Range(0, 9).OrderBy(_ => Random.Shared.Next()).Take(4).ToArray();
        return Make("seq", null, seq, null, seq, 4);
    }

    private ChallengeDto Make(string mode, Item[]? items, int[] answers, string? baseline,
        int[]? seq, int need, string? query = null, SearchResult[]? results = null,
        string[]? names = null, string? img = null)
    {
        var id = Hex(16);
        var resolved = names
            ?? (items is null ? Array.Empty<string>() : answers.Select(i => items[i].Name).ToArray());
        var now = DateTime.UtcNow;
        var seed = Hex(32);
        _challenges[id] = new Challenge(mode, answers, resolved, seed, PowRounds, now, now.AddMinutes(5));
        return new ChallengeDto(id, mode, items, baseline, seq, need, 300, query, results,
            new PowDto(seed, PowRounds), img);
    }

    private void Sweep()
    {
        var now = DateTime.UtcNow;
        foreach (var kv in _challenges.Where(kv => kv.Value.Expires < now).Take(200).ToList())
            _challenges.TryRemove(kv.Key, out _);
        foreach (var kv in _tickets.Where(kv => kv.Value.Expires < now).Take(200).ToList())
            _tickets.TryRemove(kv.Key, out _);
        foreach (var kv in _ipStats
                     .Where(kv => kv.Value.BlockedUntil < now && kv.Value.LastSeen < now.AddHours(-2))
                     .Take(500).ToList())
            _ipStats.TryRemove(kv.Key, out _);
    }

    private static string Hex(int bytes) =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes)).ToLowerInvariant();
}
