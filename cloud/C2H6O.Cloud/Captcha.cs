using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace C2H6O.Cloud;

/// <summary>
/// 人机验证题库。四种题型轮换，都贴着"看文件、看进程、看域名、看行为链"这层皮：
///   files   9 个文件里找出双扩展名的伪装样本
///   procs   9 个进程里找出和基准拼写对不上的
///   domains 6 个地址里找出真正的官网
///   seq     看一遍 4 步的行为链，按顺序点回来
///
/// 答案一律存在服务端；前端只在"规则本身是公开常识"的题型上做即时反馈，
/// 交卷后服务端再独立核对。定位没变：挡顺手写脚本的人，不假装挡得住打码平台。
/// </summary>
public sealed class Captcha
{
    public sealed record Item(int Id, string Name, string? Kind);
    public sealed record ChallengeDto(
        string Id,
        string Mode,
        Item[]? Items,
        string? Baseline,
        int[]? Sequence,
        int Need,
        int Seconds);
    public sealed record Verdict(bool Ok, string? Ticket, string? Error);

    private sealed record Challenge(string Mode, int[] Answers, DateTime Expires);
    private sealed record Ticket(DateTime Expires);

    private readonly ConcurrentDictionary<string, Challenge> _challenges = new();
    private readonly ConcurrentDictionary<string, Ticket> _tickets = new();
    private readonly ILogger<Captcha> _log;

    public Captcha(ILogger<Captcha> log) => _log = log;

    public ChallengeDto New()
    {
        Sweep();
        return Random.Shared.Next(4) switch
        {
            0 => Files(),
            1 => Procs(),
            2 => Domains(),
            _ => Seq(),
        };
    }

    public Verdict Answer(string? id, int[]? picks)
    {
        if (string.IsNullOrWhiteSpace(id) || !_challenges.TryRemove(id, out var ch))
            return new Verdict(false, null, "题目过期了，重新来一次");
        if (ch.Expires < DateTime.UtcNow)
            return new Verdict(false, null, "题目过期了，重新来一次");

        var picked = (picks ?? Array.Empty<int>()).Where(i => i is >= 0 and < 9).ToArray();

        bool ok;
        if (ch.Mode == "seq")
            ok = picked.Length == ch.Answers.Length && picked.SequenceEqual(ch.Answers);
        else
            ok = picked.Length == ch.Answers.Length &&
                 picked.Distinct().OrderBy(x => x).SequenceEqual(ch.Answers.OrderBy(x => x));

        if (!ok)
        {
            _log.LogInformation("验证码答错（{Mode}）：给的 [{Picked}]，正确 [{Correct}]",
                ch.Mode, string.Join(',', picked), string.Join(',', ch.Answers));
            return new Verdict(false, null, ch.Mode == "seq" ? "顺序不对，再看一遍" : "有误报，重新来一次");
        }

        var ticket = Hex(24);
        _tickets[ticket] = new Ticket(DateTime.UtcNow.AddMinutes(5));
        return new Verdict(true, ticket, null);
    }

    public bool ConsumeTicket(string? ticket)
    {
        if (string.IsNullOrWhiteSpace(ticket)) return false;
        if (!_tickets.TryRemove(ticket.Trim(), out var t)) return false;
        return t.Expires >= DateTime.UtcNow;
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

        return Save("files", items, answers.ToArray(), null, null, 2);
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
        return Save("procs", items, answers.ToArray(), baseline, null, 2);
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

        // 故意只给品牌中文名、不给正确域名：让用户凭常识判断，而不是抄 baseline
        return Save("domains", items, answers.ToArray(), set.Brand, null, 1);
    }

    // ---------------- seq：行为链复现 ----------------

    private ChallengeDto Seq()
    {
        var seq = Enumerable.Range(0, 9).OrderBy(_ => Random.Shared.Next()).Take(4).ToArray();
        return Save("seq", null, seq, null, seq, 4);
    }

    private ChallengeDto Save(string mode, Item[]? items, int[] answers, string? baseline, int[]? seq, int need)
    {
        var id = Hex(16);
        _challenges[id] = new Challenge(mode, answers, DateTime.UtcNow.AddMinutes(5));
        return new ChallengeDto(id, mode, items, baseline, seq, need, 300);
    }

    private void Sweep()
    {
        var now = DateTime.UtcNow;
        foreach (var kv in _challenges.Where(kv => kv.Value.Expires < now).Take(200).ToList())
            _challenges.TryRemove(kv.Key, out _);
        foreach (var kv in _tickets.Where(kv => kv.Value.Expires < now).Take(200).ToList())
            _tickets.TryRemove(kv.Key, out _);
    }

    private static string Hex(int bytes) =>
        Convert.ToHexString(RandomNumberGenerator.GetBytes(bytes)).ToLowerInvariant();
}
