using System.Collections.Concurrent;
using System.Security.Cryptography;

namespace C2H6O.Cloud;

/// <summary>
/// 「隔离区扫描」人机验证。
/// 服务端出 9 个文件，其中 2 个是用双扩展名伪装的威胁（发票.pdf.exe 这类）。
/// 前端只拿得到名单，点子由服务端核对；通过后发一张 5 分钟、一次性的通行证，
/// 注册、登录、下载各消费一次。
///
/// 明确定位：它挡的是"顺手写两行脚本的人"，不是专业打码平台。
/// 真正的量还是靠 IP / 邮箱限流兜底，这里不假装比那更强。
/// </summary>
public sealed class Captcha
{
    public sealed record Item(int Id, string Name, string Kind);
    public sealed record ChallengeDto(string Id, Item[] Items, int Threats, int Seconds);
    public sealed record Verdict(bool Ok, string? Ticket, string? Error);

    private sealed record Challenge(bool[] Answers, DateTime Expires);
    private sealed record Ticket(DateTime Expires);

    private readonly ConcurrentDictionary<string, Challenge> _challenges = new();
    private readonly ConcurrentDictionary<string, Ticket> _tickets = new();
    private readonly ILogger<Captcha> _log;

    public Captcha(ILogger<Captcha> log) => _log = log;

    /// <summary>正常样本：名字和扩展名对得上。</summary>
    private static readonly (string Name, string Kind)[] Benign =
    {
        ("季度报告.docx", "doc"), ("客户名单.xlsx", "xls"), ("会议记录.pdf", "pdf"),
        ("产品截图.png", "img"), ("发布说明.txt", "txt"), ("驱动包.zip", "zip"),
        ("setup.exe", "exe"), ("预算表.xlsx", "xls"), ("logo.svg", "img"),
        ("备份.7z", "zip"), ("清单.csv", "txt"), ("更新日志.md", "txt"),
    };

    /// <summary>威胁样本：前面那截是诱饵，最后一个扩展名才是真要跑的。</summary>
    private static readonly string[] Decoys =
    {
        "发票.pdf.exe", "毕业照.jpg.scr", "简历.docx.vbs", "银行流水.xls.bat",
        "成绩单.pdf.exe", "合同.docx.scr", "体检报告.jpg.exe", "快递单.pdf.bat",
        "工资条.xlsx.scr", "截图.png.com", "报表.pdf.ps1", "附件.doc.js",
    };

    public ChallengeDto New()
    {
        Sweep();

        var good = Benign.OrderBy(_ => Random.Shared.Next()).Take(7).ToArray();
        var bad = Decoys.OrderBy(_ => Random.Shared.Next()).Take(2).ToArray();

        var cells = new List<(string Name, string Kind, bool Threat)>(9);
        foreach (var g in good) cells.Add((g.Name, g.Kind, false));
        // 威胁的图标按"可执行"给，不能标成 bad——那等于把答案写进响应里
        foreach (var b in bad) cells.Add((b, "exe", true));
        cells = cells.OrderBy(_ => Random.Shared.Next()).ToList();

        var answers = new bool[9];
        var items = new Item[9];
        for (var i = 0; i < 9; i++)
        {
            answers[i] = cells[i].Threat;
            items[i] = new Item(i, cells[i].Name, cells[i].Kind);
        }

        var id = Hex(16);
        _challenges[id] = new Challenge(answers, DateTime.UtcNow.AddMinutes(5));
        return new ChallengeDto(id, items, 2, 300);
    }

    public Verdict Answer(string? id, int[]? picks)
    {
        if (string.IsNullOrWhiteSpace(id) || !_challenges.TryRemove(id, out var ch))
            return new Verdict(false, null, "题目过期了，重新来一次");
        if (ch.Expires < DateTime.UtcNow)
            return new Verdict(false, null, "题目过期了，重新来一次");

        var picked = (picks ?? Array.Empty<int>()).Where(i => i is >= 0 and < 9).Distinct().ToArray();
        var correct = Enumerable.Range(0, 9).Where(i => ch.Answers[i]).ToArray();

        if (picked.Length != correct.Length ||
            !picked.OrderBy(x => x).SequenceEqual(correct.OrderBy(x => x)))
        {
            _log.LogInformation("验证码答错：给的 [{Picked}]，正确 [{Correct}]",
                string.Join(',', picked), string.Join(',', correct));
            return new Verdict(false, null, "有误报，重新扫一遍");
        }

        var ticket = Hex(24);
        _tickets[ticket] = new Ticket(DateTime.UtcNow.AddMinutes(5));
        return new Verdict(true, ticket, null);
    }

    /// <summary>校验并消费通行证；过期或用过都返回 false。</summary>
    public bool ConsumeTicket(string? ticket)
    {
        if (string.IsNullOrWhiteSpace(ticket)) return false;
        if (!_tickets.TryRemove(ticket.Trim(), out var t)) return false;
        return t.Expires >= DateTime.UtcNow;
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
