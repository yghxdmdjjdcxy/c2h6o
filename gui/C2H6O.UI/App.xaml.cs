using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Windows;
using C2H6O.Detection;

namespace C2H6O.UI;

public partial class App : Application
{
    /// <summary>
    /// 走查入口，只影响启动时怎么摆窗口，不影响正常路径：
    /// --demo-alert / --demo-alert=reboot  实时拦截结果窗
    /// --demo-alert=eicar                  EICAR 真身自检：落文件、真检测、真名字
    /// --demo-toast                        右下角通知堆叠
    /// --demo-notice                       一次性失败说明窗
    /// --demo-protect                      防护失效模态
    /// --demo-cloudcheck                   可疑文件：扫描进度 → 需要进一步检查
    /// </summary>
    protected override void OnStartup(StartupEventArgs e)
    {
        // EICAR 自检：真的往临时目录落一个标准测试文件，真的过一遍检测，再把引擎给的原话交给窗口。
        // 这条路径不许出现任何手写名字——能拿到什么名字就显示什么名字，拿不到就明说拿不到。
        var demoEicar = e.Args.FirstOrDefault(a => a.Equals("--demo-alert=eicar", StringComparison.OrdinalIgnoreCase));
        if (demoEicar != null)
        {
            ShutdownMode = ShutdownMode.OnLastWindowClose;

            var probe = EicarProbe(out string probeNote, out string probeState, out string probeSub);
            new ThreatAlertWindow(probe, null, false, expandDetails: true,
                stateOverride: probeState, subOverride: probeSub).Show();
            ToastService.Show(ToastKind.Info, "EICAR 自检 · 检测来源", probeNote, null, null, 300, "demo-eicar-note");
            return;
        }

        var demoAlert = e.Args.FirstOrDefault(a => a.StartsWith("--demo-alert", StringComparison.OrdinalIgnoreCase));
        if (demoAlert != null)
        {
            ShutdownMode = ShutdownMode.OnLastWindowClose;

            var item = DemoItem();

            var reboot = demoAlert.Contains("reboot", StringComparison.OrdinalIgnoreCase);
            new ThreatAlertWindow(item, null, reboot, expandDetails: true).Show();
            return;
        }

        var demoToast = e.Args.FirstOrDefault(a => a.Equals("--demo-toast", StringComparison.OrdinalIgnoreCase));
        if (demoToast != null)
        {
            ShutdownMode = ShutdownMode.OnLastWindowClose;
            RunToastDemo();
            return;
        }

        var demoNotice = e.Args.FirstOrDefault(a => a.Equals("--demo-notice", StringComparison.OrdinalIgnoreCase));
        if (demoNotice != null)
        {
            ShutdownMode = ShutdownMode.OnLastWindowClose;
            new NoticeWindow(NoticeKind.Error, "没能恢复这个文件",
                "11.2Todoisfgiwa.exe 仍然留在隔离区。",
                "原位置已经有同名文件。为避免覆盖，这次恢复没有执行。",
                "打开隔离区", () => { }).Show();
            return;
        }

        var demoProtect = e.Args.FirstOrDefault(a => a.Equals("--demo-protect", StringComparison.OrdinalIgnoreCase));
        if (demoProtect != null)
        {
            ShutdownMode = ShutdownMode.OnLastWindowClose;
            new ProtectionAlertWindow("实时防护已经停摆",
                "看护进程不在就没有事件源：新程序启动不会被发现，自然也不会被拦。",
                new[]
                {
                    new ProtectionIssue
                    {
                        Label = "用户态进程看护已停止",
                        Detail = "未运行：没有事件源",
                        Critical = true
                    },
                    new ProtectionIssue
                    {
                        Label = "本地扫描引擎没有加载",
                        Detail = "签名包未加载",
                        Critical = true
                    }
                },
                "打开策略页", () => { }, "稍后提醒").Show();
            return;
        }

        var demoCloud = e.Args.FirstOrDefault(a => a.Equals("--demo-cloudcheck", StringComparison.OrdinalIgnoreCase));
        if (demoCloud != null)
        {
            ShutdownMode = ShutdownMode.OnLastWindowClose;
            CloudCheckFlow.Demo();
            return;
        }

        // 三个模态并排摆开，一次看完；纯走查用
        var demoWindows = e.Args.FirstOrDefault(a => a.Equals("--demo-windows", StringComparison.OrdinalIgnoreCase));
        if (demoWindows != null)
        {
            ShutdownMode = ShutdownMode.OnLastWindowClose;
            var area = SystemParameters.WorkArea;

            var alert = new ThreatAlertWindow(DemoItem(), null, true, expandDetails: true)
            {
                WindowStartupLocation = WindowStartupLocation.Manual
            };
            alert.Left = area.Left + 30;
            alert.Top = area.Top + 70;
            alert.Show();

            var notice = new NoticeWindow(NoticeKind.Error, "没能恢复这个文件",
                "11.2Todoisfgiwa.exe 仍然留在隔离区。",
                "原位置已经有同名文件。为避免覆盖，这次恢复没有执行。",
                "打开隔离区", () => { })
            {
                WindowStartupLocation = WindowStartupLocation.Manual
            };
            notice.Left = area.Left + 610;
            notice.Top = area.Top + 70;
            notice.Show();

            var protect = new ProtectionAlertWindow("实时防护已经停摆",
                "看护进程不在就没有事件源：新程序启动不会被发现，自然也不会被拦。",
                new[]
                {
                    new ProtectionIssue
                    {
                        Label = "用户态进程看护已停止",
                        Detail = "未运行：没有事件源",
                        Critical = true
                    },
                    new ProtectionIssue
                    {
                        Label = "本地扫描引擎没有加载",
                        Detail = "签名包未加载",
                        Critical = true
                    }
                },
                "打开策略页", () => { }, "稍后提醒")
            {
                WindowStartupLocation = WindowStartupLocation.Manual
            };
            protect.Left = area.Left + 1190;
            protect.Top = area.Top + 70;
            protect.Show();
            return;
        }

        base.OnStartup(e);

        // StartupUri 从 App.xaml 移到了这里，好让 demo 入口能整体绕过主窗口。
        var main = new MainWindow();
        MainWindow = main;
        main.Show();
    }

    private static PendingDto DemoItem() => new()
    {
        Id = "22c8c3bc-0f2d-4c61-9a77-6b3f0f3a91e2",
        FileName = "11.2Todoisfgiwa.exe",
        Path = @"G:\Downloads\11.2Todoisfgiwa\11.2Todoisfgiwa.exe",
        Sha256 = "615a6489a1fe486e366191cc0af367972bebcd8b96e12d09d2e5aec4f69e299a",
        Status = "blocked",
        Verdict = "malicious",
        Tier = "block",
        Confidence = 92,
        Score = 88,
        ProcessName = "SearchProtocolHost.exe",
        CreatedAt = DateTime.Now
    };

    private const string EicarMarker = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE";

    /// <summary>
    /// 真的落一个 EICAR 测试文件，然后按服务端那条路径检测它：
    /// 内置字节签名先看，再看 Defender 能不能扫、扫出什么名字。
    /// 返回值里的 DefenderResult 就是威胁名的唯一来源，窗口自己不编名字。
    /// </summary>
    private static PendingDto EicarProbe(out string note, out string state, out string sub)
    {
        string dir = Path.Combine(Path.GetTempPath(), "c2h6o-eicar");
        Directory.CreateDirectory(dir);
        string path = Path.Combine(dir, "eicar.com");

        var parts = new List<string>();
        string sha = "";
        string writeNote = "";

        try
        {
            File.WriteAllText(path, "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + EicarMarker + "!$H+H*");
            using (var fs = File.OpenRead(path))
            {
                sha = Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
            }

            byte[] head = new byte[8192];
            int read;
            using (var fs = File.OpenRead(path)) read = fs.Read(head, 0, head.Length);
            if (Encoding.Latin1.GetString(head, 0, read).Contains(EicarMarker, StringComparison.OrdinalIgnoreCase))
                parts.Add("signature:malicious(100) local_signature: EICAR test string");
        }
        catch (Exception ex)
        {
            writeNote = "测试文件没写成：" + ex.Message + "。";
        }

        string defender = DefenderProbe(path, out string defenderNote);
        if (defender.Length > 0) parts.Add(defender);

        note = (writeNote.Length > 0 ? writeNote + " " : "") + defenderNote;

        // 名字也走一遍同一份命名规则，演示窗口里看到的就是生产会写的那个名字
        var (threatName, threatSource) = ThreatNaming.Describe(path, sha, string.Join("; ", parts), null, 100);
        if (threatName.Length > 0) note += $" 命名：「{threatName}」。";

        // 真做隔离，不是只把字写上：写不进 C:\C2H6O 就明说没隔离。
        string movedTo = "";
        try
        {
            string qdir = @"C:\C2H6O\quarantine";
            Directory.CreateDirectory(qdir);
            movedTo = Path.Combine(qdir, "eicar.com");
            File.Move(path, movedTo, true);
        }
        catch { movedTo = ""; }

        state = movedTo.Length > 0
            ? "已移入隔离区 · 自检未涉及进程"
            : "自检 · 文件仍在临时目录，没有隔离";
        sub = movedTo.Length > 0
            ? $"已把 eicar.com 移入 {movedTo}。这次是自检：文件由程序手动放进临时目录，没有真实进程触发。"
            : @"这次是自检：文件由程序手动放进临时目录，没写进 C:\C2H6O\quarantine，所以没有隔离。";

        bool malicious = false;
        foreach (var part in parts)
            if (part.StartsWith("signature:malicious") || part.StartsWith("defender:malicious")) malicious = true;

        return new PendingDto
        {
            Id = Guid.NewGuid().ToString(),
            FileName = "eicar.com",
            Path = path,
            Sha256 = sha,
            Status = "blocked",
            Verdict = malicious ? "malicious" : "clean",
            Tier = "block",
            Confidence = 100,
            Score = 100,
            DefenderResult = string.Join("; ", parts),
            ThreatName = threatName,
            ThreatSource = threatSource,
            CreatedAt = DateTime.Now
        };
    }

    /// <summary>
    /// Defender 只在它真的能扫时才参与：服务没跑、引擎被第三方杀软接管，都算“没参与”，
    /// 不能让窗口把一次失败的扫描说成命中。
    /// </summary>
    private static string DefenderProbe(string path, out string note)
    {
        string? mp = new[]
        {
            @"C:\Program Files\Windows Defender\MpCmdRun.exe",
            @"C:\Program Files\Windows Defender Platform\MpCmdRun.exe",
            @"C:\ProgramData\Microsoft\Windows Defender\MpCmdRun.exe"
        }.FirstOrDefault(File.Exists);

        if (mp == null)
        {
            string platform = @"C:\ProgramData\Microsoft\Windows Defender\Platform";
            if (Directory.Exists(platform))
            {
                mp = Directory.GetDirectories(platform)
                    .OrderByDescending(d => d, StringComparer.OrdinalIgnoreCase)
                    .Select(d => Path.Combine(d, "MpCmdRun.exe"))
                    .FirstOrDefault(File.Exists);
            }
        }

        if (mp == null)
        {
            note = "Defender 没有参与：找不到 MpCmdRun.exe。";
            return "";
        }

        try
        {
            using var p = Process.Start(new ProcessStartInfo(mp,
                $"-Scan -ScanType 3 -File \"{path}\" -DisableRemediation")
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (p == null)
            {
                note = "Defender 没有参与：进程没起来。";
                return "";
            }

            string output = p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd();
            if (!p.WaitForExit(90000))
            {
                try { p.Kill(true); } catch { }
                note = "Defender 没有参与：90 秒没有返回。";
                return "defender:unavailable(0) timeout";
            }

            string? name = ExtractDefenderName(output);
            if (name != null)
            {
                note = "Defender 真报了一个名字：" + name + "。";
                return "defender:malicious(100) " + name;
            }

            if (p.ExitCode == 0)
            {
                note = "Defender 扫过这个文件，判干净。";
                return "defender:clean(0) clean";
            }

            string reason = output.Contains("disabled", StringComparison.OrdinalIgnoreCase)
                || output.Contains("0x80004005", StringComparison.OrdinalIgnoreCase)
                ? "引擎拒绝执行扫描（hr 0x80004005，Defender 功能被停用，机器上另有杀软接管）"
                : "扫描失败，退出码 " + p.ExitCode + "，没有给出威胁名";
            note = "Defender 没有参与：" + reason + "。";
            return "defender:unavailable(0) unavailable";
        }
        catch (Exception ex)
        {
            note = "Defender 没有参与：" + ex.Message;
            return "";
        }
    }

    /// <summary>
    /// 只认 Defender 自己写出来的名字：要么 "Threat : Virus:DOS/EICAR_Test_File" 这一行，
    /// 要么输出里带厂商命名格式的串。都没有就返回 null，让上层说“没拿到名字”。
    /// </summary>
    private static string? ExtractDefenderName(string output)
    {
        foreach (var raw in output.Split('\n'))
        {
            string line = raw.Trim();
            int colon = line.IndexOf(':');
            if (colon > 0 && line[..colon].Trim().Equals("Threat", StringComparison.OrdinalIgnoreCase))
            {
                string value = line[(colon + 1)..].Trim();
                if (value.Length > 0) return value;
            }
        }

        var m = Regex.Match(output, @"\b(Virus|Trojan|Worm|Backdoor|HackTool|PUA|Ransom|Behavior|Exploit|Spyware)[:.][A-Za-z0-9_./!*-]{3,}");
        return m.Success ? m.Value : null;
    }

    private static void RunToastDemo()
    {
        ToastService.Show(ToastKind.Success, "扫描完成，未发现威胁",
            "共 12,480 个文件 · 用时 43s · 全部干净（跳过已知良好 2,140 个）。", null, null, 60, "demo-scan-clean");

        ToastService.Show(ToastKind.Warning, "扫描完成：3 个文件可疑",
            "共 12,480 个文件 · 用时 43s · 没有确认的恶意文件，可疑项需要人工看一眼。",
            "查看命中", () => { }, 90, "demo-scan-warn");

        ToastService.Show(ToastKind.Info, "有新的病毒库",
            "服务器上是 2026.12.11.1，本机是 2026.12.04.2。",
            "立即更新", () => { }, 90, "demo-defs");

        ToastService.Show(ToastKind.Error, "病毒库更新没有完成",
            "下载超时：服务器 30 秒内没有响应，本机特征库保持原样。", null, null, 90, "demo-defs-error");
    }
}
