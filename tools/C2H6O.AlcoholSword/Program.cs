using System.Diagnostics;
using System.IO.Compression;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32;

namespace C2H6O.AlcoholSword;

internal static class Program
{
    internal const string Version = "0.5.9";
    internal const string ServiceName = "C2H6OAgent";
    internal const string DriverName = "C2H6O";

    private static int Main(string[] args)
    {
        try { Console.OutputEncoding = Encoding.UTF8; } catch { }
        try
        {
            if (!OperatingSystem.IsWindows())
            {
                Console.Error.WriteLine("酒精之剑只能在 Windows 上运行。");
                return 2;
            }

            if (!IsAdministrator())
            {
                Console.Error.WriteLine("酒精之剑需要管理员权限，正在请求提升……");
                return RelaunchElevated(args);
            }

            var cli = Cli.Parse(args);
            if (cli.ShowHelp)
            {
                PrintHelp();
                return 0;
            }

            if (cli.Menu || args.Length == 0)
                return RunMenu();

            return RunCommand(cli);
        }
        catch (Exception ex)
        {
            Log.Error("未处理异常: " + ex);
            Console.Error.WriteLine("失败: " + ex.Message);
            return 1;
        }
        finally
        {
            if (args.Length == 0 && Environment.UserInteractive)
            {
                Console.WriteLine();
                Console.WriteLine("按任意键退出……");
                try { Console.ReadKey(true); } catch { }
            }
        }
    }

    private static int RunCommand(Cli cli)
    {
        if (cli.Status) return PrintStatus();

        if (cli.FixAll) return FixAll();

        if (cli.FixService) return FixService();
        if (cli.FixDriver) return FixDriver();
        if (cli.FixNetwork) return FixNetwork();
        if (cli.FixBoot) return FixBoot(cli.RebuildBcd);

        if (cli.MbrStatus) return PrintMbrStatus();
        if (cli.MbrBackup) return BackupMbr(cli.Disk);
        if (cli.MbrRestore) return RestoreMbr(cli.Disk, cli.MbrFile, cli.MbrFull, cli.AllowMbrPartitionMismatch);

        if (cli.ScanPath is { Length: > 0 }) return Scan(cli.ScanPath, false);
        if (cli.ScanFull) return Scan(null, true);

        if (cli.Update) return UpdateDefs();
        if (cli.CollectLogs) return CollectAndUpload(cli.Upload is { Length: > 0 });

        if (cli.Upload is { Length: > 0 })
        {
            var r = UploadLog(cli.Upload);
            return r ? 0 : 4;
        }

        PrintHelp();
        return 0;
    }

    private static int FixAll()
    {
        Console.WriteLine("=== 酒精之剑 · 一键急救 ===");
        Console.WriteLine("将修复 C2H6O 服务/驱动和网络栈；不会自动改引导。");
        if (!Confirm("继续执行一键急救？")) return 3;

        int failures = 0;
        failures += FixService() == 0 ? 0 : 1;
        failures += FixDriver() == 0 ? 0 : 1;
        failures += FixNetwork() == 0 ? 0 : 1;
        Console.WriteLine();
        Console.WriteLine(failures == 0
            ? "急救完成。建议重启后再打开 C2H6O 控制台。"
            : $"急救完成，但有 {failures} 项失败，请查看上方输出和日志。");
        return failures == 0 ? 0 : 10;
    }

    private static int FixService()
    {
        Console.WriteLine("=== 修复 C2H6O 策略服务 ===");
        var appRoot = AppPaths.FindAppRoot();
        var serviceExe = AppPaths.FindServiceExe();
        if (serviceExe is null)
        {
            Console.Error.WriteLine("找不到 C2H6O.Service.exe。请先重新安装 C2H6O，或把安装目录放到 C:\\Program Files\\C2H6O。");
            return 11;
        }

        BackupRegistry($@"SYSTEM\CurrentControlSet\Services\{ServiceName}", "service-" + ServiceName);
        Exec("sc.exe", "stop", ServiceName);
        Thread.Sleep(700);

        using (var key = Registry.LocalMachine.CreateSubKey($@"SYSTEM\CurrentControlSet\Services\{ServiceName}", true))
        {
            if (key is null)
            {
                Console.Error.WriteLine("无法写入服务注册表键。");
                return 12;
            }
            key.SetValue("ImagePath", $"\"{serviceExe}\" --service", RegistryValueKind.String);
            key.SetValue("DisplayName", "C2H6O Policy Service", RegistryValueKind.String);
            key.SetValue("Description", "C2H6O real-time protection policy engine; starts with Windows.", RegistryValueKind.String);
            key.SetValue("ObjectName", "LocalSystem", RegistryValueKind.String);
            key.SetValue("Start", 2, RegistryValueKind.DWord);
            key.SetValue("Type", 0x10, RegistryValueKind.DWord);
            key.SetValue("ErrorControl", 1, RegistryValueKind.DWord);
            key.SetValue("DelayedAutostart", 0, RegistryValueKind.DWord);
        }

        Console.WriteLine($"服务可执行文件: {serviceExe}");
        Console.WriteLine($"安装目录: {appRoot ?? "(未定位)"}");
        var start = Exec("sc.exe", new[] { "start", ServiceName }, 30_000);
        Console.WriteLine(Trim(start.Output));

        bool running = false;
        for (int i = 0; i < 30; i++)
        {
            var q = Exec("sc.exe", "query", ServiceName);
            if (q.Output.Contains("RUNNING", StringComparison.OrdinalIgnoreCase)) { running = true; break; }
            Thread.Sleep(500);
        }

        if (running)
        {
            Console.WriteLine("结果: C2H6OAgent 已恢复为自动启动并正在运行。");
            return 0;
        }

        Console.Error.WriteLine("结果: 服务已写回注册表，但未能进入 RUNNING。请重启或查看 C:\\C2H6O\\data\\service.log。");
        return 13;
    }

    private static int FixDriver()
    {
        Console.WriteLine("=== 修复 C2H6O 内核驱动 ===");
        var src = AppPaths.FindDriverSource();
        var dst = @"C:\Windows\System32\drivers\C2H6O.sys";
        var keyPath = $@"SYSTEM\CurrentControlSet\Services\{DriverName}";
        bool existed = Registry.LocalMachine.OpenSubKey(keyPath) is not null;

        if (!existed && src is null && !File.Exists(dst))
        {
            Console.WriteLine("本安装未包含内核驱动（0.5.1 起默认是纯用户态），跳过驱动修复。");
            Console.WriteLine("如果你另装了驱动，请先把 C2H6O.sys 放回安装目录的 driver 文件夹再运行。");
            return 0;
        }
        if (!File.Exists(dst) && src is null)
        {
            Console.Error.WriteLine("驱动服务存在，但 C2H6O.sys 缺失，安装目录里也没有可复制的源文件。");
            return 20;
        }

        BackupRegistry(keyPath, "driver-" + DriverName);
        Exec("fltmc.exe", "unload", DriverName);

        if (src is not null)
        {
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(dst)!);
                File.Copy(src, dst, true);
                Console.WriteLine("已复制驱动: " + dst);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("复制驱动失败（可能被占用）: " + ex.Message);
            }
        }

        using (var key = Registry.LocalMachine.CreateSubKey(keyPath, true))
        {
            if (key is null) return 21;
            key.SetValue("ImagePath", @"\SystemRoot\System32\drivers\C2H6O.sys", RegistryValueKind.String);
            key.SetValue("Group", "FSFilter Anti-Virus", RegistryValueKind.String);
            key.SetValue("DependOnService", new[] { "FltMgr" }, RegistryValueKind.MultiString);
            key.SetValue("SupportedFeatures", 3, RegistryValueKind.DWord);
            key.SetValue("Start", 3, RegistryValueKind.DWord);
            key.SetValue("Type", 2, RegistryValueKind.DWord);
            key.SetValue("ErrorControl", 1, RegistryValueKind.DWord);

            using var instances = key.CreateSubKey("Instances", true);
            if (instances is not null)
            {
                instances.SetValue("DefaultInstance", "C2H6O Instance", RegistryValueKind.String);
                using var inst = instances.CreateSubKey("C2H6O Instance", true);
                if (inst is not null)
                {
                    inst.SetValue("Altitude", "321000", RegistryValueKind.String);
                    inst.SetValue("Flags", 0, RegistryValueKind.DWord);
                }
            }
        }

        var load = Exec("fltmc.exe", new[] { "load", DriverName }, 30_000);
        Console.WriteLine(Trim(load.Output));
        var filters = Exec("fltmc.exe", "filters");
        if (filters.Output.Contains(DriverName, StringComparison.OrdinalIgnoreCase))
        {
            Console.WriteLine("结果: C2H6O 过滤驱动已加载。");
            return 0;
        }

        Console.Error.WriteLine("结果: 驱动服务已恢复，但 FltMgr 未能加载。可能是测试签名被关闭、驱动被 HVCI 拦截，需重启或进 WinRE 处理。");
        return 22;
    }

    private static int FixNetwork()
    {
        Console.WriteLine("=== 修复网络栈 ===");
        Console.WriteLine("会清除 DNS 缓存、重置 Winsock / TCP/IP / WinHTTP 代理；可能需要重启。");
        if (!Confirm("继续修复网络？")) return 3;

        int bad = 0;
        foreach (var (file, args) in new[]
                 {
                     ("ipconfig.exe", new[] { "/flushdns" }),
                     ("netsh.exe", new[] { "winsock", "reset" }),
                     ("netsh.exe", new[] { "int", "ip", "reset" }),
                     ("netsh.exe", new[] { "winhttp", "reset", "proxy" }),
                 })
        {
            var r = Exec(file, args, timeoutMs: 60_000);
            Console.WriteLine($"$ {file} {string.Join(' ', args)}");
            Console.WriteLine(Trim(r.Output));
            if (r.ExitCode != 0) bad++;
        }
        Console.WriteLine(bad == 0 ? "结果: 网络栈已重置，建议重启。" : $"结果: 有 {bad} 条命令返回非零，仍建议重启后复测。");
        return bad == 0 ? 0 : 31;
    }

    private static int FixBoot(bool rebuildBcd)
    {
        Console.WriteLine("=== 修复引导 ===");
        Console.WriteLine("会写 MBR/引导扇区并尝试修复 BCD；只在系统盘引导损坏时使用。");
        Console.WriteLine("如果 Windows 还能正常启动，请不要运行这一项。");
        if (!Confirm("输入 YES 才会修改引导。继续？")) return 3;

        var backupDir = AppPaths.BackupDir("boot");
        Directory.CreateDirectory(backupDir);
        var bcdBackup = Path.Combine(backupDir, "bcd-" + DateTime.Now.ToString("yyyyMMdd-HHmmss"));
        var export = Exec("bcdedit.exe", new[] { "/export", bcdBackup }, 30_000);
        Console.WriteLine(Trim(export.Output));

        int bad = 0;
        foreach (var args in new[] { new[] { "/fixmbr" }, new[] { "/fixboot" } })
        {
            var r = Exec("bootrec.exe", args, 120_000);
            Console.WriteLine($"$ bootrec {string.Join(' ', args)}");
            Console.WriteLine(Trim(r.Output));
            if (r.ExitCode != 0) bad++;
        }

        if (rebuildBcd)
        {
            var r = Exec("bootrec.exe", new[] { "/rebuildbcd" }, 120_000);
            Console.WriteLine("$ bootrec /rebuildbcd");
            Console.WriteLine(Trim(r.Output));
            if (r.ExitCode != 0) bad++;
        }

        Console.WriteLine(bad == 0
            ? "结果: 引导修复命令完成；请重启验证。"
            : $"结果: 有 {bad} 条命令失败，建议从 WinRE/U 盘再试。");
        return bad == 0 ? 0 : 41;
    }

    private static int PrintMbrStatus()
    {
        Console.WriteLine("=== MBR 完整性检查（与急救备份比对） ===");
        int bad = 0, missing = 0;
        for (int i = 0; i < 8; i++)
        {
            try
            {
                var line = MbrTool.Status(i);
                Console.WriteLine(line);
                if (line.Contains("还没有干净备份", StringComparison.Ordinal)) missing++;
                else if (!line.Contains("与备份一致", StringComparison.Ordinal)) bad++;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"PhysicalDrive{i}: 读不到（{ex.Message}）");
            }
        }
        Console.WriteLine(bad == 0
            ? $"结果: 已备份的磁盘引导代码均一致；{missing} 块磁盘还没有备份。"
            : $"结果: {bad} 块磁盘的引导区与备份不一致。先别重启，执行“恢复 MBR 引导代码”。");
        return bad == 0 ? 0 : 71;
    }

    private static int BackupMbr(int disk)
    {
        Console.WriteLine($"=== 备份 PhysicalDrive{disk} 的 MBR ===");
        try
        {
            var file = MbrTool.Backup(disk);
            Console.WriteLine("已保存: " + file);
            Console.WriteLine("同时生成了 .json 元数据（含引导代码/分区表哈希）。");
            Console.WriteLine("建议把整个 mbr 目录复制到 U 盘；磁盘被引导型病毒破坏时，这份备份就是恢复依据。");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("备份失败: " + ex.Message);
            return 72;
        }
    }

    private static int RestoreMbr(int disk, string? file, bool full, bool allowPartitionMismatch)
    {
        Console.WriteLine($"=== 恢复 PhysicalDrive{disk} 的 MBR ===");
        Console.WriteLine(full
            ? "将整扇区写回（含分区表）；只有确认备份来自同一块盘、且分区表也被破坏时才用。"
            : "只写回引导代码 0..445 和 55AA 签名，保留当前分区表。");
        if (!Confirm("继续？")) return 3;
        try
        {
            bool ok = MbrTool.Restore(disk, file, full, allowPartitionMismatch);
            Console.WriteLine(ok
                ? "结果: 已写回并校验通过。请重启验证；如果仍不能启动，进 WinPE 用备份再恢复一次。"
                : "结果: 写入后回读校验失败，先从 U 盘/WinPE 恢复，不要反复重启。");
            return ok ? 0 : 73;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("恢复失败: " + ex.Message);
            Console.Error.WriteLine("如果这是正在运行的系统盘，Windows 会拒绝写 LBA0；请进 WinPE，用同一份备份执行 --mbr-restore。");
            return 74;
        }
    }

    private static int Scan(string? path, bool full)
    {
        Console.WriteLine(full ? "=== Windows Defender 全盘扫描 ===" : $"=== Windows Defender 扫描: {path} ===");
        var mp = AppPaths.FindMpCmdRun();
        if (mp is null)
        {
            Console.Error.WriteLine("找不到 Windows Defender 的 MpCmdRun.exe。离线时请确认 Defender 没有被卸载/禁用。");
            return 51;
        }

        var args = full
            ? new[] { "-Scan", "-ScanType", "2" }
            : new[] { "-Scan", "-ScanType", "3", "-File", path! };
        var r = Exec(mp, args, timeoutMs: full ? 3_600_000 : 900_000);
        Console.WriteLine(Trim(r.Output));
        Console.WriteLine(r.ExitCode == 0 ? "结果: 扫描命令完成。" : $"结果: MpCmdRun 退出码 {r.ExitCode}，请查看输出。");
        return r.ExitCode == 0 ? 0 : 52;
    }

    private static int UpdateDefs()
    {
        Console.WriteLine("=== 更新病毒库（在线；失败不影响离线修复） ===");
        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
            var raw = http.GetByteArrayAsync(DefsUpdater.ManifestUrl).GetAwaiter().GetResult();
            var sigText = http.GetStringAsync(DefsUpdater.ManifestSigUrl).GetAwaiter().GetResult().Trim();
            var sig = Convert.FromBase64String(sigText);
            if (!DefsUpdater.Verify(raw, sig))
            {
                Console.Error.WriteLine("清单签名无效，已拒绝安装（可能被劫持或改过）。");
                return 61;
            }

            var m = JsonSerializer.Deserialize<DefsManifest>(raw, DefsUpdater.Json)
                    ?? throw new InvalidOperationException("清单解析失败");
            if (string.IsNullOrWhiteSpace(m.Url) || !Uri.TryCreate(m.Url, UriKind.Absolute, out var uri)
                || uri.Scheme != Uri.UriSchemeHttps
                || !uri.Host.Equals("c2h6o-antivirus.ccwu.cc", StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("清单下载地址不是本站 HTTPS");

            var tmp = Path.Combine(Path.GetTempPath(), "c2h6o-defs-" + Guid.NewGuid().ToString("N") + ".zip");
            using (var resp = http.GetAsync(uri, HttpCompletionOption.ResponseHeadersRead).GetAwaiter().GetResult())
            {
                resp.EnsureSuccessStatusCode();
                using var fs = File.Create(tmp);
                resp.Content.ReadAsStream().CopyTo(fs);
            }

            var fi = new FileInfo(tmp);
            if (m.Size > 0 && fi.Length != m.Size) throw new InvalidOperationException($"大小不符: {fi.Length} != {m.Size}");
            var sha = DefsUpdater.Sha256File(tmp);
            if (!string.IsNullOrWhiteSpace(m.Sha256) && !sha.Equals(m.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("包哈希不符");

            var unpack = Path.Combine(Path.GetTempPath(), "c2h6o-defs-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(unpack);
            DefsUpdater.ExtractSafe(tmp, unpack);
            var json = Path.Combine(unpack, "c2h6o-signatures.json");
            var sigFile = Path.Combine(unpack, "c2h6o-signatures.sig");
            if (!File.Exists(json) || !File.Exists(sigFile)) throw new InvalidOperationException("包里缺签名文件");
            var pack = File.ReadAllBytes(json);
            var packSig = Convert.FromBase64String(File.ReadAllText(sigFile).Trim());
            if (!DefsUpdater.Verify(pack, packSig)) throw new InvalidOperationException("病毒库签名无效");

            Directory.CreateDirectory(DefsUpdater.SigDir);
            Directory.CreateDirectory(DefsUpdater.RulesDir);
            var backup = AppPaths.BackupDir("defs");
            Directory.CreateDirectory(backup);
            foreach (var f in new[] { "c2h6o-signatures.json", "c2h6o-signatures.sig" })
            {
                var old = Path.Combine(DefsUpdater.SigDir, f);
                if (File.Exists(old)) File.Copy(old, Path.Combine(backup, f), true);
            }

            File.Copy(json, Path.Combine(DefsUpdater.SigDir, "c2h6o-signatures.json"), true);
            File.Copy(sigFile, Path.Combine(DefsUpdater.SigDir, "c2h6o-signatures.sig"), true);
            var rules = Path.Combine(unpack, "rules");
            if (Directory.Exists(rules))
                foreach (var f in Directory.EnumerateFiles(rules, "*.yar"))
                    File.Copy(f, Path.Combine(DefsUpdater.RulesDir, Path.GetFileName(f)), true);

            try { File.Delete(tmp); } catch { }
            try { Directory.Delete(unpack, true); } catch { }
            Console.WriteLine($"结果: 病毒库已更新到 {m.Version}（{m.Hashes} 哈希 / {m.Patterns} 特征 / {m.Rules} 规则）。");
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("更新失败: " + ex.Message);
            Console.Error.WriteLine("离线模式可继续使用本机现有病毒库，修复功能不受影响。");
            return 62;
        }
    }

    private static int CollectAndUpload(bool upload)
    {
        var zip = CollectLogs();
        Console.WriteLine("日志包: " + zip);
        if (!upload)
        {
            Console.WriteLine("未上传（加 --upload 或菜单选择“收集并上传”）。");
            return 0;
        }
        return UploadLog(zip) ? 0 : 71;
    }

    private static string CollectLogs()
    {
        var stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        var dir = Path.Combine(AppPaths.RescueRoot, "reports", stamp);
        Directory.CreateDirectory(dir);

        foreach (var source in new[]
                 {
                     @"C:\C2H6O\logs",
                     @"C:\C2H6O\data",
                     @"C:\ProgramData\C2H6O\rescue\logs",
                 })
        {
            if (!Directory.Exists(source)) continue;
            foreach (var f in Directory.EnumerateFiles(source, "*", SearchOption.TopDirectoryOnly))
            {
                try { File.Copy(f, Path.Combine(dir, Path.GetFileName(f)), true); } catch { }
            }
        }

        foreach (var (name, file, args) in new[]
                 {
                     ("systeminfo.txt", "systeminfo.exe", Array.Empty<string>()),
                     ("sc-query.txt", "sc.exe", new[] { "query", ServiceName }),
                     ("sc-qc.txt", "sc.exe", new[] { "qc", ServiceName }),
                     ("fltmc.txt", "fltmc.exe", new[] { "filters" }),
                     ("driverquery.txt", "driverquery.exe", new[] { "/v" }),
                 })
        {
            var r = Exec(file, args, timeoutMs: 30_000);
            File.WriteAllText(Path.Combine(dir, name), r.Output, Encoding.UTF8);
        }

        try
        {
            var mbr = new StringBuilder();
            for (int i = 0; i < 8; i++)
            {
                try { mbr.AppendLine(MbrTool.Status(i)); }
                catch (Exception ex) { mbr.AppendLine($"PhysicalDrive{i}: 读不到（{ex.Message}）"); }
            }
            File.WriteAllText(Path.Combine(dir, "mbr-status.txt"), mbr.ToString(), Encoding.UTF8);
        }
        catch { }

        var zip = Path.Combine(AppPaths.RescueRoot, "reports", "alcohol-sword-" + stamp + ".zip");
        Directory.CreateDirectory(Path.GetDirectoryName(zip)!);
        if (File.Exists(zip)) File.Delete(zip);
        ZipFile.CreateFromDirectory(dir, zip, CompressionLevel.Optimal, false);
        return zip;
    }

    private static bool UploadLog(string zip)
    {
        if (!File.Exists(zip))
        {
            Console.Error.WriteLine("日志包不存在: " + zip);
            return false;
        }

        try
        {
            using var http = new HttpClient { Timeout = TimeSpan.FromSeconds(60) };
            http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", AppPaths.CloudToken);
            http.DefaultRequestHeaders.Add("X-C2H6O-Rescue-Version", Version);
            try { http.DefaultRequestHeaders.Add("X-C2H6O-Host", Environment.MachineName); } catch { }
            using var content = new StreamContent(File.OpenRead(zip));
            content.Headers.ContentType = new MediaTypeHeaderValue("application/zip");
            using var resp = http.PostAsync(AppPaths.ReportUrl, content).GetAwaiter().GetResult();
            var body = resp.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            Console.WriteLine($"上传返回: {(int)resp.StatusCode} {Trim(body)}");
            return resp.IsSuccessStatusCode;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("上传失败（日志仍在本地）: " + ex.Message);
            return false;
        }
    }

    private static int PrintStatus()
    {
        Console.WriteLine("=== 酒精之剑 · 状态 ===");
        Console.WriteLine($"版本: {Version}");
        var serviceExe = AppPaths.FindServiceExe();
        Console.WriteLine($"安装目录: {AppPaths.FindAppRoot() ?? "(未定位)"}");
        Console.WriteLine($"策略服务: {(serviceExe is null ? "缺失" : serviceExe)}");
        Console.WriteLine($"策略服务状态: {Exec("sc.exe", "query", ServiceName).Output.Split('\n').FirstOrDefault(l => l.Contains("STATE"))?.Trim() ?? "未注册"}");
        Console.WriteLine($"驱动文件: {(File.Exists(@"C:\Windows\System32\drivers\C2H6O.sys") ? "存在" : "缺失")}");
        var flt = Exec("fltmc.exe", "filters").Output;
        Console.WriteLine($"过滤驱动: {(flt.Contains(DriverName, StringComparison.OrdinalIgnoreCase) ? "已加载" : "未加载")}");

        using var key = Registry.LocalMachine.OpenSubKey($@"SYSTEM\CurrentControlSet\Services\{ServiceName}");
        Console.WriteLine($"服务 Start: {(key?.GetValue("Start") is int s ? s : -1)}（2=自动，4=禁用）");
        var mp = AppPaths.FindMpCmdRun();
        Console.WriteLine($"Defender: {(mp is null ? "不可用" : mp)}");
        Console.WriteLine($"病毒库: {DefsUpdater.LocalVersion()}");
        return 0;
    }

    private static int RunMenu()
    {
        while (true)
        {
            Console.Clear();
            Console.WriteLine("==============================================");
            Console.WriteLine("         酒精之剑  " + Version + "  ·  C2H6O 急救");
            Console.WriteLine("  独立运行，不依赖 C2H6O 驱动；离线也能修复");
            Console.WriteLine("==============================================");
            PrintStatusBrief();
            Console.WriteLine();
            Console.WriteLine("  1. 一键急救（服务 + 驱动 + 网络）");
            Console.WriteLine("  2. 修复策略服务");
            Console.WriteLine("  3. 修复内核驱动");
            Console.WriteLine("  4. 修复网络栈");
            Console.WriteLine("  5. 修复引导（高风险，需输入 YES）");
            Console.WriteLine("  6. Defender 扫描文件/目录");
            Console.WriteLine("  7. 更新病毒库（在线）");
            Console.WriteLine("  8. 收集并上传诊断日志");
            Console.WriteLine("  9. 重新检查状态");
            Console.WriteLine(" 10. 备份 MBR（强烈建议先做）");
            Console.WriteLine(" 11. 检查 MBR 是否被改");
            Console.WriteLine(" 12. 恢复 MBR 引导代码（不碰分区表）");
            Console.WriteLine("  0. 退出");
            Console.Write("选择: ");
            var input = Console.ReadLine();
            if (input is null || input.Trim() == "0") return 0;

            switch (input.Trim())
            {
                case "1": FixAll(); Pause(); break;
                case "2": FixService(); Pause(); break;
                case "3": FixDriver(); Pause(); break;
                case "4": FixNetwork(); Pause(); break;
                case "5": FixBoot(false); Pause(); break;
                case "6":
                    Console.Write("输入文件或目录路径: ");
                    var path = Console.ReadLine();
                    if (!string.IsNullOrWhiteSpace(path)) Scan(path.Trim().Trim('"'), false);
                    Pause();
                    break;
                case "7": UpdateDefs(); Pause(); break;
                case "8": CollectAndUpload(true); Pause(); break;
                case "9": break;
                case "10": BackupMbr(0); Pause(); break;
                case "11": PrintMbrStatus(); Pause(); break;
                case "12": RestoreMbr(0, null, false, false); Pause(); break;
                default: Console.WriteLine("无效选项。"); Pause(); break;
            }
        }
    }

    private static void PrintStatusBrief()
    {
        var q = Exec("sc.exe", "query", ServiceName).Output;
        var running = q.Contains("RUNNING", StringComparison.OrdinalIgnoreCase);
        var flt = Exec("fltmc.exe", "filters").Output.Contains(DriverName, StringComparison.OrdinalIgnoreCase);
        Console.WriteLine($"  服务: {(running ? "运行中" : "未运行")}   驱动: {(flt ? "已加载" : "未加载")}   病毒库: {DefsUpdater.LocalVersion()}");
    }

    private static bool Confirm(string message)
    {
        Console.Write(message + " 输入 YES 继续: ");
        return string.Equals(Console.ReadLine()?.Trim(), "YES", StringComparison.OrdinalIgnoreCase);
    }

    private static void Pause()
    {
        Console.WriteLine();
        Console.Write("按回车返回菜单……");
        Console.ReadLine();
    }

    private static void BackupRegistry(string relativePath, string label)
    {
        try
        {
            var dir = AppPaths.BackupDir("registry");
            Directory.CreateDirectory(dir);
            var file = Path.Combine(dir, $"{label}-{DateTime.Now:yyyyMMdd-HHmmss}.reg");
            Exec("reg.exe", "export", @"HKLM\" + relativePath, file, "/y");
            Console.WriteLine("注册表备份: " + file);
        }
        catch (Exception ex)
        {
            Console.WriteLine("注册表备份失败（继续执行）: " + ex.Message);
        }
    }

    internal static CommandResult Exec(string file, params string[] args) => Exec(file, args, 60_000);

    internal static CommandResult Exec(string file, string[] args, int timeoutMs)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = file,
                UseShellExecute = false,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true,
                StandardOutputEncoding = Encoding.UTF8,
                StandardErrorEncoding = Encoding.UTF8,
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            using var p = Process.Start(psi);
            if (p is null) return new CommandResult(-1, "无法启动进程");
            var stdout = p.StandardOutput.ReadToEnd();
            var stderr = p.StandardError.ReadToEnd();
            if (!p.WaitForExit(timeoutMs))
            {
                try { p.Kill(true); } catch { }
                return new CommandResult(-2, stdout + "\n[超时] " + stderr);
            }
            return new CommandResult(p.ExitCode, string.IsNullOrWhiteSpace(stderr) ? stdout : stdout + "\n" + stderr);
        }
        catch (Exception ex)
        {
            return new CommandResult(-3, ex.Message);
        }
    }

    private static string Trim(string s)
    {
        s = (s ?? "").Trim();
        return s.Length > 4000 ? s[..4000] + "…" : s;
    }

    private static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch { return false; }
    }

    private static int RelaunchElevated(string[] args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Environment.ProcessPath!,
                UseShellExecute = true,
                Verb = "runas",
            };
            foreach (var a in args) psi.ArgumentList.Add(a);
            Process.Start(psi);
            return 0;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("提权失败: " + ex.Message);
            return 5;
        }
    }

    private static void PrintHelp()
    {
        Console.WriteLine("""
酒精之剑 —— C2H6O 独立急救工具

用法:
  酒精之剑.exe                    打开交互菜单（推荐）
  酒精之剑.exe --status           查看服务/驱动/病毒库状态
  酒精之剑.exe --fix-all          修复服务 + 驱动 + 网络
  酒精之剑.exe --fix-service      只修复 C2H6OAgent 服务
  酒精之剑.exe --fix-driver       只修复 C2H6O 过滤驱动
  酒精之剑.exe --fix-network      重置 Winsock/TCPIP/DNS/代理
  酒精之剑.exe --fix-boot         修复 MBR/引导扇区（需输入 YES）
  酒精之剑.exe --rebuild-bcd      额外执行 bootrec /rebuildbcd
  酒精之剑.exe --mbr-backup       备份 PhysicalDrive0 的 MBR（先做这个）
  酒精之剑.exe --mbr-status       对比备份，检查 MBR 是否被改
  酒精之剑.exe --mbr-restore      只恢复引导代码，保留当前分区表
  酒精之剑.exe --mbr-full         配合 --mbr-restore，整扇区写回（含分区表）
  酒精之剑.exe --disk N           指定 PhysicalDriveN（默认 0）
  酒精之剑.exe --mbr-file <文件>  指定备份文件；默认取最新备份
  酒精之剑.exe --scan <路径>      Defender 扫描文件或目录
  酒精之剑.exe --scan-full        Defender 全盘扫描
  酒精之剑.exe --update           在线更新病毒库（RSA 验签 + SHA256）
  酒精之剑.exe --collect-logs     收集诊断日志到本地
  酒精之剑.exe --upload <zip>     上传日志到 C2H6O 云端

说明:
  - 需要管理员权限；程序会请求 UAC。
  - 不依赖 C2H6O 服务或驱动，离线可用；在线时可用 --update 拉最新库。
  - 修改注册表/引导前会备份到 C:\ProgramData\C2H6O\rescue\backups。
  - 日志上传端点: https://c2h6o-antivirus.ccwu.cc/v1/rescue/report
""");
    }
}

internal sealed record CommandResult(int ExitCode, string Output);

internal sealed class Cli
{
    public bool ShowHelp, Menu, Status, FixAll, FixService, FixDriver, FixNetwork, FixBoot,
        RebuildBcd, ScanFull, Update, CollectLogs, MbrBackup, MbrRestore, MbrStatus,
        MbrFull, AllowMbrPartitionMismatch;
    public string? ScanPath, Upload, MbrFile;
    public int Disk;

    public static Cli Parse(string[] args)
    {
        var c = new Cli();
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i].ToLowerInvariant())
            {
                case "-h": case "--help": case "help": c.ShowHelp = true; break;
                case "--menu": c.Menu = true; break;
                case "--status": c.Status = true; break;
                case "--fix-all": c.FixAll = true; break;
                case "--fix-service": c.FixService = true; break;
                case "--fix-driver": c.FixDriver = true; break;
                case "--fix-network": c.FixNetwork = true; break;
                case "--fix-boot": c.FixBoot = true; break;
                case "--rebuild-bcd": c.FixBoot = true; c.RebuildBcd = true; break;
                case "--mbr-backup": c.MbrBackup = true; break;
                case "--mbr-restore": c.MbrRestore = true; break;
                case "--mbr-status": c.MbrStatus = true; break;
                case "--mbr-full": c.MbrFull = true; break;
                case "--allow-mbr-partition-mismatch": c.AllowMbrPartitionMismatch = true; break;
                case "--mbr-file": c.MbrFile = i + 1 < args.Length ? args[++i] : null; break;
                case "--disk": if (i + 1 < args.Length && int.TryParse(args[++i], out var diskNo)) c.Disk = diskNo; break;
                case "--scan": c.ScanPath = i + 1 < args.Length ? args[++i] : null; break;
                case "--scan-full": c.ScanFull = true; break;
                case "--update": c.Update = true; break;
                case "--collect-logs": c.CollectLogs = true; break;
                case "--upload": c.Upload = i + 1 < args.Length ? args[++i] : null; c.CollectLogs = c.Upload is null; break;
            }
        }
        return c;
    }
}

/// <summary>
/// MBR 备份/恢复。写入磁盘的只有 512 字节引导扇区；默认只恢复引导代码
/// （0..445 + 55AA），保留当前分区表，避免把分区写坏。--mbr-full 才整扇区写回。
/// </summary>
internal static class MbrTool
{
    public const int SectorSize = 512;

    public static string Dir => Path.Combine(AppPaths.RescueRoot, "mbr");

    public sealed class Meta
    {
        public int Disk { get; set; }
        public string File { get; set; } = "";
        public string CapturedAt { get; set; } = "";
        public string BootCodeSha256 { get; set; } = "";
        public string PartitionTableSha256 { get; set; } = "";
        public uint DiskSignature { get; set; }
    }

    public static byte[] ReadSector(int disk)
    {
        if (disk < 0 || disk > 31) throw new ArgumentOutOfRangeException(nameof(disk));
        try
        {
            using var fs = new FileStream($@"\\.\PhysicalDrive{disk}", FileMode.Open,
                FileAccess.Read, FileShare.ReadWrite, SectorSize, FileOptions.None);
            fs.Seek(0, SeekOrigin.Begin);
            var buf = new byte[SectorSize];
            int read = fs.Read(buf, 0, buf.Length);
            if (read != SectorSize) throw new IOException($"只读到 {read} 字节，不是完整引导扇区");
            return buf;
        }
        catch (Exception ex)
        {
            throw new IOException($"读取 PhysicalDrive{disk} 失败：{ex.Message}", ex);
        }
    }

    public static string Backup(int disk)
    {
        var data = ReadSector(disk);
        if (data[510] != 0x55 || data[511] != 0xAA)
            throw new InvalidOperationException("该磁盘 LBA0 没有 55AA 引导签名，可能不是系统盘或已被破坏。");
        Directory.CreateDirectory(Dir);
        string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        string file = Path.Combine(Dir, $"PhysicalDrive{disk}-{stamp}.mbr");
        File.WriteAllBytes(file, data);
        var meta = new Meta
        {
            Disk = disk,
            File = Path.GetFileName(file),
            CapturedAt = DateTimeOffset.Now.ToString("O"),
            BootCodeSha256 = Sha(data, 0, 446),
            PartitionTableSha256 = Sha(data, 446, 64),
            DiskSignature = BitConverter.ToUInt32(data, 440),
        };
        File.WriteAllText(file + ".json", JsonSerializer.Serialize(meta,
            new JsonSerializerOptions { WriteIndented = true }));
        return file;
    }

    public static string? LatestBackup(int disk)
    {
        if (!Directory.Exists(Dir)) return null;
        return Directory.EnumerateFiles(Dir, $"PhysicalDrive{disk}-*.mbr")
            .OrderByDescending(f => f, StringComparer.OrdinalIgnoreCase)
            .FirstOrDefault();
    }

    public static string Status(int disk)
    {
        var cur = ReadSector(disk);
        var file = LatestBackup(disk);
        if (file is null)
            return $"PhysicalDrive{disk}: 还没有干净备份，先执行 --mbr-backup";
        var old = File.ReadAllBytes(file);
        if (old.Length != SectorSize) return $"PhysicalDrive{disk}: 备份文件长度异常";
        bool boot = Same(old, cur, 0, 446);
        bool pt = Same(old, cur, 446, 64);
        bool sig = Same(old, cur, 510, 2);
        if (boot && pt && sig) return $"PhysicalDrive{disk}: 与备份一致（{Path.GetFileName(file)}）";
        var sb = new StringBuilder($"PhysicalDrive{disk}:");
        if (!boot) sb.Append(" 引导代码被改;");
        if (!pt) sb.Append(" 分区表被改;");
        if (!sig) sb.Append(" 引导签名异常;");
        return sb.ToString();
    }

    public static bool Restore(int disk, string? file, bool full, bool allowPartitionMismatch)
    {
        var cur = ReadSector(disk);
        file ??= LatestBackup(disk);
        if (file is null) throw new FileNotFoundException("找不到该磁盘的 MBR 备份");
        var old = File.ReadAllBytes(file);
        if (old.Length != SectorSize) throw new InvalidDataException("备份不是 512 字节");
        if (old[510] != 0x55 || old[511] != 0xAA) throw new InvalidDataException("备份没有 55AA 签名");

        if (!allowPartitionMismatch && !Same(old, cur, 446, 64))
            throw new InvalidOperationException("备份的分区表与当前磁盘不一致。默认不会碰分区表；如确认是同一块盘且分区表也被破坏，加 --allow-mbr-partition-mismatch 并用 --mbr-full 显式写回。");

        byte[] write;
        if (full)
        {
            write = old;
        }
        else
        {
            write = (byte[])cur.Clone();
            Array.Copy(old, 0, write, 0, 446);
            write[510] = old[510];
            write[511] = old[511];
        }

        using (var fs = new FileStream($@"\\.\PhysicalDrive{disk}", FileMode.Open,
                   FileAccess.Write, FileShare.ReadWrite, SectorSize, FileOptions.None))
        {
            fs.Seek(0, SeekOrigin.Begin);
            fs.Write(write, 0, SectorSize);
            fs.Flush(true);
        }

        var check = ReadSector(disk);
        bool ok = Same(check, write, 0, 446) && Same(check, write, 510, 2)
                  && (full ? Same(check, write, 446, 64) : true);
        return ok;
    }

    private static bool Same(byte[] a, byte[] b, int offset, int length)
    {
        if (a.Length < offset + length || b.Length < offset + length) return false;
        for (int i = 0; i < length; i++)
            if (a[offset + i] != b[offset + i]) return false;
        return true;
    }

    private static string Sha(byte[] data, int offset, int length) =>
        Convert.ToHexString(SHA256.HashData(data.AsSpan(offset, length))).ToLowerInvariant();
}

internal static class AppPaths
{
    public static string RescueRoot => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "C2H6O", "rescue");

    public static string CloudToken =>
        Environment.GetEnvironmentVariable("C2H6O_TOKEN") is { Length: > 0 } t
            ? t
            : "42674deaa569f6792826ad89a644fe7fb6e088eefd141c6a";

    public const string ReportUrl = "https://c2h6o-antivirus.ccwu.cc/v1/rescue/report";

    public static string? FindAppRoot()
    {
        var candidates = new List<string?>
        {
            Environment.GetEnvironmentVariable("C2H6O_HOME"),
            @"C:\Program Files\C2H6O",
            @"C:\Program Files (x86)\C2H6O",
            AppContext.BaseDirectory,
            Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..")),
        };
        foreach (var c in candidates)
        {
            if (string.IsNullOrWhiteSpace(c)) continue;
            if (Directory.Exists(Path.Combine(c, "service"))) return Path.GetFullPath(c);
        }
        return null;
    }

    public static string? FindServiceExe()
    {
        foreach (var root in new[]
                 {
                     Environment.GetEnvironmentVariable("C2H6O_HOME"),
                     @"C:\Program Files\C2H6O",
                     @"C:\Program Files (x86)\C2H6O",
                     AppContext.BaseDirectory,
                 })
        {
            if (string.IsNullOrWhiteSpace(root)) continue;
            var p = Path.Combine(root, "service", "C2H6O.Service.exe");
            if (File.Exists(p)) return p;
        }
        return null;
    }

    public static string? FindDriverSource()
    {
        var root = FindAppRoot();
        if (root is null) return null;
        foreach (var name in new[] { "C2H6O.sys", "c2h6o.sys" })
        {
            var p = Path.Combine(root, "driver", name);
            if (File.Exists(p)) return p;
        }
        return null;
    }

    public static string BackupDir(string kind) =>
        Path.Combine(RescueRoot, "backups", kind, DateTime.Now.ToString("yyyyMMdd"));

    public static string? FindMpCmdRun()
    {
        var direct = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Windows Defender", "MpCmdRun.exe");
        if (File.Exists(direct)) return direct;

        var platform = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "Microsoft", "Windows Defender", "Platform");
        if (Directory.Exists(platform))
        {
            foreach (var dir in Directory.EnumerateDirectories(platform).OrderByDescending(x => x))
            {
                var p = Path.Combine(dir, "MpCmdRun.exe");
                if (File.Exists(p)) return p;
            }
        }
        return null;
    }
}

internal static class DefsUpdater
{
    public const string ManifestUrl = "https://c2h6o-antivirus.ccwu.cc/defs/defs.json";
    public const string ManifestSigUrl = "https://c2h6o-antivirus.ccwu.cc/defs/defs.sig";
    public const string PublicKeyPem = """
-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA2dp8TVUkC82whR8fSsHj
S30Sd8xrmGkxWiRYYOnCaTOtgrdvGlCkG1scK8hU9Cl4fRofb3YdT6vdfyKW126Q
eh4LXgC/ccm/sBiMdUYhw73NBQpHLs5rbsRxYhxHOCK6bhRnn0ksm/XZ0h3vdO8D
pmyrmQ2+rF7JirXBnLKWGfUJvJl6TZPc4pXVEJCDHUcYjwRdGCz4hej114RB8zQI
Jh5JxQ/rhGBm5bgVcIYlgSX+D9G0jGqA/gh7HzAb9G97qqFblwJzU/a6HrSxRYBN
/6TSTvk/gGqEHPJMSVVYZb++35Y4jqb9Ipk42itnZSkdzj8yC/wP275HZNAZKyip
ewIDAQAB
-----END PUBLIC KEY-----
""";

    public static readonly JsonSerializerOptions Json = new()
    {
        PropertyNameCaseInsensitive = true
    };

    public static string Root =>
        Environment.GetEnvironmentVariable("C2H6O_DATA_ROOT") is { Length: > 0 } root ? root : @"C:\C2H6O";
    public static string SigDir => Path.Combine(Root, "signatures");
    public static string RulesDir => Path.Combine(Root, "rules");

    public static bool Verify(byte[] data, byte[] signature)
    {
        try
        {
            using var rsa = RSA.Create();
            rsa.ImportFromPem(PublicKeyPem);
            return rsa.VerifyData(data, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        }
        catch { return false; }
    }

    public static string LocalVersion()
    {
        try
        {
            var p = Path.Combine(SigDir, "c2h6o-signatures.json");
            if (!File.Exists(p)) return "内置/缺失";
            using var doc = JsonDocument.Parse(File.ReadAllBytes(p));
            var root = doc.RootElement;
            if (root.TryGetProperty("version", out var v) || root.TryGetProperty("Version", out v))
                return v.GetString() ?? "已安装";
            return "已安装";
        }
        catch { return "已安装"; }
    }

    public static string Sha256File(string path)
    {
        using var fs = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(fs)).ToLowerInvariant();
    }

    public static void ExtractSafe(string zipPath, string dest)
    {
        using var zip = ZipFile.OpenRead(zipPath);
        foreach (var e in zip.Entries)
        {
            if (string.IsNullOrEmpty(e.Name)) continue;
            var name = e.FullName.Replace('\\', '/');
            bool packFile = name is "c2h6o-signatures.json" or "c2h6o-signatures.sig" or "meta.json";
            bool ruleFile = name.StartsWith("rules/", StringComparison.OrdinalIgnoreCase)
                            && name.EndsWith(".yar", StringComparison.OrdinalIgnoreCase)
                            && name.Count(c => c == '/') == 1;
            if (!packFile && !ruleFile) continue;
            if (name.Contains("..", StringComparison.Ordinal)) continue;
            var target = Path.Combine(dest, name.Replace('/', Path.DirectorySeparatorChar));
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            e.ExtractToFile(target, true);
        }
    }
}

internal sealed class DefsManifest
{
    public int Format { get; set; } = 1;
    public string Version { get; set; } = "";
    public string Generated { get; set; } = "";
    public long Size { get; set; }
    public string Sha256 { get; set; } = "";
    public string Url { get; set; } = "";
    public int Hashes { get; set; }
    public int Patterns { get; set; }
    public int Rules { get; set; }
}

internal static class Log
{
    public static void Error(string message)
    {
        try
        {
            Directory.CreateDirectory(AppPaths.RescueRoot);
            File.AppendAllText(Path.Combine(AppPaths.RescueRoot, "rescue.log"),
                $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} {message}{Environment.NewLine}", Encoding.UTF8);
        }
        catch { }
    }
}
