using System.Diagnostics;
using System.IO;
using System.Text;

namespace C2H6O.UI;

/// <summary>
/// 离线诊断。控制台显示"联系不上策略服务"时，光这一句话没有任何可操作性：
/// 服务是没装、没起，还是起来了但管道没通，用户完全分不清，只能反复重装。
/// 这里把 SCM 状态和 service.log 尾部直接摊开给他看。
/// </summary>
public static class ServiceDiagnostics
{
    public const string ServiceName = "C2H6OAgent";
    private static readonly string LogPath = @"C:\C2H6O\data\service.log";

    public sealed record Result(string Summary, string Detail, string State);

    public static Result Collect()
    {
        var (state, scText) = QueryService();
        var tail = ReadLogTail();

        return state switch
        {
            "missing" => new Result(
                "策略服务没有注册。重跑安装器，或管理员命令行执行：sc create " + ServiceName + " …",
                scText + "\n\n" + tail,
                state),

            "stopped" => new Result(
                "服务已注册但没有运行。" + FirstError(tail),
                scText + "\n\n" + tail,
                state),

            "running" => new Result(
                "服务在运行，但控制管道没通。" + FirstError(tail),
                scText + "\n\n" + tail,
                state),

            _ => new Result(
                "读不到服务状态。" + FirstError(tail),
                scText + "\n\n" + tail,
                state),
        };
    }

    /// <summary>sc query：1060 = 没这个服务；RUNNING / STOPPED / START_PENDING 都在输出里。</summary>
    private static (string State, string Text) QueryService()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "sc.exe"),
                Arguments = "query " + ServiceName,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            using var p = Process.Start(psi);
            if (p is null) return ("unknown", "sc.exe 启动失败");

            string text = (p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd()).Trim();
            p.WaitForExit(3000);

            if (p.ExitCode == 1060 || text.Contains("1060", StringComparison.Ordinal))
                return ("missing", text);

            if (text.Contains("RUNNING", StringComparison.OrdinalIgnoreCase))
                return ("running", text);

            if (text.Contains("STOPPED", StringComparison.OrdinalIgnoreCase))
                return ("stopped", text);

            return ("unknown", text);
        }
        catch (Exception ex)
        {
            return ("unknown", "sc query 失败：" + ex.Message);
        }
    }

    /// <summary>日志尾部 25 行，只挑关键行做摘要。</summary>
    private static string ReadLogTail()
    {
        try
        {
            if (!File.Exists(LogPath)) return "还没有 service.log —— 策略服务可能一次都没跑起来过。";

            using var fs = new FileStream(LogPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            var lines = new List<string>();
            using (var reader = new StreamReader(fs, Encoding.UTF8))
            {
                while (!reader.EndOfStream)
                {
                    lines.Add(reader.ReadLine() ?? "");
                    if (lines.Count > 400) lines.RemoveAt(0);
                }
            }

            var tail = lines.Skip(Math.Max(0, lines.Count - 25)).ToList();
            return tail.Count == 0 ? "service.log 是空的。" : string.Join("\n", tail);
        }
        catch (Exception ex)
        {
            return "读不了 service.log：" + ex.Message;
        }
    }

    private static string FirstError(string tail)
    {
        foreach (var line in tail.Split('\n'))
        {
            if (line.Contains("fail", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("error", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("fatal", StringComparison.OrdinalIgnoreCase) ||
                line.Contains("exception", StringComparison.OrdinalIgnoreCase))
                return "\n最近一条错误：" + line.Trim();
        }
        return "";
    }

    /// <summary>需要管理员权限。返回给界面做提示，不静默失败。</summary>
    public static (bool Ok, string Message) TryStartService()
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = Path.Combine(Environment.SystemDirectory, "sc.exe"),
                Arguments = "start " + ServiceName,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };

            using var p = Process.Start(psi);
            if (p is null) return (false, "sc.exe 没能启动");

            string text = (p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd()).Trim();
            p.WaitForExit(15000);

            // 1056 = 已经在运行；1060 = 没注册
            if (p.ExitCode == 0 || text.Contains("1056", StringComparison.Ordinal))
                return (true, "服务已启动");

            if (text.Contains("1060", StringComparison.Ordinal))
                return (false, "服务没有注册，需要重新安装");

            if (text.Contains("5", StringComparison.Ordinal) && text.Contains("拒绝", StringComparison.Ordinal))
                return (false, "权限不足，用管理员身份运行控制台再试");

            return (false, text.Length > 0 ? text : "启动失败（退出码 " + p.ExitCode + "）");
        }
        catch (Exception ex)
        {
            return (false, "启动服务失败：" + ex.Message);
        }
    }
}
