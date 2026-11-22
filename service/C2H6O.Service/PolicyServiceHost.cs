using System.Diagnostics;
using System.ServiceProcess;

namespace C2H6O.Service;

/// <summary>
/// Windows Service host for the policy engine. The GUI and the signed-in user
/// never own the protection process; SCM does.
/// </summary>
public sealed class PolicyServiceHost : ServiceBase
{
    public const string AgentServiceName = "C2H6OAgent";
    private PolicyEngine? _engine;
    private ConfigStore? _config;
    private DriverClient? _driver;

    public PolicyServiceHost()
    {
        ServiceName = AgentServiceName;
        CanStop = true;
        CanShutdown = true;
        CanHandlePowerEvent = false;
        AutoLog = true;
    }

    protected override void OnStart(string[] args)
    {
        try
        {
            Directory.CreateDirectory(ConfigStore.DataDir);
            Directory.CreateDirectory(PolicyEngine.QuarantineDir);
            DriverClient.Log("C2H6O policy service starting (SCM)");
            EnsureFilterLoaded();
            _config = new ConfigStore();
            _driver = new DriverClient();
            _engine = new PolicyEngine(_config, _driver);
            _engine.Start();
        }
        catch (Exception ex)
        {
            DriverClient.Log("service start failed: " + ex);
            throw;
        }
    }

    private static void EnsureFilterLoaded()
    {
        try
        {
            string fltmc = Path.Combine(Environment.SystemDirectory, "fltmc.exe");
            using var p = Process.Start(new ProcessStartInfo
            {
                FileName = fltmc,
                Arguments = "load C2H6O",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            });
            if (p == null)
            {
                DriverClient.Log("fltmc load: could not start fltmc.exe");
                return;
            }
            p.WaitForExit(10000);
            string output = (p.StandardOutput.ReadToEnd() + p.StandardError.ReadToEnd()).Trim();
            DriverClient.Log($"fltmc load C2H6O exit={p.ExitCode} output={output}");
        }
        catch (Exception ex)
        {
            DriverClient.Log("fltmc load C2H6O failed: " + ex.Message);
        }
    }

    protected override void OnStop()
    {
        DriverClient.Log("C2H6O policy service stopping (SCM)");
        try
        {
            _engine?.Dispose();
        }
        catch (Exception ex)
        {
            DriverClient.Log("service stop error: " + ex.Message);
        }
        finally
        {
            _engine = null;
            _driver = null;
            _config = null;
        }
    }

    protected override void OnShutdown()
    {
        OnStop();
        base.OnShutdown();
    }
}
