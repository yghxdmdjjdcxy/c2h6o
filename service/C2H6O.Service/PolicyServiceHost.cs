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
        DriverClient.Log("C2H6O policy service starting (SCM)");

        // 数据目录是唯一硬依赖：建不出来就真的没法跑，交给 SCM 报错。
        try
        {
            Directory.CreateDirectory(ConfigStore.DataDir);
            Directory.CreateDirectory(PolicyEngine.QuarantineDir);
        }
        catch (Exception ex)
        {
            DriverClient.Log("data dir unavailable, service cannot run: " + ex);
            throw;
        }

        _config = new ConfigStore();
        _driver = new DriverClient();
        _engine = new PolicyEngine(_config, _driver);

        // 引擎里任何一层挂掉（管道、ETW、守卫）都不该把整个服务拽成 STOPPED ——
        // SCM 里只剩一个"已停止"，用户在控制台只看到"联系不上"，没人查得下去。
        // 这里降级：服务保持 RUNNING，原因写进 service.log，控制台负责把它读出来。
        try
        {
            _engine.Start();
            DriverClient.Log("policy engine started");
        }
        catch (Exception ex)
        {
            DriverClient.Log("engine start failed (service stays RUNNING, degraded): " + ex);
            StartPipeRetry();
        }
    }

    /// <summary>
    /// 管道没起来时后台重试。用户看到的"联系不上策略服务"绝大多数是这一层没通，
    /// 而它往往是一次瞬时失败（上个实例还没退干净、实例数瞬间打满）。
    /// </summary>
    private void StartPipeRetry()
    {
        _ = Task.Run(async () =>
        {
            for (int i = 1; i <= 24; i++)
            {
                await Task.Delay(TimeSpan.FromSeconds(5));
                try
                {
                    _engine?.RestartPipe();
                    DriverClient.Log($"control pipe retry #{i}: ok");
                    return;
                }
                catch (Exception ex)
                {
                    DriverClient.Log($"control pipe retry #{i} failed: {ex.Message}");
                }
            }
        });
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
