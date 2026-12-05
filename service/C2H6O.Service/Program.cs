using System.ServiceProcess;

namespace C2H6O.Service;

internal static class Program
{
    private static readonly ManualResetEventSlim Exit = new(false);

    [STAThread]
    private static void Main(string[] args)
    {
        bool forceService = args.Any(a => string.Equals(a, "--service", StringComparison.OrdinalIgnoreCase));
        bool forceConsole = args.Any(a => string.Equals(a, "--console", StringComparison.OrdinalIgnoreCase));
        bool serviceMode = forceService || (!Environment.UserInteractive && !forceConsole);

        // Local\ 而不是 Global\：服务只在自己的会话里需要单实例，
        // Global 名字在旧进程还没退干净时会一直占着，SCM 的重启策略全部撞死在
        // Exit(1) 上 —— 控制台于是永远显示"联系不上策略服务"。
        var mutex = new Mutex(true, @"Local\C2H6O.Policy", out bool created);
        if (!created)
        {
            try
            {
                created = mutex.WaitOne(TimeSpan.FromSeconds(5));
            }
            catch (AbandonedMutexException)
            {
                created = true;
            }
        }
        if (!created)
        {
            DriverClient.Log("another policy service instance is already running");
            if (serviceMode) Environment.Exit(1);
            return;
        }
        using var guard = mutex;

        if (serviceMode)
        {
            ServiceBase.Run(new PolicyServiceHost());
            return;
        }

        RunConsole();
    }

    private static void RunConsole()
    {
        try
        {
            Directory.CreateDirectory(ConfigStore.DataDir);
            Directory.CreateDirectory(PolicyEngine.QuarantineDir);
            DriverClient.Log("C2H6O policy service starting (console)");
            var config = new ConfigStore();
            var driver = new DriverClient();
            using var engine = new PolicyEngine(config, driver);
            engine.Start();

            Console.CancelKeyPress += (_, e) =>
            {
                e.Cancel = true;
                Exit.Set();
            };
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Exit.Set();
            Exit.Wait();
            DriverClient.Log("C2H6O policy service stopping (console)");
        }
        catch (Exception ex)
        {
            DriverClient.Log("fatal: " + ex);
            Environment.ExitCode = 1;
        }
    }
}
