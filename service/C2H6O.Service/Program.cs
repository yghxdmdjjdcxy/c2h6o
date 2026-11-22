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

        using var mutex = new Mutex(true, @"Global\C2H6O.Policy", out bool created);
        if (!created)
        {
            DriverClient.Log("another policy service instance is already running");
            if (serviceMode) Environment.Exit(1);
            return;
        }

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
