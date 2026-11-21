using System.Diagnostics;

namespace C2H6O.Service;

internal static class Program
{
    private static readonly ManualResetEventSlim Exit = new(false);

    [STAThread]
    private static void Main(string[] args)
    {
        using var mutex = new Mutex(true, @"Global\C2H6O.Policy", out bool created);
        if (!created)
        {
            DriverClient.Log("another policy service instance is already running");
            return;
        }

        try
        {
            Directory.CreateDirectory(ConfigStore.DataDir);
            Directory.CreateDirectory(PolicyEngine.QuarantineDir);
            DriverClient.Log("C2H6O policy service starting");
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
            DriverClient.Log("C2H6O policy service stopping");
        }
        catch (Exception ex)
        {
            DriverClient.Log("fatal: " + ex);
        }
    }
}
