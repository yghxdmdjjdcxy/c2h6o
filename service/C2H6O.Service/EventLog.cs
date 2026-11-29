using System.Text.Json;

namespace C2H6O.Service;

/// <summary>Append-only JSONL trace for watchdog/ransom decisions (under C:\C2H6O\logs).</summary>
public static class EventLog
{
    private static readonly object Gate = new();

    public static void Watch(string kind, string detail)
    {
        try
        {
            string dir = @"C:\C2H6O\logs";
            Directory.CreateDirectory(dir);
            var row = new { time = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss.fff"), kind, detail };
            lock (Gate)
                File.AppendAllText(Path.Combine(dir, "watchdog.jsonl"),
                    JsonSerializer.Serialize(row) + Environment.NewLine);
        }
        catch { }
    }
}
