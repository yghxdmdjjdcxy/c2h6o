using System.Text.Json;

namespace C2H6O.Cloud;

public sealed class UiCatalog
{
    public int Version { get; set; }
    public string AppVersion { get; set; } = "";
    public string Product { get; set; } = "";
    public List<UiScreenDef> Screens { get; set; } = new();
    public List<UiComponentDef> Components { get; set; } = new();
    public List<UiIconDef> Icons { get; set; } = new();

    public static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
    };

    private static UiCatalog? _cached;
    private static DateTime _loadedAt;

    public static UiCatalog Load(string file)
    {
        if (_cached is not null && (DateTime.UtcNow - _loadedAt).TotalMinutes < 5) return _cached;
        var json = File.ReadAllText(file);
        var c = JsonSerializer.Deserialize<UiCatalog>(json, JsonOpts) ?? new UiCatalog();
        _cached = c;
        _loadedAt = DateTime.UtcNow;
        return c;
    }

    public static string CatalogPath(string templateDir, string fallback)
    {
        var p = Path.Combine(templateDir, "catalog.json");
        return File.Exists(p) ? p : fallback;
    }
}

public sealed class UiScreenDef
{
    public string Key { get; set; } = "";
    public string Group { get; set; } = "";
    public string Label { get; set; } = "";
    public string File { get; set; } = "";
    public string Cls { get; set; } = "";
    public string Page { get; set; } = "";
    public int Width { get; set; }
    public int Height { get; set; }
    public string Bg { get; set; } = "#0f1117";
    public List<UiSourceDef> Sources { get; set; } = new();
    public List<UiActionDef> Actions { get; set; } = new();
}

public sealed class UiSourceDef
{
    public string Key { get; set; } = "";
    public string Label { get; set; } = "";
    public string Kind { get; set; } = "text"; // text | list | input
}

public sealed class UiActionDef
{
    public string Id { get; set; } = "";
    public string Label { get; set; } = "";
}

public sealed class UiComponentDef
{
    public string Type { get; set; } = "";
    public string Label { get; set; } = "";
    public string Desc { get; set; } = "";
    public Dictionary<string, JsonElement> Props { get; set; } = new();
}

public sealed class UiIconDef
{
    public string Glyph { get; set; } = "";
    public string Name { get; set; } = "";
}