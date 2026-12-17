using System.Globalization;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using System.Xml.Linq;

namespace C2H6O.Cloud;

// ---------- 布局 JSON 模型（编辑器 <-> 服务端） ----------

public sealed class UiLayout
{
    public int Version { get; set; } = 1;
    public string Name { get; set; } = "";
    public Dictionary<string, UiScreenLayout> Screens { get; set; } = new();
}

public sealed class UiScreenLayout
{
    public string Bg { get; set; } = "#0f1117";
    public List<UiEl> Elements { get; set; } = new();
}

public sealed class UiEl
{
    public string Id { get; set; } = "";
    public string Type { get; set; } = "text";
    public double X { get; set; }
    public double Y { get; set; }
    public double W { get; set; }
    public double H { get; set; }
    public string? Bind { get; set; }
    public UiAction? Action { get; set; }
    public Dictionary<string, JsonElement>? Props { get; set; }
}

public sealed class UiAction
{
    /// <summary>none | builtin | url | program</summary>
    public string Kind { get; set; } = "none";
    /// <summary>builtin: click:NavScan / content:全盘扫描 / win.close …；program: 参数</summary>
    public string Id { get; set; } = "";
    /// <summary>url: 网址；program: 程序路径</summary>
    public string Arg { get; set; } = "";
}

/// <summary>
/// 把编辑器画布上的内容生成完整的 XAML + 代码：
///  · 原始界面整体放进一层 Opacity=0 的“影子层”，逻辑、绑定、动画照常运行；
///  · 用户画的组件放在最上面的 Canvas 舞台上，显示与交互都在舞台；
///  · 数据靠轮询把影子层控件的值镜像到舞台组件（只读），输入框做双向；
///  · 主窗口 7 个页面各自是一张画布，按原始页面切换自动对应；
///  · 没画过的窗口/页面保持原样，一个字符都不动。
/// </summary>
public static class UiStudioGen
{
    private static readonly XNamespace W = "http://schemas.microsoft.com/winfx/2006/xaml/presentation";
    private static readonly XNamespace X = "http://schemas.microsoft.com/winfx/2006/xaml";

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = true,
        Encoder = System.Text.Encodings.Web.JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        NumberHandling = JsonNumberHandling.AllowReadingFromString,
    };

    public static UiLayout? ParseLayout(string json)
    {
        try { return JsonSerializer.Deserialize<UiLayout>(json, JsonOpts); }
        catch { return null; }
    }

    private sealed class Ctx
    {
        public readonly List<string> Init = new();
        public readonly List<string> Sync = new();
        public readonly List<string> InputCases = new();
        public readonly List<(string Key, string Code)> ActionCases = new();
        public readonly HashSet<int> ButtonRadius = new();
        public readonly HashSet<string> CustomPages = new();   // main.* 的 key
        public readonly HashSet<string> CustomScreens = new(); // 所有被接管的 screen key
    }

    public sealed record GenResult(int Screens, int Elements, List<string> Files);

    public static GenResult Generate(string workDir, UiLayout layout, UiCatalog cat, Action<string> log)
    {
        var guiDir = Path.Combine(workDir, "gui", "C2H6O.UI");
        if (!Directory.Exists(guiDir)) throw new InvalidOperationException("模板目录缺 gui/C2H6O.UI");

        var screenByKey = cat.Screens.ToDictionary(s => s.Key, s => s);
        var custom = new Dictionary<string, UiScreenLayout>();
        foreach (var (key, sl) in layout.Screens)
        {
            if (!screenByKey.ContainsKey(key)) continue;
            if (sl?.Elements is null || sl.Elements.Count == 0) continue;
            custom[key] = sl;
        }
        if (custom.Count == 0) return new GenResult(0, 0, new List<string>());

        // 按 XAML 文件分组
        var byFile = cat.Screens
            .Where(s => custom.ContainsKey(s.Key))
            .GroupBy(s => s.File)
            .ToList();

        int totalEls = 0;
        var files = new List<string>();

        foreach (var grp in byFile)
        {
            var file = grp.Key;
            var cls = grp.First().Cls;
            bool isMain = file == "MainWindow.xaml";
            var path = Path.Combine(guiDir, file);
            if (!File.Exists(path)) throw new InvalidOperationException("找不到模板窗口 " + file);

            var doc = XDocument.Load(path, LoadOptions.None);
            var root = doc.Root ?? throw new InvalidOperationException("XAML 根为空: " + file);
            if (root.Name.LocalName != "Window") throw new InvalidOperationException("不是 Window: " + file);

            var ctx = new Ctx();
            var origContent = root.Elements().FirstOrDefault(e => !e.Name.LocalName.Contains('.'));
            if (origContent is null) throw new InvalidOperationException("找不到窗口内容: " + file);

            // 窗口属性
            root.SetAttributeValue("Loaded", "__UiLoaded");
            if (isMain)
            {
                root.SetAttributeValue("Width", "1180");
                root.SetAttributeValue("Height", "760");
            }
            else
            {
                var first = grp.First();
                root.SetAttributeValue("Width", first.Width);
                root.SetAttributeValue("Height", first.Height);
                root.Attribute("SizeToContent")?.Remove();
            }
            root.Attribute("MinWidth")?.Remove();
            root.Attribute("MinHeight")?.Remove();
            root.Attribute("MaxHeight")?.Remove();

            // 原内容 → 影子层
            var origLayer = new XElement(W + "Grid",
                new XAttribute(X + "Name", "__UiOrigRoot"),
                new XAttribute("Opacity", "0"),
                new XAttribute("IsHitTestVisible", "False"),
                new XAttribute("Focusable", "False"),
                origContent);

            var wrapper = new XElement(W + "Grid");

            foreach (var scr in grp)
            {
                var sl = custom[scr.Key];
                var ctxScreen = new Ctx();
                // 每个 screen 的绑定/动作按元素下标命名：__c_<screenIndex>_<elIndex>
                var canvas = new XElement(W + "Canvas");
                if (isMain)
                {
                    var pageName = "__UiPage_" + scr.Key.Replace('.', '_');
                    canvas.Add(new XAttribute(X + "Name", pageName));
                    canvas.Add(new XAttribute("Visibility", "Collapsed"));
                    ctx.CustomPages.Add(scr.Key);
                }
                else
                {
                    canvas.Add(new XAttribute(X + "Name", "__UiStage"));
                }
                canvas.Add(new XAttribute("Background", Color(sl.Bg, Color(scr.Bg, "#0f1117"))));
                canvas.Add(new XAttribute("ClipToBounds", "True"));

                var sources = scr.Sources.ToDictionary(s => s.Key, s => s);
                var actionIds = new HashSet<string>(scr.Actions.Select(a => a.Id));
                var prefix = scr.Key.Replace('.', '_');
                int idx = 0;
                foreach (var el in sl.Elements)
                {
                    idx++;
                    var built = BuildElement(el, scr, prefix, idx, sources, actionIds, isMain, ctx, ctxScreen);
                    if (built is not null) canvas.Add(built);
                    totalEls++;
                }
                // 合并本 screen 的绑定/输入/动作（用带 screen 前缀的字段名）
                ctx.Init.AddRange(ctxScreen.Init);
                ctx.Sync.AddRange(ctxScreen.Sync);
                ctx.InputCases.AddRange(ctxScreen.InputCases);
                ctx.ActionCases.AddRange(ctxScreen.ActionCases);
                ctx.ButtonRadius.UnionWith(ctxScreen.ButtonRadius);
                ctx.CustomScreens.Add(scr.Key);
                wrapper.Add(canvas);
            }

            wrapper.AddFirst(origLayer);
            origContent.ReplaceWith(wrapper);

            // 按钮样式：按用到的圆角各生成一份
            if (ctx.ButtonRadius.Count > 0)
            {
                var res = root.Elements().FirstOrDefault(e => e.Name.LocalName == "Window.Resources");
                if (res is null)
                {
                    res = new XElement(W + "Window.Resources");
                    wrapper.AddBeforeSelf(res);
                }
                foreach (var r in ctx.ButtonRadius)
                    res.Add(ButtonStyle(r));
            }

            doc.Save(path, SaveOptions.None);

            // 生成 C# partial
            var cs = BuildPartial(cls, isMain, ctx);
            var csPath = Path.Combine(guiDir, "__UiCustom." + cls + ".g.cs");
            File.WriteAllText(csPath, cs, new UTF8Encoding(true));

            files.Add(file);
            log($"生成 {file}: {grp.Count()} 个屏幕");
        }

        return new GenResult(custom.Count, totalEls, files);
    }

    // ---------------- XAML 元素生成 ----------------

    private static XElement BuildElement(UiEl e, UiScreenDef scr, string prefix, int idx, Dictionary<string, UiSourceDef> sources,
        HashSet<string> actionIds, bool isMain, Ctx ctx, Ctx sctx)
    {
        var type = (e.Type ?? "").Trim().ToLowerInvariant();
        var name = $"__c_{prefix}_{idx}";
        string x = F(e.X), y = F(e.Y);
        double w = e.W, h = e.H;
        string? bindKey = string.IsNullOrWhiteSpace(e.Bind) ? null : e.Bind!.Trim();

        // 绑定校验：只认目录里登记的 key
        UiSourceDef? src = null;
        if (bindKey is not null && sources.TryGetValue(bindKey, out var sd)) src = sd;
        string? origName = src is null ? null : src.Key[(src.Key.IndexOf(':') + 1)..];

        XElement? node = null;

        switch (type)
        {
            case "text":
            {
                var tb = new XElement(W + "TextBlock");
                Pos(tb, x, y);
                if (w > 0) tb.SetAttributeValue("Width", F(w));
                tb.SetAttributeValue("Text", Txt(S(e, "text", "文本")));
                tb.SetAttributeValue("FontSize", F(N(e, "size", 16)));
                tb.SetAttributeValue("FontWeight", B(e, "bold", false) ? "SemiBold" : "Normal");
                tb.SetAttributeValue("Foreground", Color(S(e, "color", "#e6edf3"), "#e6edf3"));
                tb.SetAttributeValue("TextWrapping", "Wrap");
                tb.SetAttributeValue("TextAlignment", Align(S(e, "align", "left")));
                tb.SetAttributeValue(X + "Name", name);
                if (src is { Kind: "text" })
                    sctx.Sync.Add($"{{ var __v = {origName}.Text; if ({name}.Text != __v) {name}.Text = __v; }}");
                node = tb;
                break;
            }
            case "button":
            {
                double bw = w > 0 ? w : 132, bh = h > 0 ? h : 38;
                int radius = (int)Math.Clamp(N(e, "radius", 8), 0, 40);
                var fg = Color(S(e, "fg", "#06121a"), "#06121a");
                var bg = Color(S(e, "bg", "#00d4aa"), "#00d4aa");
                var bd = Color(S(e, "border", bg), bg);
                var b = new XElement(W + "Button");
                Pos(b, x, y);
                b.SetAttributeValue("Width", F(bw));
                b.SetAttributeValue("Height", F(bh));
                b.SetAttributeValue("Style", "{StaticResource __UiBtn_r" + radius + "}");
                b.SetAttributeValue("Background", bg);
                b.SetAttributeValue("Foreground", fg);
                b.SetAttributeValue("BorderBrush", bd);
                b.SetAttributeValue("BorderThickness", "1");
                b.SetAttributeValue("FontSize", F(N(e, "size", 14)));
                b.SetAttributeValue("Click", "__UiActionClick");
                b.SetAttributeValue("Tag", name);
                if (isMain) b.SetAttributeValue("WindowChrome.IsHitTestVisibleInChrome", "True");
                ctx.ButtonRadius.Add(radius);

                var icon = S(e, "icon", "").Trim();
                var text = S(e, "text", "按钮");
                if (icon.Length > 0)
                {
                    var sp = new XElement(W + "StackPanel",
                        new XAttribute("Orientation", "Horizontal"),
                        new XAttribute("VerticalAlignment", "Center"),
                        new XAttribute("HorizontalAlignment", "Center"));
                    var ico = new XElement(W + "TextBlock",
                        new XAttribute("Text", Txt(icon)),
                        new XAttribute("FontFamily", icon[0] >= 0xE000 ? "Segoe MDL2 Assets" : "Segoe UI Emoji"),
                        new XAttribute("FontSize", F(Math.Max(10, N(e, "size", 14) + 1))),
                        new XAttribute("Margin", "0,0,7,0"),
                        new XAttribute("VerticalAlignment", "Center"));
                    var tx = new XElement(W + "TextBlock",
                        new XAttribute("Text", Txt(text)),
                        new XAttribute("VerticalAlignment", "Center"));
                    sp.Add(ico, tx);
                    b.Add(sp);
                }
                else
                {
                    b.SetAttributeValue("Content", Txt(text));
                }

                var actCode = ActionCode(e.Action, actionIds, isMain);
                if (actCode is not null) sctx.ActionCases.Add((name, actCode));

                node = b;
                break;
            }
            case "panel":
            {
                double pw = w > 0 ? w : 240, ph = h > 0 ? h : 120;
                int radius = (int)Math.Clamp(N(e, "radius", 12), 0, 40);
                var bd = new XElement(W + "Border");
                Pos(bd, x, y);
                bd.SetAttributeValue("Width", F(pw));
                bd.SetAttributeValue("Height", F(ph));
                bd.SetAttributeValue("Background", Color(S(e, "bg", "#161c28"), "#161c28"));
                bd.SetAttributeValue("BorderBrush", Color(S(e, "border", "#253044"), "#253044"));
                bd.SetAttributeValue("BorderThickness", "1");
                bd.SetAttributeValue("CornerRadius", F(radius));
                var title = S(e, "title", "");
                if (title.Length > 0)
                {
                    var tt = new XElement(W + "TextBlock",
                        new XAttribute("Text", Txt(title)),
                        new XAttribute("FontSize", "12"),
                        new XAttribute("FontWeight", "SemiBold"),
                        new XAttribute("Foreground", Color(S(e, "tcolor", "#8ea0b8"), "#8ea0b8")),
                        new XAttribute("Margin", "14,10,14,0"),
                        new XAttribute("VerticalAlignment", "Top"),
                        new XAttribute("TextWrapping", "Wrap"));
                    bd.Add(tt);
                }
                node = bd;
                break;
            }
            case "icon":
            {
                var glyph = S(e, "glyph", "\ue7ba");
                if (glyph.Length == 0) glyph = "\ue7ba";
                var tb = new XElement(W + "TextBlock");
                Pos(tb, x, y);
                if (w > 0) tb.SetAttributeValue("Width", F(w));
                tb.SetAttributeValue("Text", glyph[0] >= 0xE000 ? glyph : Txt(glyph));
                tb.SetAttributeValue("FontFamily", glyph[0] >= 0xE000 ? "Segoe MDL2 Assets" : "Segoe UI Emoji");
                tb.SetAttributeValue("FontSize", F(N(e, "size", 28)));
                tb.SetAttributeValue("Foreground", Color(S(e, "color", "#00d4aa"), "#00d4aa"));
                tb.SetAttributeValue("TextAlignment", "Center");
                tb.SetAttributeValue("VerticalAlignment", "Top");
                node = tb;
                break;
            }
            case "image":
            {
                var srcUrl = S(e, "src", "").Trim();
                double iw = w > 0 ? w : 120, ih = h > 0 ? h : 120;
                var img = new XElement(W + "Image");
                Pos(img, x, y);
                img.SetAttributeValue("Width", F(iw));
                img.SetAttributeValue("Height", F(ih));
                img.SetAttributeValue("Stretch", "Uniform");
                if (srcUrl.Length > 0) img.SetAttributeValue("Source", Txt(srcUrl));
                node = img;
                break;
            }
            case "progress":
            {
                double pw = w > 0 ? w : 220, ph = h > 0 ? h : 10;
                var color = Color(S(e, "color", "#00d4aa"), "#00d4aa");
                var track = Color(S(e, "track", "#1e293b"), "#1e293b");
                var style = S(e, "style", "bar").ToLowerInvariant();
                if (style == "ring")
                {
                    double size = Math.Min(pw, ph);
                    if (size <= 0) size = 96;
                    int thick = (int)Math.Clamp(N(e, "thickness", 8), 2, 30);
                    var grid = new XElement(W + "Grid");
                    Pos(grid, x, y);
                    grid.SetAttributeValue("Width", F(size));
                    grid.SetAttributeValue("Height", F(size));
                    grid.Add(new XElement(W + "Ellipse",
                        new XAttribute("Stroke", track),
                        new XAttribute("StrokeThickness", thick)));
                    var p = new XElement(W + "Path",
                        new XAttribute(X + "Name", name),
                        new XAttribute("Stroke", color),
                        new XAttribute("StrokeThickness", thick),
                        new XAttribute("StrokeStartLineCap", "Round"),
                        new XAttribute("StrokeEndLineCap", "Round"));
                    grid.Add(p);
                    if (src is { Kind: "text" })
                        sctx.Sync.Add($"{{ {name}.Data = __UiArc({F(size)}, {F(size)}, __UiParsePct({origName}.Text), {thick}); }}");
                    node = grid;
                }
                else
                {
                    if (ph <= 0) ph = 10;
                    int radius = (int)(ph / 2);
                    var outer = new XElement(W + "Border");
                    Pos(outer, x, y);
                    outer.SetAttributeValue("Width", F(pw));
                    outer.SetAttributeValue("Height", F(ph));
                    outer.SetAttributeValue("Background", track);
                    outer.SetAttributeValue("CornerRadius", radius);
                    outer.SetAttributeValue("ClipToBounds", "True");
                    var fill = new XElement(W + "Border",
                        new XAttribute(X + "Name", name),
                        new XAttribute("HorizontalAlignment", "Left"),
                        new XAttribute("Width", "0"),
                        new XAttribute("Background", color),
                        new XAttribute("CornerRadius", radius));
                    outer.Add(fill);
                    if (src is { Kind: "text" })
                        sctx.Sync.Add($"{{ {name}.Width = {F(pw)} * __UiParsePct({origName}.Text) / 100.0; }}");
                    node = outer;
                }
                break;
            }
            case "badge":
            {
                double bw = w > 0 ? w : 120, bh = h > 0 ? h : 28;
                int radius = (int)(bh / 2);
                var outer = new XElement(W + "Border");
                Pos(outer, x, y);
                outer.SetAttributeValue("Width", F(bw));
                outer.SetAttributeValue("Height", F(bh));
                outer.SetAttributeValue("Background", Color(S(e, "bg", "#132a2a"), "#132a2a"));
                outer.SetAttributeValue("CornerRadius", radius);
                outer.SetAttributeValue("Padding", "10,0");
                var sp = new XElement(W + "StackPanel",
                    new XAttribute("Orientation", "Horizontal"),
                    new XAttribute("VerticalAlignment", "Center"),
                    new XAttribute("HorizontalAlignment", "Center"));
                var dotColor = S(e, "dot", "#00d4aa");
                if (dotColor.Length > 0 && !dotColor.Equals("none", StringComparison.OrdinalIgnoreCase))
                {
                    sp.Add(new XElement(W + "Ellipse",
                        new XAttribute("Width", "8"),
                        new XAttribute("Height", "8"),
                        new XAttribute("Fill", Color(dotColor, "#00d4aa")),
                        new XAttribute("Margin", "0,0,6,0"),
                        new XAttribute("VerticalAlignment", "Center")));
                }
                var tb = new XElement(W + "TextBlock",
                    new XAttribute(X + "Name", name),
                    new XAttribute("Text", Txt(S(e, "text", "状态"))),
                    new XAttribute("FontSize", F(N(e, "size", 12))),
                    new XAttribute("Foreground", Color(S(e, "fg", "#00d4aa"), "#00d4aa")),
                    new XAttribute("VerticalAlignment", "Center"));
                sp.Add(tb);
                outer.Add(sp);
                if (src is { Kind: "text" })
                    sctx.Sync.Add($"{{ var __v = {origName}.Text; if ({name}.Text != __v) {name}.Text = __v; }}");
                node = outer;
                break;
            }
            case "divider":
            {
                double dw = w > 0 ? w : 200, dh = h > 0 ? h : 1;
                var b = new XElement(W + "Border");
                Pos(b, x, y);
                b.SetAttributeValue("Width", F(dw));
                b.SetAttributeValue("Height", F(Math.Max(1, dh)));
                b.SetAttributeValue("Background", Color(S(e, "color", "#253044"), "#253044"));
                node = b;
                break;
            }
            case "list":
            {
                double lw = w > 0 ? w : 420, lh = h > 0 ? h : 220;
                var sv = new XElement(W + "ScrollViewer");
                Pos(sv, x, y);
                sv.SetAttributeValue("Width", F(lw));
                sv.SetAttributeValue("Height", F(lh));
                sv.SetAttributeValue("VerticalScrollBarVisibility", "Auto");
                sv.SetAttributeValue("HorizontalScrollBarVisibility", "Disabled");
                var bgc = S(e, "bg", "transparent");
                sv.SetAttributeValue("Background", bgc.Equals("transparent", StringComparison.OrdinalIgnoreCase) ? "Transparent" : Color(bgc, "Transparent"));
                var ic = new XElement(W + "ItemsControl", new XAttribute(X + "Name", name));
                sv.Add(ic);
                if (src is { Kind: "list" })
                {
                    sctx.Init.Add($"{name}.ItemTemplate = {origName}.ItemTemplate;");
                    sctx.Sync.Add($"{{ if (!ReferenceEquals({name}.ItemsSource, {origName}.ItemsSource)) {name}.ItemsSource = {origName}.ItemsSource; }}");
                }
                node = sv;
                break;
            }
            case "input":
            {
                double iw = w > 0 ? w : 200, ih = h > 0 ? h : 34;
                var tb = new XElement(W + "TextBox",
                    new XAttribute(X + "Name", name),
                    new XAttribute("Height", F(ih)),
                    new XAttribute("FontSize", F(N(e, "size", 13))),
                    new XAttribute("Background", Color(S(e, "bg", "#0f1117"), "#0f1117")),
                    new XAttribute("Foreground", Color(S(e, "fg", "#e6edf3"), "#e6edf3")),
                    new XAttribute("BorderBrush", Color(S(e, "border", "#253044"), "#253044")),
                    new XAttribute("BorderThickness", "1"),
                    new XAttribute("CaretBrush", Color(S(e, "fg", "#e6edf3"), "#e6edf3")),
                    new XAttribute("Padding", "8,0"),
                    new XAttribute("VerticalContentAlignment", "Center"),
                    new XAttribute("TextChanged", "__UiInputChanged"),
                    new XAttribute("Tag", name));
                Pos(tb, x, y);
                tb.SetAttributeValue("Width", F(iw));
                if (isMain) tb.SetAttributeValue("WindowChrome.IsHitTestVisibleInChrome", "True");
                if (src is { Kind: "input" })
                {
                    sctx.Init.Add($"{name}.Text = {origName}.Text;");
                    sctx.Sync.Add($"{{ var __v = {origName}.Text; if ({name}.Text != __v && !{name}.IsKeyboardFocused) {name}.Text = __v; }}");
                    sctx.InputCases.Add($"if (id == \"{name}\" && {origName}.Text != tb.Text) {origName}.Text = tb.Text;");
                }
                node = tb;
                break;
            }
            default:
                return null;
        }

        return node;
    }

    private static void Pos(XElement el, string x, string y)
    {
        el.SetAttributeValue("Canvas.Left", x);
        el.SetAttributeValue("Canvas.Top", y);
    }

    private static XElement ButtonStyle(int radius)
    {
        var bd = new XElement(W + "Border",
            new XAttribute("Background", "{TemplateBinding Background}"),
            new XAttribute("BorderBrush", "{TemplateBinding BorderBrush}"),
            new XAttribute("BorderThickness", "{TemplateBinding BorderThickness}"),
            new XAttribute("CornerRadius", radius.ToString(CultureInfo.InvariantCulture)),
            new XAttribute("Padding", "{TemplateBinding Padding}"),
            new XElement(W + "ContentPresenter",
                new XAttribute("HorizontalAlignment", "{TemplateBinding HorizontalContentAlignment}"),
                new XAttribute("VerticalAlignment", "{TemplateBinding VerticalContentAlignment}")));
        bd.SetAttributeValue(X + "Name", "bd");

        var tpl = new XElement(W + "ControlTemplate",
            new XAttribute("TargetType", "{x:Type Button}"),
            bd,
            new XElement(W + "ControlTemplate.Triggers",
                new XElement(W + "Trigger",
                    new XAttribute("Property", "IsMouseOver"),
                    new XAttribute("Value", "True"),
                    new XElement(W + "Setter", new XAttribute("TargetName", "bd"), new XAttribute("Property", "Opacity"), new XAttribute("Value", "0.86"))),
                new XElement(W + "Trigger",
                    new XAttribute("Property", "IsPressed"),
                    new XAttribute("Value", "True"),
                    new XElement(W + "Setter", new XAttribute("TargetName", "bd"), new XAttribute("Property", "Opacity"), new XAttribute("Value", "0.68")))));

        return new XElement(W + "Style",
            new XAttribute(X + "Key", "__UiBtn_r" + radius.ToString(CultureInfo.InvariantCulture)),
            new XAttribute("TargetType", "{x:Type Button}"),
            new XElement(W + "Setter", new XAttribute("Property", "Cursor"), new XAttribute("Value", "Hand")),
            new XElement(W + "Setter", new XAttribute("Property", "Padding"), new XAttribute("Value", "6,0")),
            new XElement(W + "Setter", new XAttribute("Property", "Template"),
                new XElement(W + "Setter.Value", tpl)));
    }

    /// <summary>把按钮的动作分支编成 C# 语句。返回 null 表示未设置/不合法（保持无动作）。</summary>
    private static string? ActionCode(UiAction? act, HashSet<string> allowed, bool isMain)
    {
        if (act is null) return null;
        var kind = (act.Kind ?? "none").Trim().ToLowerInvariant();
        if (kind == "none" || kind.Length == 0) return null;

        if (kind == "builtin")
        {
            var id = (act.Id ?? "").Trim();
            if (!allowed.Contains(id)) return null;
            if (id == "win.close") return "this.Close();";
            if (id == "win.minimize") return "if (WindowState != WindowState.Minimized) WindowState = WindowState.Minimized;";
            if (id == "win.maximize") return "WindowState = WindowState == WindowState.Maximized ? WindowState.Normal : WindowState.Maximized;";
            if (id.StartsWith("click:"))
            {
                var nm = id[6..];
                if (!Regex.IsMatch(nm, "^[A-Za-z_][A-Za-z0-9_]*$")) return null;
                return $"__UiClickOriginal(\"{nm}\");";
            }
            if (id.StartsWith("content:"))
            {
                var txt = id[8..];
                return $"__UiClickContent({CsLit(txt)});";
            }
            return null;
        }
        if (kind == "url")
        {
            var url = (act.Arg ?? "").Trim();
            if (!Regex.IsMatch(url, "^https?://", RegexOptions.IgnoreCase) || url.Length > 1500) return null;
            return $"__UiTryRun(() => Process.Start(new ProcessStartInfo({CsLit(url)}) {{ UseShellExecute = true }}));";
        }
        if (kind == "program")
        {
            var exe = (act.Arg ?? "").Trim();
            if (exe.Length < 3 || exe.Length > 400 || exe.Any(ch => char.IsControl(ch))) return null;
            var args = (act.Id ?? "").Trim();
            if (args.Length > 400) args = args[..400];
            if (args.Length > 0)
                return $"__UiTryRun(() => Process.Start(new ProcessStartInfo({CsLit(exe)}) {{ UseShellExecute = true, Arguments = {CsLit(args)} }}));";
            return $"__UiTryRun(() => Process.Start(new ProcessStartInfo({CsLit(exe)}) {{ UseShellExecute = true }}));";
        }
        return null;
    }

    // ---------------- C# partial 生成 ----------------

    private static string BuildPartial(string cls, bool isMain, Ctx ctx)
    {
        var sb = new StringBuilder();
        sb.AppendLine("// <auto-generated> 由 C2H6O 「软件 UI 自定义」生成，勿手改；重新生成会覆盖。 </auto-generated>");
        sb.AppendLine("#nullable disable");
        sb.AppendLine("using System;");
        sb.AppendLine("using System.Collections.Generic;");
        sb.AppendLine("using System.Diagnostics;");
        sb.AppendLine("using System.Windows;");
        sb.AppendLine("using System.Windows.Controls;");
        sb.AppendLine("using System.Windows.Controls.Primitives;");
        sb.AppendLine("using System.Windows.Media;");
        sb.AppendLine("using System.Windows.Threading;");
        sb.AppendLine();
        sb.AppendLine("namespace C2H6O.UI");
        sb.AppendLine("{");
        sb.AppendLine("    public partial class " + cls);
        sb.AppendLine("    {");
        sb.AppendLine("        private DispatcherTimer __uiTimer;");
        sb.AppendLine("        private bool __uiHooked;");
        sb.AppendLine();
        sb.AppendLine("        private void __UiLoaded(object sender, RoutedEventArgs e)");
        sb.AppendLine("        {");
        sb.AppendLine("            if (__uiHooked) return;");
        sb.AppendLine("            __uiHooked = true;");
        foreach (var line in ctx.Init) sb.AppendLine("            " + line);
        sb.AppendLine("            __uiTimer = new DispatcherTimer { Interval = TimeSpan.FromMilliseconds(200) };");
        sb.AppendLine("            __uiTimer.Tick += (s, a) => __UiSync();");
        sb.AppendLine("            __uiTimer.Start();");
        sb.AppendLine("            __UiSync();");
        sb.AppendLine("        }");
        sb.AppendLine();
        sb.AppendLine("        private void __UiSync()");
        sb.AppendLine("        {");

        if (isMain)
        {
            sb.AppendLine("            string __cur =");
            var first = true;
            foreach (var (key, page) in MainPageFields)
            {
                if (!ctx.CustomPages.Contains(key)) continue;
                sb.AppendLine((first ? "                " : "                : ") + $"{page}.Visibility == Visibility.Visible ? \"{key}\"");
                first = false;
            }
            sb.AppendLine("                : \"\";");
            sb.AppendLine("            Canvas __pg = __cur switch");
            sb.AppendLine("            {");
            foreach (var key in ctx.CustomPages)
                sb.AppendLine($"                \"{key}\" => __UiPage_{key.Replace('.', '_')},");
            sb.AppendLine("                _ => null,");
            sb.AppendLine("            };");
            sb.AppendLine("            if (__pg == null)");
            sb.AppendLine("            {");
            sb.AppendLine("                __UiOrigRoot.Opacity = 1;");
            sb.AppendLine("                __UiOrigRoot.IsHitTestVisible = true;");
            foreach (var key in ctx.CustomPages)
                sb.AppendLine($"                __UiPage_{key.Replace('.', '_')}.Visibility = Visibility.Collapsed;");
            sb.AppendLine("            }");
            sb.AppendLine("            else");
            sb.AppendLine("            {");
            sb.AppendLine("                __UiOrigRoot.Opacity = 0;");
            sb.AppendLine("                __UiOrigRoot.IsHitTestVisible = false;");
            foreach (var key in ctx.CustomPages)
            {
                var pn = "__UiPage_" + key.Replace('.', '_');
                sb.AppendLine($"                {pn}.Visibility = ReferenceEquals(__pg, {pn}) ? Visibility.Visible : Visibility.Collapsed;");
            }
            sb.AppendLine("            }");
        }

        foreach (var line in ctx.Sync) sb.AppendLine("            " + line);
        sb.AppendLine("        }");
        sb.AppendLine();
        sb.AppendLine("        private void __UiInputChanged(object sender, TextChangedEventArgs e)");
        sb.AppendLine("        {");
        sb.AppendLine("            if (sender is not TextBox tb) return;");
        sb.AppendLine("            string id = tb.Tag as string;");
        sb.AppendLine("            if (id == null) return;");
        foreach (var c in ctx.InputCases) sb.AppendLine("            " + c);
        sb.AppendLine("        }");
        sb.AppendLine();
        sb.AppendLine("        private void __UiActionClick(object sender, RoutedEventArgs e)");
        sb.AppendLine("        {");
        sb.AppendLine("            string id = (sender as FrameworkElement)?.Tag as string ?? \"\";");
        sb.AppendLine("            switch (id)");
        sb.AppendLine("            {");
        foreach (var (key, code) in ctx.ActionCases)
            sb.AppendLine($"                case \"{key}\": {code} break;");
        sb.AppendLine("            }");
        sb.AppendLine("        }");
        sb.AppendLine();
        sb.AppendLine("        private void __UiClickOriginal(string name)");
        sb.AppendLine("        {");
        sb.AppendLine("            if (FindName(name) is ButtonBase b)");
        sb.AppendLine("            {");
        sb.AppendLine("                if (b is ToggleButton tb) tb.IsChecked = true;");
        sb.AppendLine("                b.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent, b));");
        sb.AppendLine("            }");
        sb.AppendLine("        }");
        sb.AppendLine();
        sb.AppendLine("        private void __UiClickContent(string text)");
        sb.AppendLine("        {");
        sb.AppendLine("            foreach (var b in __UiAllButtons(this))");
        sb.AppendLine("            {");
        sb.AppendLine("                if (b is not ButtonBase bb) continue;");
        sb.AppendLine("                if ((bb.Content as string) != text) continue;");
        sb.AppendLine("                if (bb is ToggleButton tbb) tbb.IsChecked = true;");
        sb.AppendLine("                bb.RaiseEvent(new RoutedEventArgs(ButtonBase.ClickEvent, bb));");
        sb.AppendLine("                return;");
        sb.AppendLine("            }");
        sb.AppendLine("        }");
        sb.AppendLine();
        sb.AppendLine("        private static IEnumerable<DependencyObject> __UiAllButtons(DependencyObject root)");
        sb.AppendLine("        {");
        sb.AppendLine("            var stack = new Stack<DependencyObject>();");
        sb.AppendLine("            stack.Push(root);");
        sb.AppendLine("            while (stack.Count > 0)");
        sb.AppendLine("            {");
        sb.AppendLine("                var cur = stack.Pop();");
        sb.AppendLine("                if (cur is ButtonBase) yield return cur;");
        sb.AppendLine("                foreach (var ch in LogicalTreeHelper.GetChildren(cur))");
        sb.AppendLine("                    if (ch is DependencyObject d) stack.Push(d);");
        sb.AppendLine("                if (cur is Visual || cur is System.Windows.Media.Media3D.Visual3D)");
        sb.AppendLine("                {");
        sb.AppendLine("                    int n = VisualTreeHelper.GetChildrenCount(cur);");
        sb.AppendLine("                    for (int i = n - 1; i >= 0; i--)");
        sb.AppendLine("                        stack.Push(VisualTreeHelper.GetChild(cur, i));");
        sb.AppendLine("                }");
        sb.AppendLine("            }");
        sb.AppendLine("        }");
        sb.AppendLine();
        sb.AppendLine("        private static void __UiTryRun(Action a)");
        sb.AppendLine("        {");
        sb.AppendLine("            try { a(); } catch { }");
        sb.AppendLine("        }");
        sb.AppendLine();
        sb.AppendLine("        private static double __UiParsePct(string s)");
        sb.AppendLine("        {");
        sb.AppendLine("            if (string.IsNullOrWhiteSpace(s)) return 0;");
        sb.AppendLine("            s = s.Trim();");
        sb.AppendLine("            int slash = s.IndexOf('/');");
        sb.AppendLine("            if (slash > 0)");
        sb.AppendLine("            {");
        sb.AppendLine("                if (double.TryParse(s[..slash].Trim(), out var a) && double.TryParse(s[(slash + 1)..].Trim(), out var b))");
        sb.AppendLine("                    return b > 0 ? Math.Max(0, Math.Min(100, a / b * 100.0)) : 0;");
        sb.AppendLine("            }");
        sb.AppendLine("            var m = System.Text.RegularExpressions.Regex.Match(s, \"-?\\\\d+(\\\\.\\\\d+)?\");");
        sb.AppendLine("            if (m.Success && double.TryParse(m.Value, System.Globalization.NumberStyles.Float, System.Globalization.CultureInfo.InvariantCulture, out var v))");
        sb.AppendLine("                return Math.Max(0, Math.Min(100, v));");
        sb.AppendLine("            return 0;");
        sb.AppendLine("        }");
        sb.AppendLine();
        sb.AppendLine("        private static Geometry __UiArc(double w, double h, double pct, double thickness)");
        sb.AppendLine("        {");
        sb.AppendLine("            double r = Math.Max(1, Math.Min(w, h) / 2.0 - thickness / 2.0);");
        sb.AppendLine("            var c = new Point(w / 2.0, h / 2.0);");
        sb.AppendLine("            if (pct >= 99.9) return new EllipseGeometry(c, r, r);");
        sb.AppendLine("            double ang = 360.0 * Math.Max(0, Math.Min(100, pct)) / 100.0;");
        sb.AppendLine("            if (ang <= 0.05) return Geometry.Empty;");
        sb.AppendLine("            double a0 = -Math.PI / 2.0, a1 = a0 + ang * Math.PI / 180.0;");
        sb.AppendLine("            var p0 = new Point(c.X + r * Math.Cos(a0), c.Y + r * Math.Sin(a0));");
        sb.AppendLine("            var p1 = new Point(c.X + r * Math.Cos(a1), c.Y + r * Math.Sin(a1));");
        sb.AppendLine("            var g = new StreamGeometry();");
        sb.AppendLine("            using (var gc = g.Open())");
        sb.AppendLine("            {");
        sb.AppendLine("                gc.BeginFigure(p0, false, false);");
        sb.AppendLine("                gc.ArcTo(p1, new Size(r, r), 0, ang > 180, SweepDirection.Clockwise, true, false);");
        sb.AppendLine("            }");
        sb.AppendLine("            g.Freeze();");
        sb.AppendLine("            return g;");
        sb.AppendLine("        }");
        sb.AppendLine("    }");
        sb.AppendLine("}");
        return sb.ToString();
    }

    private static readonly (string Key, string PageField)[] MainPageFields =
    {
        ("main.home", "PageHome"),
        ("main.scan", "PageScan"),
        ("main.verdict", "PageVerdict"),
        ("main.quarantine", "PageQuarantine"),
        ("main.history", "PageHistory"),
        ("main.policy", "PagePolicy"),
        ("main.tools", "PageTools"),
    };

    // ---------------- 小工具 ----------------

    private static string F(double v)
    {
        if (double.IsNaN(v) || double.IsInfinity(v)) v = 0;
        return v.ToString("0.##", CultureInfo.InvariantCulture);
    }

    private static string Txt(string s)
    {
        s ??= "";
        // XAML 里以 { 开头会被当成标记扩展，前补 {} 转义
        return s.StartsWith("{") ? "{}" + s : s;
    }

    private static string Align(string a) => a switch
    {
        "center" => "Center",
        "right" => "Right",
        _ => "Left",
    };

    private static string Color(string s, string def)
    {
        if (string.IsNullOrWhiteSpace(s)) return def;
        s = s.Trim();
        return Regex.IsMatch(s, "^#([0-9a-fA-F]{6}|[0-9a-fA-F]{8})$") ? s : def;
    }

    private static string S(UiEl e, string key, string def)
    {
        if (e.Props is null || !e.Props.TryGetValue(key, out var v)) return def;
        return v.ValueKind switch
        {
            JsonValueKind.String => v.GetString() ?? def,
            JsonValueKind.Number => v.GetRawText(),
            JsonValueKind.True => "true",
            JsonValueKind.False => "false",
            _ => def,
        };
    }

    private static double N(UiEl e, string key, double def)
    {
        if (e.Props is null || !e.Props.TryGetValue(key, out var v)) return def;
        if (v.ValueKind == JsonValueKind.Number && v.TryGetDouble(out var d)) return d;
        if (v.ValueKind == JsonValueKind.String && double.TryParse(v.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out var ds)) return ds;
        return def;
    }

    private static bool B(UiEl e, string key, bool def)
    {
        if (e.Props is null || !e.Props.TryGetValue(key, out var v)) return def;
        return v.ValueKind switch
        {
            JsonValueKind.True => true,
            JsonValueKind.False => false,
            JsonValueKind.String => v.GetString() is "1" or "true" or "True",
            _ => def,
        };
    }

    private static string CsLit(string s)
    {
        var sb = new StringBuilder("\"");
        foreach (var ch in s ?? "")
        {
            switch (ch)
            {
                case '\\': sb.Append("\\\\"); break;
                case '"': sb.Append("\\\""); break;
                case '\n': sb.Append("\\n"); break;
                case '\r': sb.Append("\\r"); break;
                case '\t': sb.Append("\\t"); break;
                default:
                    if (ch < 0x20 || ch == '\u2028' || ch == '\u2029') sb.Append("\\u").Append(((int)ch).ToString("x4"));
                    else sb.Append(ch);
                    break;
            }
        }
        sb.Append('"');
        return sb.ToString();
    }
}