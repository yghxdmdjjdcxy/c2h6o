using System.IO.Compression;
using System.Text;
using Npgsql;

namespace C2H6O.Cloud;

/// <summary>
/// 把云病毒库打成可下载的包：一个样本一个文件夹，里面放本体、SHA 清单和带截图的 HTML 报告。
///
/// 数据源两级：先看本地样本盘，没有再按 C2H6O_CDRIVE_URL 回源拉一次。
/// 回源走普通 HTTP GET，CloudDrive / rclone serve / 自建对象存储的 WebDAV 直链都能用，
/// 需要鉴权就往 C2H6O_CDRIVE_TOKEN 里塞 Bearer。
/// </summary>
public static class VaultPack
{
    public sealed record Item(
        string Sha, string? Name, long Size, string Verdict, int? Score, string? Tier,
        string? Source, DateTime FirstSeen, DateTime LastSeen, string? SandboxStatus,
        string? Report, string? SandboxReport);

    public const int MaxItems = 200;
    private const int MaxShots = 6;

    public static async Task<List<Item>> LoadAsync(NpgsqlDataSource ds, string level, int limit)
    {
        await using var cmd = ds.CreateCommand(
            """
            select sha256, name, size, verdict, score, tier, source, first_seen, last_seen,
                   sandbox_status, report::text, sandbox_report::text
              from samples
             where ($1 = 'all' or verdict = $1)
               and status = 'done'
             order by case verdict when 'malicious' then 0 when 'suspicious' then 1 else 2 end,
                      last_seen desc
             limit $2
            """);
        cmd.Parameters.AddWithValue(level);
        cmd.Parameters.AddWithValue(Math.Clamp(limit, 1, MaxItems));

        var list = new List<Item>();
        await using var rd = await cmd.ExecuteReaderAsync();
        while (await rd.ReadAsync())
        {
            list.Add(new Item(
                rd.GetString(0),
                rd.IsDBNull(1) ? null : rd.GetString(1),
                rd.GetInt64(2),
                rd.IsDBNull(3) ? "unknown" : rd.GetString(3),
                rd.IsDBNull(4) ? null : rd.GetInt32(4),
                rd.IsDBNull(5) ? null : rd.GetString(5),
                rd.IsDBNull(6) ? null : rd.GetString(6),
                rd.GetDateTime(7),
                rd.GetDateTime(8),
                rd.IsDBNull(9) ? null : rd.GetString(9),
                rd.IsDBNull(10) ? null : rd.GetString(10),
                rd.IsDBNull(11) ? null : rd.GetString(11)));
        }
        return list;
    }

    /// <summary>拿样本本体：云盘优先，云盘没有或没配再回本地盘。返回 (字节, 来源标签)。</summary>
    public static async Task<(byte[]? Data, string From)> FetchAsync(string sha, string dataDir, string? level = null)
    {
        if (Cloudrive.Enabled)
        {
            var levels = level is { Length: > 0 } ? new[] { level } : new[] { "malicious", "suspicious", "clean" };
            foreach (var lv in levels)
            {
                var got = await Cloudrive.GetFileAsync(Cloudrive.PathOf(lv, sha));
                if (got is { Length: > 0 }) return (got, "cloudrive");
            }
        }

        if (sha.Length >= 3)
        {
            var local = Path.Combine(dataDir, "samples", sha[..2], sha + ".bin");
            if (File.Exists(local))
            {
                try { return (await File.ReadAllBytesAsync(local), "local"); }
                catch (IOException) { }
            }
        }

        return (null, "missing");
    }

    /// <summary>文件夹名：sha + 原文件名，去掉 Windows 不允许的字符，防止解压时出问题。</summary>
    public static string FolderName(Item it)
    {
        var name = string.IsNullOrWhiteSpace(it.Name) ? "" : it.Name!.Trim();
        var safe = new StringBuilder();
        foreach (var ch in name)
        {
            if (ch is '<' or '>' or ':' or '"' or '/' or '\\' or '|' or '?' or '*' || char.IsControl(ch))
                safe.Append('_');
            else
                safe.Append(ch);
            if (safe.Length >= 80) break;
        }
        var tail = safe.Length == 0 ? "" : "_" + safe.ToString().Trim('_', '.', ' ');
        return it.Sha + tail;
    }

    public static string BodyName(Item it)
    {
        var name = string.IsNullOrWhiteSpace(it.Name) ? "" : it.Name!.Trim();
        if (name.Length == 0) return it.Sha + ".bin";
        var safe = new StringBuilder();
        foreach (var ch in name)
        {
            if (ch is '<' or '>' or ':' or '"' or '/' or '\\' or '|' or '?' or '*' || char.IsControl(ch))
                safe.Append('_');
            else
                safe.Append(ch);
            if (safe.Length >= 90) break;
        }
        var s = safe.ToString().Trim('_', '.', ' ');
        return s.Length == 0 ? it.Sha + ".bin" : s;
    }

    /// <summary>
    /// 往加密 zip 里写一个文本条目。SharpZipLib 的 ZipOutputStream 是「设密码 → PutNextEntry → 写 → CloseEntry」，
    /// 密码设在流上，每个条目自己带加密标志，所以整包共用同一个口令。
    /// </summary>
    public static void AddText(ICSharpCode.SharpZipLib.Zip.ZipOutputStream zip, string entry, string text)
    {
        var bytes = new UTF8Encoding(false).GetBytes(text);
        var e = new ICSharpCode.SharpZipLib.Zip.ZipEntry(entry)
        {
            DateTime = DateTime.Now,
            Size = bytes.Length,
            CompressionMethod = ICSharpCode.SharpZipLib.Zip.CompressionMethod.Deflated,
            AESKeySize = 256,
        };
        zip.PutNextEntry(e);
        zip.Write(bytes, 0, bytes.Length);
        zip.CloseEntry();
    }

    /// <summary>
    /// 二进制条目一律 Stored：样本本来就是压缩过的 PE，再 deflate 只会白烧 CPU。
    /// Stored 必须提前给 size 和 crc，这里老老实实算一遍。
    /// </summary>
    public static void AddBytes(ICSharpCode.SharpZipLib.Zip.ZipOutputStream zip, string entry, byte[] data)
    {
        var crc = new ICSharpCode.SharpZipLib.Checksum.Crc32();
        crc.Update(data);
        var e = new ICSharpCode.SharpZipLib.Zip.ZipEntry(entry)
        {
            DateTime = DateTime.Now,
            Size = data.Length,
            Crc = crc.Value,
            CompressionMethod = ICSharpCode.SharpZipLib.Zip.CompressionMethod.Stored,
            AESKeySize = 256,
        };
        zip.PutNextEntry(e);
        zip.Write(data, 0, data.Length);
        zip.CloseEntry();
    }

    /// <summary>样本清单：人看的 txt，一行一个键值。</summary>
    public static string BuildShaTxt(Item it, string from)
    {
        var sb = new StringBuilder();
        sb.AppendLine("C2H6O 云病毒库样本清单");
        sb.AppendLine("========================================");
        sb.AppendLine("SHA-256 : " + it.Sha);
        sb.AppendLine("文件名  : " + (string.IsNullOrWhiteSpace(it.Name) ? "（未命名）" : it.Name));
        sb.AppendLine("大小    : " + it.Size + " 字节 (" + Human(it.Size) + ")");
        sb.AppendLine("判定    : " + it.Verdict.ToUpperInvariant() + "  " + (it.Score?.ToString() ?? "-") + " 分");
        sb.AppendLine("分级    : " + (it.Tier ?? "-"));
        sb.AppendLine("来源    : " + (it.Source ?? "-"));
        sb.AppendLine("首次出现: " + it.FirstSeen.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"));
        sb.AppendLine("最近出现: " + it.LastSeen.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"));
        sb.AppendLine("沙箱    : " + (it.SandboxStatus ?? "n/a"));
        sb.AppendLine("取件源  : " + from);
        sb.AppendLine();
        sb.AppendLine("提示：本包内是可执行恶意样本，只在隔离环境里打开。解压前请确认杀软已放行该目录，");
        sb.AppendLine("      否则本体可能刚落地就被删掉，报告里的哈希仍然可用。");
        return sb.ToString();
    }

    public static string Human(long n)
    {
        string[] u = { "B", "KB", "MB", "GB" };
        double v = n;
        var i = 0;
        while (v >= 1024 && i < u.Length - 1) { v /= 1024; i++; }
        return (i == 0 ? v.ToString("0") : v.ToString("0.##")) + " " + u[i];
    }

    /// <summary>带截图的 HTML 报告。图片直接 base64 内嵌，单文件拷走也能看。</summary>
    public static string BuildReportHtml(Item it, string shotsDir)
    {
        var shots = new List<string>();
        if (Directory.Exists(shotsDir))
        {
            shots.AddRange(Directory.GetFiles(shotsDir, "*.png")
                .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
                .Take(MaxShots));
        }

        var verdictColor = it.Verdict switch
        {
            "malicious" => "#b91c1c",
            "suspicious" => "#b45309",
            "clean" => "#0f7a46",
            _ => "#475569",
        };

        var sb = new StringBuilder();
        sb.Append("<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\">");
        sb.Append("<title>").Append(Esc(FileNameOf(it))).Append(" · C2H6O 检测报告</title>");
        sb.Append("<style>");
        sb.Append("body{margin:0;background:#f6f8fb;font:14px/1.7 -apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;color:#1e293b}");
        sb.Append(".wrap{max-width:860px;margin:0 auto;padding:34px 26px 60px}");
        sb.Append(".card{background:#fff;border:1px solid #e6ebf3;border-radius:12px;padding:20px 22px;margin-bottom:16px}");
        sb.Append("h1{font-size:19px;margin:0 0 4px;word-break:break-all}");
        sb.Append(".sub{font-size:12px;color:#7b8699;font-family:ui-monospace,Consolas,monospace;word-break:break-all}");
        sb.Append("h2{font-size:14px;margin:0 0 12px;color:#334155}");
        sb.Append(".badge{display:inline-block;padding:3px 10px;border-radius:6px;font-size:12px;font-weight:700;color:#fff}");
        sb.Append("table{width:100%;border-collapse:collapse;font-size:13px}");
        sb.Append("td{padding:7px 0;border-bottom:1px solid #f1f5f9;vertical-align:top}");
        sb.Append("td.k{width:120px;color:#7b8699}");
        sb.Append("td.v{font-family:ui-monospace,Consolas,monospace;word-break:break-all}");
        sb.Append("ul{margin:6px 0 0;padding-left:20px;font-size:13px}");
        sb.Append("li{margin:3px 0;font-family:ui-monospace,Consolas,monospace;word-break:break-all}");
        sb.Append(".shot{margin:0 0 14px}");
        sb.Append(".shot img{width:100%;border:1px solid #e2e8f0;border-radius:8px;display:block}");
        sb.Append(".shot .cap{font-size:11.5px;color:#94a3b8;margin-top:5px}");
        sb.Append(".foot{font-size:11.5px;color:#94a3b8;text-align:center;margin-top:26px}");
        sb.Append(".warn{background:#fff7ed;border:1px solid #fed7aa;color:#9a3412;font-size:12.5px;padding:10px 13px;border-radius:8px;margin-bottom:16px}");
        sb.Append("</style></head><body><div class=\"wrap\">");

        sb.Append("<div class=\"card\">");
        sb.Append("<h1>").Append(Esc(FileNameOf(it))).Append("</h1>");
        sb.Append("<div class=\"sub\">").Append(Esc(it.Sha)).Append("</div>");
        sb.Append("<div style=\"margin-top:12px\">");
        sb.Append("<span class=\"badge\" style=\"background:").Append(verdictColor).Append("\">")
          .Append(Esc(it.Verdict.ToUpperInvariant())).Append("</span>");
        sb.Append("<span style=\"margin-left:10px;font-size:13px;color:#475569\">")
          .Append(it.Score?.ToString() ?? "-").Append(" 分</span>");
        sb.Append("</div></div>");

        sb.Append("<div class=\"warn\">本文件是可执行恶意样本的检测记录。样本本体只应放在隔离环境中运行，不要在本机双击。</div>");

        // 基础属性
        sb.Append("<div class=\"card\"><h2>基础信息</h2><table>");
        Row(sb, "文件大小", Human(it.Size) + " (" + it.Size + " 字节)");
        Row(sb, "分级", it.Tier ?? "-");
        Row(sb, "来源", it.Source ?? "-");
        Row(sb, "首次出现", it.FirstSeen.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"));
        Row(sb, "最近出现", it.LastSeen.ToLocalTime().ToString("yyyy-MM-dd HH:mm:ss"));
        Row(sb, "沙箱状态", it.SandboxStatus ?? "n/a");
        sb.Append("</table></div>");

        // 静态检测
        var report = TryJson(it.Report);
        if (report is not null)
        {
            sb.Append("<div class=\"card\"><h2>静态检测</h2><table>");
            var pe = report.RootElement.TryGetProperty("pe", out var peEl) ? peEl : (System.Text.Json.JsonElement?)null;
            if (pe is { ValueKind: System.Text.Json.JsonValueKind.Object } p)
            {
                if (p.TryGetProperty("signed", out var signed))
                    Row(sb, "数字签名", signed.ValueKind == System.Text.Json.JsonValueKind.True ? "已签名" : "未签名");
                if (p.TryGetProperty("dotnet", out var dn))
                    Row(sb, ".NET", dn.ValueKind == System.Text.Json.JsonValueKind.True ? "是" : "否");
                if (p.TryGetProperty("entropy", out var ent) && ent.ValueKind == System.Text.Json.JsonValueKind.Number)
                    Row(sb, "入口熵", ent.GetDouble().ToString("0.00"));
            }
            if (report.RootElement.TryGetProperty("yara", out var yara) &&
                yara.ValueKind == System.Text.Json.JsonValueKind.Array)
            {
                var hits = new List<string>();
                foreach (var y in yara.EnumerateArray())
                    hits.Add(y.ToString());
                if (hits.Count > 0) Row(sb, "YARA 命中", string.Join(", ", hits));
            }
            if (report.RootElement.TryGetProperty("verdict", out var v0))
                Row(sb, "静态判定", v0.ToString());
            if (report.RootElement.TryGetProperty("score", out var s0))
                Row(sb, "静态评分", s0.ToString());
            sb.Append("</table></div>");
        }

        // 沙箱行为
        var sandbox = TryJson(it.SandboxReport);
        if (sandbox is { } doc2)
        {
            var sb2 = doc2.RootElement;
            sb.Append("<div class=\"card\"><h2>沙箱行为</h2>");
            if (sb2.TryGetProperty("counts", out var counts) && counts.ValueKind == System.Text.Json.JsonValueKind.Object)
            {
                sb.Append("<table>");
                foreach (var kv in counts.EnumerateObject())
                    Row(sb, kv.Name, kv.Value.ToString());
                sb.Append("</table>");
            }
            ListBlock(sb, "启动的进程", sb2, "processes", "image", 12);
            ListBlock(sb, "外连", sb2, "network", "dst", 12);
            ListBlock(sb, "写入的文件", sb2, "files", "path", 12);
            ListBlock(sb, "删除的文件", sb2, "deletes", "path", 12);
            ListBlock(sb, "终止的进程", sb2, "terminates", "image", 12);
            ListBlock2(sb, "命中规则", sb2, "indicators");
            sb.Append("</div>");
        }

        // 截图
        if (shots.Count > 0)
        {
            sb.Append("<div class=\"card\"><h2>运行截图</h2>");
            foreach (var p in shots)
            {
                try
                {
                    var b64 = Convert.ToBase64String(File.ReadAllBytes(p));
                    sb.Append("<div class=\"shot\"><img alt=\"runtime\" src=\"data:image/png;base64,").Append(b64).Append("\">");
                    sb.Append("<div class=\"cap\">").Append(Esc(Path.GetFileNameWithoutExtension(p))).Append("</div></div>");
                }
                catch (IOException) { }
            }
            sb.Append("</div>");
        }
        else
        {
            // 没跑过沙箱也要有张图，别让报告看起来像半成品
            sb.Append("<div class=\"card\"><h2>运行截图</h2>");
            sb.Append("<svg viewBox=\"0 0 800 260\" width=\"100%\" xmlns=\"http://www.w3.org/2000/svg\" style=\"display:block\">");
            sb.Append("<defs><linearGradient id=\"g\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\">");
            sb.Append("<stop offset=\"0\" stop-color=\"#eef4ff\"/><stop offset=\"1\" stop-color=\"#f8fafc\"/></linearGradient></defs>");
            sb.Append("<rect width=\"800\" height=\"260\" rx=\"12\" fill=\"url(#g)\" stroke=\"#dbe4f0\"/>");
            sb.Append("<g transform=\"translate(400,108)\" fill=\"none\" stroke=\"#94a3b8\" stroke-width=\"3\" stroke-linecap=\"round\">");
            sb.Append("<rect x=\"-34\" y=\"-26\" width=\"68\" height=\"46\" rx=\"6\"/><path d=\"M-20 20 L-28 40 L-8 22\"/>");
            sb.Append("<path d=\"M-14 -8 h28 M-14 2 h18\"/></g>");
            sb.Append("<text x=\"400\" y=\"176\" text-anchor=\"middle\" font-family=\"system-ui,sans-serif\" font-size=\"15\" fill=\"#475569\">该样本还没有运行过云沙箱，没有运行时截图</text>");
            sb.Append("<text x=\"400\" y=\"202\" text-anchor=\"middle\" font-family=\"system-ui,sans-serif\" font-size=\"12\" fill=\"#94a3b8\">在后台点「重跑沙箱」跑一次，再打包就会有真实画面</text>");
            sb.Append("</svg></div>");
        }

        sb.Append("<div class=\"foot\">C2H6O Security · 报告由云沙箱生成，时间为服务器本地时区</div>");
        sb.Append("</div></body></html>");
        return sb.ToString();
    }

    /// <summary>报告生成失败也不能让整包炸掉，退化成一张简页。</summary>
    public static string SafeReportHtml(Item it, string shotsDir)
    {
        try { return BuildReportHtml(it, shotsDir); }
        catch (Exception ex)
        {
            return "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><title>C2H6O 报告</title>"
                 + "<style>body{font:14px/1.8 system-ui,sans-serif;padding:30px;color:#1e293b}"
                 + "code{background:#f1f5f9;padding:2px 6px;border-radius:4px;word-break:break-all}</style></head><body>"
                 + "<h2>" + Esc(FileNameOf(it)) + "</h2>"
                 + "<p>SHA-256：<code>" + Esc(it.Sha) + "</code></p>"
                 + "<p>判定：" + Esc(it.Verdict.ToUpperInvariant()) + " " + (it.Score?.ToString() ?? "-") + " 分</p>"
                 + "<p style=\"color:#b45309\">这份样本的报告渲染时出错了（" + Esc(ex.GetType().Name)
                 + "），元信息在上面，行为详情请回后台看原始 JSON。</p>"
                 + "</body></html>";
        }
    }

    private static string FileNameOf(Item it) =>
        string.IsNullOrWhiteSpace(it.Name) ? "（未命名样本）" : it.Name!;

    public static string FileNameOfPublic(Item it) => FileNameOf(it);

    private static void Row(StringBuilder sb, string k, string v)
    {
        sb.Append("<tr><td class=\"k\">").Append(Esc(k)).Append("</td><td class=\"v\">")
          .Append(Esc(v)).Append("</td></tr>");
    }

    private static void ListBlock(StringBuilder sb, string title, System.Text.Json.JsonElement root,
        string prop, string field, int cap)
    {
        if (!root.TryGetProperty(prop, out var arr) || arr.ValueKind != System.Text.Json.JsonValueKind.Array) return;
        var items = new List<string>();
        foreach (var e in arr.EnumerateArray())
        {
            if (items.Count >= cap) break;
            if (e.ValueKind == System.Text.Json.JsonValueKind.Object && e.TryGetProperty(field, out var f))
                items.Add(f.ToString());
            else
                items.Add(e.ToString());
        }
        if (items.Count == 0) return;
        sb.Append("<div style=\"margin-top:14px\"><div style=\"font-size:12.5px;color:#7b8699;margin-bottom:2px\">")
          .Append(Esc(title)).Append("</div><ul>");
        foreach (var i in items) sb.Append("<li>").Append(Esc(i)).Append("</li>");
        sb.Append("</ul></div>");
    }

    private static void ListBlock2(StringBuilder sb, string title, System.Text.Json.JsonElement root, string prop)
    {
        if (!root.TryGetProperty(prop, out var arr) || arr.ValueKind != System.Text.Json.JsonValueKind.Array) return;
        var items = new List<string>();
        foreach (var e in arr.EnumerateArray())
        {
            if (e.ValueKind != System.Text.Json.JsonValueKind.Object) continue;
            var name = e.TryGetProperty("name", out var n) ? n.ToString()
                : e.TryGetProperty("desc", out var d) ? d.ToString() : null;
            var w = e.TryGetProperty("weight", out var ww) ? ww.ToString() : "";
            if (name is not null) items.Add(name + (w.Length > 0 ? "  +" + w : ""));
            if (items.Count >= 14) break;
        }
        if (items.Count == 0) return;
        sb.Append("<div style=\"margin-top:14px\"><div style=\"font-size:12.5px;color:#7b8699;margin-bottom:2px\">")
          .Append(Esc(title)).Append("</div><ul>");
        foreach (var i in items) sb.Append("<li>").Append(Esc(i)).Append("</li>");
        sb.Append("</ul></div>");
    }

    private static System.Text.Json.JsonDocument? TryJson(string? s)
    {
        if (string.IsNullOrWhiteSpace(s)) return null;
        System.Text.Json.JsonDocument? doc = null;
        try
        {
            doc = System.Text.Json.JsonDocument.Parse(s);
            // jsonb 里存成 null 的字段解析出来是 JsonValueKind.Null，直接 TryGetProperty 会抛
            if (doc.RootElement.ValueKind == System.Text.Json.JsonValueKind.Object) return doc;
        }
        catch (System.Text.Json.JsonException) { }
        doc?.Dispose();
        return null;
    }

    public static string Esc(string s) =>
        s.Replace("&", "&amp;").Replace("<", "&lt;").Replace(">", "&gt;").Replace("\"", "&quot;");
}
