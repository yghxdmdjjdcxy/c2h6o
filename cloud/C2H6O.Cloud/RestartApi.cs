using System.Diagnostics;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace C2H6O.Cloud;

public sealed record RestartRequestReq(string? Reason, string? Mode);

/// <summary>
/// VPS 重启台的支撑件：状态文件、服务状态、可缓存的独立控制台页面。
/// 真正的停服/落盘/重启由服务器上的 root 脚本执行（本进程没有也不会拿到 root 权限）：
///   /usr/local/sbin/c2h6o-restart-request   ← systemd path 单元监听 request.json 后拉起
///   /usr/local/sbin/c2h6o-restart           ← 停服 → sync → reboot
///   /usr/local/sbin/c2h6o-restart-resume    ← 开机后把服务按顺序拉起来
/// 应用这边只做三件事：校验 ROOT、写请求、读状态。
/// </summary>
public static class RestartOps
{
    public const string Dir = "/var/lib/c2h6o/restart";
    public static string StatePath => Path.Combine(Dir, "state.json");
    public static string RequestPath => Path.Combine(Dir, "request.json");

    /// <summary>停服顺序即此顺序；拉起时反向（先数据层，再接入层）。</summary>
    public static readonly string[] Services =
    {
        "c2h6o-worker@1", "c2h6o-worker@2", "c2h6o-sandbox", "c2h6o-validator",
        "c2h6o-winvm-relay", "c2h6o-novnc", "c2h6o-cloud", "cloudreve",
        "postgresql", "redis-server",
    };

    /// <summary>重启流水线的十个步骤。前端按这个顺序画，缺的步骤显示为待执行。</summary>
    public static readonly (string Key, string Label)[] Steps =
    {
        ("preflight", "校验请求与运行环境"),
        ("record", "记录原因并落盘"),
        ("stop-data", "停止数据面（worker / 沙箱 / 校验器 / relay / noVNC）"),
        ("stop-api", "停止接入面（cloud API / cloudreve）"),
        ("stop-db", "停止 postgres / redis"),
        ("flush", "刷新文件系统缓冲（sync）"),
        ("reboot", "进入重启"),
        ("boot", "系统启动完成"),
        ("start", "按顺序拉起服务"),
        ("verify", "校验服务与接口"),
    };

    public static bool EnsureDir()
    {
        try
        {
            Directory.CreateDirectory(Dir);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static string ReadStateRaw()
    {
        try
        {
            if (File.Exists(StatePath)) return File.ReadAllText(StatePath);
        }
        catch
        {
            // 读不到就当没有
        }
        return "{}";
    }

    public static long StateMtimeUnix()
    {
        try
        {
            return File.Exists(StatePath)
                ? new DateTimeOffset(File.GetLastWriteTimeUtc(StatePath)).ToUnixTimeSeconds()
                : 0;
        }
        catch
        {
            return 0;
        }
    }

    /// <summary>一次 systemctl is-active 拿全部服务的状态，别起十个进程。</summary>
    public static async Task<Dictionary<string, string>> ServiceStatesAsync()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        try
        {
            var psi = new ProcessStartInfo("/usr/bin/systemctl")
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
            };
            psi.ArgumentList.Add("is-active");
            foreach (var s in Services) psi.ArgumentList.Add(s);

            using var p = Process.Start(psi);
            if (p is null) return map;
            var text = await p.StandardOutput.ReadToEndAsync();
            await p.WaitForExitAsync();
            var lines = text.Split('\n', StringSplitOptions.RemoveEmptyEntries);
            for (var i = 0; i < Services.Length; i++)
                map[Services[i]] = i < lines.Length ? lines[i].Trim() : "unknown";
        }
        catch
        {
            foreach (var s in Services) map[s] = "unknown";
        }
        return map;
    }

    /// <summary>请求里是否有正在跑的流程（避免重复点）。</summary>
    public static bool Busy(out string phase)
    {
        phase = "";
        try
        {
            var raw = ReadStateRaw();
            var node = JsonNode.Parse(raw) as JsonObject;
            phase = node?["phase"]?.GetValue<string>() ?? "";
            var started = node?["requestedAt"]?.GetValue<string>() ?? "";
            if (phase is "queued" or "stopping" or "flushing" or "rebooting" or "booting" or "starting")
            {
                if (DateTimeOffset.TryParse(started, out var t) && DateTimeOffset.Now - t < TimeSpan.FromMinutes(20))
                    return true;
                // 状态卡在中间态超过 20 分钟，认为上次没跑完，允许重新发起
                return false;
            }
        }
        catch
        {
            // 状态文件坏了也不该把 ROOT 挡在外面
        }
        return false;
    }

    /// <summary>写请求文件；root 侧的 path 单元会在 1 秒内接手。</summary>
    public static string WriteRequest(string reason, string mode, string by, string ip)
    {
        EnsureDir();
        var id = DateTime.Now.ToString("yyyyMMdd-HHmmss");
        var body = new JsonObject
        {
            ["id"] = id,
            ["mode"] = mode,
            ["reason"] = reason,
            ["by"] = by,
            ["ip"] = ip,
            ["requestedAt"] = DateTimeOffset.Now.ToString("yyyy-MM-ddTHH:mm:sszzz"),
            ["steps"] = new JsonArray(Steps.Select(s => (JsonNode)new JsonObject
            {
                ["key"] = s.Key,
                ["label"] = s.Label,
            }).ToArray()),
        };
        var tmp = RequestPath + ".tmp";
        File.WriteAllText(tmp, body.ToJsonString(new JsonSerializerOptions { WriteIndented = true }), new UTF8Encoding(false));
        try { File.SetUnixFileMode(tmp, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead); } catch { }
        File.Move(tmp, RequestPath, overwrite: true);
        return id;
    }

    /// <summary>
    /// 生成一份完全自包含的控制台页面：ROOT 先把它整页缓存到本机，
    /// 服务器重启期间页面靠自己的那份副本继续运行（轮询失败就显示离线，回线后自动续上）。
    /// </summary>
    public static string ConsoleHtml(string host, string server, string user, string cachedAt)
    {
        var raw = """
<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="c2h6o-console-ver" content="3">
<title>C2H6O · 服务器重启台（ROOT）</title>
<style>
:root{--bg:#0b1014;--card:#121a20;--line:#1f2b33;--ink:#e6eef2;--ink2:#9fb0ba;--dim:#647884;
  --ok:#35c28f;--warn:#e0a83c;--bad:#e2604f;--acc:#5aa9e6;
  --mono:"SFMono-Regular",Consolas,"Liberation Mono",monospace}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);font:14px/1.7 "PingFang SC","Microsoft YaHei",system-ui,sans-serif}
.wrap{max-width:920px;margin:0 auto;padding:26px 24px 60px}
.top{display:flex;align-items:center;gap:14px;flex-wrap:wrap;padding-bottom:18px;border-bottom:1px solid var(--line)}
.top .logo{width:28px;height:28px;border-radius:8px;background:#1b2730;color:var(--acc);display:flex;
  align-items:center;justify-content:center;font-weight:700;font-size:14px}
.top b{font-weight:600;letter-spacing:.04em}
.top small{color:var(--dim);font-size:11.5px;letter-spacing:.06em}
.sp{flex:1}
.chip{font-size:11.5px;padding:4px 10px;border-radius:999px;border:1px solid var(--line);color:var(--ink2);
  display:inline-flex;align-items:center;gap:6px}
.chip i{width:7px;height:7px;border-radius:50%;background:var(--dim);display:block}
.chip.online i{background:var(--ok)}
.chip.offline i{background:var(--bad)}
.chip.offline{color:#f0b6ac;border-color:#4a2a26}
.meta{margin:18px 0 0;padding:14px 16px;border:1px solid var(--line);border-radius:12px;background:var(--card);
  font-size:12.5px;color:var(--ink2);line-height:1.85}
.meta b{color:var(--ink);font-weight:600}
.meta .k{color:var(--dim);display:inline-block;min-width:74px}
h2{font-size:12px;letter-spacing:.16em;color:var(--dim);margin:28px 0 12px;font-weight:600}
.steps{list-style:none;margin:0;padding:0;border-left:1px solid var(--line);margin-left:7px}
.steps li{position:relative;padding:0 0 16px 24px}
.steps li:before{content:"";position:absolute;left:-5px;top:9px;width:9px;height:9px;border-radius:50%;
  background:var(--bg);border:1.5px solid #33454f}
.steps li.running:before{border-color:var(--acc);background:var(--acc);box-shadow:0 0 0 4px rgba(90,169,230,.16)}
.steps li.ok:before{border-color:var(--ok);background:var(--ok)}
.steps li.fail:before{border-color:var(--bad);background:var(--bad)}
.steps .row{display:flex;gap:10px;align-items:baseline;flex-wrap:wrap}
.steps .t{font-family:var(--mono);font-size:11.5px;color:var(--dim);min-width:62px}
.steps .l{font-size:13.5px;color:var(--ink)}
.steps li.pending .l{color:#5c6f7a}
.steps .note{display:block;margin:3px 0 0 72px;font-size:12px;color:var(--ink2)}
.confirm{margin:26px 0 0;padding:20px;border:1px solid var(--line);border-radius:14px;background:var(--card)}
.confirm h3{margin:0 0 6px;font-size:15px}
.confirm p.tip{margin:0 0 16px;font-size:12.5px;color:var(--ink2);line-height:1.85}
label.f{display:block;font-size:12px;color:var(--dim);margin:14px 0 6px;letter-spacing:.08em}
textarea,input[type=text]{width:100%;background:#0d141a;border:1px solid var(--line);border-radius:9px;
  color:var(--ink);padding:10px 12px;font:13px/1.7 inherit;outline:none}
textarea:focus,input[type=text]:focus{border-color:#2f4a5b}
textarea{min-height:78px;resize:vertical}
.check{display:flex;gap:9px;align-items:flex-start;margin:14px 0 0;font-size:12.5px;color:var(--ink2);line-height:1.7}
.check input{margin:3px 0 0;accent-color:var(--acc)}
.row2{display:flex;gap:12px;flex-wrap:wrap;align-items:center;margin-top:18px}
.btn{appearance:none;border:1px solid var(--line);background:#152028;color:var(--ink);padding:10px 18px;
  border-radius:9px;font-size:13px;cursor:pointer;letter-spacing:.04em}
.btn:hover{border-color:#33505f}
.btn.primary{background:#1d3b4d;border-color:#2b566d;color:#d7ecf7}
.btn.danger{background:#3a1c17;border-color:#642d24;color:#f3c5bb}
.btn:disabled{opacity:.45;cursor:not-allowed}
.btn.ghost{background:transparent}
.msg{margin-top:12px;font-size:12.5px;min-height:18px}
.msg.err{color:#f0a79a}.msg.ok{color:var(--ok)}
.sv{display:grid;grid-template-columns:repeat(2,1fr);gap:8px;margin:0}
.sv div{display:flex;justify-content:space-between;gap:10px;font-size:12.5px;padding:8px 12px;
  border:1px solid var(--line);border-radius:9px;background:var(--card);font-family:var(--mono)}
.sv span.ok{color:var(--ok)}.sv span.bad{color:var(--bad)}.sv span.other{color:var(--warn)}
.log{margin:26px 0 0}
.log pre{margin:0;max-height:220px;overflow:auto;background:#0a0f13;border:1px solid var(--line);
  border-radius:11px;padding:12px 14px;font-family:var(--mono);font-size:11.5px;line-height:1.9;color:#8ea3ae;white-space:pre-wrap}
.foot{margin-top:34px;padding-top:16px;border-top:1px solid var(--line);font-size:11.5px;color:var(--dim);
  display:flex;gap:14px;flex-wrap:wrap;justify-content:space-between}
.foot a{color:var(--ink2);text-decoration:none}
@media(max-width:640px){.sv{grid-template-columns:1fr}.steps .note{margin-left:0}}
</style>
</head>
<body>
<div class="wrap">
  <div class="top">
    <div class="logo">C</div>
    <div><b>服务器重启台</b><br><small>ROOT ONLY · __SERVER__</small></div>
    <div class="sp"></div>
    <span class="chip online" id="link"><i></i><span id="link-t">在线</span></span>
  </div>

  <div class="meta">
    <div><span class="k">本页缓存</span><b>__CACHED_AT__</b> · 已完整保存在这台设备上，重启期间照常看</div>
    <div><span class="k">操作人</span><b>__USER__</b>（超级管理员）</div>
    <div><span class="k">流程</span>停服 → 落盘 → 干净重启 → 自动拉起 → 校验</div>
  </div>

  <h2>本次流水</h2>
  <ul class="steps" id="steps"></ul>

  <div id="status-line" class="msg" style="margin:-4px 0 0"></div>

  <div class="confirm" id="panel">
    <h3>确认重启</h3>
    <p class="tip">这个动作会中断站点与接口，通常 40–90 秒回线。中途不要关这个页面——它已经缓存到本机，服务器不在的时候也不会丢。</p>

    <label class="f" for="reason">这次重启的原因（会记进审计与状态文件，必填，至少 8 字）</label>
    <textarea id="reason" placeholder="例：Cloudflare 回源异常，先干净重启一次排除本机缓冲；已备份 /srv/c2h6o-site"></textarea>

    <div class="check"><input type="checkbox" id="agree"><label for="agree">我确认会中断所有服务，且已确认没有正在跑的备份 / 发布任务</label></div>

    <label class="f" for="word">输入 <b>重启</b> 两个字以继续</label>
    <input type="text" id="word" placeholder="重启" autocomplete="off">

    <div class="check"><input type="checkbox" id="dry"><label for="dry">演练模式：完整走一遍流程并记录每一步，但不停服务、不重启（先用它确认这条链路是通的）</label></div>

    <div class="row2">
      <button class="btn danger" id="go" type="button" disabled>执行重启</button>
      <button class="btn ghost" id="refresh" type="button">刷新状态</button>
      <span class="msg" id="form-msg"></span>
    </div>
  </div>

  <h2>服务状态</h2>
  <div class="sv" id="services"></div>

  <div class="log">
    <h2 style="margin-top:0">本机留存的操作记录</h2>
    <pre id="log">（还没有记录）</pre>
    <div class="row2"><button class="btn ghost" id="export" type="button">导出这份记录</button></div>
  </div>

  <div class="foot">
    <span>C2H6O · restart console · 页面由 /admin/api/restart/console 生成并缓存在本机</span>
    <a href="#" id="back">回到后台</a>
  </div>
</div>

<script>
(function(){
  // 后台走 nginx 反代，应用看到的 scheme 永远是 http；这里只用 Host，
  // scheme 由页面自己决定（blob: 打开时 location.protocol 是 blob:，跟随 https 走，避免混合内容被拦）。
  var HOST = "__HOST__";
  if (!HOST || HOST.charAt(0) === '_' || !HOST) HOST = location.host;   // 兜底：占位符没被替换时用当前页面的主机名
  var SCHEME = (location.protocol === 'http:') ? 'http:' : 'https:';
  var ORIGIN = SCHEME + '//' + HOST;
  document.getElementById('back').href = ORIGIN + '/admin';

  // blob 副本只用于查看：浏览器把它当独立文档，联网请求不保证带得上登录态，实时操作请回同源页面。
  if (location.protocol === 'blob:') {
    var bar = document.createElement('div');
    bar.style.cssText = 'position:fixed;left:0;right:0;bottom:0;z-index:99;background:#2a1d0b;border-top:1px solid #4a3410;color:#f0c98a;font-size:12px;line-height:1.6;padding:9px 14px;text-align:center';
    bar.innerHTML = '这是本机离线副本（只读，可能连不上服务器）。要看实时状态、提交重启，请打开 ' +
      '<a style="color:#7dd3fc;text-decoration:underline" target="_blank" href="' + ORIGIN + '/admin/restart">在线重启台</a>' +
      '；它会把每一步续上。';
    document.body.appendChild(bar);
    document.body.style.paddingBottom = '44px';
  }
  var PLAN = [
    ["preflight","校验请求与运行环境"],
    ["record","记录原因并落盘"],
    ["stop-data","停止数据面（worker / 沙箱 / 校验器 / relay / noVNC）"],
    ["stop-api","停止接入面（cloud API / cloudreve）"],
    ["stop-db","停止 postgres / redis"],
    ["flush","刷新文件系统缓冲（sync）"],
    ["reboot","进入重启"],
    ["boot","系统启动完成"],
    ["start","按顺序拉起服务"],
    ["verify","校验服务与接口"]
  ];
  var LAST = null, FAILS = 0, TIMER = null, BUSY = false;
  var $ = function(id){ return document.getElementById(id); };

  function now(){ var d=new Date(); return d.toTimeString().slice(0,8); }
  function logLine(s){
    var box=$('log');
    if(box.textContent==='（还没有记录）') box.textContent='';
    box.textContent += '[' + now() + '] ' + s + '\n';
    box.scrollTop = box.scrollHeight;
  }
  try {
    var saved = localStorage.getItem('c2h6o.restart.log');
    if(saved) $('log').textContent = saved;
  } catch(e){}

  function persist(){ try{ localStorage.setItem('c2h6o.restart.log', $('log').textContent); }catch(e){} }

  function render(st){
    var steps = (st && st.steps) || [];
    var byKey = {};
    steps.forEach(function(s){ byKey[s.key] = s; });
    var phase = (st && st.phase) || '';
    var html = '';
    PLAN.forEach(function(p){
      var s = byKey[p[0]] || { state:'pending' };
      html += '<li class="' + (s.state||'pending') + '"><div class="row">' +
              '<span class="t">' + (s.at ? s.at : '—') + '</span>' +
              '<span class="l">' + p[1] + '</span></div>' +
              (s.note ? '<span class="note">' + esc(s.note) + '</span>' : '') + '</li>';
    });
    $('steps').innerHTML = html;

    var line = '';
    if(!st || !st.phase){ line = '还没有重启记录。下面填原因后执行即可，第一次建议先勾「演练模式」。'; }
    else if(st.phase==='done'){ line = '已完成：' + (st.finishedAt||'') + ' · 本次为' + (st.mode==='dry-run'?'演练':'真实重启'); }
    else if(st.phase==='failed'){ line = '失败：' + (st.error || st.note || '看流水里的说明'); }
    else { line = '进行中 · 当前阶段：' + phase + (st.mode==='dry-run'?'（演练）':''); }
    $('status-line').textContent = line;
    $('status-line').className = 'msg ' + (st && st.phase==='done' ? 'ok' : (st && st.phase==='failed' ? 'err' : ''));

    var running = phase && ['queued','stopping','flushing','rebooting','booting','starting'].indexOf(phase)>=0;
    $('panel').style.display = running ? 'none' : '';
    $('go').disabled = running || !formOk();
    BUSY = !!running;
  }

  function esc(s){ return String(s==null?'':s).replace(/[&<>]/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;'}[c];}); }

  function drawServices(map){
    var html='';
    Object.keys(map||{}).forEach(function(k){
      var v=map[k];
      var cls = v==='active' ? 'ok' : (v==='inactive'||v==='failed' ? 'bad' : 'other');
      html += '<div><span>' + k + '</span><span class="' + cls + '">' + v + '</span></div>';
    });
    $('services').innerHTML = html || '<div><span>无数据</span><span class="other">—</span></div>';
  }

  function setLink(on, text){
    var el = $('link');
    el.className = 'chip ' + (on ? 'online' : 'offline');
    $('link-t').textContent = text || (on ? '在线' : '离线');
  }

  function poll(){
    var ctl = new AbortController();
    var to = setTimeout(function(){ ctl.abort(); }, 6000);
    fetch(ORIGIN + '/admin/api/restart/state?_=' + Date.now(), { credentials:'include', referrerPolicy:'no-referrer', signal: ctl.signal })
      .then(function(r){
        clearTimeout(to);
        if(r.status === 401) throw new Error('SESSION');
        if(r.status === 403) throw new Error('FORBIDDEN');
        if(!r.ok) throw new Error('HTTP ' + r.status);
        return r.text().then(function(t){
          try { return JSON.parse(t); } catch(e){ throw new Error('BLOCKED'); }
        });
      })
      .then(function(j){
        FAILS = 0; setLink(true, '在线');
        drawServices(j.services || {});
        var st = j.state || {};
        var sig = JSON.stringify(st);
        if(sig !== LAST){
          LAST = sig;
          try{ localStorage.setItem('c2h6o.restart.lastState', sig); }catch(e){}
          render(st);
          (st.steps||[]).forEach(function(s){
            if(s.state==='ok' || s.state==='fail'){
              logLine((s.state==='ok'?'✔ ':'✘ ') + (s.label||s.key) + (s.note?(' · '+s.note):''));
            }
          });
          persist();
        }
        if(st.phase==='done' || st.phase==='failed'){ stop(); }
      })
      .catch(function(e){
        clearTimeout(to);
        var msg = (e && e.message) || '';
        if(msg === 'SESSION'){
          setLink(false, '会话已过期');
          $('status-line').textContent = '登录状态失效了：回后台重新登录，再点「① 缓存重启台到本机」重新存一份。';
          stop();
          return;
        }
        if(msg === 'FORBIDDEN'){
          setLink(false, '无权限');
          $('status-line').textContent = '这个账号不是超级管理员，重启台只给 ROOT 用。';
          stop();
          return;
        }
        if(msg === 'BLOCKED'){
          setLink(false, '被站点拦截');
          $('status-line').textContent = '请求被站点防护或登录页接管了（返回的不是状态数据）。回后台用「② 打开缓存的重启台」重新打开一次。';
          stop();
          return;
        }
        FAILS++;
        setLink(false, '离线 · 第 ' + FAILS + ' 次重试');
        if(FAILS===1) logLine('× 连不上服务器（' + (e && e.message ? e.message : '网络中断') + '），如果正在重启这是正常的，页面会自己续上');
        // 服务器不在的时候不要停，回线后继续
      });
  }

  function start(){
    if(TIMER) return;
    // 先把上一次落在本机的状态画出来，服务器不在时也不至于整页空白
    try{
      var last = localStorage.getItem('c2h6o.restart.lastState');
      if(last){ LAST = last; render(JSON.parse(last)); }
    }catch(e){}
    poll();
    TIMER = setInterval(poll, 2000);
  }
  function stop(){ if(TIMER){ clearInterval(TIMER); TIMER = null; } }

  function formOk(){
    var reason = $('reason').value.trim();
    return reason.length >= 8 && $('agree').checked && $('word').value.trim() === '重启';
  }

  ['reason','word','agree'].forEach(function(id){
    $(id).addEventListener('input', function(){ $('go').disabled = BUSY || !formOk(); });
    $(id).addEventListener('change', function(){ $('go').disabled = BUSY || !formOk(); });
  });

  $('go').onclick = function(){
    if(!formOk()) return;
    var reason = $('reason').value.trim();
    var mode = $('dry').checked ? 'dry-run' : 'restart';
    if(mode==='restart'){
      if(!confirm('确认真的重启这台服务器？所有服务会中断，通常 40–90 秒回线。')) return;
    }
    $('go').disabled = true;
    $('form-msg').className = 'msg';
    $('form-msg').textContent = '提交中…';
    fetch(ORIGIN + '/admin/api/restart/request', {
      method:'POST', credentials:'include', referrerPolicy:'no-referrer',
      headers:{'Content-Type':'application/json'},
      body: JSON.stringify({ reason: reason, mode: mode })
    }).then(function(r){ return r.json().catch(function(){return {};}).then(function(j){
      if(!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
      return j;
    });}).then(function(j){
      $('form-msg').className = 'msg ok';
      $('form-msg').textContent = '已提交（' + (j.id||'') + '），开始执行';
      logLine('提交' + (mode==='dry-run'?'演练':'重启') + '请求：' + reason);
      persist();
      LAST = null; FAILS = 0; start();
    }).catch(function(e){
      $('form-msg').className = 'msg err';
      $('form-msg').textContent = e.message || '提交失败';
      $('go').disabled = false;
    });
  };

  $('refresh').onclick = function(){ LAST=null; poll(); };
  $('export').onclick = function(){
    var blob = new Blob([$('log').textContent], {type:'text/plain;charset=utf-8'});
    var a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'c2h6o-restart-' + new Date().toISOString().slice(0,19).replace(/[:T]/g,'') + '.log';
    a.click();
    setTimeout(function(){ URL.revokeObjectURL(a.href); a.remove(); }, 800);
  };

  logLine('控制台已就绪（本次打开时间），页面为本机缓存副本');
  persist();
  start();
})();
</script>
</body>
</html>
""";
        return raw
            .Replace("__HOST__", host)
            .Replace("__SERVER__", server)
            .Replace("__USER__", user)
            .Replace("__CACHED_AT__", cachedAt);
    }}
