/* C2H6O · 软件 UI 自定义 工作室前端
 * 左侧组件库(内容) → 中间舞台(Canvas 坐标) → 右侧属性(内容/样式/绑定/动作)
 * 保存布局 JSON → 服务端生成完整 XAML + C# → 限 2 核编译 win-x64 单文件 EXE
 */
(function () {
  'use strict';

  var $ = function (id) { return document.getElementById(id); };
  var S = {
    catalog: null, screenByKey: {}, me: null,
    projects: [], projectId: null, name: '', rev: 0,
    layout: { version: 1, name: '', screens: {} },
    screen: 'main.home', sel: null,
    scale: 1, dirty: false, preview: false,
    undo: [], redo: [],
    build: null, pollTimer: null, modalOpen: false, logOpen: false,
    autoSaveTimer: null,
  };

  // ---------------- 小工具 ----------------
  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function snap(v, g) { g = g || 4; return Math.round((Number(v) || 0) / g) * g; }
  function clamp(v, a, b) { return Math.max(a, Math.min(b, v)); }
  function okHex(v) { return /^#[0-9a-fA-F]{6}$/.test(v || ''); }
  function newId() { return 'e' + Date.now().toString(36) + Math.random().toString(36).slice(2, 6); }
  function toast(msg) {
    var t = $('toast'); t.textContent = msg; t.classList.add('show');
    clearTimeout(t._tm); t._tm = setTimeout(function () { t.classList.remove('show'); }, 2200);
  }
  function showGate() {
    $('gate').classList.add('show');
    $('app').hidden = true;
    document.body.classList.remove('sb-live');
  }
  async function api(path, opts) {
    opts = opts || {};
    var init = { method: opts.method || 'GET', headers: {}, credentials: 'same-origin' };
    if (opts.body !== undefined) {
      init.headers['Content-Type'] = 'application/json';
      init.body = JSON.stringify(opts.body);
    }
    var r;
    try { r = await fetch(path, init); } catch (e) { throw new Error('网络开小差了，稍后再试'); }
    var j = null;
    try { j = await r.json(); } catch (e) { }
    if (r.status === 401) { showGate(); throw new Error('没登录'); }
    if (!r.ok) throw new Error((j && (j.error || j.message)) || ('请求失败（' + r.status + '）'));
    return j || {};
  }

  // ---------------- 数据模型 ----------------
  function screenDef(key) { return S.screenByKey[key] || S.catalog.screens[0]; }
  function curScreen() {
    var key = S.screen;
    if (!S.layout.screens[key]) S.layout.screens[key] = { bg: screenDef(key).bg || '#F4F6FA', elements: [] };
    if (!Array.isArray(S.layout.screens[key].elements)) S.layout.screens[key].elements = [];
    return S.layout.screens[key];
  }
  function curEl() {
    var sl = curScreen();
    for (var i = 0; i < sl.elements.length; i++) if (sl.elements[i].id === S.sel) return sl.elements[i];
    return null;
  }
  function normalizeLayout(raw) {
    var l = { version: 1, name: S.name || '我的界面', screens: {} };
    if (raw && typeof raw === 'object') {
      if (raw.name) l.name = raw.name;
      var sc = raw.screens || {};
      Object.keys(sc).forEach(function (k) {
        var v = sc[k];
        if (!v || !Array.isArray(v.elements)) return;
        l.screens[k] = { bg: (typeof v.bg === 'string' && okHex(v.bg)) ? v.bg : (screenDef(k).bg || '#F4F6FA'), elements: v.elements.filter(function (e) {
          return e && typeof e === 'object' && typeof e.type === 'string';
        }).map(function (e) {
          var o = { id: e.id || newId(), type: e.type, x: +e.x || 0, y: +e.y || 0, w: +e.w || 0, h: +e.h || 0, props: e.props && typeof e.props === 'object' ? e.props : {} };
          if (e.bind) o.bind = e.bind;
          if (e.action && e.action.kind && e.action.kind !== 'none') o.action = e.action;
          return o;
        }) };
      });
    }
    return l;
  }
  // ---------------- 初始框架（新项目自带的首页骨架，配色照搬真实客户端） ----------------
  var C = {
    ink: '#1B2130', dim: '#8792A6', faint: '#AAB3C2', accent: '#2F6BEA', soft: '#EAF1FE',
    card: '#FFFFFF', line: '#E6EAF0', bg: '#F4F6FA', soft2: '#F7F9FC', good: '#24A06A', bad: '#D6453D', warn: '#C98A16'
  };

  function starterHome() {
    var n = 0;
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      return e;
    }
    var els = [];
    /* ---- 左侧栏 ---- */
    els.push(E('panel', 0, 0, 184, 760, { title: '', bg: C.card, border: C.line, radius: 0 }));
    els.push(E('icon', 18, 15, 24, 24, { glyph: '\ue72e', size: 20, color: C.accent }));
    els.push(E('text', 48, 12, 120, 22, { text: 'C2H6O', size: 15, bold: true, color: C.ink, align: 'left' }));
    els.push(E('text', 48, 34, 120, 16, { text: '用户态实时防护', size: 10, color: C.dim, align: 'left' }));
    els.push(E('divider', 18, 62, 148, 1, { color: '#EEF1F6' }));
    var nav = [
      ['\ue80f', '首页', 'click:NavHome', true],
      ['\ue721', '扫描', 'click:NavScan', false],
      ['\ue7ba', '待决', 'click:NavVerdict', false],
      ['\ue72e', '隔离区', 'click:NavQuarantine', false],
      ['\ue81c', '历史', 'click:NavHistory', false],
      ['\ue713', '策略', 'click:NavPolicy', false],
      ['\ue90f', '工具与病毒库', 'click:NavTools', false]
    ];
    nav.forEach(function (it, i) {
      els.push(E('button', 12, 84 + i * 42, 160, 36, {
        text: it[1], icon: it[0], size: 13,
        bg: it[3] ? C.soft : C.card, fg: it[3] ? C.accent : '#3b475c',
        border: it[3] ? C.soft : C.card, radius: 10
      }, '', it[2]));
    });
    els.push(E('divider', 18, 640, 148, 1, { color: '#EEF1F6' }));
    els.push(E('badge', 14, 656, 156, 26, { text: '引擎在线', bg: C.bg, fg: '#5B6880', dot: 'none', size: 11 }, 'txt:RailEngineText'));
    els.push(E('badge', 14, 690, 156, 26, { text: '服务在线', bg: C.bg, fg: '#5B6880', dot: 'none', size: 11 }, 'txt:RailServiceText'));
    els.push(E('text', 18, 728, 140, 16, { text: 'v0.6.2', size: 10.5, color: C.faint, align: 'left' }, 'txt:RailVersionText'));

    /* ---- 标题栏右侧 ---- */
    els.push(E('badge', 936, 10, 108, 24, { text: 'audit', bg: '#FDF4E2', fg: C.warn, dot: 'none', size: 11 }, 'txt:ModePillText'));
    els.push(E('button', 1056, 8, 34, 28, { text: '', icon: '\ue921', size: 10, bg: C.card, fg: '#5B6880', border: C.card, radius: 6 }, '', 'win.minimize'));
    els.push(E('button', 1092, 8, 34, 28, { text: '', icon: '\ue922', size: 10, bg: C.card, fg: '#5B6880', border: C.card, radius: 6 }, '', 'win.maximize'));
    els.push(E('button', 1128, 8, 34, 28, { text: '', icon: '\ue8bb', size: 10, bg: C.card, fg: '#5B6880', border: C.card, radius: 6 }, '', 'win.close'));

    /* ---- 顶部防护状态卡 ---- */
    els.push(E('panel', 204, 64, 952, 184, { title: '', bg: C.card, border: C.line, radius: 16 }));
    els.push(E('icon', 232, 96, 64, 64, { glyph: '\ue72e', size: 48, color: C.accent }));
    els.push(E('text', 314, 92, 440, 32, { text: '正在连接策略服务…', size: 22, bold: true, color: C.ink, align: 'left' }, 'txt:HeroTitle'));
    els.push(E('text', 314, 128, 520, 34, { text: '读取防护与服务状态', size: 12, color: C.dim, align: 'left' }, 'txt:HeroSubtitle'));
    els.push(E('badge', 314, 170, 124, 24, { text: '引擎 —', bg: C.bg, fg: '#5B6880', dot: 'none', size: 11 }, 'txt:HeroEngineText'));
    els.push(E('badge', 446, 170, 124, 24, { text: '服务 离线', bg: C.bg, fg: '#5B6880', dot: 'none', size: 11 }, 'txt:HeroServiceText'));
    els.push(E('text', 582, 173, 76, 20, { text: 'v0.6.2', size: 10.5, color: C.faint, align: 'left' }, 'txt:VersionText'));
    els.push(E('text', 314, 204, 520, 18, { text: '规则 / 模型 / 云查 / 沙箱', size: 11, color: C.dim, align: 'left' }, 'txt:ProtectionLine'));
    els.push(E('text', 900, 88, 96, 42, { text: '—', size: 30, bold: true, color: C.ink, align: 'right' }, 'txt:HeroScoreText'));
    els.push(E('text', 1002, 96, 60, 16, { text: '/ 100', size: 11, color: C.dim, align: 'left' }, 'txt:HeroScoreLabel'));
    els.push(E('text', 1002, 114, 64, 16, { text: '防护能力', size: 11, color: C.dim, align: 'left' }));
    els.push(E('text', 900, 146, 60, 28, { text: '0', size: 20, bold: true, color: C.ink, align: 'right' }, 'txt:StatEvents'));
    els.push(E('text', 900, 176, 60, 16, { text: '事件', size: 10, color: C.dim, align: 'right' }));
    els.push(E('text', 976, 146, 60, 28, { text: '0', size: 20, bold: true, color: C.bad, align: 'right' }, 'txt:StatBlocked'));
    els.push(E('text', 976, 176, 60, 16, { text: '已阻断', size: 10, color: C.dim, align: 'right' }));
    els.push(E('text', 1052, 146, 60, 28, { text: '0', size: 20, bold: true, color: C.warn, align: 'right' }, 'txt:StatPending'));
    els.push(E('text', 1052, 176, 60, 16, { text: '待裁决', size: 10, color: C.dim, align: 'right' }));

    /* ---- 两个快捷入口 ---- */
    els.push(E('button', 204, 262, 468, 64, { text: '快速查杀', icon: '\ue721', size: 14, bg: C.card, fg: C.ink, border: C.line, radius: 14 }, '', 'click:NavScan'));
    els.push(E('button', 688, 262, 468, 64, { text: '重新读取事件', icon: '\ue72c', size: 14, bg: C.card, fg: C.ink, border: C.line, radius: 14 }, '', 'content:重新读取'));

    /* ---- 实时事件卡 ---- */
    els.push(E('panel', 204, 342, 952, 384, { title: '', bg: C.card, border: C.line, radius: 16 }));
    els.push(E('text', 228, 358, 90, 24, { text: '实时事件', size: 14.5, bold: true, color: C.ink, align: 'left' }));
    els.push(E('text', 318, 362, 260, 18, { text: '事件会实时出现在这里', size: 11, color: C.dim, align: 'left' }, 'txt:HomeEventHint'));
    els.push(E('button', 1070, 356, 62, 28, { text: '刷新', icon: '', size: 11, bg: C.card, fg: '#5B6880', border: C.line, radius: 8 }, '', 'content:重新读取'));
    els.push(E('divider', 228, 392, 904, 1, { color: '#EEF1F6' }));
    els.push(E('list', 228, 402, 904, 306, { bg: 'transparent' }, 'list:EventList'));

    return { bg: C.bg, elements: els };
  }


  /* ================= 其余 15 个屏幕的初始框架 ================= */
  function starterChrome(E, activeKey) {
    var els = [];
    els.push(E('panel', 0, 0, 184, 760, { title: '', bg: C.card, border: C.line, radius: 0 }));
    els.push(E('icon', 18, 15, 24, 24, { glyph: '\ue72e', size: 20, color: C.accent }));
    els.push(E('text', 48, 12, 120, 22, { text: 'C2H6O', size: 15, bold: true, color: C.ink, align: 'left' }));
    els.push(E('text', 48, 34, 120, 16, { text: '用户态实时防护', size: 10, color: C.dim, align: 'left' }));
    els.push(E('divider', 18, 62, 148, 1, { color: '#EEF1F6' }));
    var nav = [
      ['\ue80f', '首页', 'click:NavHome', 'main.home'],
      ['\ue721', '扫描', 'click:NavScan', 'main.scan'],
      ['\ue7ba', '待决', 'click:NavVerdict', 'main.verdict'],
      ['\ue72e', '隔离区', 'click:NavQuarantine', 'main.quarantine'],
      ['\ue81c', '历史', 'click:NavHistory', 'main.history'],
      ['\ue713', '策略', 'click:NavPolicy', 'main.policy'],
      ['\ue90f', '工具与病毒库', 'click:NavTools', 'main.tools']
    ];
    nav.forEach(function (it, i) {
      var on = it[3] === activeKey;
      els.push(E('button', 12, 84 + i * 42, 160, 36, {
        text: it[1], icon: it[0], size: 13,
        bg: on ? C.soft : C.card, fg: on ? C.accent : '#3b475c',
        border: on ? C.soft : C.card, radius: 10
      }, '', it[2]));
    });
    els.push(E('divider', 18, 640, 148, 1, { color: '#EEF1F6' }));
    els.push(E('badge', 14, 656, 156, 26, { text: '引擎在线', bg: C.bg, fg: '#5B6880', dot: 'none', size: 11 }, 'txt:RailEngineText'));
    els.push(E('badge', 14, 690, 156, 26, { text: '服务在线', bg: C.bg, fg: '#5B6880', dot: 'none', size: 11 }, 'txt:RailServiceText'));
    els.push(E('text', 18, 728, 140, 16, { text: 'v0.6.2', size: 10.5, color: C.faint, align: 'left' }, 'txt:RailVersionText'));
    els.push(E('badge', 936, 10, 108, 24, { text: 'audit', bg: '#FDF4E2', fg: C.warn, dot: 'none', size: 11 }, 'txt:ModePillText'));
    els.push(E('button', 1056, 8, 34, 28, { text: '', icon: '\ue921', size: 10, bg: C.card, fg: '#5B6880', border: C.card, radius: 6 }, '', 'win.minimize'));
    els.push(E('button', 1092, 8, 34, 28, { text: '', icon: '\ue922', size: 10, bg: C.card, fg: '#5B6880', border: C.card, radius: 6 }, '', 'win.maximize'));
    els.push(E('button', 1128, 8, 34, 28, { text: '', icon: '\ue8bb', size: 10, bg: C.card, fg: '#5B6880', border: C.card, radius: 6 }, '', 'win.close'));
    return els;
  }

  function starterScan() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    els = els.concat(starterChrome(E, 'main.scan'));
    E('text', 204, 60, 200, 30, { text: '扫描', size: 20, bold: true, color: C.ink, align: 'left' });
    E('text', 204, 94, 420, 18, { text: '选择一种扫描方式', size: 12, color: C.dim, align: 'left' });
    E('button', 204, 124, 224, 50, { text: '扫描单个文件', icon: '\ue8a5', size: 13, bg: C.card, fg: C.ink, border: C.line, radius: 12 }, '', 'content:扫描单个文件');
    E('button', 446, 124, 224, 50, { text: '扫描目录', icon: '\ue8b7', size: 13, bg: C.card, fg: C.ink, border: C.line, radius: 12 }, '', 'content:扫描目录');
    E('button', 688, 124, 224, 50, { text: '全盘扫描', icon: '\ue7f4', size: 13, bg: C.card, fg: C.ink, border: C.line, radius: 12 }, '', 'content:全盘扫描');
    E('button', 930, 124, 226, 50, { text: '快速查杀', icon: '\ue721', size: 13, bg: C.accent, fg: '#FFFFFF', border: C.accent, radius: 12 }, '', 'click:ScanStartButton');
    E('panel', 204, 190, 952, 176, { title: '', bg: C.card, border: C.line, radius: 16 });
    E('text', 228, 206, 120, 16, { text: '扫描进度', size: 11, color: C.dim, align: 'left' });
    E('text', 228, 226, 120, 42, { text: '0%', size: 28, bold: true, color: C.ink, align: 'left' }, 'txt:ScanPercentText');
    E('text', 342, 240, 260, 20, { text: '尚未开始', size: 12, color: C.dim, align: 'left' }, 'txt:ScanPhaseText');
    E('progress', 228, 280, 440, 10, { color: C.accent, track: C.line }, 'txt:ScanPercentText');
    E('text', 228, 302, 440, 18, { text: '点右上角开始一次快速查杀', size: 11, color: C.dim, align: 'left' }, 'txt:ScanDetailText');
    E('badge', 700, 226, 124, 28, { text: '恶意 0', bg: C.badSoft, fg: C.bad, dot: 'none', size: 11 }, 'txt:ScanMaliciousText');
    E('badge', 836, 226, 124, 28, { text: '可疑 0', bg: C.warnSoft, fg: C.warn, dot: 'none', size: 11 }, 'txt:ScanSuspiciousText');
    E('badge', 972, 226, 124, 28, { text: '规则命中 0', bg: C.bg, fg: '#5B6880', dot: 'none', size: 11 }, 'txt:ScanRuleText');
    E('badge', 700, 262, 124, 28, { text: '模型标记 0', bg: C.bg, fg: '#5B6880', dot: 'none', size: 11 }, 'txt:ScanMlText');
    E('badge', 836, 262, 124, 28, { text: '缓存跳过 0', bg: C.bg, fg: '#5B6880', dot: 'none', size: 11 }, 'txt:ScanCacheText');
    E('badge', 972, 262, 124, 28, { text: '用时 —', bg: C.bg, fg: '#5B6880', dot: 'none', size: 11 }, 'txt:ScanElapsedText');
    E('badge', 700, 302, 140, 28, { text: '已扫描 0 / 0', bg: C.soft, fg: C.accent, dot: 'none', size: 11 }, 'txt:ScanIndexText');
    E('text', 848, 306, 284, 18, { text: '', size: 11, color: C.dim, align: 'right' }, 'txt:ScanFileText');
    E('panel', 204, 382, 952, 344, { title: '', bg: C.card, border: C.line, radius: 16 });
    E('text', 228, 398, 100, 22, { text: '本次命中', size: 14.5, bold: true, color: C.ink, align: 'left' });
    E('text', 328, 402, 300, 18, { text: '只有可疑和恶意会列在这里', size: 11, color: C.dim, align: 'left' }, 'txt:ScanFindingsHint');
    E('divider', 228, 430, 904, 1, { color: '#EEF1F6' });
    E('list', 228, 440, 904, 266, { bg: 'transparent' }, 'list:ScanFindings');
    E('text', 228, 698, 400, 18, { text: '还没有命中。', size: 11, color: C.dim, align: 'left' }, 'txt:ScanEmpty');
    return { bg: C.bg, elements: els };
  }

  function starterVerdict() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    els = els.concat(starterChrome(E, 'main.verdict'));
    E('text', 204, 60, 200, 30, { text: '判定', size: 20, bold: true, color: C.ink, align: 'left' });
    E('text', 204, 94, 620, 18, { text: '等待策略服务状态…', size: 12, color: C.dim, align: 'left' }, 'txt:VerdictSubtitle');
    E('panel', 204, 128, 952, 596, { title: '', bg: C.card, border: C.line, radius: 16 });
    E('list', 228, 148, 904, 514, { bg: 'transparent' }, 'list:PendingList');
    E('text', 228, 680, 600, 20, { text: '当前没有需要裁决的文件。', size: 11.5, color: C.dim, align: 'left' }, 'txt:EmptyPending');
    return { bg: C.bg, elements: els };
  }

  function starterQuarantine() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    els = els.concat(starterChrome(E, 'main.quarantine'));
    E('text', 204, 60, 200, 30, { text: '隔离区', size: 20, bold: true, color: C.ink, align: 'left' });
    E('text', 204, 94, 620, 18, { text: '等待策略服务状态…', size: 12, color: C.dim, align: 'left' }, 'txt:QuarantineSubtitle');
    E('button', 948, 64, 96, 34, { text: '重新扫描', icon: '\ue72c', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'content:重新扫描');
    E('button', 1052, 64, 104, 34, { text: '一键消毒', icon: '\ue72e', size: 12, bg: C.accent, fg: '#FFFFFF', border: C.accent, radius: 10 }, '', 'content:一键消毒');
    E('panel', 204, 128, 952, 596, { title: '', bg: C.card, border: C.line, radius: 16 });
    E('list', 228, 148, 904, 514, { bg: 'transparent' }, 'list:QuarantineList');
    E('text', 228, 680, 500, 20, { text: '隔离区为空。', size: 11.5, color: C.dim, align: 'left' }, 'txt:EmptyQuarantine');
    return { bg: C.bg, elements: els };
  }

  function starterHistory() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    els = els.concat(starterChrome(E, 'main.history'));
    E('text', 204, 60, 200, 30, { text: '历史', size: 20, bold: true, color: C.ink, align: 'left' });
    E('text', 204, 94, 620, 18, { text: '只在本机留档，可查询，不提供导出', size: 12, color: C.dim, align: 'left' }, 'txt:HistorySubtitle');
    E('input', 204, 126, 420, 38, { text: '名字 / 路径 / 哈希', bg: C.card, fg: C.ink, border: C.line, radius: 10 }, 'in:HistorySearch');
    E('button', 636, 126, 76, 38, { text: '查询', icon: '\ue721', size: 12, bg: C.accent, fg: '#FFFFFF', border: C.accent, radius: 10 }, '', 'content:查询');
    E('panel', 204, 180, 952, 544, { title: '', bg: C.card, border: C.line, radius: 16 });
    E('text', 228, 196, 100, 22, { text: '命中记录', size: 14.5, bold: true, color: C.ink, align: 'left' });
    E('text', 328, 200, 220, 18, { text: '0 条', size: 11, color: C.dim, align: 'left' }, 'txt:HistoryCountText');
    E('divider', 228, 228, 904, 1, { color: '#EEF1F6' });
    E('list', 228, 238, 904, 452, { bg: 'transparent' }, 'list:HistoryList');
    E('text', 228, 696, 500, 18, { text: '还没有记录。', size: 11, color: C.dim, align: 'left' }, 'txt:HistoryEmpty');
    return { bg: C.bg, elements: els };
  }

  function starterPolicy() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    els = els.concat(starterChrome(E, 'main.policy'));
    E('text', 204, 60, 200, 30, { text: '策略', size: 20, bold: true, color: C.ink, align: 'left' });
    E('text', 204, 94, 520, 18, { text: '开关直接写回策略服务，切换即生效', size: 12, color: C.dim, align: 'left' });
    E('text', 700, 72, 230, 20, { text: '', size: 11, color: C.dim, align: 'right' }, 'txt:SettingsStatus');
    E('button', 1056, 64, 100, 34, { text: '保存', icon: '\ue74e', size: 12, bg: C.accent, fg: '#FFFFFF', border: C.accent, radius: 10 }, '', 'content:保存');
    E('panel', 204, 128, 600, 340, { title: '', bg: C.card, border: C.line, radius: 16 });
    E('text', 228, 144, 200, 22, { text: '防护开关', size: 14.5, bold: true, color: C.ink, align: 'left' });
    var toggles = [
      ['实时处置', 'click:ModeToggle'],
      ['自动沙箱', 'click:SandboxToggle'],
      ['Defender 预扫', 'click:PreScanToggle'],
      ['机器学习判定', 'click:MlToggle'],
      ['回滚保护', 'click:RollbackToggle']
    ];
    toggles.forEach(function (t, i) {
      E('button', 228, 180 + i * 54, 552, 44, { text: t[0], icon: '\ue713', size: 13, bg: C.soft2, fg: C.ink, border: C.line, radius: 10 }, '', t[1]);
    });
    E('panel', 204, 484, 600, 240, { title: '', bg: C.card, border: C.line, radius: 16 });
    E('text', 228, 500, 200, 22, { text: '引擎与规则', size: 14.5, bold: true, color: C.ink, align: 'left' });
    E('text', 228, 534, 100, 18, { text: '规则引擎', size: 11, color: C.dim, align: 'left' });
    E('badge', 320, 530, 120, 26, { text: '0 条', bg: C.soft, fg: C.accent, dot: 'none', size: 11 }, 'txt:RuleChipText');
    E('text', 460, 534, 100, 18, { text: '已知良好缓存', size: 11, color: C.dim, align: 'left' });
    E('badge', 568, 530, 120, 26, { text: '0 个', bg: C.soft, fg: C.accent, dot: 'none', size: 11 }, 'txt:CacheChipText');
    E('text', 228, 566, 552, 18, { text: 'YARA 子集规则', size: 11, color: C.dim, align: 'left' }, 'txt:RuleCaption');
    E('text', 228, 592, 552, 18, { text: '基线模型参与打分', size: 11, color: C.dim, align: 'left' }, 'txt:MlCaption');
    E('badge', 228, 624, 160, 28, { text: '引擎 —', bg: C.bg, fg: '#5B6880', dot: 'none', size: 11 }, 'txt:EngineChipText');
    E('text', 400, 630, 380, 18, { text: '修改后点右上角保存，立即写回策略服务', size: 11, color: C.dim, align: 'left' });
    E('panel', 820, 128, 336, 596, { title: '', bg: C.card, border: C.line, radius: 16 });
    E('text', 844, 144, 200, 22, { text: '裁决与回滚', size: 14.5, bold: true, color: C.ink, align: 'left' });
    E('text', 844, 182, 180, 18, { text: '裁决等待时间', size: 11, color: C.dim, align: 'left' });
    E('input', 844, 206, 120, 38, { text: '30', bg: C.card, fg: C.ink, border: C.line, radius: 10 }, 'in:TimeoutBox');
    E('text', 976, 216, 150, 18, { text: '秒 · 超时按阻止处理', size: 11, color: C.dim, align: 'left' });
    E('text', 844, 268, 288, 80, { text: '', size: 11.5, color: C.dim, align: 'left' }, 'txt:RollbackCaption');
    E('text', 844, 684, 288, 18, { text: '更多策略项将在后续版本开放', size: 10.5, color: C.faint, align: 'left' });
    return { bg: C.bg, elements: els };
  }

  function starterTools() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    els = els.concat(starterChrome(E, 'main.tools'));
    E('text', 204, 60, 200, 30, { text: '工具', size: 20, bold: true, color: C.ink, align: 'left' });
    E('text', 204, 94, 420, 18, { text: '日志、目录与服务信息', size: 12, color: C.dim, align: 'left' });
    E('panel', 204, 128, 604, 330, { title: '', bg: C.card, border: C.line, radius: 16 });
    E('text', 228, 144, 200, 22, { text: '病毒库', size: 14.5, bold: true, color: C.ink, align: 'left' });
    E('text', 228, 180, 50, 18, { text: '版本', size: 11, color: C.dim, align: 'left' });
    E('text', 288, 178, 280, 22, { text: '读取中', size: 14, bold: true, color: C.ink, align: 'left' }, 'txt:DefsVersionText');
    E('text', 228, 214, 556, 48, { text: '更新包经 RSA 签名并校验 SHA-256，装进来的是纯数据，不会执行库里的任何代码。', size: 11, color: C.dim, align: 'left' }, 'txt:DefsCaption');
    E('button', 228, 292, 124, 38, { text: '检查更新', icon: '\ue72c', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'click:DefsCheckBtn');
    E('button', 364, 292, 136, 38, { text: '下载并安装', icon: '\ue896', size: 12, bg: C.accent, fg: '#FFFFFF', border: C.accent, radius: 10 }, '', 'click:DefsInstallBtn');
    E('panel', 204, 474, 604, 250, { title: '', bg: C.card, border: C.line, radius: 16 });
    E('text', 228, 490, 200, 22, { text: '日志与目录', size: 14.5, bold: true, color: C.ink, align: 'left' });
    E('button', 228, 528, 264, 44, { text: '打开隔离区目录', icon: '\ue8b7', size: 12, bg: C.soft2, fg: C.ink, border: C.line, radius: 10 });
    E('button', 512, 528, 264, 44, { text: '打开数据目录', icon: '\ue8b7', size: 12, bg: C.soft2, fg: C.ink, border: C.line, radius: 10 });
    E('button', 228, 584, 264, 44, { text: '查看服务日志', icon: '\ue81c', size: 12, bg: C.soft2, fg: C.ink, border: C.line, radius: 10 });
    E('button', 512, 584, 264, 44, { text: '导出当前事件', icon: '\ue74e', size: 12, bg: C.soft2, fg: C.ink, border: C.line, radius: 10 });
    E('panel', 824, 128, 332, 596, { title: '', bg: C.card, border: C.line, radius: 16 });
    E('text', 848, 144, 200, 22, { text: '关于', size: 14.5, bold: true, color: C.ink, align: 'left' });
    E('text', 848, 182, 284, 440, { text: 'C2H6O 用户态实时防护', size: 12, color: C.dim, align: 'left' }, 'txt:AboutText');
    E('text', 848, 684, 284, 18, { text: 'C2H6O Endpoint Security', size: 10.5, color: C.faint, align: 'left' });
    return { bg: C.bg, elements: els };
  }

  function starterDecision() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    E('panel', 0, 0, 680, 520, { title: '', bg: '#FFFFFF', border: C.line, radius: 0 });
    E('icon', 24, 22, 36, 36, { glyph: '\ue83d', size: 26, color: C.warn });
    E('text', 72, 20, 360, 28, { text: '等待你的决定', size: 16, bold: true, color: C.ink, align: 'left' }, 'txt:FileNameText');
    E('badge', 520, 22, 136, 28, { text: '15s', bg: C.warnSoft, fg: C.warn, dot: 'none', size: 12 }, 'txt:CountdownText');
    E('text', 24, 66, 50, 18, { text: '路径', size: 11, color: C.dim, align: 'left' });
    E('text', 24, 86, 632, 20, { text: 'C:\\Users\\…\\Downloads\\setup.exe', size: 11, color: C.ink, align: 'left' }, 'txt:PathText');
    E('panel', 24, 118, 632, 244, { title: '', bg: C.soft2, border: C.line, radius: 12 });
    E('text', 40, 132, 120, 18, { text: '判定理由', size: 11, color: C.dim, align: 'left' });
    E('list', 40, 154, 600, 112, { bg: 'transparent' }, 'list:ReasonList');
    E('text', 40, 274, 120, 18, { text: '沙箱输出', size: 11, color: C.dim, align: 'left' });
    E('text', 40, 294, 600, 52, { text: '沙箱尚未返回输出', size: 11, color: C.dim, align: 'left' }, 'txt:SandboxOutputText');
    E('text', 24, 374, 80, 22, { text: '分数', size: 11, color: C.dim, align: 'left' });
    E('text', 72, 372, 80, 24, { text: '—', size: 13, bold: true, color: C.ink, align: 'left' }, 'txt:ScoreText');
    E('text', 168, 374, 488, 20, { text: 'SHA-256 —', size: 11, color: C.dim, align: 'left' }, 'txt:HashText');
    E('button', 24, 452, 142, 42, { text: '继续观察', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'content:继续观察');
    E('button', 182, 452, 142, 42, { text: '始终允许', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'content:始终允许');
    E('button', 340, 452, 142, 42, { text: '仅本次', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'content:仅本次');
    E('button', 498, 452, 158, 42, { text: '阻止', icon: '\ue72e', size: 12, bg: C.bad, fg: '#FFFFFF', border: C.bad, radius: 10 }, '', 'content:阻止');
    return { bg: '#F4F6FA', elements: els };
  }

  function starterDeepcheck() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    E('panel', 0, 0, 520, 600, { title: '', bg: '#FFFFFF', border: C.line, radius: 0 });
    E('text', 24, 22, 200, 28, { text: '深度检查', size: 17, bold: true, color: C.ink, align: 'left' });
    E('button', 476, 12, 32, 28, { text: '', icon: '\ue8bb', size: 10, bg: '#FFFFFF', fg: '#5B6880', border: '#FFFFFF', radius: 6 }, '', 'win.close');
    E('text', 24, 62, 472, 56, { text: '正在读取深度检查结果…', size: 12, color: C.ink, align: 'left' }, 'txt:BodyText');
    E('panel', 24, 132, 472, 164, { title: '', bg: C.soft2, border: C.line, radius: 12 });
    E('text', 40, 146, 72, 18, { text: '判定详情', size: 10.5, color: C.dim, align: 'left' });
    E('text', 116, 146, 364, 18, { text: '—', size: 11, color: C.ink, align: 'left' }, 'txt:VerdictDetail');
    E('text', 40, 176, 72, 18, { text: '云端详情', size: 10.5, color: C.dim, align: 'left' });
    E('text', 116, 176, 364, 18, { text: '—', size: 11, color: C.ink, align: 'left' }, 'txt:CloudDetail');
    E('text', 40, 212, 72, 18, { text: '路径详情', size: 10.5, color: C.dim, align: 'left' });
    E('text', 116, 212, 364, 20, { text: '—', size: 11, color: C.ink, align: 'left' }, 'txt:PathDetail');
    E('text', 40, 242, 72, 18, { text: '哈希详情', size: 10.5, color: C.dim, align: 'left' });
    E('text', 116, 242, 364, 20, { text: '—', size: 11, color: C.ink, align: 'left' }, 'txt:HashDetail');
    E('button', 24, 312, 148, 34, { text: '展开 / 收起详情', size: 11.5, bg: C.soft2, fg: C.ink, border: C.line, radius: 9 }, '', 'click:DetailsToggle');
    E('button', 184, 312, 132, 34, { text: '复制文件哈希', size: 11.5, bg: C.soft2, fg: C.ink, border: C.line, radius: 9 }, '', 'content:复制文件哈希');
    E('button', 328, 312, 168, 34, { text: '查看判定详情', size: 11.5, bg: C.soft2, fg: C.ink, border: C.line, radius: 9 }, '', 'content:查看判定详情');
    E('button', 24, 480, 128, 38, { text: '更多选项', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'click:MoreBtn');
    E('button', 164, 480, 116, 38, { text: '立即关闭', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'click:CloseCountdown');
    E('button', 372, 480, 124, 38, { text: '打开隔离区', size: 12, bg: C.accent, fg: '#FFFFFF', border: C.accent, radius: 10 }, '', 'content:打开隔离区');
    return { bg: '#F4F6FA', elements: els };
  }

  function starterNotice() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    E('panel', 0, 0, 520, 500, { title: '', bg: '#FFFFFF', border: C.line, radius: 0 });
    E('button', 476, 12, 32, 28, { text: '', icon: '\ue8bb', size: 10, bg: '#FFFFFF', fg: '#5B6880', border: '#FFFFFF', radius: 6 }, '', 'win.close');
    E('icon', 24, 28, 40, 40, { glyph: '\ue783', size: 30, color: C.accent });
    E('text', 24, 84, 472, 30, { text: '提示', size: 18, bold: true, color: C.ink, align: 'left' }, 'txt:HeadlineText');
    E('text', 24, 122, 472, 18, { text: '作用范围：本机', size: 11, color: C.dim, align: 'left' }, 'txt:ScopeText');
    E('text', 24, 150, 472, 84, { text: '这里显示通知正文。', size: 13, color: C.ink, align: 'left' }, 'txt:BodyText');
    E('panel', 24, 250, 472, 110, { title: '', bg: C.soft2, border: C.line, radius: 12 });
    E('text', 40, 264, 440, 84, { text: '这里显示补充详情。', size: 11, color: C.dim, align: 'left' }, 'txt:DetailText');
    E('button', 256, 430, 108, 38, { text: '取消', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'click:SecondaryButton');
    E('button', 376, 430, 120, 38, { text: '知道了', size: 12, bg: C.accent, fg: '#FFFFFF', border: C.accent, radius: 10 }, '', 'click:PrimaryButton');
    return { bg: '#F4F6FA', elements: els };
  }

  function starterOnboarding() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    E('panel', 0, 0, 640, 640, { title: '', bg: '#FFFFFF', border: C.line, radius: 0 });
    E('icon', 32, 36, 52, 52, { glyph: '\ue72e', size: 40, color: C.accent });
    E('text', 32, 104, 500, 32, { text: '欢迎使用 C2H6O', size: 20, bold: true, color: C.ink, align: 'left' });
    E('text', 32, 144, 560, 20, { text: '用户态实时防护 · 首次运行前先确认数据目录', size: 12, color: C.dim, align: 'left' });
    E('panel', 32, 190, 576, 170, { title: '', bg: C.soft2, border: C.line, radius: 12 });
    E('text', 48, 206, 120, 18, { text: '数据目录', size: 10.5, color: C.dim, align: 'left' });
    E('text', 48, 230, 544, 24, { text: 'C:\\ProgramData\\C2H6O', size: 12.5, bold: true, color: C.ink, align: 'left' }, 'txt:PathText');
    E('text', 48, 264, 544, 76, { text: '隔离区、日志与病毒库都会存放在这个目录。', size: 11, color: C.dim, align: 'left' }, 'txt:PathHint');
    E('button', 32, 520, 154, 42, { text: '打开数据目录', icon: '\ue8b7', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'click:OpenFolderButton');
    E('button', 446, 520, 162, 42, { text: '进入主界面', icon: '\ue72a', size: 12, bg: C.accent, fg: '#FFFFFF', border: C.accent, radius: 10 }, '', 'click:EnterButton');
    return { bg: '#F4F6FA', elements: els };
  }

  function starterProtection() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    E('panel', 0, 0, 560, 620, { title: '', bg: '#FFFFFF', border: C.line, radius: 0 });
    E('button', 516, 12, 32, 28, { text: '', icon: '\ue8bb', size: 10, bg: '#FFFFFF', fg: '#5B6880', border: '#FFFFFF', radius: 6 }, '', 'win.close');
    E('icon', 24, 30, 44, 44, { glyph: '\ue83d', size: 32, color: C.warn });
    E('text', 24, 90, 512, 30, { text: '防护功能异常', size: 18, bold: true, color: C.ink, align: 'left' }, 'txt:HeadlineText');
    E('text', 24, 126, 512, 18, { text: '作用范围：本机防护', size: 11, color: C.dim, align: 'left' }, 'txt:ScopeText');
    E('text', 24, 154, 512, 60, { text: '部分防护组件没有正常运行，建议立即修复。', size: 13, color: C.ink, align: 'left' }, 'txt:BodyText');
    E('panel', 24, 234, 512, 194, { title: '', bg: C.soft2, border: C.line, radius: 12 });
    E('list', 40, 250, 480, 162, { bg: 'transparent' }, 'list:IssueList');
    E('text', 24, 444, 512, 20, { text: '修复后立即恢复实时防护。', size: 11, color: C.dim, align: 'left' }, 'txt:FooterText');
    E('button', 248, 540, 120, 40, { text: '稍后处理', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'click:SecondaryButton');
    E('button', 380, 540, 156, 40, { text: '立即修复', size: 12, bg: C.accent, fg: '#FFFFFF', border: C.accent, radius: 10 }, '', 'click:PrimaryButton');
    return { bg: '#F4F6FA', elements: els };
  }

  function starterSuspicious() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    E('panel', 0, 0, 520, 460, { title: '', bg: '#FFFFFF', border: C.line, radius: 0 });
    E('button', 476, 12, 32, 28, { text: '', icon: '\ue8bb', size: 10, bg: '#FFFFFF', fg: '#5B6880', border: '#FFFFFF', radius: 6 }, '', 'win.close');
    E('text', 24, 22, 200, 26, { text: '沙箱复核中', size: 16, bold: true, color: C.ink, align: 'left' });
    E('text', 24, 58, 472, 22, { text: '等待样本…', size: 12.5, color: C.ink, align: 'left' }, 'txt:FileText');
    E('text', 24, 92, 472, 24, { text: '准备沙箱…', size: 14, bold: true, color: C.accent, align: 'left' }, 'txt:PhaseText');
    E('text', 24, 124, 472, 40, { text: '正在启动自动沙箱环境', size: 11.5, color: C.dim, align: 'left' }, 'txt:StageDetail');
    E('panel', 24, 180, 472, 160, { title: '', bg: C.soft2, border: C.line, radius: 12 });
    E('text', 40, 194, 48, 18, { text: '路径', size: 10.5, color: C.dim, align: 'left' });
    E('text', 40, 214, 440, 20, { text: '—', size: 11, color: C.ink, align: 'left' }, 'txt:PathDetail');
    E('text', 40, 250, 48, 18, { text: '哈希', size: 10.5, color: C.dim, align: 'left' });
    E('text', 40, 270, 440, 20, { text: '—', size: 11, color: C.ink, align: 'left' }, 'txt:HashDetail');
    E('text', 40, 310, 440, 20, { text: '正在沙箱内观察行为…', size: 11, color: C.dim, align: 'left' });
    E('button', 24, 394, 150, 38, { text: '展开 / 收起详情', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'click:DetailsToggle');
    return { bg: '#F4F6FA', elements: els };
  }

  function starterThreat() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    E('panel', 0, 0, 560, 660, { title: '', bg: '#FFFFFF', border: C.line, radius: 0 });
    E('button', 516, 12, 32, 28, { text: '', icon: '\ue8bb', size: 10, bg: '#FFFFFF', fg: '#5B6880', border: '#FFFFFF', radius: 6 }, '', 'win.close');
    E('icon', 24, 26, 40, 40, { glyph: '\ue7ba', size: 30, color: C.bad });
    E('text', 76, 24, 300, 28, { text: '威胁已拦截', size: 18, bold: true, color: C.ink, align: 'left' }, 'txt:HeadlineText');
    E('text', 76, 54, 300, 20, { text: '已阻止并移入隔离区', size: 12, color: C.dim, align: 'left' }, 'txt:SubText');
    E('badge', 408, 28, 128, 26, { text: '已处置', bg: C.badSoft, fg: C.bad, dot: 'none', size: 11 }, 'txt:StateText');
    E('panel', 24, 96, 512, 256, { title: '', bg: C.soft2, border: C.line, radius: 12 });
    E('text', 40, 110, 100, 18, { text: '威胁', size: 10.5, color: C.dim, align: 'left' });
    E('text', 40, 130, 480, 26, { text: 'Trojan/Win32.Sample', size: 15, bold: true, color: C.bad, align: 'left' }, 'txt:ThreatNameText');
    E('text', 40, 166, 100, 18, { text: '文件', size: 10.5, color: C.dim, align: 'left' });
    E('text', 40, 186, 480, 32, { text: 'C:\\Users\\…\\Downloads\\sample.exe', size: 11, color: C.ink, align: 'left' }, 'txt:PathText');
    E('text', 40, 228, 100, 18, { text: '进程', size: 10.5, color: C.dim, align: 'left' });
    E('text', 40, 248, 480, 20, { text: 'explorer.exe', size: 11, color: C.ink, align: 'left' }, 'txt:ProcessText');
    E('text', 40, 282, 100, 18, { text: '检出方', size: 10.5, color: C.dim, align: 'left' });
    E('text', 40, 302, 480, 20, { text: '规则引擎', size: 11, color: C.ink, align: 'left' }, 'txt:DetectorText');
    E('text', 24, 366, 512, 18, { text: '仅本次拦截', size: 11, color: C.dim, align: 'left' }, 'txt:ScopeText');
    E('text', 24, 366, 220, 18, { text: '', size: 10.5, color: C.faint, align: 'right' }, 'txt:FolderGlyph');
    E('button', 232, 560, 148, 42, { text: '忽略本次', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'click:SecondaryButton');
    E('button', 388, 560, 148, 42, { text: '处理', icon: '\ue72e', size: 12, bg: C.accent, fg: '#FFFFFF', border: C.accent, radius: 10 }, '', 'click:PrimaryButton');
    E('text', 24, 618, 512, 20, { text: '', size: 10.5, color: C.dim, align: 'left' }, 'txt:FooterText');
    return { bg: '#F4F6FA', elements: els };
  }

  function starterToast() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    E('panel', 0, 0, 396, 250, { title: '', bg: '#FFFFFF', border: C.line, radius: 0 });
    E('icon', 18, 20, 28, 28, { glyph: '\ue783', size: 20, color: C.accent });
    E('text', 54, 18, 260, 26, { text: '提示', size: 14.5, bold: true, color: C.ink, align: 'left' }, 'txt:TitleText');
    E('button', 356, 12, 28, 26, { text: '', icon: '\ue711', size: 10, bg: '#FFFFFF', fg: '#5B6880', border: '#FFFFFF', radius: 6 }, '', 'click:CloseButton');
    E('text', 18, 56, 360, 96, { text: '消息正文会显示在这里。', size: 12, color: C.dim, align: 'left' }, 'txt:MessageText');
    E('button', 18, 186, 100, 36, { text: '查看', size: 12, bg: C.accent, fg: '#FFFFFF', border: C.accent, radius: 10 }, '', 'click:ActionButton');
    return { bg: '#F4F6FA', elements: els };
  }

  function starterUpload() {
    var n = 0, els = [];
    function E(type, x, y, w, h, props, bind, action) {
      var e = { id: 'st' + (++n).toString(36) + Math.random().toString(36).slice(2, 5), type: type, x: x, y: y, w: w, h: h, props: props || {} };
      if (bind) e.bind = bind;
      if (action) e.action = { kind: 'builtin', id: action, arg: '' };
      els.push(e); return e;
    }
    E('panel', 0, 0, 520, 460, { title: '', bg: '#FFFFFF', border: C.line, radius: 0 });
    E('button', 476, 12, 32, 28, { text: '', icon: '\ue8bb', size: 10, bg: '#FFFFFF', fg: '#5B6880', border: '#FFFFFF', radius: 6 }, '', 'win.close');
    E('text', 24, 22, 200, 26, { text: '上传中', size: 16, bold: true, color: C.ink, align: 'left' });
    E('text', 24, 58, 472, 22, { text: '等待上传…', size: 12.5, color: C.ink, align: 'left' }, 'txt:FileText');
    E('text', 24, 94, 120, 46, { text: '0%', size: 30, bold: true, color: C.ink, align: 'left' }, 'txt:PercentText');
    E('text', 148, 108, 348, 22, { text: '等待策略服务…', size: 12, color: C.dim, align: 'left' }, 'txt:UploadText');
    E('progress', 24, 156, 472, 10, { color: C.accent, track: C.line }, 'txt:PercentText');
    E('text', 24, 180, 472, 20, { text: '准备上传', size: 12, color: C.ink, align: 'left' }, 'txt:PhaseText');
    E('panel', 24, 218, 472, 156, { title: '', bg: C.soft2, border: C.line, radius: 12 });
    E('text', 40, 232, 48, 18, { text: '路径', size: 10.5, color: C.dim, align: 'left' });
    E('text', 40, 252, 440, 20, { text: '—', size: 11, color: C.ink, align: 'left' }, 'txt:PathDetail');
    E('text', 40, 288, 48, 18, { text: '哈希', size: 10.5, color: C.dim, align: 'left' });
    E('text', 40, 308, 440, 20, { text: '—', size: 11, color: C.ink, align: 'left' }, 'txt:HashDetail');
    E('button', 24, 394, 150, 38, { text: '展开 / 收起详情', size: 12, bg: C.card, fg: C.ink, border: C.line, radius: 10 }, '', 'click:DetailsToggle');
    return { bg: '#F4F6FA', elements: els };
  }

  function starterAll() {
    return {
      'main.home': starterHome(),
      'main.scan': starterScan(),
      'main.verdict': starterVerdict(),
      'main.quarantine': starterQuarantine(),
      'main.history': starterHistory(),
      'main.policy': starterPolicy(),
      'main.tools': starterTools(),
      'dlg.decision': starterDecision(),
      'dlg.deepcheck': starterDeepcheck(),
      'dlg.notice': starterNotice(),
      'dlg.onboarding': starterOnboarding(),
      'dlg.protection': starterProtection(),
      'dlg.suspicious': starterSuspicious(),
      'dlg.threat': starterThreat(),
      'dlg.toast': starterToast(),
      'dlg.upload': starterUpload()
    };
  }

  function hasAnyElements() {
    var sc = S.layout.screens || {};
    return Object.keys(sc).some(function (k) { return sc[k] && sc[k].elements && sc[k].elements.length > 0; });
  }

  function applyStarter(saveAfter) {
    pushUndo();
    var all = starterAll();
    S.layout.screens = S.layout.screens || {};
    Object.keys(all).forEach(function (k) { S.layout.screens[k] = all[k]; });
    if (!S.screen || !S.layout.screens[S.screen]) S.screen = 'main.home';
    S.sel = null;
    renderScreenBar(); renderStage(); renderInspector(); markDirty();
    if (saveAfter) save(true);
  }

  function pushUndo() {
    S.undo.push(JSON.stringify(S.layout.screens));
    if (S.undo.length > 60) S.undo.shift();
    S.redo.length = 0;
    updateUndoBtns();
  }
  function updateUndoBtns() {
    $('btnUndo').disabled = S.undo.length === 0;
    $('btnRedo').disabled = S.redo.length === 0;
  }
  function doUndo() {
    if (!S.undo.length) return;
    S.redo.push(JSON.stringify(S.layout.screens));
    S.layout.screens = JSON.parse(S.undo.pop());
    if (!curEl()) S.sel = null;
    renderStage(); renderInspector(); renderScreenBar(); markDirty(); updateUndoBtns();
  }
  function doRedo() {
    if (!S.redo.length) return;
    S.undo.push(JSON.stringify(S.layout.screens));
    S.layout.screens = JSON.parse(S.redo.pop());
    if (!curEl()) S.sel = null;
    renderStage(); renderInspector(); renderScreenBar(); markDirty(); updateUndoBtns();
  }
  function markDirty() {
    S.dirty = true;
    var el = $('saveState');
    el.className = 'sb-dirty'; el.textContent = '● 未保存的更改';
    clearTimeout(S.autoSaveTimer);
    S.autoSaveTimer = setTimeout(function () { if (S.dirty) save(true); }, 4000);
  }
  function setSaved(text) {
    S.dirty = false;
    var el = $('saveState'); el.className = 'sb-saved'; el.textContent = text || '已保存';
  }

  // ---------------- 启动 ----------------
  async function boot() {
    if (S._booted) return;
    S._booted = true;
    var me = null;
    try {
      var r = await fetch('/account/me', { credentials: 'same-origin' });
      if (r.ok) me = await r.json();
    } catch (e) { }
    if (!me || !me.ok) { showGate(); return; }
    S.me = me;
    $('gate').classList.remove('show');
    $('app').hidden = false;
    document.body.classList.add('sb-live');

    try { S.catalog = await api('/studio/api/catalog'); }
    catch (e) { toast(e.message); return; }
    S.catalog.screens.forEach(function (s) { S.screenByKey[s.key] = s; });

    try {
      var lst = await api('/studio/api/projects');
      S.projects = lst.projects || [];
      renderProjectSelect();
      var pid = localStorage.getItem('c2h6o_studio_project');
      if (!S.projects.some(function (p) { return p.id === pid; })) pid = S.projects[0] ? S.projects[0].id : null;
      if (!pid) {
        var np = await api('/studio/api/projects', { method: 'POST', body: { name: '我的界面' } });
        S.projects = [{ id: np.id, name: np.name, revision: np.revision, updatedAt: np.updatedAt }];
        pid = np.id;
        renderProjectSelect();
      }
      await openProject(pid);
    } catch (e) { toast(e.message); }

    window.addEventListener('resize', function () { clearTimeout(S._rz); S._rz = setTimeout(renderStage, 120); });
    document.addEventListener('keydown', onKey);
    bindToolbar();
    bindBuildModal();
  }

  function renderProjectSelect() {
    var sel = $('projSel');
    sel.innerHTML = S.projects.map(function (p) {
      return '<option value="' + esc(p.id) + '">' + esc(p.name) + '</option>';
    }).join('');
    if (S.projectId) sel.value = S.projectId;
  }

  async function openProject(id) {
    var r = await api('/studio/api/projects/' + id);
    S.projectId = id; S.name = r.name || '我的界面'; S.rev = r.revision || 1;
    S.layout = normalizeLayout(r.layout);
    S.layout.name = S.name;
    S.screen = 'main.home'; S.sel = null; S.undo = []; S.redo = [];
    localStorage.setItem('c2h6o_studio_project', id);
    $('projSel').value = id;
    $('projName').value = S.name;
    setSaved('已保存 · 第 ' + S.rev + ' 版');
    updateUndoBtns();
    renderProjectSelect();
    var started = false;
    if (!hasAnyElements()) {
      // 空项目：自带一份初始框架，省得对着一块黑画布发呆
      S.layout.screens = starterAll();
      started = true;
    }
    renderScreenBar(); renderPalette(); renderStage(); renderInspector();
    if (started) { markDirty(); save(true); }
  }

  // ---------------- 顶栏 ----------------
  function bindToolbar() {
    $('projSel').onchange = function () { if ($('projSel').value) openProject($('projSel').value).catch(function (e) { toast(e.message); }); };
    $('btnNewProj').onclick = async function () {
      var name = prompt('给新界面起个名字（可留空）', '我的界面 ' + (S.projects.length + 1));
      if (name === null) return;
      try {
        var np = await api('/studio/api/projects', { method: 'POST', body: { name: name || '新界面' } });
        S.projects.unshift({ id: np.id, name: np.name, revision: np.revision, updatedAt: np.updatedAt });
        renderProjectSelect();
        await openProject(np.id);
        toast('新项目建好了');
      } catch (e) { toast(e.message); }
    };
    $('btnStarter').onclick = function () {
      if (!S.projectId) return;
      if (hasAnyElements() && !confirm('用初始框架替换全部 16 个界面（7 个主页面 + 9 个弹窗）的画布内容？（可用撤销找回）')) return;
      applyStarter(true);
      toast('已套用初始框架');
    };
    $('btnDelProj').onclick = async function () {
      if (!S.projectId) return;
      if (!confirm('删除这个界面项目？画好的内容和已生成的 EXE 都会一起清掉。')) return;
      try {
        await api('/studio/api/projects/' + S.projectId, { method: 'DELETE' });
        S.projects = S.projects.filter(function (p) { return p.id !== S.projectId; });
        if (!S.projects.length) {
          var np = await api('/studio/api/projects', { method: 'POST', body: { name: '我的界面' } });
          S.projects = [{ id: np.id, name: np.name, revision: np.revision, updatedAt: np.updatedAt }];
        }
        renderProjectSelect();
        await openProject(S.projects[0].id);
        toast('已删除');
      } catch (e) { toast(e.message); }
    };
    $('projName').onchange = function () {
      var v = $('projName').value.trim() || '我的界面';
      S.name = v; S.layout.name = v; markDirty();
      var p = S.projects.find(function (x) { return x.id === S.projectId; });
      if (p) { p.name = v; }
      renderProjectSelect();
    };
    $('btnUndo').onclick = doUndo;
    $('btnRedo').onclick = doRedo;
    $('btnSave').onclick = function () { save(false); };
    $('btnPreview').onclick = function () {
      S.preview = !S.preview;
      S.sel = S.preview ? null : S.sel;
      document.body.classList.toggle('sb-preview', S.preview);
      $('btnPreview').textContent = S.preview ? '退出预览' : '预览';
      $('btnPreview').classList.toggle('primary', S.preview);
      renderStage(); renderInspector();
    };
    $('btnBuild').onclick = function () { startBuild(); };
  }

  async function save(silent) {
    if (!S.projectId) return false;
    clearTimeout(S.autoSaveTimer);
    try {
      var r = await api('/studio/api/projects/' + S.projectId, {
        method: 'PUT',
        body: { name: S.name, layout: S.layout },
      });
      S.rev = r.revision || S.rev;
      var d = new Date(); var hh = ('0' + d.getHours()).slice(-2) + ':' + ('0' + d.getMinutes()).slice(-2);
      setSaved('已保存 · 第 ' + S.rev + ' 版 · ' + hh);
      var p = S.projects.find(function (x) { return x.id === S.projectId; });
      if (p) { p.updatedAt = r.updatedAt || p.updatedAt; }
      if (!silent) toast('已保存');
      return true;
    } catch (e) { toast('保存失败：' + e.message); return false; }
  }

  // ---------------- 屏幕切换条 ----------------
  function renderScreenBar() {
    var bar = $('screenBar');
    var html = '', lastGrp = '';
    S.catalog.screens.forEach(function (s) {
      if (s.group !== lastGrp) {
        html += '<span class="sb-grp">' + esc(s.group) + '</span>';
        lastGrp = s.group;
      }
      var n = S.layout.screens[s.key] && S.layout.screens[s.key].elements ? S.layout.screens[s.key].elements.length : 0;
      html += '<button class="scr-tab' + (s.key === S.screen ? ' on' : '') + '" data-scr="' + esc(s.key) + '" title="' + esc(s.label + ' · ' + s.width + '×' + s.height) + '">'
        + esc(s.label) + (n ? '<span class="dotn">' + n + '</span>' : '') + '</button>';
    });
    bar.innerHTML = html;
    Array.prototype.forEach.call(bar.querySelectorAll('.scr-tab'), function (b) {
      b.onclick = function () {
        if (S.preview) { S.preview = false; document.body.classList.remove('sb-preview'); $('btnPreview').textContent = '预览'; $('btnPreview').classList.remove('primary'); }
        S.screen = b.getAttribute('data-scr'); S.sel = null;
        renderScreenBar(); renderStage(); renderInspector();
      };
    });
  }

  // ---------------- 左侧组件库 ----------------
  var PAL_ICON = { text: 'T', button: '▭', panel: '▢', icon: '✦', image: '🖼', progress: '◔', badge: '●', divider: '—', list: '☰', input: '⌨' };
  function renderPalette() {
    var list = $('palList');
    list.innerHTML = S.catalog.components.map(function (c) {
      return '<div class="pal-item" data-type="' + esc(c.type) + '" title="' + esc(c.desc || '') + '">'
        + '<div class="pal-ico">' + (PAL_ICON[c.type] || '◆') + '</div>'
        + '<div class="pal-tx"><b>' + esc(c.label) + '</b><span>' + esc(c.desc || '') + '</span></div></div>';
    }).join('');
    Array.prototype.forEach.call(list.querySelectorAll('.pal-item'), function (item) {
      item.addEventListener('pointerdown', function (ev) { startPaletteDrag(ev, item.getAttribute('data-type')); });
    });
  }

  var DEF_SIZE = {
    text: [220, 32], button: [132, 38], panel: [260, 140], icon: [48, 48], image: [120, 120],
    progress: [220, 10], badge: [120, 28], divider: [260, 2], list: [360, 200], input: [220, 34],
  };

  function startPaletteDrag(ev, type) {
    if (S.preview) return;
    ev.preventDefault();
    var comp = S.catalog.components.find(function (c) { return c.type === type; });
    var ghost = document.createElement('div');
    ghost.className = 'pal-drag';
    ghost.textContent = (PAL_ICON[type] || '') + ' ' + (comp ? comp.label : type);
    document.body.appendChild(ghost);
    var moved = false;
    function place(e) { ghost.style.left = (e.clientX + 12) + 'px'; ghost.style.top = (e.clientY + 12) + 'px'; }
    function mv(e) { moved = true; place(e); }
    place(ev);
    function up(e) {
      window.removeEventListener('pointermove', mv);
      window.removeEventListener('pointerup', up);
      ghost.remove();
      var stage = $('stage');
      var rect = stage.getBoundingClientRect();
      var sz = DEF_SIZE[type] || [160, 40];
      var inside = e.clientX >= rect.left && e.clientX <= rect.right && e.clientY >= rect.top && e.clientY <= rect.bottom;
      if (inside && moved) {
        var sx = (e.clientX - rect.left) / S.scale - sz[0] / 2;
        var sy = (e.clientY - rect.top) / S.scale - sz[1] / 2;
        addElement(type, sx, sy);
      } else if (!moved) {
        // 单击：放到舞台中央
        var def = screenDef(S.screen);
        addElement(type, def.width / 2 - sz[0] / 2, def.height / 2 - sz[1] / 2);
      }
    }
    window.addEventListener('pointermove', mv);
    window.addEventListener('pointerup', up);
  }

  function addElement(type, x, y) {
    pushUndo();
    var comp = S.catalog.components.find(function (c) { return c.type === type; });
    var props = {};
    if (comp && comp.props) Object.keys(comp.props).forEach(function (k) { props[k] = comp.props[k]; });
    var sz = DEF_SIZE[type] || [160, 40];
    var def = screenDef(S.screen);
    if (type === 'divider') sz = [Math.min(360, def.width - 80), 2];
    var el = {
      id: newId(), type: type,
      x: snap(clamp(x, 0, def.width - 20)), y: snap(clamp(y, 0, def.height - 12)),
      w: sz[0], h: sz[1], props: props,
    };
    if (type === 'button') el.action = { kind: 'none', id: '', arg: '' };
    if (type === 'input') props.placeholder = '输入…';
    curScreen().elements.push(el);
    S.sel = el.id;
    renderStage(); renderInspector(); renderScreenBar(); markDirty();
  }

  // ---------------- 舞台渲染 ----------------
  function renderStage() {
    var def = screenDef(S.screen);
    var sl = S.layout.screens[S.screen] || { bg: def.bg || '#F4F6FA', elements: [] };
    var w = def.width, h = def.height;
    var sc = $('stageScroll'), box = $('stageBox'), stage = $('stage');
    var availW = Math.max(260, sc.clientWidth - 68);
    var availH = Math.max(200, sc.clientHeight - 68);
    var scale = Math.min(1, availW / w, availH / h);
    if (!(scale > 0.1)) scale = 1;
    S.scale = scale;
    box.style.width = (w * scale) + 'px';
    box.style.height = (h * scale) + 'px';
    stage.style.width = w + 'px';
    stage.style.height = h + 'px';
    stage.style.transform = 'scale(' + scale + ')';
    stage.style.backgroundColor = okHex(sl.bg) ? sl.bg : (def.bg || '#F4F6FA');
    stage.classList.toggle('grid', !S.preview);
    stage.innerHTML = '';

    if (!sl.elements.length) {
      var hnt = document.createElement('div');
      hnt.style.cssText = 'position:absolute;inset:0;display:flex;align-items:center;justify-content:center;text-align:center;color:#5c6d85;font-size:15px;pointer-events:none;padding:40px;line-height:1.8';
      hnt.innerHTML = '「' + esc(def.label) + '」还没画<br><span style="font-size:12.5px">从左侧把组件拖进来即可接管这一页 · 不画就保持原界面不变</span>';
      stage.appendChild(hnt);
    }
    sl.elements.forEach(function (el) { stage.appendChild(buildElDom(el)); });

    $('hintSize').textContent = w + ' × ' + h;
    $('hintScreen').textContent = def.group + ' · ' + def.label + (def.page ? '（主窗口内页）' : '');
    $('hintCount').textContent = sl.elements.length;
  }

  function styleEl(node, css) { node.style.cssText += ';' + css; return node; }

  function buildElDom(el) {
    var p = el.props || {};
    var d = document.createElement('div');
    d.className = 'el' + (S.sel === el.id ? ' sel' : '');
    d.dataset.id = el.id;
    d.style.left = el.x + 'px'; d.style.top = el.y + 'px';
    d.style.width = Math.max(1, el.w) + 'px'; d.style.height = Math.max(1, el.h) + 'px';

    var inner = document.createElement('div');
    inner.style.cssText = 'width:100%;height:100%;display:flex;';

    switch (el.type) {
      case 'text': {
        var t = document.createElement('div');
        t.className = 'el-text';
        t.style.cssText = 'width:100%;height:100%;color:' + (p.color || '#1B2130') + ';font-size:' + (p.size || 16) + 'px;font-weight:' + (p.bold ? 700 : 400)
          + ';text-align:' + (p.align || 'left') + ';line-height:1.35;';
        t.textContent = p.text || '';
        inner.appendChild(t);
        break;
      }
      case 'button': {
        var b = document.createElement('div');
        b.className = 'el-btn';
        b.style.cssText = 'width:100%;height:100%;background:' + (p.bg || '#2F6BEA') + ';color:' + (p.fg || '#FFFFFF')
          + ';border:1px solid ' + (p.border || p.bg || '#2F6BEA') + ';border-radius:' + (p.radius == null ? 8 : p.radius) + 'px;font-size:' + (p.size || 14) + 'px;';
        b.innerHTML = (p.icon ? '<span style="font-family:\'Segoe MDL2 Assets\',\'Segoe Fluent Icons\',\'Segoe UI Emoji\';">' + esc(p.icon) + '</span>' : '')
          + '<span>' + esc(p.text || '按钮') + '</span>';
        inner.appendChild(b);
        break;
      }
      case 'panel': {
        var pn = document.createElement('div');
        pn.className = 'el-panel';
        pn.style.cssText = 'width:100%;height:100%;background:' + (p.bg || '#FFFFFF') + ';border:1px solid ' + (p.border || '#E6EAF0')
          + ';border-radius:' + (p.radius == null ? 12 : p.radius) + 'px;overflow:hidden;';
        if (p.title) {
          var tt = document.createElement('div');
          tt.className = 'ptitle'; tt.style.color = p.tcolor || '#8792A6';
          tt.textContent = p.title; pn.appendChild(tt);
        }
        inner.appendChild(pn);
        break;
      }
      case 'icon': {
        var ic = document.createElement('div');
        var g = p.glyph || '\ue7ba';
        var isPua = g && g.charCodeAt(0) >= 0xe000;
        ic.className = 'el-icon';
        ic.style.cssText = 'width:100%;height:100%;font-size:' + (p.size || 28) + 'px;color:' + (p.color || '#2F6BEA')
          + ';font-family:' + (isPua ? "'Segoe MDL2 Assets','Segoe Fluent Icons'" : "'Segoe UI Emoji','Segoe UI Symbol'") + ';line-height:1;';
        ic.textContent = g;
        inner.appendChild(ic);
        break;
      }
      case 'image': {
        if (p.src) {
          var img = document.createElement('img');
          img.src = p.src; img.style.cssText = 'width:100%;height:100%;object-fit:contain;pointer-events:none;';
          img.onerror = function () { img.replaceWith(makeImgPh()); };
          inner.appendChild(img);
        } else inner.appendChild(makeImgPh());
        break;
      }
      case 'progress': {
        if ((p.style || 'bar') === 'ring') {
          var ns = 'http://www.w3.org/2000/svg';
          var svg = document.createElementNS(ns, 'svg');
          svg.setAttribute('viewBox', '0 0 100 100'); svg.style.cssText = 'width:100%;height:100%;';
          var th = p.thickness || 8;
          var c1 = document.createElementNS(ns, 'circle');
          c1.setAttribute('cx', '50'); c1.setAttribute('cy', '50'); c1.setAttribute('r', '42');
          c1.setAttribute('fill', 'none'); c1.setAttribute('stroke', p.track || '#E6EAF0'); c1.setAttribute('stroke-width', th);
          var c2 = document.createElementNS(ns, 'circle');
          c2.setAttribute('cx', '50'); c2.setAttribute('cy', '50'); c2.setAttribute('r', '42');
          c2.setAttribute('fill', 'none'); c2.setAttribute('stroke', p.color || '#2F6BEA'); c2.setAttribute('stroke-width', th);
          c2.setAttribute('stroke-linecap', 'round');
          c2.setAttribute('stroke-dasharray', (el.bind ? 120 : 0) + ' 263.9');
          c2.setAttribute('transform', 'rotate(-90 50 50)');
          svg.appendChild(c1); svg.appendChild(c2);
          inner.appendChild(svg);
        } else {
          var bar = document.createElement('div');
          bar.style.cssText = 'width:100%;height:100%;background:' + (p.track || '#E6EAF0') + ';border-radius:' + (el.h / 2) + 'px;overflow:hidden;';
          var fillDiv = document.createElement('div');
          fillDiv.style.cssText = 'height:100%;width:' + (el.bind ? '46%' : '0%') + ';background:' + (p.color || '#2F6BEA') + ';border-radius:' + (el.h / 2) + 'px;';
          bar.appendChild(fillDiv); inner.appendChild(bar);
        }
        break;
      }
      case 'badge': {
        var bg = document.createElement('div');
        bg.className = 'el-badge';
        bg.style.cssText = 'width:100%;height:100%;background:' + (p.bg || '#EAF1FE') + ';color:' + (p.fg || '#2F6BEA')
          + ';border-radius:' + (el.h / 2) + 'px;font-size:' + (p.size || 12) + 'px;';
        bg.innerHTML = (p.dot && String(p.dot).toLowerCase() !== 'none' ? '<i style="background:' + esc(p.dot) + '"></i>' : '')
          + '<span>' + esc(p.text || '状态') + '</span>';
        inner.appendChild(bg);
        break;
      }
      case 'divider': {
        var dv = document.createElement('div');
        dv.style.cssText = 'width:100%;height:100%;background:' + (p.color || '#E6EAF0') + ';';
        inner.appendChild(dv);
        break;
      }
      case 'list': {
        var ls = document.createElement('div');
        ls.className = 'el-list';
        ls.style.cssText = 'width:100%;height:100%;' + (p.bg && p.bg !== 'transparent' ? 'background:' + p.bg + ';' : '');
        var rows = el.bind ? 4 : 2;
        var srcName = '';
        if (el.bind) {
          var src = (screenDef(S.screen).sources || []).find(function (s) { return s.key === el.bind; });
          srcName = src ? src.label : el.bind;
        }
        ls.innerHTML = (el.bind ? '<span style="color:#2F6BEA">◉ 绑定：' + esc(srcName) + '</span>' : '数据列表（未绑定）')
          + new Array(rows + 1).join('<div class="lrow"><b></b>占位行 · 运行时显示真实数据</div>');
        inner.appendChild(ls);
        break;
      }
      case 'input': {
        var ip = document.createElement('div');
        ip.className = 'el-input';
        ip.style.cssText = 'width:100%;height:100%;background:' + (p.bg || '#F4F6FA') + ';color:' + (p.fg || '#1B2130')
          + ';border:1px solid ' + (p.border || '#E6EAF0') + ';border-radius:6px;font-size:' + (p.size || 13) + 'px;';
        ip.innerHTML = '<span style="color:#5c6d85">' + esc(el.bind ? ('绑定输入框 · ' + el.bind.split(':')[1]) : (p.placeholder || '输入…')) + '</span>';
        inner.appendChild(ip);
        break;
      }
      default:
        inner.innerHTML = '<div style="color:#5c6d85;padding:6px">未支持的组件</div>';
    }
    d.appendChild(inner);

    if (el.bind) {
      var tag = document.createElement('div');
      tag.className = 'bindtag';
      tag.textContent = '◉ 实时数据';
      d.appendChild(tag);
    }
    if (!S.preview) {
      var rz = document.createElement('div');
      rz.className = 'rz';
      rz.addEventListener('pointerdown', function (ev) { startResize(ev, el); });
      d.appendChild(rz);
      d.addEventListener('pointerdown', function (ev) { startMove(ev, el); });
    }
    return d;
  }

  function makeImgPh() {
    var ph = document.createElement('div');
    ph.className = 'el-imgph';
    ph.style.cssText = 'width:100%;height:100%;';
    ph.textContent = '图片（在右侧填地址）';
    return ph;
  }

  // ---- 拖动 / 缩放 ----
  function domOf(id) { return $('stage').querySelector('.el[data-id="' + id + '"]'); }

  function applyBox(el) {
    var d = domOf(el.id);
    if (!d) return;
    d.style.left = el.x + 'px'; d.style.top = el.y + 'px';
    d.style.width = Math.max(1, el.w) + 'px'; d.style.height = Math.max(1, el.h) + 'px';
    if (el.type === 'icon') {
      var ic = d.querySelector('.el-icon'); if (ic) ic.style.fontSize = (el.props.size || 28) + 'px';
    }
    if (el.type === 'progress' || el.type === 'badge') {
      var innerEl = d.firstChild; if (innerEl) innerEl.style.borderRadius = (el.h / 2) + 'px';
    }
    if ($('fX')) { $('fX').value = el.x; $('fY').value = el.y; $('fW').value = el.w; $('fH').value = el.h; }
  }

  function startMove(ev, el) {
    if (S.preview) return;
    ev.stopPropagation();
    if (S.sel !== el.id) { S.sel = el.id; renderStage(); renderInspector(); return; }
    if (ev.button !== 0) return;
    ev.preventDefault();
    var sx = ev.clientX, sy = ev.clientY, ox = el.x, oy = el.y, moved = false, pushed = false;
    var def = screenDef(S.screen);
    function mv(e) {
      var dx = (e.clientX - sx) / S.scale, dy = (e.clientY - sy) / S.scale;
      if (!moved && Math.abs(dx) + Math.abs(dy) < 2) return;
      if (!pushed) { pushUndo(); pushed = true; }
      moved = true;
      el.x = clamp(snap(ox + dx), -50, def.width - 8);
      el.y = clamp(snap(oy + dy), -50, def.height - 8);
      applyBox(el);
    }
    function up() {
      window.removeEventListener('pointermove', mv); window.removeEventListener('pointerup', up);
      if (moved) { markDirty(); renderInspector(); }
    }
    window.addEventListener('pointermove', mv); window.addEventListener('pointerup', up);
  }

  function startResize(ev, el) {
    if (S.preview) return;
    ev.stopPropagation(); ev.preventDefault();
    var sx = ev.clientX, sy = ev.clientY, ow = el.w, oh = el.h, pushed = false;
    function mv(e) {
      if (!pushed) { pushUndo(); pushed = true; }
      var dx = (e.clientX - sx) / S.scale, dy = (e.clientY - sy) / S.scale;
      el.w = clamp(snap(ow + dx), 8, 4000);
      el.h = clamp(snap(oh + dy), 2, 4000);
      applyBox(el);
    }
    function up() {
      window.removeEventListener('pointermove', mv); window.removeEventListener('pointerup', up);
      markDirty(); renderInspector();
    }
    window.addEventListener('pointermove', mv); window.addEventListener('pointerup', up);
  }

  // ---------------- 右侧属性面板 ----------------
  function row(label, inner) {
    return '<div class="f-row"><label>' + label + '</label>' + inner + '</div>';
  }
  function inHtml(id, val, ph, type) {
    return '<input class="sb-in" id="' + id + '" type="' + (type || 'text') + '" value="' + esc(val == null ? '' : val) + '" placeholder="' + esc(ph || '') + '">';
  }
  function colorHtml(key, val) {
    var v = okHex(val) ? val : '#F4F6FA';
    return '<span style="display:flex;gap:6px;flex:1;min-width:0">'
      + '<input type="color" class="swatch" data-cfor="' + key + '" value="' + v + '">'
      + '<input class="sb-in" data-p="' + key + '" value="' + esc(val || v) + '" data-kind="color">'
      + '</span>';
  }
  function selHtml(id, opts, val) {
    return '<select class="sb-sel" id="' + id + '">' + opts.map(function (o) {
      return '<option value="' + esc(o[0]) + '"' + (String(o[0]) === String(val) ? ' selected' : '') + '>' + esc(o[1]) + '</option>';
    }).join('') + '</select>';
  }

  function renderInspector() {
    var box = $('inspect');
    var def = screenDef(S.screen);
    var el = curEl();
    if (!el) { box.innerHTML = screenInspectorHtml(def); bindScreenInspector(def); return; }

    var p = el.props || {};
    var typeLabel = (S.catalog.components.find(function (c) { return c.type === el.type; }) || {}).label || el.type;
    var h = [];
    h.push('<h4>组件 · ' + esc(typeLabel) + '</h4>');
    h.push('<div class="layer-row">'
      + '<button class="sb-btn sm" id="selUp" title="上移一层">↑ 上移</button>'
      + '<button class="sb-btn sm" id="selDown" title="下移一层">↓ 下移</button>'
      + '<button class="sb-btn sm" id="selDup" title="复制 Ctrl+D">⧉ 复制</button>'
      + '<button class="sb-btn sm danger" id="selDel" title="删除 Del">✕ 删除</button></div>');

    h.push('<div class="ins-sec"><h5>位置与尺寸</h5><div class="f-4">'
      + '<div class="fx"><span>X</span>' + inHtml('fX', el.x, '', 'number') + '</div>'
      + '<div class="fx"><span>Y</span>' + inHtml('fY', el.y, '', 'number') + '</div>'
      + '<div class="fx"><span>宽</span>' + inHtml('fW', el.w, '', 'number') + '</div>'
      + '<div class="fx"><span>高</span>' + inHtml('fH', el.h, '', 'number') + '</div>'
      + '</div></div>');

    // 内容 / 样式
    h.push('<div class="ins-sec"><h5>内容与样式</h5>');
    switch (el.type) {
      case 'text':
        h.push(row('文本', '<textarea class="sb-in" data-p="text">' + esc(p.text || '') + '</textarea>'));
        h.push(row('字号', inHtml('pSize', p.size || 16, '', 'number')));
        h.push(row('颜色', colorHtml('color', p.color)));
        h.push(row('对齐', selHtml('pAlign', [['left', '左对齐'], ['center', '居中'], ['right', '右对齐']], p.align || 'left')));
        h.push('<div class="f-row"><label>&nbsp;</label><label class="chk"><input type="checkbox" id="pBold"' + (p.bold ? ' checked' : '') + '> 加粗</label></div>');
        break;
      case 'button':
        h.push(row('按钮文字', inHtml('pText', p.text || '按钮')));
        h.push(row('图标', inHtml('pIcon', p.icon || '', '留空 = 无图标；点下方选')));
        h.push('<div class="ins-sec" style="margin-top:2px;padding-top:0;border:0"><div class="icon-grid" id="iconPick">'
          + S.catalog.icons.slice(0, 24).map(function (ic) {
            return '<button type="button" data-glyph="' + esc(ic.glyph) + '" title="' + esc(ic.name) + '" style="font-family:\'Segoe MDL2 Assets\',\'Segoe Fluent Icons\'">' + esc(ic.glyph) + '</button>';
          }).join('') + '</div></div>');
        h.push(row('字号', inHtml('pSize', p.size || 14, '', 'number')));
        h.push(row('文字色', colorHtml('fg', p.fg || '#FFFFFF')));
        h.push(row('背景色', colorHtml('bg', p.bg || '#2F6BEA')));
        h.push(row('边框色', colorHtml('border', p.border || p.bg || '#2F6BEA')));
        h.push(row('圆角', inHtml('pRadius', p.radius == null ? 8 : p.radius, '', 'number')));
        break;
      case 'panel':
        h.push(row('左上标题', inHtml('pTitle', p.title || '', '可留空')));
        h.push(row('标题色', colorHtml('tcolor', p.tcolor || '#8792A6')));
        h.push(row('底色', colorHtml('bg', p.bg || '#FFFFFF')));
        h.push(row('边框色', colorHtml('border', p.border || '#E6EAF0')));
        h.push(row('圆角', inHtml('pRadius', p.radius == null ? 12 : p.radius, '', 'number')));
        break;
      case 'icon':
        h.push(row('当前字形', inHtml('pGlyph', p.glyph || '\ue7ba', '点下面挑一个')));
        h.push('<div class="ins-sec" style="margin-top:2px;padding-top:0;border:0"><div class="icon-grid" id="iconPick">'
          + S.catalog.icons.map(function (ic) {
            return '<button type="button" data-glyph="' + esc(ic.glyph) + '" title="' + esc(ic.name) + '" style="font-family:\'Segoe MDL2 Assets\',\'Segoe Fluent Icons\'">' + esc(ic.glyph) + '</button>';
          }).join('') + '</div></div>');
        h.push(row('字号', inHtml('pSize', p.size || 28, '', 'number')));
        h.push(row('颜色', colorHtml('color', p.color || '#2F6BEA')));
        break;
      case 'image':
        h.push(row('图片地址', inHtml('pSrc', p.src || '', 'https://… 或本机 C:\\…')));
        h.push('<div class="ins-empty">生成后的 EXE 会按这个地址加载图片；网址需要联网，绝对路径读本机文件。</div>');
        break;
      case 'progress':
        h.push(row('样式', selHtml('pStyle', [['bar', '进度条'], ['ring', '进度环']], p.style || 'bar')));
        h.push(row('进度色', colorHtml('color', p.color || '#2F6BEA')));
        h.push(row('轨道色', colorHtml('track', p.track || '#E6EAF0')));
        h.push(row('环粗细', inHtml('pThick', p.thickness || 8, '', 'number')));
        break;
      case 'badge':
        h.push(row('文字', inHtml('pText', p.text || '状态')));
        h.push(row('文字色', colorHtml('fg', p.fg || '#2F6BEA')));
        h.push(row('底色', colorHtml('bg', p.bg || '#EAF1FE')));
        h.push(row('圆点色', colorHtml('dot', p.dot || '#2F6BEA')));
        h.push(row('字号', inHtml('pSize', p.size || 12, '', 'number')));
        break;
      case 'divider':
        h.push(row('颜色', colorHtml('color', p.color || '#E6EAF0')));
        break;
      case 'list':
        h.push(row('底色', inHtml('pBg', p.bg || 'transparent', 'transparent 或 #hex')));
        h.push('<div class="ins-empty">列表行样式沿用原界面该列表自己的一套，这里只决定位置和大小。</div>');
        break;
      case 'input':
        h.push(row('占位提示', inHtml('pPh', p.placeholder || '输入…')));
        h.push(row('文字色', colorHtml('fg', p.fg || '#1B2130')));
        h.push(row('底色', colorHtml('bg', p.bg || '#F4F6FA')));
        h.push(row('边框色', colorHtml('border', p.border || '#E6EAF0')));
        h.push(row('字号', inHtml('pSize', p.size || 13, '', 'number')));
        break;
    }
    h.push('</div>');

    // 数据绑定
    var bindKind = ({ text: 'text', badge: 'text', progress: 'text', list: 'list', input: 'input' })[el.type];
    if (bindKind) {
      var srcs = (def.sources || []).filter(function (s) { return s.kind === bindKind; });
      var opts = [['', '不绑定（静态内容）']].concat(srcs.map(function (s) { return [s.key, s.label]; }));
      h.push('<div class="ins-sec"><h5>数据绑定（实时数据）</h5>'
        + row('绑定到', selHtml('pBind', opts, el.bind || ''))
        + '<div class="ins-empty">绑上以后，EXE 运行时这个组件会跟着原界面里的真实数据变。</div></div>');
    }

    // 动作
    if (el.type === 'button') {
      var act = el.action || { kind: 'none', id: '', arg: '' };
      var aopts = [['none', '无动作'], ['builtin', '内置动作'], ['url', '打开网址'], ['program', '运行本机程序']];
      var bopts = (def.actions || []).map(function (a) { return [a.id, a.label]; });
      h.push('<div class="ins-sec"><h5>点击动作</h5>'
        + row('类型', selHtml('aKind', aopts, act.kind || 'none'))
        + '<div id="aBuiltinBox"' + (act.kind === 'builtin' ? '' : ' hidden') + '>' + row('动作', selHtml('aBuiltin', bopts, act.id || (bopts[0] && bopts[0][0]))) + '</div>'
        + '<div id="aUrlBox"' + (act.kind === 'url' ? '' : ' hidden') + '>' + row('网址', inHtml('aUrl', act.arg || '', 'https://…')) + '</div>'
        + '<div id="aProgBox"' + (act.kind === 'program' ? '' : ' hidden') + '>'
        + row('程序', inHtml('aProg', act.arg || '', 'C:\\Tools\\x.exe')) + row('参数', inHtml('aArgs', act.id || '', '可留空')) + '</div>'
        + '<div class="ins-empty" id="aHint"></div></div>');
    }

    box.innerHTML = h.join('');

    // -- 绑定事件 --
    $('selDel').onclick = function () { deleteSelected(); };
    $('selDup').onclick = function () { duplicateSelected(); };
    $('selUp').onclick = function () { moveLayer(1); };
    $('selDown').onclick = function () { moveLayer(-1); };

    ['fX', 'fY', 'fW', 'fH'].forEach(function (id) {
      var inp = $(id);
      inp.onchange = inp.oninput = function () {
        var cur = curEl(); if (!cur) return;
        var v = parseFloat(inp.value); if (isNaN(v)) return;
        if (id === 'fX') cur.x = clamp(snap(v), -50, 4000);
        if (id === 'fY') cur.y = clamp(snap(v), -50, 4000);
        if (id === 'fW') cur.w = clamp(snap(v), 4, 4000);
        if (id === 'fH') cur.h = clamp(snap(v), 1, 4000);
        var d = domOf(cur.id);
        if (d) { d.style.left = cur.x + 'px'; d.style.top = cur.y + 'px'; d.style.width = cur.w + 'px'; d.style.height = cur.h + 'px'; }
        markDirty();
      };
    });

    // 文本类输入
    Array.prototype.forEach.call(box.querySelectorAll('[data-p]'), function (inp) {
      var key = inp.getAttribute('data-p');
      var kind = inp.getAttribute('data-kind');
      inp.oninput = inp.onchange = function () {
        var cur = curEl(); if (!cur) return;
        var v = inp.value;
        if (kind === 'color') { v = v.trim(); if (!okHex(v)) return; var sw = box.querySelector('[data-cfor="' + key + '"]'); if (sw) sw.value = v; }
        cur.props[key] = v;
        markDirty(); renderStage();
      };
    });
    Array.prototype.forEach.call(box.querySelectorAll('[data-cfor]'), function (sw) {
      var key = sw.getAttribute('data-cfor');
      sw.oninput = function () {
        var cur = curEl(); if (!cur) return;
        cur.props[key] = sw.value;
        var tx = box.querySelector('[data-p="' + key + '"]'); if (tx) tx.value = sw.value;
        markDirty(); renderStage();
      };
    });
    function hookNum(id, key, defVal) {
      var inp = $(id); if (!inp) return;
      inp.oninput = inp.onchange = function () {
        var cur = curEl(); if (!cur) return;
        var v = parseFloat(inp.value); if (isNaN(v)) v = defVal;
        cur.props[key] = v; markDirty(); renderStage();
      };
    }
    hookNum('pSize', 'size', 14); hookNum('pRadius', 'radius', 8); hookNum('pThick', 'thickness', 8);
    function hookStr(id, key, defVal) {
      var inp = $(id); if (!inp) return;
      inp.oninput = inp.onchange = function () {
        var cur = curEl(); if (!cur) return;
        cur.props[key] = inp.value; markDirty(); renderStage();
      };
    }
    hookStr('pText', 'text'); hookStr('pIcon', 'icon'); hookStr('pTitle', 'title'); hookStr('pGlyph', 'glyph');
    hookStr('pSrc', 'src'); hookStr('pBg', 'bg'); hookStr('pPh', 'placeholder');
    var bold = $('pBold');
    if (bold) bold.onchange = function () { var cur = curEl(); if (!cur) return; cur.props.bold = bold.checked; markDirty(); renderStage(); };
    var al = $('pAlign');
    if (al) al.onchange = function () { var cur = curEl(); if (!cur) return; cur.props.align = al.value; markDirty(); renderStage(); };
    var ps = $('pStyle');
    if (ps) ps.onchange = function () {
      var cur = curEl(); if (!cur) return;
      cur.props.style = ps.value; markDirty();
      if (ps.value === 'ring' && cur.w < 48) { cur.w = 120; cur.h = 120; }
      if (ps.value === 'bar' && cur.h > 40) { cur.w = 220; cur.h = 10; }
      renderStage(); renderInspector();
    };
    Array.prototype.forEach.call(box.querySelectorAll('#iconPick button'), function (b) {
      b.onclick = function () {
        var cur = curEl(); if (!cur) return;
        var g = b.getAttribute('data-glyph');
        cur.props[cur.type === 'icon' ? 'glyph' : 'icon'] = g;
        markDirty(); renderStage(); renderInspector();
      };
    });
    var pBind = $('pBind');
    if (pBind) pBind.onchange = function () {
      var cur = curEl(); if (!cur) return;
      cur.bind = pBind.value || null;
      markDirty(); renderStage();
    };

    // 动作
    if ($('aKind')) {
      var hint = $('aHint');
      function setAHint() {
        var k = $('aKind').value;
        hint.textContent = k === 'builtin' ? '内置动作 = 原界面上对应的那个按钮/开关，安全、稳定。'
          : k === 'url' ? '只接受 http:// 或 https:// 开头的网址。'
            : k === 'program' ? '⚠ 会以当前用户身份启动你填的程序；填的是绝对路径。' : '';
      }
      setAHint();
      $('aKind').onchange = function () {
        var k = $('aKind').value;
        $('aBuiltinBox').hidden = k !== 'builtin';
        $('aUrlBox').hidden = k !== 'url';
        $('aProgBox').hidden = k !== 'program';
        var cur = curEl(); if (!cur) return;
        cur.action = { kind: k, id: k === 'builtin' ? ($('aBuiltin').value || '') : (k === 'program' ? ($('aArgs').value || '') : ''), arg: k === 'url' ? ($('aUrl').value || '') : (k === 'program' ? ($('aProg').value || '') : '') };
        setAHint(); markDirty();
      };
      $('aBuiltin').onchange = function () { var cur = curEl(); if (!cur) return; cur.action = { kind: 'builtin', id: $('aBuiltin').value, arg: '' }; markDirty(); };
      $('aUrl').oninput = function () { var cur = curEl(); if (!cur) return; cur.action = { kind: 'url', id: '', arg: $('aUrl').value.trim() }; markDirty(); };
      $('aProg').oninput = function () { var cur = curEl(); if (!cur) return; cur.action = { kind: 'program', arg: $('aProg').value.trim(), id: $('aArgs').value.trim() }; markDirty(); };
      $('aArgs').oninput = function () { var cur = curEl(); if (!cur) return; cur.action = { kind: 'program', arg: $('aProg').value.trim(), id: $('aArgs').value.trim() }; markDirty(); };
    }
  }

  function screenInspectorHtml(def) {
    var sl = S.layout.screens[S.screen] || { bg: def.bg || '#F4F6FA', elements: [] };
    var h = [];
    h.push('<h4>屏幕设置</h4>');
    h.push('<div class="screen-info">' + esc(def.group) + ' · <b style="color:#1b2130">' + esc(def.label) + '</b><br>画布 ' + def.width + ' × ' + def.height
      + (def.page ? ' · 主窗口内页（' + esc(def.page) + '）' : ' · 独立窗口') + '</div>');
    h.push(row('背景色', colorHtml('__screenBg', sl.bg || def.bg || '#F4F6FA')));
    h.push('<div class="ins-sec"><h5>这一页的选择</h5>'
      + '<div class="ins-empty">放 ≥1 个组件才会接管这一页；一个都不放，运行时保持原界面。可以在左侧拖组件进来，也可以先点下面的按钮清空。</div>'
      + '<div class="layer-row" style="margin-top:10px"><button class="sb-btn sm danger" id="clrScr">清空这一页</button>'
      + '<button class="sb-btn sm" id="fitScr">回到默认背景色</button></div></div>');
    h.push('<div class="ins-sec"><h5>提示</h5><div class="ins-empty">'
      + '· 主窗口的 7 页共用 1180×760 的画布，每页各自独立；<br>'
      + '· 右上角要放自己的「关闭 / 最小化」按钮（选按钮 → 动作 → 内置动作 → 关闭窗口 / 最小化窗口）；<br>'
      + '· 「数据绑定」下拉里是这个页面上真实存在的数据源；<br>'
      + '· 画完点右上「生成 EXE」，服务端 2 核限额编译。</div></div>');
    return h.join('');
  }

  function bindScreenInspector(def) {
    var sw = document.querySelector('[data-cfor="__screenBg"]');
    var tx = document.querySelector('[data-p="__screenBg"]');
    function apply(v) {
      if (!okHex(v)) return;
      curScreen().bg = v; markDirty(); renderStage();
    }
    if (sw) sw.oninput = function () { if (tx) tx.value = sw.value; apply(sw.value); };
    if (tx) tx.onchange = tx.oninput = function () { if (okHex(tx.value.trim())) { if (sw) sw.value = tx.value.trim(); apply(tx.value.trim()); } };
    var clr = $('clrScr');
    if (clr) clr.onclick = function () {
      if (!confirm('清空「' + def.label + '」上画的所有组件？（可撤销）')) return;
      pushUndo(); delete S.layout.screens[S.screen]; S.sel = null;
      renderStage(); renderInspector(); renderScreenBar(); markDirty();
    };
    var fit = $('fitScr');
    if (fit) fit.onclick = function () {
      curScreen().bg = def.bg || '#F4F6FA'; markDirty(); renderStage(); renderInspector();
    };
  }

  // ---------------- 选中操作 ----------------
  function deleteSelected() {
    var sl = curScreen();
    var i = sl.elements.findIndex(function (e) { return e.id === S.sel; });
    if (i < 0) return;
    pushUndo();
    sl.elements.splice(i, 1);
    S.sel = null;
    renderStage(); renderInspector(); renderScreenBar(); markDirty();
  }
  function duplicateSelected() {
    var cur = curEl(); if (!cur) return;
    pushUndo();
    var cp = JSON.parse(JSON.stringify(cur));
    cp.id = newId(); cp.x = cur.x + 12; cp.y = cur.y + 12;
    curScreen().elements.push(cp);
    S.sel = cp.id;
    renderStage(); renderInspector(); renderScreenBar(); markDirty();
  }
  function moveLayer(dir) {
    var cur = curEl(); if (!cur) return;
    var arr = curScreen().elements;
    var i = arr.indexOf(cur), j = i + dir;
    if (j < 0 || j >= arr.length) return;
    pushUndo();
    arr.splice(i, 1); arr.splice(j, 0, cur);
    renderStage(); markDirty();
  }

  function onKey(e) {
    if ($('app').hidden) return;
    var tag = (e.target && e.target.tagName) || '';
    var typing = tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT' || (e.target && e.target.isContentEditable);
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') { e.preventDefault(); save(false); return; }
    if (typing) return;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'z') { e.preventDefault(); doUndo(); return; }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'y') { e.preventDefault(); doRedo(); return; }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'd') { e.preventDefault(); duplicateSelected(); return; }
    if (e.key === 'Delete' || e.key === 'Backspace') { if (S.sel) { e.preventDefault(); deleteSelected(); } return; }
    if (e.key === 'Escape') { S.sel = null; renderStage(); renderInspector(); return; }
    var cur = curEl(); if (!cur) return;
    var step = e.shiftKey ? 10 : 1;
    var moved = false;
    if (e.key === 'ArrowLeft') { cur.x -= step; moved = true; }
    if (e.key === 'ArrowRight') { cur.x += step; moved = true; }
    if (e.key === 'ArrowUp') { cur.y -= step; moved = true; }
    if (e.key === 'ArrowDown') { cur.y += step; moved = true; }
    if (moved) {
      e.preventDefault();
      if (!S._nudgePushed) { pushUndo(); S._nudgePushed = true; setTimeout(function () { S._nudgePushed = false; markDirty(); }, 600); }
      applyBox(cur); renderStage(); renderInspector();
    }
  }

  // ---------------- 生成 EXE ----------------
  function bindBuildModal() {
    $('bmClose').onclick = function () { S.modalOpen = false; $('buildModal').classList.remove('show'); };
    $('bmLogBtn').onclick = function () {
      S.logOpen = !S.logOpen;
      $('bmLog').style.display = S.logOpen ? 'block' : 'none';
      $('bmLogBtn').textContent = S.logOpen ? '收起编译日志' : '查看编译日志';
    };
    $('buildModal').addEventListener('pointerdown', function (e) {
      if (e.target === $('buildModal') && S.build && (S.build.status === 'done' || S.build.status === 'error')) {
        S.modalOpen = false; $('buildModal').classList.remove('show');
      }
    });
  }

  async function startBuild() {
    if (!S.projectId) return;
    var sl = Object.keys(S.layout.screens).reduce(function (n, k) {
      var s = S.layout.screens[k]; return n + ((s && s.elements) ? s.elements.length : 0);
    }, 0);
    if (!sl) { toast('画布还是空的：先从左边拖几个组件到舞台上'); return; }
    if (S.dirty) { if (!(await save(true))) return; }
    var btn = $('btnBuild');
    btn.disabled = true; btn.textContent = '⏳ 生成中…';
    try {
      var r = await api('/studio/api/projects/' + S.projectId + '/build', { method: 'POST' });
      S.build = { id: r.id, status: 'queued' };
      S.modalOpen = true; S.logOpen = false;
      $('bmLog').style.display = 'none';
      $('bmLogBtn').textContent = '查看编译日志';
      $('bmLogBtn').style.display = 'inline-flex';
      $('buildModal').classList.add('show');
      $('bmDownload').style.display = 'none';
      $('bmTitle').textContent = '正在生成你的专属 EXE';
      $('bmSub').textContent = '服务端：生成 XAML + C# 代码 → 交叉编译 win-x64 单文件 → 完成后即可下载';
      $('bmDetail').textContent = '准备中…';
      $('bmLog').textContent = '';
      paintBuild({ status: 'queued', stage: '排队中', detail: '', log: '' });
      pollBuild();
    } catch (e) {
      toast(e.message);
      btn.disabled = false; btn.textContent = '⚡ 生成 EXE';
    }
  }

  function paintBuild(b) {
    var order = ['queued', 'generating', 'compiling', 'done'];
    var idx = order.indexOf(b.status);
    Array.prototype.forEach.call(document.querySelectorAll('#bmSteps .step'), function (st) {
      var s = st.getAttribute('data-s');
      st.classList.remove('on', 'done', 'err');
      var si = order.indexOf(s);
      if (b.status === 'error') { if (s === 'done') st.classList.add('err'); }
      else if (si < idx || b.status === 'done') st.classList.add('done');
      else if (si === idx && b.status !== 'done') st.classList.add('on');
    });
    if (b.detail) $('bmDetail').textContent = b.detail;
    if ($('bmLog')) $('bmLog').textContent = b.log || '';
  }

  function pollBuild() {
    clearTimeout(S.pollTimer);
    if (!S.build) return;
    var id = S.build.id;
    api('/studio/api/builds/' + id).then(function (b) {
      S.build = b;
      paintBuild(b);
      if (b.status === 'done') {
        finishBuildUi(b, true);
      } else if (b.status === 'error') {
        finishBuildUi(b, false);
      } else {
        var btn = $('btnBuild'); btn.disabled = true; btn.textContent = '⏳ ' + (b.stage || '生成中') + '…';
        S.pollTimer = setTimeout(pollBuild, 1600);
      }
    }).catch(function (e) {
      S.pollTimer = setTimeout(pollBuild, 3000);
    });
  }

  function finishBuildUi(b, ok) {
    var btn = $('btnBuild'); btn.disabled = false; btn.textContent = '⚡ 生成 EXE';
    if (ok) {
      $('bmTitle').textContent = '生成好了 🎉';
      $('bmSub').textContent = '下载后放到客户端安装目录，替换原来的 C2H6O.UI.exe（建议先备份原文件）；其余组件/服务不变。';
      $('bmDetail').textContent = (b.sizeBytes ? (b.sizeBytes / 1048576).toFixed(1) + ' MB' : '') + (b.sha256 ? ' · SHA-256 ' + b.sha256.slice(0, 16) + '…' : '');
      var dl = $('bmDownload');
      dl.href = b.downloadUrl || ('/studio/api/builds/' + b.id + '/download');
      dl.style.display = 'inline-flex';
      if (!S.modalOpen) { S.modalOpen = true; $('buildModal').classList.add('show'); toast('EXE 生成好了，可以下载了'); }
    } else {
      $('bmTitle').textContent = '生成失败了';
      $('bmSub').textContent = '看看下面的原因和编译日志；常见是某条绑定/动作没选对，改完再生成一次。';
      S.logOpen = true; $('bmLog').style.display = 'block'; $('bmLogBtn').textContent = '收起编译日志';
      S.modalOpen = true; $('buildModal').classList.add('show');
      paintBuild(b);
    }
  }

  document.addEventListener('DOMContentLoaded', function () {
    if (document.readyState === 'loading') return;
    boot();
  });
  if (document.readyState !== 'loading') boot();
})();