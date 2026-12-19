/* C2H6O 站内通知：每个访客每次打开页面都会拉一次 /notice/active。
   紧急（urgent）→ 顶部红色通栏；重要（important）→ 右下角常驻卡片；普通（info）→ 右下角卡片，25 秒后自动收起。
   内容一律 textContent 写入，不拼 HTML。关闭只在本次页面生效，下次访问会再出现。 */
(function () {
  if (window.__c2h6oNoticeLoaded) return;
  window.__c2h6oNoticeLoaded = true;

  var CSS =
    '.c2h6o-nt-top{position:relative;z-index:2147483000;display:flex;flex-direction:column}' +
    '.c2h6o-nt-stack{position:fixed;right:18px;bottom:18px;z-index:2147483000;display:flex;flex-direction:column;gap:10px;' +
      'width:min(380px,calc(100vw - 24px));pointer-events:none}' +
    '.c2h6o-nt-card{pointer-events:auto;background:#fff;color:#0f1729;border:1px solid #d6dde9;border-radius:14px;' +
      'box-shadow:0 12px 32px rgba(16,24,40,.16),0 2px 6px rgba(16,24,40,.06);padding:12px 14px 11px;' +
      'font:14px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",system-ui,sans-serif;' +
      'display:flex;flex-direction:column;gap:8px;animation:c2h6oNtIn .28s ease both;overflow:hidden;position:relative;box-sizing:border-box}' +
    '.c2h6o-nt-card *{box-sizing:border-box}' +
    '.c2h6o-nt-head{display:flex;align-items:center;gap:8px}' +
    '.c2h6o-nt-badge{display:inline-flex;align-items:center;gap:6px;font-size:11.5px;font-weight:700;letter-spacing:.02em;' +
      'padding:2px 9px;border-radius:999px;border:1px solid transparent;white-space:nowrap}' +
    '.c2h6o-nt-info .c2h6o-nt-badge{background:#eff6ff;color:#175cd3;border-color:#b2ccff}' +
    '.c2h6o-nt-important .c2h6o-nt-badge{background:#fffaeb;color:#b54708;border-color:#fedf89}' +
    '.c2h6o-nt-card.c2h6o-nt-important{border-color:#fedf89;border-left:4px solid #f59e0b}' +
    '.c2h6o-nt-dot{width:7px;height:7px;border-radius:50%;background:currentColor;flex:0 0 auto}' +
    '.c2h6o-nt-urgent .c2h6o-nt-dot{animation:c2h6oNtPulse 1.2s ease-in-out infinite}' +
    '.c2h6o-nt-close{margin-left:auto;border:0;background:transparent;color:#8a97ac;cursor:pointer;font-size:16px;line-height:1;' +
      'padding:2px 4px;border-radius:6px}' +
    '.c2h6o-nt-close:hover{background:#f1f5f9;color:#0f1729}' +
    '.c2h6o-nt-body{white-space:pre-line;word-break:break-word;color:#0f1729}' +
    '.c2h6o-nt-foot{display:flex;justify-content:flex-end}' +
    '.c2h6o-nt-ok{border:1px solid #d6dde9;background:#fff;color:#0f1729;font:12.5px/1 inherit;padding:6px 12px;border-radius:8px;cursor:pointer}' +
    '.c2h6o-nt-ok:hover{background:#f6f8fc}' +
    '.c2h6o-nt-important .c2h6o-nt-ok{border-color:#fedf89;background:#fffaeb;color:#b54708;font-weight:600}' +
    '.c2h6o-nt-life{position:absolute;left:0;bottom:0;height:2px;background:#93c5fd;width:100%;transform-origin:left;' +
      'animation:c2h6oNtLife 25s linear forwards}' +
    /* 紧急：顶部通栏 */
    '.c2h6o-nt-card.c2h6o-nt-urgent{pointer-events:auto;border-radius:0;border:0;background:linear-gradient(90deg,#9f1d13,#d92d20 55%,#b42318);' +
      'color:#fff;box-shadow:0 6px 22px rgba(180,35,24,.35);padding:8px 16px;flex-direction:row;align-items:center;gap:10px;flex-wrap:wrap;font-size:13px;line-height:1.5}' +
    '.c2h6o-nt-urgent .c2h6o-nt-head{order:1;flex:none}' +
    '.c2h6o-nt-urgent .c2h6o-nt-badge{background:rgba(255,255,255,.16);color:#fff;border-color:rgba(255,255,255,.35)}' +
    '.c2h6o-nt-urgent .c2h6o-nt-body{color:#fff;font-weight:600;flex:1 1 260px;min-width:0;order:2;white-space:normal;line-height:1.55;' +
      'display:-webkit-box;-webkit-box-orient:vertical;-webkit-line-clamp:2;overflow:hidden}' +
    '.c2h6o-nt-urgent.c2h6o-nt-expanded .c2h6o-nt-body{order:9;flex:1 1 100%;display:block;-webkit-line-clamp:unset;white-space:pre-line;overflow:visible;font-weight:500;line-height:1.65;' +
      'padding-top:8px;margin-top:2px;border-top:1px solid rgba(255,255,255,.22)}' +
    '.c2h6o-nt-exp{flex:none;order:5;border:1px solid rgba(255,255,255,.4);background:rgba(255,255,255,.1);color:#fff;font:600 12px/1 inherit;padding:5px 10px;border-radius:8px;cursor:pointer;white-space:nowrap}' +
    '.c2h6o-nt-exp:hover{background:rgba(255,255,255,.24)}' +
    '.c2h6o-nt-urgent .c2h6o-nt-close{color:rgba(255,255,255,.8);margin-left:0;order:7}' +
    '.c2h6o-nt-urgent .c2h6o-nt-close:hover{background:rgba(255,255,255,.16);color:#fff}' +
    '.c2h6o-nt-urgent .c2h6o-nt-ok{background:rgba(255,255,255,.14);border-color:rgba(255,255,255,.4);color:#fff;font-weight:600;order:6;padding:5px 12px}' +
    '.c2h6o-nt-urgent .c2h6o-nt-ok:hover{background:rgba(255,255,255,.26)}' +
    '@keyframes c2h6oNtIn{from{opacity:0;transform:translateY(10px)}to{opacity:1;transform:none}}' +
    '@keyframes c2h6oNtLife{from{transform:scaleX(1)}to{transform:scaleX(0)}}' +
    '@keyframes c2h6oNtPulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.35;transform:scale(.75)}}' +
    '@media (prefers-reduced-motion:reduce){.c2h6o-nt-card,.c2h6o-nt-dot,.c2h6o-nt-life{animation:none!important}.c2h6o-nt-life{display:none}}' +
    '@media (max-width:520px){.c2h6o-nt-stack{right:12px;left:12px;bottom:12px;width:auto}' +
      '.c2h6o-nt-card.c2h6o-nt-urgent{padding:7px 12px;gap:7px}.c2h6o-nt-urgent .c2h6o-nt-head{order:1}' +
      '.c2h6o-nt-urgent .c2h6o-nt-exp{order:2}.c2h6o-nt-urgent .c2h6o-nt-ok{order:3;padding:4px 10px}' +
      '.c2h6o-nt-urgent .c2h6o-nt-close{order:4}.c2h6o-nt-urgent .c2h6o-nt-body{order:5;flex:1 1 100%}' +
      '.c2h6o-nt-urgent.c2h6o-nt-expanded .c2h6o-nt-body{order:6}}';

  var LEVEL = {
    info: { label: '站内通知', cls: 'c2h6o-nt-info', live: 'polite', auto: 25000 },
    important: { label: '重要提醒', cls: 'c2h6o-nt-important', live: 'polite', auto: 0 },
    urgent: { label: '紧急通知', cls: 'c2h6o-nt-urgent', live: 'assertive', auto: 0 }
  };

  function el(tag, cls) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    return n;
  }

  function mount(items) {
    var style = el('style');
    style.textContent = CSS;
    (document.head || document.documentElement).appendChild(style);

    var top = null, stack = null;
    items.forEach(function (it) {
      if (!it || typeof it.content !== 'string' || !it.content.trim()) return;
      var meta = LEVEL[it.level] || LEVEL.info;
      var card = el('div', 'c2h6o-nt-card ' + meta.cls);
      card.setAttribute('role', it.level === 'urgent' ? 'alert' : 'status');
      card.setAttribute('aria-live', meta.live);

      // 顶部：徽标 + 标题
      var head = el('div', 'c2h6o-nt-head');
      var badge = el('span', 'c2h6o-nt-badge');
      badge.appendChild(el('span', 'c2h6o-nt-dot'));
      badge.appendChild(document.createTextNode(meta.label));
      head.appendChild(badge);

      var close = el('button', 'c2h6o-nt-close');
      close.type = 'button';
      close.setAttribute('aria-label', '关闭通知');
      close.textContent = '×';

      // 正文（纯文本）
      var body = el('div', 'c2h6o-nt-body');
      body.textContent = it.content.trim();

      var ok = el('button', 'c2h6o-nt-ok');
      ok.type = 'button';
      ok.textContent = it.level === 'urgent' ? '我知道了' : '知道了';

      var dismiss = function () {
        if (!card.parentNode) return;
        card.style.transition = 'opacity .18s ease, transform .18s ease';
        card.style.opacity = '0';
        card.style.transform = 'translateY(6px)';
        setTimeout(function () { if (card.parentNode) card.parentNode.removeChild(card); }, 190);
      };
      close.onclick = dismiss;
      ok.onclick = dismiss;

      if (it.level === 'urgent') {
        if (!top) {
          // 紧急通栏插在 body 最前面参与正常文档流：把页头往下推，不遮挡导航；往下滚时它自然滚走
          top = el('div', 'c2h6o-nt-top');
          var bd = document.body || document.documentElement;
          bd.insertBefore(top, bd.firstChild);
        }
        var raw = it.content.trim();
        var expand = null;
        if (raw.indexOf('\n') >= 0 || raw.length > 64) {
          expand = el('button', 'c2h6o-nt-exp');
          expand.type = 'button';
          expand.textContent = '展开全文';
          expand.setAttribute('aria-expanded', 'false');
          expand.onclick = function () {
            var open = card.classList.toggle('c2h6o-nt-expanded');
            expand.textContent = open ? '收起' : '展开全文';
            expand.setAttribute('aria-expanded', open ? 'true' : 'false');
          };
          card.appendChild(head);
          card.appendChild(body);
          card.appendChild(expand);
          card.appendChild(ok);
          card.appendChild(close);
        } else {
          card.appendChild(head);
          card.appendChild(body);
          card.appendChild(ok);
          card.appendChild(close);
        }
        top.appendChild(card);
      } else {
        if (!stack) {
          stack = el('div', 'c2h6o-nt-stack');
          (document.body || document.documentElement).appendChild(stack);
        }
        head.appendChild(close);
        card.appendChild(head);
        card.appendChild(body);
        var foot = el('div', 'c2h6o-nt-foot');
        foot.appendChild(ok);
        card.appendChild(foot);
        if (meta.auto > 0) {
          var life = el('div', 'c2h6o-nt-life');
          life.style.animationDuration = meta.auto + 'ms';
          life.addEventListener('animationend', dismiss);
          card.appendChild(life);
        }
        stack.appendChild(card);
      }
    });
  }

  function isEmergencyPage() {
    return location.pathname === '/emergency' || location.pathname === '/emergency.html';
  }

  function consumeExtremePass(id) {
    try {
      var raw = sessionStorage.getItem('c2h6o_extreme_pass');
      if (!raw) return false;
      var p = JSON.parse(raw);
      if (p && String(p.id) === String(id) && Date.now() - (p.t || 0) < 30000) {
        // 不立刻删除：极紧急页跳回后可能还会经过功能关闭等自动跳转，30 秒内复用同一凭证，
        // 避免同一次访问连续弹两次极紧急页；过期后再访问会重新拦截。
        return true;
      }
    } catch (e) {}
    return false;
  }

  try {
    var ac = typeof AbortController !== 'undefined' ? new AbortController() : null;
    var timer = ac ? setTimeout(function () { ac.abort(); }, 6000) : null;
    fetch('/notice/active', {
      cache: 'no-store',
      credentials: 'omit',
      headers: { accept: 'application/json' },
      signal: ac ? ac.signal : undefined
    }).then(function (r) {
      if (timer) clearTimeout(timer);
      return r.ok ? r.json() : null;
    }).then(function (j) {
      if (!j || !j.items || !j.items.length) return;
      var items = j.items;
      var extreme = null;
      for (var i = 0; i < items.length; i++) {
        if (items[i] && items[i].level === 'extreme') { extreme = items[i]; break; }
      }
      if (extreme && !isEmergencyPage()) {
        if (!consumeExtremePass(extreme.id)) {
          var next = location.pathname + location.search + location.hash;
          location.replace('/emergency?next=' + encodeURIComponent(next));
          return;
        }
      }
      items = items.filter(function (x) { return x && x.level !== 'extreme'; });
      if (items.length) mount(items);
    }).catch(function () { /* 通知拉不到就静默，不影响页面 */ });
  } catch (e) { /* ignore */ }
})();