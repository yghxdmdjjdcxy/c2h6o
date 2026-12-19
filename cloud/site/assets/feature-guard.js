/* C2H6O 功能开关：实时同步关闭倒计时；功能关闭后跳到独立提示页。
   官网首页、站内通知与应急页不受影响（路径不在功能映射内，脚本直接退出）。 */
(function () {
  if (window.__c2h6oFeatureGuardLoaded) return;
  window.__c2h6oFeatureGuardLoaded = true;

  function featureOf(path) {
    path = (path || '').toLowerCase();
    if (path === '/open' || path === '/open/' || path === '/scan' || path === '/scan/' ||
        path.indexOf('/account/') === 0 || path === '/v1' || path.indexOf('/v1/') === 0) return 'open';
    if (path === '/studio' || path === '/studio/' || path === '/workshop' || path === '/workshop/' ||
        path === '/admin-workshop' || path.indexOf('/studio/') === 0 || path.indexOf('/workshop/') === 0) return 'studio';
    if (path === '/download' || path === '/download/' || path.indexOf('/download/') === 0) return 'download';
    if (path === '/docs' || path === '/docs/') return 'docs';
    if (path === '/special' || path === '/memorial' || path === '/event' || path.indexOf('/event/') === 0) return 'events';
    return null;
  }

  var feature = featureOf(location.pathname);
  if (!feature) return;

  var NAMES = { open: '开放平台', studio: '软件 UI 自定义', download: '客户端下载', docs: '接口文档', events: '专题与纪念页' };
  var featureName = NAMES[feature] || feature;
  var CLOSE_SECONDS = 30;
  var state = 'open', closeAt = null, offset = 0, ended = false, currentReason = '';
  var mask = null, els = {}, pollTimer = null, tickTimer = null, inFlight = false, closedAt = 0;
  var ackKey = 'c2h6o_fg_ack_' + feature;

  function esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function nowServer() { return Date.now() + offset; }
  function remainingMs() { return closeAt == null ? 0 : Math.max(0, closeAt - nowServer()); }
  function acked() {
    try { return sessionStorage.getItem(ackKey) === String(closeAt); } catch (e) { return false; }
  }
  function setAck(v) {
    try { if (v) sessionStorage.setItem(ackKey, String(closeAt)); else sessionStorage.removeItem(ackKey); } catch (e) {}
  }

  function injectCss() {
    if (document.getElementById('c2h6o-fg-css')) return;
    var st = document.createElement('style');
    st.id = 'c2h6o-fg-css';
    st.textContent =
      '.c2h6o-fg-mask{position:fixed;inset:0;z-index:2147483600;background:rgba(15,23,41,.42);backdrop-filter:blur(2px);display:none;align-items:center;justify-content:center;padding:18px;' +
        'font:14px/1.65 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",system-ui,sans-serif}' +
      '.c2h6o-fg-mask.on{display:flex}' +
      '.c2h6o-fg-card{width:min(440px,100%);background:#fff;color:#0f1729;border:1px solid #e4e9f2;border-radius:16px;padding:22px 22px 18px;' +
        'box-shadow:0 24px 64px rgba(16,24,40,.28),0 2px 6px rgba(16,24,40,.06);box-sizing:border-box}' +
      '.c2h6o-fg-card *{box-sizing:border-box}' +
      '.c2h6o-fg-badge{display:inline-flex;align-items:center;gap:6px;font-size:11.5px;font-weight:700;color:#b54708;background:#fffaeb;border:1px solid #fedf89;border-radius:999px;padding:2px 9px}' +
      '.c2h6o-fg-badge i{width:7px;height:7px;border-radius:50%;background:#f59e0b;display:inline-block;animation:c2h6oFgPulse 1.1s ease-in-out infinite}' +
      '.c2h6o-fg-card h3{margin:12px 0 6px;font-size:18px;line-height:1.4;letter-spacing:-.01em}' +
      '.c2h6o-fg-card p{margin:0 0 14px;color:#56637a;font-size:13.2px;line-height:1.75}' +
      '.c2h6o-fg-reason{margin:0 0 14px;padding:9px 11px;border:1px solid #fecdca;background:#fef3f2;border-radius:9px;color:#912018;font-size:12.8px;line-height:1.7;white-space:pre-wrap}' +
      '.c2h6o-fg-count{display:flex;align-items:baseline;gap:6px;margin-bottom:8px;color:#56637a;font-size:12.5px}' +
      '.c2h6o-fg-count b{font-size:30px;line-height:1;color:#b42318;font-variant-numeric:tabular-nums}' +
      '.c2h6o-fg-bar{height:6px;background:#f1f5f9;border-radius:999px;overflow:hidden;margin-bottom:16px}' +
      '.c2h6o-fg-bar i{display:block;height:100%;width:100%;background:linear-gradient(90deg,#f59e0b,#dc2626);transition:width .2s linear}' +
      '.c2h6o-fg-act{display:flex;justify-content:flex-end;gap:8px}' +
      '.c2h6o-fg-btn{border:1px solid #d6dde9;background:#fff;color:#0f1729;font:600 13px/1 inherit;padding:9px 16px;border-radius:9px;cursor:pointer}' +
      '.c2h6o-fg-btn:hover{background:#f6f8fc}' +
      '.c2h6o-fg-pill{position:fixed;right:16px;bottom:16px;z-index:2147483500;display:none;align-items:center;gap:8px;cursor:pointer;' +
        'background:#fffaeb;color:#b54708;border:1px solid #fedf89;border-radius:999px;padding:8px 14px;font:600 12.5px/1.4 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",system-ui,sans-serif;' +
        'box-shadow:0 10px 28px rgba(16,24,40,.16)}' +
      '.c2h6o-fg-pill.on{display:inline-flex}' +
      '.c2h6o-fg-pill b{font-variant-numeric:tabular-nums}' +
      '@keyframes c2h6oFgPulse{0%,100%{opacity:1;transform:scale(1)}50%{opacity:.35;transform:scale(.75)}}' +
      '@media (prefers-reduced-motion:reduce){.c2h6o-fg-badge i{animation:none!important}}';
    document.head.appendChild(st);
    // 弹窗与迷你进度胶囊
    mask = document.createElement('div');
    mask.className = 'c2h6o-fg-mask';
    mask.innerHTML =
      '<div class="c2h6o-fg-card" role="dialog" aria-modal="true" aria-live="polite">' +
        '<span class="c2h6o-fg-badge"><i></i>功能即将临时关闭</span>' +
        '<h3 id="c2h6o-fg-title"></h3>' +
        '<p>该功能将在倒计时结束后临时关闭，请及时保存正在进行的操作。关闭后请稍后再试。</p>' +
        '<div class="c2h6o-fg-reason" id="c2h6o-fg-reason" style="display:none"></div>' +
        '<div class="c2h6o-fg-count"><b id="c2h6o-fg-sec">30</b><span>秒后关闭</span></div>' +
        '<div class="c2h6o-fg-bar"><i id="c2h6o-fg-bar"></i></div>' +
        '<div class="c2h6o-fg-act"><button type="button" class="c2h6o-fg-btn" id="c2h6o-fg-ok">我知道了</button></div>' +
      '</div>';
    document.body.appendChild(mask);
    var pill = document.createElement('div');
    pill.className = 'c2h6o-fg-pill';
    pill.id = 'c2h6o-fg-pill';
    document.body.appendChild(pill);
    els = {
      title: mask.querySelector('#c2h6o-fg-title'),
      reason: mask.querySelector('#c2h6o-fg-reason'),
      sec: mask.querySelector('#c2h6o-fg-sec'),
      bar: mask.querySelector('#c2h6o-fg-bar'),
      pill: pill
    };
    els.title.textContent = '「' + featureName + '」即将临时关闭';
    mask.querySelector('#c2h6o-fg-ok').onclick = function () {
      setAck(true);
      mask.classList.remove('on');
    };
    pill.onclick = function () { mask.classList.add('on'); };
  }

  function goClosed() {
    if (ended) return;
    ended = true;
    if (mask) mask.classList.remove('on');
    var next = location.pathname + location.search + location.hash;
    location.replace('/feature-closed?feature=' + encodeURIComponent(feature) + '&next=' + encodeURIComponent(next));
  }

  function render() {
    if (state !== 'closing') {
      if (mask) mask.classList.remove('on');
      if (els.pill) els.pill.classList.remove('on');
      return;
    }
    if (els.reason) {
      if (currentReason) { els.reason.textContent = '关闭原因：' + currentReason; els.reason.style.display = ''; }
      else { els.reason.textContent = ''; els.reason.style.display = 'none'; }
    }
    var rem = remainingMs();
    if (rem <= 0) { goClosed(); return; }
    var sec = Math.ceil(rem / 1000);
    if (els.sec) els.sec.textContent = String(sec);
    if (els.bar) els.bar.style.width = (Math.min(100, rem / (CLOSE_SECONDS * 1000) * 100)).toFixed(1) + '%';
    if (acked()) {
      if (mask) mask.classList.remove('on');
      if (els.pill) {
        els.pill.innerHTML = '「' + esc(featureName) + '」将于 <b>' + sec + '</b> 秒后临时关闭';
        els.pill.classList.add('on');
      }
    } else {
      if (mask) mask.classList.add('on');
      if (els.pill) els.pill.classList.remove('on');
    }
  }

  function setOpen() {
    state = 'open'; closeAt = null;
    setAck(false);
    render();
  }

  function applyState(f) {
    if (!f) { setOpen(); return; }
    currentReason = (f.reason || '').trim();
    if (f.state === 'closed') { state = 'closed'; closeAt = null; goClosed(); return; }
    if (f.state === 'closing' && f.closeAt) {
      if (state !== 'closing' || closeAt !== f.closeAt) {
        state = 'closing';
        closeAt = f.closeAt;
      }
      if (remainingMs() <= 0) { goClosed(); return; }
      render();
      return;
    }
    setOpen();
  }

  function poll() {
    if (inFlight || ended) return;
    inFlight = true;
    fetch('/feature/status', { cache: 'no-store', credentials: 'omit', headers: { accept: 'application/json' } })
      .then(function (r) { return r.ok ? r.json() : null; })
      .then(function (j) {
        if (!j || !j.features) return;
        offset = (j.now || Date.now()) - Date.now();
        if (j.closeSeconds) CLOSE_SECONDS = j.closeSeconds;
        var f = j.features[feature];
        if (f && f.name) featureName = f.name;
        applyState(f);
      })
      .catch(function () {})
      .finally(function () { inFlight = false; });
  }

  function ensureUi() {
    if (mask) return;
    if (document.body) injectCss();
    else document.addEventListener('DOMContentLoaded', injectCss, { once: true });
  }
  ensureUi();
  if (!document.body) {
    document.addEventListener('DOMContentLoaded', function () {
      if (!mask) injectCss();
      render();
    }, { once: true });
  }
  poll();
  pollTimer = setInterval(poll, 1000);
  tickTimer = setInterval(function () { render(); }, 100);
})();
