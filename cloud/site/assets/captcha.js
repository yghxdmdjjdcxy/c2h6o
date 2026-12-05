/* C2H6O 人机验证 —— 隔离区扫描
   9 个文件里混着 2 个双扩展名的伪装样本（发票.pdf.exe 这种），点掉它们。
   判定规则是公开常识（最后一段扩展名会不会被系统执行），服务端独立存一份答案再核对，
   所以前端高亮只是即时反馈，不作数。 */
(function () {
  if (window.C2H6O && window.C2H6O.captcha) return;

  var DANGER = ['exe', 'scr', 'bat', 'vbs', 'ps1', 'js', 'com', 'cmd', 'pif'];
  var ICON = { doc: '▤', xls: '▦', pdf: '▣', img: '◫', txt: '≡', zip: '⧉', exe: '⚙' };
  var CSS_ID = 'c2h6o-captcha-css';

  var css = `
.cap-mask{position:fixed;inset:0;z-index:9999;display:grid;place-items:center;padding:20px;
  background:rgba(6,10,18,.66);-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px);
  animation:capFade .18s ease-out}
@keyframes capFade{from{opacity:0}to{opacity:1}}
.cap-box{width:min(392px,100%);background:#0d1626;border:1px solid #22314a;border-radius:16px;
  padding:17px 17px 13px;box-shadow:0 24px 64px rgba(0,0,0,.6);color:#dfe8f6;
  font:13px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.cap-box.shake{animation:capShake .34s}
@keyframes capShake{0%,100%{transform:translateX(0)}20%{transform:translateX(-8px)}60%{transform:translateX(8px)}}
.cap-head{display:flex;align-items:center;gap:8px;margin-bottom:9px}
.cap-dot{width:7px;height:7px;border-radius:50%;background:#28c76f;box-shadow:0 0 9px #28c76f;flex:none}
.cap-title{font-size:14px;font-weight:600;letter-spacing:.01em;flex:1}
.cap-close{border:0;background:transparent;color:#5f7191;font-size:15px;line-height:1;cursor:pointer;padding:3px}
.cap-close:hover{color:#9fb0c9}
.cap-sub{margin:0 0 11px;color:#6b7d99;font-size:11.8px;line-height:1.6}
.cap-bar{height:2px;border-radius:2px;margin:0 0 11px;background:#16233a;overflow:hidden;position:relative}
.cap-bar::after{content:"";position:absolute;inset:0;width:38%;border-radius:2px;
  background:linear-gradient(90deg,transparent,#28c76f,transparent);animation:capScan 1s linear infinite}
@keyframes capScan{from{transform:translateX(-100%)}to{transform:translateX(300%)}}
.cap-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:7px}
.cap-cell{position:relative;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:5px;
  aspect-ratio:1/1;background:#111c2e;border:1px solid #21314a;border-radius:11px;cursor:pointer;
  padding:6px 4px 8px;color:#aebdd3;font-family:inherit;overflow:hidden;appearance:none;-webkit-appearance:none;
  transition:border-color .15s,background .15s,transform .12s}
.cap-cell:hover{border-color:#3a5a86;background:#16233a;transform:translateY(-1px)}
.cap-cell.ghost{background:#0f1a2b;border-style:dashed;border-color:#1b2941;cursor:default;animation:capPulse 1.2s ease-in-out infinite}
@keyframes capPulse{0%,100%{opacity:.5}50%{opacity:1}}
.cap-ico{font-size:19px;line-height:1;color:#7d90ad}
.cap-name{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:9.5px;line-height:1.35;
  text-align:center;word-break:break-all;color:#93a5bd}
.cap-cell.ok{background:#2a2410;border-color:#f5b93d;cursor:default;transform:none}
.cap-cell.ok .cap-ico{color:#f5b93d}
.cap-cell.ok .cap-name{color:#e8c877}
.cap-cell.ok::after{content:"已隔离";position:absolute;left:0;right:0;bottom:0;background:rgba(245,185,61,.16);
  font-size:8.5px;letter-spacing:.12em;color:#f5b93d;padding:2px 0;text-align:center}
.cap-cell.bad{background:#2b1315;border-color:#ef4444;animation:capNo .3s}
@keyframes capNo{0%,100%{transform:scale(1)}50%{transform:scale(.93)}}
.cap-foot{display:flex;justify-content:space-between;align-items:center;margin-top:10px;color:#6b7d99;
  font-size:11.4px;gap:10px}
.cap-count{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#8ea3c0;flex:none}
.cap-done{grid-column:1/-1;padding:34px 10px;text-align:center;color:#28c76f;font-size:13px;
  font-weight:600;letter-spacing:.02em}
`;

  function injectCss() {
    if (document.getElementById(CSS_ID)) return;
    var s = document.createElement('style');
    s.id = CSS_ID;
    s.textContent = css;
    document.head.appendChild(s);
  }

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text != null) e.textContent = text;
    return e;
  }

  function looksBad(name) {
    var parts = String(name).toLowerCase().split('.');
    return parts.length >= 3 && DANGER.indexOf(parts[parts.length - 1]) >= 0;
  }

  function run(opts) {
    opts = opts || {};
    injectCss();

    return new Promise(function (resolve, reject) {
      var mask = el('div', 'cap-mask');
      var box = el('div', 'cap-box');
      box.setAttribute('role', 'dialog');
      box.setAttribute('aria-modal', 'true');

      var head = el('div', 'cap-head');
      head.appendChild(el('span', 'cap-dot'));
      head.appendChild(el('div', 'cap-title', opts.title || '快速扫描'));
      var close = el('button', 'cap-close', '✕');
      close.type = 'button';
      head.appendChild(close);
      box.appendChild(head);

      box.appendChild(el('p', 'cap-sub', opts.hint || '9 个文件里有 2 个是伪装的威胁，点掉它们。'));

      var bar = el('div', 'cap-bar');
      box.appendChild(bar);

      var grid = el('div', 'cap-grid');
      var i;
      for (i = 0; i < 9; i++) grid.appendChild(el('div', 'cap-cell ghost'));
      box.appendChild(grid);

      var foot = el('div', 'cap-foot');
      var status = el('span', 'cap-status', '正在接入隔离区…');
      var count = el('span', 'cap-count', '0 / 2');
      foot.appendChild(status);
      foot.appendChild(count);
      box.appendChild(foot);

      mask.appendChild(box);
      document.body.appendChild(mask);

      var challengeId = null, need = 2, picked = [], busy = false, dead = false;

      function teardown() {
        dead = true;
        if (mask.parentNode) mask.parentNode.removeChild(mask);
        document.removeEventListener('keydown', onKey);
      }
      function onKey(e) {
        if (e.key === 'Escape') { teardown(); reject(new Error('cancelled')); }
      }
      document.addEventListener('keydown', onKey);
      close.onclick = function () { teardown(); reject(new Error('cancelled')); };

      function ghosts() {
        grid.innerHTML = '';
        for (var k = 0; k < 9; k++) grid.appendChild(el('div', 'cap-cell ghost'));
      }

      function load() {
        if (dead) return;
        picked = [];
        busy = true;
        count.textContent = '0 / ' + need;
        status.textContent = '正在扫描…';
        status.classList.remove('cap-done');
        ghosts();
        bar.style.display = 'block';

        fetch('/captcha/new', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: '{}'
        }).then(function (r) {
          return r.json();
        }).then(function (j) {
          if (dead) return;
          if (j.error) throw new Error(j.error);
          challengeId = j.id;
          need = j.threats || 2;
          render(j.items);
        }).catch(function (e) {
          if (dead) return;
          bar.style.display = 'none';
          status.textContent = (e && e.message) || '拿不到题目，稍后再试';
          busy = false;
        });
      }

      function render(items) {
        bar.style.display = 'none';
        grid.innerHTML = '';
        items.forEach(function (it) {
          var cell = el('button', 'cap-cell');
          cell.type = 'button';
          cell.appendChild(el('span', 'cap-ico', ICON[it.kind] || '▢'));
          cell.appendChild(el('span', 'cap-name', it.name));
          cell.onclick = function () { hit(cell, it); };
          grid.appendChild(cell);
        });
        status.textContent = '找到 ' + need + ' 个会自己跑起来的文件';
        busy = false;
      }

      function hit(cell, it) {
        if (busy || dead || cell.classList.contains('ok')) return;

        if (looksBad(it.name)) {
          cell.classList.add('ok');
          picked.push(it.id);
          count.textContent = picked.length + ' / ' + need;
          if (picked.length >= need) submit();
          else status.textContent = '还有一个';
          return;
        }

        busy = true;
        cell.classList.add('bad');
        box.classList.add('shake');
        status.textContent = '误报，正常文件别动';
        setTimeout(function () {
          box.classList.remove('shake');
          load();
        }, 900);
      }

      function submit() {
        busy = true;
        status.textContent = '核对中…';
        fetch('/captcha/answer', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id: challengeId, picks: picked })
        }).then(function (r) {
          return r.json().then(function (j) { return { ok: r.ok, body: j }; });
        }).then(function (res) {
          if (dead) return;
          if (!res.ok) {
            status.textContent = res.body.error || '没过，重新来';
            setTimeout(load, 900);
            return;
          }
          finish(res.body.ticket);
        }).catch(function (e) {
          if (dead) return;
          status.textContent = (e && e.message) || '网络不太好';
          setTimeout(load, 900);
        });
      }

      function finish(ticket) {
        bar.style.display = 'none';
        grid.innerHTML = '';
        grid.appendChild(el('div', 'cap-done', '✓ 隔离完成，' + need + ' 个威胁已清除'));
        status.textContent = '验证通过';
        count.textContent = need + ' / ' + need;
        setTimeout(function () {
          teardown();
          resolve(ticket);
        }, 620);
      }

      load();
    });
  }

  window.C2H6O = window.C2H6O || {};
  window.C2H6O.captcha = run;
})();
