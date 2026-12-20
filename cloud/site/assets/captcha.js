/* C2H6O 人机验证 —— 四种题型轮换
   files   9 个文件里找出双扩展名的伪装样本
   procs   9 个进程里找出和基准拼写对不上的
   domains 6 个地址里找出真正的官网
   seq     看一遍行为链，按顺序点回来

   答案在服务端；files / procs 的判定规则是公开常识，前端只做即时反馈，
   交卷后服务端独立核对。domains 前端拿不到对错，只能交上去等结果。 */
(function () {
  if (window.C2H6O && window.C2H6O.captcha) return;

  var DANGER = ['exe', 'scr', 'bat', 'vbs', 'ps1', 'js', 'com', 'cmd', 'pif'];
  var FILE_ICON = { doc: '▤', xls: '▦', pdf: '▣', img: '◫', txt: '≡', zip: '⧉', exe: '⚙' };
  var CSS_ID = 'c2h6o-captcha-css';

  var COPY = {
    search:  { title: '官网甄别',   hint: '搜索结果里混着山寨下载站，点出真正的官网。' },
    files:   { title: '隔离区扫描', hint: '9 个文件里混着 2 个伪装的，点掉它们。剩下的别动。' },
    procs:   { title: '进程对表',   hint: '9 个进程里 2 个和基准拼写对不上，点掉它们。' },
    domains: { title: '域名甄别',   hint: '下面 6 个地址里只有 1 个是真的，点它。' },
    seq:     { title: '行为链复现', hint: '看一遍访问顺序，再按同样的顺序点回来。' },
    image:   { title: '数字验证',   hint: '这台设备的行为有点可疑，读完图里的 4 位数字点进去。' }
  };

  var css = `
.cap-mask{position:fixed;inset:0;z-index:9999;display:grid;place-items:center;padding:20px;
  background:rgba(6,10,18,.66);-webkit-backdrop-filter:blur(6px);backdrop-filter:blur(6px);
  animation:capFade .18s ease-out}
@keyframes capFade{from{opacity:0}to{opacity:1}}
.cap-box{box-sizing:border-box;width:368px;max-width:calc(100vw - 32px);max-height:92vh;overflow:auto;background:#0d1626;border:1px solid #22314a;
  border-radius:16px;padding:17px 17px 13px;box-shadow:0 24px 64px rgba(0,0,0,.6);color:#dfe8f6;
  font:13px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif}
.cap-box.shake{animation:capShake .34s}
@keyframes capShake{0%,100%{transform:translateX(0)}20%{transform:translateX(-8px)}60%{transform:translateX(8px)}}
.cap-head{display:flex;align-items:center;gap:8px;margin-bottom:8px}
.cap-dot{width:7px;height:7px;border-radius:50%;background:#28c76f;box-shadow:0 0 9px #28c76f;flex:none}
.cap-title{font-size:14px;font-weight:600;letter-spacing:.01em;flex:1}
.cap-close{border:0;background:transparent;color:#93a5bd;font-size:16px;line-height:1;cursor:pointer;padding:3px}
.cap-close:hover{color:#9fb0c9}
.cap-sub{margin:0 0 10px;color:#6b7d99;font-size:11.8px;line-height:1.6}
.cap-baseline{display:flex;flex-wrap:wrap;gap:5px;margin:0 0 10px;padding:8px 9px;border-radius:9px;
  background:#0a1220;border:1px solid #1b2941}
.cap-baseline b{color:#7d90ad;font-size:10.5px;letter-spacing:.06em;margin-right:2px;align-self:center}
.cap-baseline code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:10px;
  color:#93a5bd;background:#111c2e;border:1px solid #1f2e45;border-radius:5px;padding:1px 5px}
.cap-bar{height:2px;border-radius:2px;margin:0 0 11px;background:#16233a;overflow:hidden;position:relative}
.cap-bar::after{content:"";position:absolute;inset:0;width:38%;border-radius:2px;
  background:linear-gradient(90deg,transparent,#28c76f,transparent);animation:capScan 1s linear infinite}
@keyframes capScan{from{transform:translateX(-100%)}to{transform:translateX(300%)}}
.cap-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:7px}
.cap-grid.two{grid-template-columns:repeat(2,1fr)}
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
.cap-cell.tall{aspect-ratio:auto;min-height:62px;padding:9px 7px}
.cap-cell.tall .cap-name{font-size:12.5px;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;
  letter-spacing:0;line-height:1.45}
.cap-num{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:20px;color:#5f7191;
  line-height:1;transition:color .12s}
.cap-cell.sel{border-color:#3f7fd6;background:#16233a;box-shadow:0 0 0 1px rgba(63,127,214,.5)}
.cap-cell.flash{border-color:#28c76f;background:#12301f;box-shadow:0 0 18px rgba(40,199,111,.45)}
.cap-cell.flash .cap-num{color:#28c76f}
.cap-cell.ok{background:#2a2410;border-color:#f5b93d;cursor:default;transform:none}
.cap-cell.ok .cap-ico{color:#f5b93d}
.cap-cell.ok .cap-name{color:#e8c877}
.cap-cell.ok .cap-num{color:#f5b93d}
.cap-cell.ok::after{content:"已隔离";position:absolute;left:0;right:0;bottom:0;background:rgba(245,185,61,.16);
  font-size:8.5px;letter-spacing:.12em;color:#f5b93d;padding:2px 0;text-align:center}
.cap-cell.hit::after{content:"正确";position:absolute;left:0;right:0;bottom:0;background:rgba(40,199,111,.15);
  font-size:8.5px;letter-spacing:.12em;color:#28c76f;padding:2px 0;text-align:center}
.cap-cell.hit{border-color:#28c76f;background:#0f2a1d}
.cap-cell.bad{background:#2b1315;border-color:#ef4444;animation:capNo .3s}
@keyframes capNo{0%,100%{transform:scale(1)}50%{transform:scale(.93)}}
.cap-foot{display:flex;justify-content:space-between;align-items:center;margin-top:10px;color:#6b7d99;
  font-size:11.4px;gap:10px}
.cap-count{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;color:#8ea3c0;flex:none}
.cap-replay{display:none;border:1px solid #24354e;background:#111c2e;color:#8ea3c0;border-radius:7px;
  font:inherit;font-size:10.5px;padding:2px 8px;cursor:pointer;margin-left:8px}
.cap-replay:hover{border-color:#3a5a86;color:#c3d2e6}
.cap-replay.on{display:inline-block}
.cap-done{grid-column:1/-1;padding:34px 10px;text-align:center;color:#28c76f;font-size:13px;
  font-weight:600;letter-spacing:.02em}
.cap-win{margin:0 0 2px;border-radius:11px;overflow:hidden;background:#fff;border:1px solid #1f2e45;
  box-shadow:0 6px 22px rgba(0,0,0,.3)}
.cap-chrome{display:flex;align-items:center;gap:5px;padding:7px 9px;background:#1a2436}
.cap-dot3{width:7px;height:7px;border-radius:50%;flex:none}
.cap-addr{flex:1;margin-left:5px;background:#0e1626;border-radius:6px;padding:3px 8px;
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:9.5px;color:#7d90ad;
  white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.cap-baidu{display:flex;align-items:center;gap:7px;padding:9px 11px;border-bottom:1px solid #edf1f8}
.cap-logo{font-size:16px;font-weight:800;color:#2932e1;letter-spacing:-.03em;white-space:nowrap}
.cap-logo i{font-style:normal;font-weight:400;color:#98a1bd;font-size:9px;margin-left:2px;letter-spacing:0}
.cap-q{flex:1;min-width:0;border:1px solid #c8d0de;border-radius:3px;padding:4px 7px;font-size:10.5px;
  color:#333;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;background:#fff}
.cap-go{background:#2932e1;color:#fff;border:0;border-radius:3px;font-size:10px;padding:5px 9px;
  white-space:nowrap;cursor:default}
.cap-hits{padding:5px 11px 9px}
.cap-imgbox{box-sizing:border-box;width:368px;max-width:calc(100vw - 32px);margin:0 auto;padding:14px;border-radius:12px;background:#fff;border:1px solid #e2e8f2}
.cap-img{display:block;width:auto;max-width:100%;height:auto;margin:0 auto 14px;border-radius:8px;border:1px solid #dbe2ee}
.cap-pad{display:grid;grid-template-columns:repeat(5,1fr);gap:8px}
.cap-key{font:600 15px/1 ui-monospace,Consolas,monospace;padding:11px 0;border:1px solid #d5dceb;border-radius:9px;background:#fff;color:#1c2a3a;cursor:pointer;transition:.12s}
.cap-key:hover{border-color:#1f5fd0;color:#1f5fd0;background:#f5f9ff}
.cap-key.tap{background:#e8f0ff;border-color:#1f5fd0}
.cap-hit{display:block;width:100%;box-sizing:border-box;text-align:left;border:1px solid transparent;
  border-radius:7px;padding:6px 8px;background:none;cursor:pointer;font-family:inherit;color:inherit;
  transition:background .13s,border-color .13s}
.cap-hit:hover{background:#f3f7fd;border-color:#dbe6f7}
.cap-hit-t{font-size:13px;line-height:1.45;color:#1a0dab;font-weight:500;word-break:break-word}
.cap-hit-d{font-size:11.2px;line-height:1.55;color:#4d5156;margin-top:2px;word-break:break-word;
  display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
.cap-hit-u{font-size:11px;color:#0b7a3b;margin-top:3px;
  font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-all}
.cap-hit.bad{background:#fff5f5;border-color:#f0bcbc;animation:capNo .3s}
.cap-hit.pick{background:#eef4ff;border-color:#a9c6f5}
.cap-grid.playing{opacity:.55;pointer-events:none}
/* 嵌入式（游乐场）布局：不遮罩、不弹窗，直接占据容器 */
.cap-mask.cap-inline{position:static;inset:auto;display:block;padding:0;background:transparent;
  -webkit-backdrop-filter:none;backdrop-filter:none;animation:none}
.cap-mask.cap-inline .cap-box{width:100%;max-width:520px;max-height:none;overflow:visible;margin:0 auto;
  padding:22px 22px 17px;border-radius:18px;box-shadow:0 24px 64px rgba(0,0,0,.45),0 0 0 1px rgba(90,140,220,.08);
  animation:capIn .22s ease-out}
@keyframes capIn{from{opacity:0;transform:translateY(8px) scale(.985)}to{opacity:1;transform:none}}
.cap-mask.cap-inline .cap-head{margin-bottom:10px}
.cap-mask.cap-inline .cap-title{font-size:16px}
.cap-mask.cap-inline .cap-sub{font-size:12.6px}
.cap-mask.cap-inline .cap-grid{gap:8px}
.cap-mask.cap-inline .cap-cell{aspect-ratio:auto;min-height:99px;padding:10px 6px}
.cap-mask.cap-inline .cap-grid.two .cap-cell{min-height:70px}
.cap-mask.cap-inline .cap-ico{font-size:22px}
.cap-mask.cap-inline .cap-name{font-size:10.5px}
.cap-mask.cap-inline .cap-cell.tall{min-height:72px}
.cap-mask.cap-inline .cap-cell.tall .cap-name{font-size:13px}
.cap-mask.cap-inline .cap-num{font-size:22px}
.cap-mask.cap-inline .cap-imgbox{width:100%;max-width:100%}
.cap-mask.cap-inline .cap-done{padding:46px 10px;font-size:15px}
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

  function badFile(name) {
    var p = String(name).toLowerCase().split('.');
    return p.length >= 3 && DANGER.indexOf(p[p.length - 1]) >= 0;
  }

  function run(opts) {
    opts = opts || {};
    var practice = opts.play === true || opts.practice === true;
    var inline = !!opts.inline;
    var mount = null;
    if (inline) {
      mount = typeof opts.container === 'string' ? document.querySelector(opts.container) : opts.container;
      if (!mount) inline = false;
    }
    injectCss();

    return new Promise(function (resolve, reject) {
      var mask = el('div', 'cap-mask' + (inline ? ' cap-inline' : ''));
      var box = el('div', 'cap-box');
      box.setAttribute('role', 'dialog');
      box.setAttribute('aria-modal', inline ? 'false' : 'true');

      var head = el('div', 'cap-head');
      head.appendChild(el('span', 'cap-dot'));
      var titleEl = el('div', 'cap-title', '安全检测');
      head.appendChild(titleEl);
      var close = el('button', 'cap-close', '✕');
      close.type = 'button';
      if (inline) close.style.display = 'none';
      head.appendChild(close);
      box.appendChild(head);

      var sub = el('p', 'cap-sub', opts.hint || '');
      box.appendChild(sub);

      var baseline = el('div', 'cap-baseline');
      baseline.style.display = 'none';
      box.appendChild(baseline);

      var bar = el('div', 'cap-bar');
      box.appendChild(bar);

      var grid = el('div', 'cap-grid');
      var k;
      for (k = 0; k < 9; k++) grid.appendChild(el('div', 'cap-cell ghost'));
      box.appendChild(grid);

      var foot = el('div', 'cap-foot');
      var status = el('span', 'cap-status', '正在接入…');
      var replay = el('button', 'cap-replay', '↻ 再看一遍');
      replay.type = 'button';
      var retry = el('button', 'cap-replay', '↻ 重试');
      retry.type = 'button';
      var count = el('span', 'cap-count', '0 / 2');
      foot.appendChild(status);
      foot.appendChild(replay);
      foot.appendChild(retry);
      foot.appendChild(count);
      box.appendChild(foot);

      mask.appendChild(box);
      (inline ? mount : document.body).appendChild(mask);

      var cur = null, need = 2, picked = [], busy = false, dead = false;
      var playing = false, seqCells = [];

      function teardown() {
        dead = true;
        if (mask.parentNode) mask.parentNode.removeChild(mask);
        document.removeEventListener('keydown', onKey);
      }
      function onKey(e) {
        if (e.key === 'Escape') {
          if (inline) return;
          teardown(); reject(new Error('cancelled'));
        }
      }
      document.addEventListener('keydown', onKey);
      close.onclick = function () { teardown(); reject(new Error('cancelled')); };
      retry.onclick = function () { if (!busy && !dead) load(); };

      function ghosts(n) {
        grid.innerHTML = '';
        for (var i = 0; i < (n || 9); i++) grid.appendChild(el('div', 'cap-cell ghost'));
      }

      function load() {
        if (dead) return;
        picked = [];
        busy = true;
        playing = false;
        seqCells = [];
        replay.classList.remove('on');
        retry.classList.remove('on');
        count.textContent = '';
        status.textContent = '正在接入…';
        titleEl.textContent = '安全检测';
        sub.textContent = opts.hint || '';
        baseline.style.display = 'none';
        var oldWin = box.querySelector('.cap-win');
        if (oldWin) oldWin.parentNode.removeChild(oldWin);
        var oldImg = box.querySelector('.cap-imgbox');
        if (oldImg) oldImg.parentNode.removeChild(oldImg);
        grid.style.display = '';
        grid.classList.remove('playing');
        grid.className = 'cap-grid';
        ghosts(9);
        bar.style.display = 'block';

        fetch('/captcha/new', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(practice ? { play: true } : {})
        }).then(function (r) {
          return r.json();
        }).then(function (j) {
          if (dead) return;
          if (j.error) throw new Error(j.error);
          cur = j;
          need = j.need || 2;
          runPow(j.pow);
          render(j);
        }).catch(function (e) {
          if (dead) return;
          bar.style.display = 'none';
          status.textContent = (e && e.message) || '拿不到题目，稍后再试';
          retry.classList.add('on');
          busy = false;
        });
      }

      function render(j) {
        bar.style.display = 'none';
        var copy = COPY[j.mode] || COPY.files;
        titleEl.textContent = copy.title;
        if (j.mode !== 'procs') sub.textContent = copy.hint;
        if (typeof opts.onChallenge === 'function') {
          try { opts.onChallenge(j.mode, copy.title); } catch (e) {}
        }

        if (j.baseline) {
          baseline.style.display = 'flex';
          baseline.innerHTML = '';
          if (j.mode === 'procs') {
            baseline.appendChild(el('b', null, '基准'));
            j.baseline.split('·').forEach(function (t) {
              var c = el('code', null, t.trim());
              baseline.appendChild(c);
            });
            sub.textContent = copy.hint;
          } else {
            baseline.appendChild(el('b', null, '品牌'));
            baseline.appendChild(el('code', null, j.baseline));
          }
        }

        if (j.mode === 'image') return renderImage(j);
        if (j.mode === 'search') return renderSearch(j);
        if (j.mode === 'files') return renderFiles(j);
        if (j.mode === 'procs') return renderProcs(j);
        if (j.mode === 'domains') return renderDomains(j);
        return renderSeq(j);
      }

      function cellFor(item, cls, tall) {
        var c = el('button', 'cap-cell' + (cls ? ' ' + cls : '') + (tall ? ' tall' : ''));
        c.type = 'button';
        return c;
      }

      /* ---- files ---- */
      function renderFiles(j) {
        grid.innerHTML = '';
        (j.items || []).forEach(function (it) {
          var c = cellFor(it);
          c.appendChild(el('span', 'cap-ico', FILE_ICON[it.kind] || '▢'));
          c.appendChild(el('span', 'cap-name', it.name));
          c.onclick = function () {
            if (busy || dead || c.classList.contains('ok')) return;
            if (badFile(it.name)) {
              c.classList.add('ok');
              picked.push(it.id);
              count.textContent = picked.length + ' / ' + need;
              if (picked.length >= need) submit();
              else status.textContent = '还有一个';
            } else {
              wrong(c, '「' + it.name + '」是正常文件，别动它');
            }
          };
          grid.appendChild(c);
        });
        status.textContent = '找到 ' + need + ' 个会自己跑起来的文件';
        count.textContent = '0 / ' + need;
        busy = false;
      }

      /* ---- procs ---- */
      function renderProcs(j) {
        var base = (j.baseline || '').split('·').map(function (s) { return s.trim(); });
        grid.innerHTML = '';
        (j.items || []).forEach(function (it) {
          var c = cellFor(it);
          c.appendChild(el('span', 'cap-ico', '▣'));
          c.appendChild(el('span', 'cap-name', it.name));
          c.onclick = function () {
            if (busy || dead || c.classList.contains('ok')) return;
            if (base.indexOf(it.name) < 0) {
              c.classList.add('ok');
              picked.push(it.id);
              count.textContent = picked.length + ' / ' + need;
              if (picked.length >= need) submit();
              else status.textContent = '还有一个对不上';
            } else {
              wrong(c, '「' + it.name + '」和基准一致，别动它');
            }
          };
          grid.appendChild(c);
        });
        status.textContent = '找出 ' + need + ' 个拼写被改过的';
        count.textContent = '0 / ' + need;
        busy = false;
      }

      /* ---- domains ---- */
      function renderDomains(j) {
        grid.className = 'cap-grid two';
        grid.innerHTML = '';
        (j.items || []).forEach(function (it) {
          var c = cellFor(it, '', true);
          c.appendChild(el('span', 'cap-ico', '⌘'));
          c.appendChild(el('span', 'cap-name', it.name));
          c.onclick = function () {
            if (busy || dead) return;
            Array.prototype.forEach.call(grid.children, function (x) { x.classList.remove('sel'); });
            c.classList.add('sel');
            picked = [it.id];
            count.textContent = '1 / 1';
            submit();
          };
          grid.appendChild(c);
        });
        status.textContent = '挑出真正的那个';
        count.textContent = '0 / 1';
        busy = false;
      }

      /* ---- search：仿百度搜索结果，点出真官网 ---- */
      function renderImage(j) {
        grid.style.display = 'none';
        var wrap = el('div', 'cap-imgbox');
        var im = el('img', 'cap-img');
        im.src = j.img;
        im.alt = '验证码';
        wrap.appendChild(im);
        picked = [];
        var pad = el('div', 'cap-pad');
        for (var i = 0; i < 10; i++) {
          (function (n) {
            var b = el('button', 'cap-key');
            b.type = 'button';
            b.textContent = String(n);
            b.onclick = function () {
              if (busy || dead || picked.length >= need) return;
              picked.push(n);
              b.classList.add('tap');
              setTimeout(function () { b.classList.remove('tap'); }, 130);
              count.textContent = picked.length + ' / ' + need;
              if (picked.length >= need) submit();
            };
            pad.appendChild(b);
          })(i);
        }
        wrap.appendChild(pad);
        var old = box.querySelector('.cap-imgbox');
        if (old) old.parentNode.removeChild(old);
        box.insertBefore(wrap, grid);
        status.textContent = '照图输入 4 位数字';
        count.textContent = '0 / ' + need;
        busy = false;
      }

      function renderSearch(j) {
        grid.style.display = 'none';
        grid.innerHTML = '';
        bar.style.display = 'none';
        baseline.style.display = 'none';

        var win = el('div', 'cap-win');

        var chrome = el('div', 'cap-chrome');
        ['#ff5f57', '#febc2e', '#28c840'].forEach(function (c) {
          var d = el('span', 'cap-dot3');
          d.style.background = c;
          chrome.appendChild(d);
        });
        chrome.appendChild(el('div', 'cap-addr', 'baidu.com/s?wd=' + (j.query || '')));
        win.appendChild(chrome);

        var bd = el('div', 'cap-baidu');
        var logo = el('div', 'cap-logo');
        logo.innerHTML = '百度<i>Baidu</i>';
        bd.appendChild(logo);
        bd.appendChild(el('div', 'cap-q', j.query || ''));
        var go = el('button', 'cap-go', '百度一下');
        go.type = 'button';
        bd.appendChild(go);
        win.appendChild(bd);

        var hits = el('div', 'cap-hits');
        (j.results || []).forEach(function (r) {
          var b = el('button', 'cap-hit');
          b.type = 'button';
          b.appendChild(el('div', 'cap-hit-t', r.title));
          b.appendChild(el('div', 'cap-hit-d', r.desc));
          b.appendChild(el('div', 'cap-hit-u', r.url));
          b.onclick = function () {
            if (busy || dead) return;
            picked = [r.id];
            b.classList.add('pick');
            count.textContent = '1 / 1';
            submit();
          };
          hits.appendChild(b);
        });
        win.appendChild(hits);

        box.insertBefore(win, grid);
        status.textContent = '点开真正的官网';
        count.textContent = '0 / 1';
        busy = false;
      }

      /* ---- seq ---- */
      function renderSeq(j) {
        grid.innerHTML = '';
        seqCells = [];
        picked = [];
        for (var i = 0; i < 9; i++) {
          var c = el('button', 'cap-cell');
          c.type = 'button';
          c.appendChild(el('span', 'cap-num', String(i + 1)));
          (function (idx, cell) {
            cell.onclick = function () {
              if (playing || busy || dead) return;
              if (cell.classList.contains('ok')) return;
              if (cur.sequence[picked.length] !== idx) {
                wrong(cell, '顺序不对，再看一遍', true);
                return;
              }
              cell.classList.add('ok');
              picked.push(idx);
              count.textContent = picked.length + ' / ' + need;
              if (picked.length >= need) submit();
            };
          })(i, c);
          seqCells.push(c);
          grid.appendChild(c);
        }
        replay.classList.add('on');
        replay.onclick = function () {
          if (playing || busy || dead) return;
          picked = [];
          (seqCells || []).forEach(function (c) { c.classList.remove('ok'); });
          count.textContent = '0 / ' + need;
          play();
        };
        status.textContent = '看好了';
        count.textContent = '0 / ' + need;
        busy = false;
        play();
      }

      function play() {
        if (!cur || !cur.sequence || playing || dead) return;
        playing = true;
        grid.classList.add('playing');
        status.textContent = '看好了…';
        var seq = cur.sequence, i = 0, rounds = 2, total = seq.length * rounds;

        function tick() {
          if (dead) return;
          if (i >= total) {
            playing = false;
            grid.classList.remove('playing');
            picked = [];
            status.textContent = '按刚才的顺序点 1 → ' + need;
            return;
          }
          var idx = seq[i % seq.length];
          var c = seqCells[idx];
          if (c) c.classList.add('flash');
          setTimeout(function () {
            if (c) c.classList.remove('flash');
            i++;
            setTimeout(tick, 130);
          }, 340);
        }
        setTimeout(tick, 380);
      }

      function wrong(cell, text, replayAfter) {
        busy = true;
        cell.classList.add('bad');
        box.classList.add('shake');
        status.textContent = text;
        setTimeout(function () {
          if (dead) return;
          box.classList.remove('shake');
          cell.classList.remove('bad');
          if (replayAfter) {
            busy = false;
            play();
            return;
          }
          load();
        }, 900);
      }

      /* ---------- PoW：从 seed 起串行做 rounds 次 SHA-256 ----------
         输入恒为 32 字节，所以只需要一次单块压缩；复用缓冲区，16000 轮不产生垃圾。 */
      var SHA_K = [
        0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
        0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
        0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
        0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
        0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
        0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
        0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
        0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
      ];
      var _pw = new Uint32Array(64);

      function ror(x, n) { return (x >>> n) | (x << (32 - n)); }

      function sha32(m) {
        var w = _pw, i, t1, t2, x, y;
        for (i = 0; i < 8; i++) w[i] = m[i];
        w[8] = 0x80000000;
        for (i = 9; i < 15; i++) w[i] = 0;
        w[15] = 0x100;
        for (i = 16; i < 64; i++) {
          x = w[i - 15]; y = w[i - 2];
          w[i] = (w[i - 16] + (ror(x,7) ^ ror(x,18) ^ (x >>> 3)) + w[i - 7]
                  + (ror(y,17) ^ ror(y,19) ^ (y >>> 10))) | 0;
        }
        var a = 0x6a09e667, b = 0xbb67ae85, c = 0x3c6ef372, d = 0xa54ff53a,
            e = 0x510e527f, f = 0x9b05688c, g = 0x1f83d9ab, h = 0x5be0cd19;
        for (i = 0; i < 64; i++) {
          t1 = (h + (ror(e,6) ^ ror(e,11) ^ ror(e,25)) + ((e & f) ^ (~e & g)) + SHA_K[i] + w[i]) | 0;
          t2 = ((ror(a,2) ^ ror(a,13) ^ ror(a,22)) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
          h = g; g = f; f = e; e = (d + t1) | 0;
          d = c; c = b; b = a; a = (t1 + t2) | 0;
        }
        m[0] = (0x6a09e667 + a) | 0; m[1] = (0xbb67ae85 + b) | 0;
        m[2] = (0x3c6ef372 + c) | 0; m[3] = (0xa54ff53a + d) | 0;
        m[4] = (0x510e527f + e) | 0; m[5] = (0x9b05688c + f) | 0;
        m[6] = (0x1f83d9ab + g) | 0; m[7] = (0x5be0cd19 + h) | 0;
      }

      var pow = { ready: true, proof: null };
      var powTick = 0;

      function runPow(p) {
        pow.ready = true; pow.proof = null; powTick = 0;
        if (!p || !p.seed || !p.rounds) return;
        pow.ready = false;
        var m = new Uint32Array(8), i;
        for (i = 0; i < 8; i++) m[i] = parseInt(p.seed.substr(i * 8, 8), 16) >>> 0;
        var n = 0, total = p.rounds;
        function step() {
          if (dead) return;
          var end = Math.min(n + 1000, total);
          while (n < end) { sha32(m); n++; }
          if (n < total) { setTimeout(step, 0); return; }
          var out = '';
          for (i = 0; i < 8; i++) out += ('00000000' + (m[i] >>> 0).toString(16)).slice(-8);
          pow.proof = out;
          pow.ready = true;
        }
        step();
      }

      function submit() {
        if (!pow.ready) {
          if (++powTick < 160) {
            status.textContent = '正在校验浏览器…';
            setTimeout(submit, 80);
            return;
          }
          pow.ready = true;   // 兜底：卡住也先交，服务端会拒并要求重来
        }
        busy = true;
        status.textContent = '核对中…';
        fetch('/captcha/answer', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ id: cur.id, picks: picked, proof: pow.proof, play: practice })
        }).then(function (r) {
          return r.json().then(function (j) { return { ok: r.ok, body: j }; });
        }).then(function (res) {
          if (dead) return;
          if (!res.ok) {
            status.textContent = res.body.error || '没过，重新来';
            Array.prototype.forEach.call(box.querySelectorAll('.cap-hit.pick'), function (x) {
              x.classList.remove('pick');
              x.classList.add('bad');
            });
            setTimeout(function () {
              if (dead) return;
              box.classList.add('shake');
              setTimeout(function () { box.classList.remove('shake'); load(); }, 420);
            }, 320);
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
        grid.classList.remove('playing');
        var w = box.querySelector('.cap-win');
        if (w) w.parentNode.removeChild(w);
        grid.style.display = '';
        replay.classList.remove('on');
        baseline.style.display = 'none';
        grid.className = 'cap-grid';
        grid.innerHTML = '';
        grid.appendChild(el('div', 'cap-done', '✓ 检测通过'));
        status.textContent = '验证通过';
        count.textContent = '';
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
