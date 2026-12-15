/* C2H6O 服务状态条
   手动维护公告：把 OVERRIDE 打开即可（state 用 maintenance 显示为橙点）
   例：var OVERRIDE = {title:'云端服务维护中', desc:'云分析、查询及账号功能暂停，维护完成后恢复。'}; */
var OVERRIDE = null;

(function () {
  var el = document.getElementById('svc-status');
  if (!el) return;
  var t = el.querySelector('.svc-t'), d = el.querySelector('.svc-d'), ts = document.getElementById('svc-time');

  function set(state, title, desc) {
    el.dataset.state = state;
    if (t) t.textContent = title;
    if (d) d.textContent = desc;
  }
  function stamp() {
    if (!ts) return;
    var n = new Date();
    ts.textContent = '检测于 ' + ('0' + n.getHours()).slice(-2) + ':' + ('0' + n.getMinutes()).slice(-2);
    ts.classList.remove('hide');
  }

  if (OVERRIDE) { set('warn', OVERRIDE.title, OVERRIDE.desc); return; }

  var ac = new AbortController();
  var timer = setTimeout(function () { ac.abort(); }, 5000);

  fetch('/healthz', { cache: 'no-store', signal: ac.signal, headers: { accept: 'application/json' } })
    .then(function (r) { return r.json(); })
    .then(function (j) {
      clearTimeout(timer);
      if (j && j.ok === true && j.db === true && j.redis === true) {
        set('ok', '云端服务正常', '云查、规则同步、样本上传可用');
      } else {
        var bad = [];
        if (j && j.db !== true) bad.push('数据库');
        if (j && j.redis !== true) bad.push('缓存');
        set('warn', '云端服务部分受限',
          (bad.length ? bad.join(' / ') + '异常，' : '') + '云查将自动回退本地判定');
      }
      stamp();
    })
    .catch(function () {
      clearTimeout(timer);
      set('err', '无法连接云端', '网络不通或服务不可用，客户端仍按本地规则拦截');
      if (ts) { ts.textContent = '检测失败'; ts.classList.remove('hide'); }
    });
})();
