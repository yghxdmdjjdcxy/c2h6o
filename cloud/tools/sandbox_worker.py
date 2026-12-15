#!/usr/bin/env python3
"""云沙箱 worker：PE 用 Speakeasy 模拟执行拿行为，脚本直接静态识别。

跑法：/opt/c2h6o-cloud/venv/bin/python /opt/c2h6o-cloud/sandbox_worker.py

单个样本放子进程里跑，超时就杀掉，坏样本拖不垮常驻进程。
结果写回 samples.sandbox_report / sandbox_status，由开放平台前端读取。
"""
from __future__ import annotations

import json
import multiprocessing as mp
import os
import sys
import time

import psycopg
import redis

from scripts import analyze_script

PG = os.environ.get("C2H6O_PG", "host=127.0.0.1 port=5432 dbname=c2h6o user=c2h6o password=c2h6o")
REDIS_URL = os.environ.get("C2H6O_REDIS", "redis://127.0.0.1:6379/0")
DATA = os.environ.get("C2H6O_DATA", "/data")

QUEUE = "c2h6o:sandbox:pri"
# 领取后超过这个时长还没写回，视为 worker 中途死亡，允许重新排队。
# 否则 admin 的“沙箱运行中”会一直挂着一条永远不会结束的记录。
LEASE_MINUTES = 30
SCRIPT_EXT = {'.ps1', '.bat', '.cmd', '.vbs', '.js', '.wsf', '.psm1', '.hta'}

# 真实 Windows 虚拟机沙箱（QEMU/KVM + Sysmon）。跑不通就回退到 Speakeasy。
WINVM_DIR = os.environ.get('C2H6O_WINVM_DIR', '/opt/c2h6o-cloud/tools/winvm')
WINVM_PY = os.environ.get('C2H6O_WINVM_PY', '/opt/c2h6o-cloud/venv/bin/python')
WINVM_ENABLED = os.environ.get('C2H6O_WINVM', '1') != '0'
WINVM_EXT = {'.exe', '.dll', '.sys', '.scr', '.com', '.cpl',
             '.ps1', '.bat', '.cmd', '.vbs', '.js', '.wsf', '.hta', '.psm1'}

INJECT = ('virtualallocex', 'writeprocessmemory', 'createremotethread',
          'ntmapviewofsection', 'queueuserapc', 'setthreadcontext')
PERSIST = ('regsetvalue', 'regcreatekey', 'createservice', 'startservice')
NET = ('internetopen', 'httpopenrequest', 'winhttpopen', 'urldownloadtofile',
       'wsastartup', 'wsaconnect', 'connect', 'socket')
ANTI = ('isdebuggerpresent', 'checkremotedebuggerpresent', 'ntqueryinformationprocess')
EXEC = ('createprocess', 'shellexecute', 'winexec', 'createthread', 'openprocess')
WATCH = ('createremotethread', 'virtualallocex', 'writeprocessmemory', 'urldownloadtofile',
         'shellexecute', 'createprocess', 'regsetvalue', 'createservice', 'internetopen',
         'isdebuggerpresent', 'cryptencrypt', 'deletefile', 'movefile', 'findfirstfile')


def sample_path(sha: str) -> str:
    return os.path.join(DATA, "samples", sha[:2], sha + ".bin")


def summarize(rep: dict) -> dict:
    runs = rep.get('runs') or []
    apis: list[str] = []
    dropped: list = []
    dyn = False

    for run in runs:
        for ev in run.get('events') or []:
            if ev.get('event') == 'api' and ev.get('api_name'):
                apis.append(str(ev['api_name']).lower())
        dropped += run.get('dropped_files') or []
        dyn = dyn or bool(run.get('dynamic_code'))

    uniq = sorted(set(apis))

    def pick(bag):
        return sorted({a for a in uniq if any(k in a for k in bag)})

    inj, per, net, anti, exe = pick(INJECT), pick(PERSIST), pick(NET), pick(ANTI), pick(EXEC)

    signals: list[str] = []
    score = 0
    if inj:
        signals.append('进程注入相关 API：' + '、'.join(x.split('.')[-1] for x in inj[:3]))
        score += 30
    if per:
        signals.append('持久化相关 API：' + '、'.join(x.split('.')[-1] for x in per[:3]))
        score += 18
    if net:
        signals.append('网络访问：' + '、'.join(x.split('.')[-1] for x in net[:3]))
        score += 12
    if anti:
        signals.append('反调试：' + '、'.join(x.split('.')[-1] for x in anti[:3]))
        score += 10
    if len(exe) > 2:
        signals.append('创建子进程/线程')
        score += 8
    if dyn:
        signals.append('运行期生成可执行代码（自解码或注入迹象）')
        score += 18
    if dropped:
        signals.append('释放 %d 个文件' % len(dropped))
        score += 12

    watch = sorted({a.split('.')[-1] for a in uniq if a.split('.')[-1] in WATCH})
    score = min(100, score)
    verdict = 'malicious' if score >= 45 else ('suspicious' if score >= 20 else 'clean')

    return {
        'engine': 'speakeasy',
        'verdict': verdict,
        'score': score,
        'apiCount': len(apis),
        'apiUnique': len(uniq),
        'signals': signals,
        'watchApis': watch[:12],
        'dropped': [str(x)[:120] for x in dropped[:6]],
        'dynamicCode': dyn,
        'errors': [str(x)[:160] for x in (rep.get('errors') or [])][:4],
        'runtime': round(rep.get('emulation_total_runtime') or 0, 2),
        'arch': rep.get('arch'),
        'summary': ' / '.join(signals[:3]) if signals else '没有触发可疑 API 序列',
    }


def _winvm_reset() -> None:
    """QEMU 没按时收尾时强制回到干净快照，避免下一个样本继承脏状态。"""
    import subprocess
    vmctl = os.path.join(WINVM_DIR, 'vmctl.py')
    for args in (['stop'], ['start'], ['load']):
        try:
            subprocess.run([WINVM_PY, vmctl] + args, capture_output=True, timeout=120)
        except Exception:  # noqa: BLE001
            pass


def run_winvm(path: str, sha: str, ext: str, timeout: float = 280.0) -> dict:
    """在真实 Windows 虚拟机里跑一遍，拿 Sysmon 行为日志。"""
    import subprocess

    try:
        p = subprocess.run(
            [WINVM_PY, os.path.join(WINVM_DIR, 'run_sample.py'), sha, path, ext],
            capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        _winvm_reset()
        return {'engine': 'WINVM-1.0', 'verdict': 'unknown',
                'error': '真实沙箱执行超时'}
    except Exception as exc:  # noqa: BLE001
        return {'engine': 'WINVM-1.0', 'verdict': 'unknown',
                'error': '%s: %s' % (type(exc).__name__, exc)}

    lines = [ln for ln in (p.stdout or '').strip().splitlines() if ln.startswith('{')]
    print('winvm rc=%s out=%r err=%r' % (p.returncode, (p.stdout or '')[:160],
                                       (p.stderr or '')[:300]), flush=True)
    if not lines:
        tail = (p.stderr or '').strip()[-200:]
        # 留在盘上，否则 systemd 日志里只剩一句 unknown 没法定位
        try:
            with open('/data/sandbox/log/winvm-err.log', 'w') as fh:
                fh.write('rc=%s\nstdout:\n%s\nstderr:\n%s\n'
                         % (p.returncode, (p.stdout or '')[:2000], (p.stderr or '')[:4000]))
        except OSError:
            pass
        return {'engine': 'WINVM-1.0', 'verdict': 'unknown',
                'error': '沙箱没有返回报告 %s' % tail}
    try:
        return json.loads(lines[-1])
    except json.JSONDecodeError as exc:
        return {'engine': 'WINVM-1.0', 'verdict': 'unknown', 'error': str(exc)}


def run_pe(path: str, out) -> None:
    try:
        import speakeasy
        se = speakeasy.Speakeasy()
        mod = se.load_module(path)
        se.run_module(mod)
        out.put(summarize(se.get_report().model_dump()))
    except Exception as exc:  # noqa: BLE001 - 单个样本失败不该影响 worker
        out.put({'engine': 'speakeasy', 'verdict': 'unknown',
                 'error': f'{type(exc).__name__}: {exc}'[:300]})


def sandbox(path: str, name: str | None, sha: str = '') -> tuple[dict, str]:
    ext = os.path.splitext(name or '')[1].lower()
    try:
        with open(path, 'rb') as f:
            head = f.read(2)
    except OSError:
        return {'engine': 'none', 'verdict': 'unknown', 'error': '样本文件读不到'}, 'error'

    runnable = ext in WINVM_EXT or head == b'MZ'
    print('dispatch ext=%r runnable=%s enabled=%s sha=%s' % (ext, runnable, WINVM_ENABLED, bool(sha)), flush=True)
    if runnable and WINVM_ENABLED and sha:
        report = run_winvm(path, sha, ext.lstrip('.'))
        if report.get('verdict') in ('malicious', 'suspicious', 'clean'):
            return report, 'winvm'
        # 虚拟机没跑起来就退回模拟执行，至少别让整条链路停摆
        report['fallback'] = 'speakeasy'

    if ext in SCRIPT_EXT:
        return analyze_script(path, ext), 'script'
    if ext and ext not in ('.exe', '.dll', '.sys', '.scr', '.com', '.cpl') and head != b'MZ':
        return {'engine': 'none', 'verdict': 'skip', 'error': f'扩展名 {ext} 不归沙箱管'}, 'skip'
    if head != b'MZ':
        return {'engine': 'none', 'verdict': 'skip', 'error': '不是 PE，也没匹配到脚本类型'}, 'skip'

    q = mp.Queue()
    p = mp.Process(target=run_pe, args=(path, q))
    p.start()
    p.join(120)
    if p.is_alive():
        p.terminate()
        p.join(5)
        return {'engine': 'speakeasy', 'verdict': 'unknown', 'error': '模拟执行超时（120 秒）'}, 'timeout'
    try:
        return q.get_nowait(), 'pe'
    except Exception:  # noqa: BLE001
        return {'engine': 'speakeasy', 'verdict': 'unknown', 'error': '子进程没有返回报告'}, 'error'


def connect_redis():
    return redis.from_url(REDIS_URL, socket_connect_timeout=5, socket_timeout=30,
                          socket_keepalive=True, health_check_interval=15, retry_on_timeout=True)


def connect_pg():
    return psycopg.connect(PG, autocommit=True, connect_timeout=5)


def reclaim_stale(cur, r) -> int:
    """把租约过期的 running 记录重新入队。

    领取是 bzpopmin，进程被 kill 或机器重启时 Redis 里的条目已经出队，
    但库里那行还停在 running 且没有 sandbox_at，只能靠租约兜底。
    """
    cur.execute(
        "update samples set sandbox_status='queued', sandbox_at=null"
        " where sandbox_status='running'"
        " and (sandbox_at is null or sandbox_at < now() - interval '%d minutes')"
        " returning sha256, size" % LEASE_MINUTES)
    rows = cur.fetchall()
    for sha, size in rows:
        r.zadd(QUEUE, {sha: int(size or 0)})
    if rows:
        print('reclaimed %d stale running sample(s)' % len(rows), flush=True)
    return len(rows)


def main() -> None:
    r = connect_redis()
    conn = connect_pg()
    cur = conn.cursor()
    try:
        reclaim_stale(cur, r)
    except Exception as exc:  # noqa: BLE001
        print('reclaim failed: %s' % exc, file=sys.stderr, flush=True)
    print('sandbox worker ready', flush=True)
    last_reclaim = time.time()

    while True:
        if time.time() - last_reclaim > 300:
            last_reclaim = time.time()
            try:
                reclaim_stale(cur, r)
            except Exception as exc:  # noqa: BLE001
                print('reclaim failed: %s' % exc, file=sys.stderr, flush=True)
        sha = None
        try:
            item = r.bzpopmin([QUEUE], timeout=5)
            if not item:
                continue
            sha = item[1].decode()

            cur.execute('select name from samples where sha256=%s', (sha,))
            row = cur.fetchone()
            name = row[0] if row else None

            path = sample_path(sha)
            if not os.path.exists(path):
                cur.execute(
                    "update samples set sandbox_status='error', sandbox_report=%s::jsonb where sha256=%s",
                    (json.dumps({'engine': 'none', 'error': '样本文件不在盘上'}, ensure_ascii=False), sha))
                continue

            cur.execute("update samples set sandbox_status='running', sandbox_at=now() where sha256=%s", (sha,))
            started = time.time()
            report, kind = sandbox(path, name, sha)
            if report.get('verdict') == 'malicious':
                # 沙箱跑出来有害：直接落库为恶意，/v1/lookup 立刻能查到，
                # 客户端下次同步就会拦。filed 标记给前端显示"已入库"。
                report['filed'] = True
                # tier 也要跟着翻，否则 /scan 顶层还是 clean，前端会自相矛盾
                cur.execute("update samples set verdict='malicious', tier='malicious',"
                            " score=greatest(coalesce(score,0), %s) where sha256=%s",
                            (int(report.get('score') or 0), sha))
            cur.execute(
                "update samples set sandbox_status='done', sandbox_report=%s::jsonb,"
                " sandbox_at=now() where sha256=%s",
                (json.dumps(report, ensure_ascii=False), sha))
            print('sandbox %s %s verdict=%s score=%s %.1fs'
                  % (sha[:12], kind, report.get('verdict'), report.get('score'), time.time() - started),
                  flush=True)

        except (redis.exceptions.RedisError, psycopg.Error, OSError) as exc:
            print('connection issue: %s' % exc, file=sys.stderr, flush=True)
            time.sleep(2)
            try:
                r = connect_redis()
            except Exception:  # noqa: BLE001
                pass
            try:
                conn = connect_pg()
                cur = conn.cursor()
            except Exception:  # noqa: BLE001
                pass
        except KeyboardInterrupt:
            break
        except Exception as exc:  # noqa: BLE001
            print('sandbox failed %s: %s' % (sha, exc), file=sys.stderr, flush=True)
            if sha:
                try:
                    cur.execute(
                        "update samples set sandbox_status='error', sandbox_report=%s::jsonb where sha256=%s",
                        (json.dumps({'engine': 'none', 'error': str(exc)[:200]}, ensure_ascii=False), sha))
                except Exception:  # noqa: BLE001
                    pass
            time.sleep(1)


if __name__ == '__main__':
    main()
