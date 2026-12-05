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
SCRIPT_EXT = {'.ps1', '.bat', '.cmd', '.vbs', '.js', '.wsf', '.psm1', '.hta'}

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


def sandbox(path: str, name: str | None) -> tuple[dict, str]:
    ext = os.path.splitext(name or '')[1].lower()
    try:
        with open(path, 'rb') as f:
            head = f.read(2)
    except OSError:
        return {'engine': 'none', 'verdict': 'unknown', 'error': '样本文件读不到'}, 'error'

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


def main() -> None:
    r = connect_redis()
    conn = connect_pg()
    cur = conn.cursor()
    print('sandbox worker ready', flush=True)

    while True:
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

            cur.execute("update samples set sandbox_status='running' where sha256=%s", (sha,))
            started = time.time()
            report, kind = sandbox(path, name)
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
