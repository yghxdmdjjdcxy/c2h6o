#!/usr/bin/env python3
"""C2H6O worker：取队列 → 静态分析（PE/字符串/YARA/行为画像）→ 写回 Postgres。

跑法：/opt/c2h6o-cloud/venv/bin/python /opt/c2h6o-cloud/worker.py
规则目录 mtime 变化会触发重编译。Redis/Postgres 断线自动重连，不退出进程。
"""
import json
import os
import sys
import time

import psycopg
import redis
import yara

from analyzer import analyze

PG = os.environ.get("C2H6O_PG", "host=127.0.0.1 port=5432 dbname=c2h6o user=c2h6o password=c2h6o")
REDIS_URL = os.environ.get("C2H6O_REDIS", "redis://127.0.0.1:6379/0")
DATA = os.environ.get("C2H6O_DATA", "/data")
RULES = os.environ.get("C2H6O_RULES", "/data/rules")
QUEUE = "c2h6o:samples"
QUEUE_PRI = "c2h6o:samples:pri"   # ZSET，score=字节数，越小越先出


def load_rules():
    files = [f for f in os.listdir(RULES) if f.endswith((".yar", ".yara"))]
    if not files:
        return None
    return yara.compile(filepaths={f: os.path.join(RULES, f) for f in files})


def sample_path(sha: str) -> str:
    return os.path.join(DATA, "samples", sha[:2], sha + ".bin")


def connect_redis():
    return redis.from_url(
        REDIS_URL,
        socket_connect_timeout=5,
        socket_timeout=20,
        socket_keepalive=True,
        health_check_interval=15,
        retry_on_timeout=True,
    )


def connect_pg():
    return psycopg.connect(PG, autocommit=True, connect_timeout=5)


def store(cur, sha: str, report: dict):
    if "error" in report:
        cur.execute(
            "update samples set status='error', report=%s::jsonb, last_seen=now() where sha256=%s",
            (json.dumps(report, ensure_ascii=False), sha),
        )
        return
    cur.execute(
        "update samples set status='done', verdict=%s, tier=%s, score=%s,"
        " report=%s::jsonb, last_seen=now() where sha256=%s",
        (report["verdict"], report["tier"], report["score"],
         json.dumps(report, ensure_ascii=False), sha),
    )


def main():
    r = connect_redis()
    conn = connect_pg()
    cur = conn.cursor()

    rules = load_rules()
    stamp = os.path.getmtime(RULES)
    print(f"worker ready, rules={'yes' if rules else 'none'}", flush=True)

    while True:
        sha = None
        try:
            if os.path.getmtime(RULES) != stamp:
                rules = load_rules()
                stamp = os.path.getmtime(RULES)
                print("rules reloaded", flush=True)

            # 优先队列取最小的那个；空了再看一眼旧 List，兼容升级前积压的条目
            item = r.bzpopmin([QUEUE_PRI], timeout=3)
            if item:
                sha = item[1].decode()
            else:
                old = r.brpop([QUEUE], timeout=1)
                if not old:
                    continue
                sha = old[1].decode()

            started = time.time()
            path = sample_path(sha)
            if not os.path.exists(path):
                report = {"error": "sample file missing", "sha256": sha}
            else:
                report = analyze(path, sha256=sha, yara_rules=rules)
            store(cur, sha, report)
            took = time.time() - started
            print(f"analysed {sha} verdict={report.get('verdict')} risk={report.get('risk')} "
                  f"{'partial' if report.get('partial') else 'full'} {took:.1f}s", flush=True)
        except (redis.exceptions.RedisError, psycopg.Error, OSError) as exc:
            print(f"connection issue: {exc}", file=sys.stderr, flush=True)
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
        except Exception as exc:  # noqa: BLE001 - 单个样本失败不拖垮 worker
            print(f"failed {sha or '?'}: {exc}", file=sys.stderr, flush=True)
            time.sleep(1)

    try:
        conn.close()
    except Exception:  # noqa: BLE001
        pass


if __name__ == "__main__":
    main()
