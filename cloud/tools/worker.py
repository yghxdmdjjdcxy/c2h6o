#!/usr/bin/env python3
"""C2H6O worker：取队列 → 静态分析（PE/字符串/YARA/行为画像）→ 写回 Postgres。

跑法：/opt/c2h6o-cloud/venv/bin/python /opt/c2h6o-cloud/worker.py
规则目录 mtime 变化会触发重编译。Redis/Postgres 断线自动重连，不退出进程。
"""
import hashlib
import json
import os
import shutil
import sys
import tempfile
import time

import psycopg
import redis
import yara

from analyzer import analyze
from clamav_engine import scan_file as clamav_scan

PG = os.environ.get("C2H6O_PG", "host=127.0.0.1 port=5432 dbname=c2h6o user=c2h6o password=c2h6o")
REDIS_URL = os.environ.get("C2H6O_REDIS", "redis://127.0.0.1:6379/0")
DATA = os.environ.get("C2H6O_DATA", "/data")
RULES = os.environ.get("C2H6O_RULES", "/data/rules")
QUEUE = "c2h6o:samples"
QUEUE_PRI = "c2h6o:samples:pri"   # ZSET，score=字节数，越小越先出
SANDBOX_QUEUE = "c2h6o:sandbox:pri"
SANDBOX_MAX = 200 * 1024 * 1024
SANDBOX_EXT = {'.exe', '.dll', '.sys', '.scr', '.com', '.cpl',
               '.ps1', '.bat', '.cmd', '.vbs', '.js', '.wsf', '.hta', '.psm1'}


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


def try_unpack(cur, r, sha: str, path: str) -> None:
    """UPX 壳就脱掉，脱出来的文件当新样本重新走一遍静态分析。"""
    cur.execute("select report->'unpack'->>'packer' from samples where sha256=%s", (sha,))
    row = cur.fetchone()
    if not row or (row[0] or '') != 'UPX':
        return

    from unpack import try_upx

    work = tempfile.mkdtemp(prefix='upx-')
    try:
        out = try_upx(path, work)
        if not out:
            return

        with open(out, 'rb') as f:
            blob = f.read()
        new_sha = hashlib.sha256(blob).hexdigest()
        dst = sample_path(new_sha)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.move(out, dst)

        cur.execute("""
            insert into samples (sha256, size, status, source, name)
            values (%s, %s, 'queued', 'unpack', %s)
            on conflict (sha256) do nothing
            returning sha256
            """, (new_sha, len(blob), 'unpacked-' + sha[:8] + '.exe'))
        if cur.fetchone():
            r.zadd(QUEUE_PRI, {new_sha: len(blob)})

        cur.execute("""
            update samples set report = jsonb_set(coalesce(report, '{}'::jsonb), '{unpack,unpacked}',
                                                  %s::jsonb)
            where sha256 = %s
            """, (json.dumps({'sha256': new_sha, 'size': len(blob)}, ensure_ascii=False), sha))
        print(f"unpacked {sha[:12]} -> {new_sha[:12]} {len(blob)} bytes", flush=True)
    except Exception as exc:  # noqa: BLE001 - 脱壳失败不影响主判定
        print(f"unpack failed {sha}: {exc}", file=sys.stderr, flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def queue_sandbox(cur, r, sha: str, path: str) -> None:
    """PE 或脚本、且不超过 200 MB 的样本，排进沙箱队列。"""
    try:
        size = os.path.getsize(path)
    except OSError:
        return

    cur.execute("select name from samples where sha256=%s", (sha,))
    row = cur.fetchone()
    name = (row[0] if row else None) or ''
    ext = os.path.splitext(name)[1].lower()

    try:
        with open(path, 'rb') as f:
            head = f.read(2)
    except OSError:
        head = b''

    if size > SANDBOX_MAX:
        cur.execute("update samples set sandbox_status='skip' where sha256=%s", (sha,))
        return

    if head == b'MZ' or ext in SANDBOX_EXT:
        r.zadd(SANDBOX_QUEUE, {sha: size})
        cur.execute("update samples set sandbox_status='queued' where sha256=%s", (sha,))
    else:
        cur.execute("update samples set sandbox_status='skip' where sha256=%s", (sha,))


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
                if "error" not in report:
                    try:
                        report["clamav"] = clamav_scan(path, sha256=sha)
                    except Exception as exc:  # noqa: BLE001 - ClamAV 失败不能拖垮主分析
                        report["clamav"] = {"engine": "clamav", "mode": "observe",
                                            "status": "error", "detected": False,
                                            "error": str(exc)[:300]}
            store(cur, sha, report)
            try:
                try_unpack(cur, r, sha, path)
                queue_sandbox(cur, r, sha, path)
            except Exception as exc:  # noqa: BLE001 - 排队失败不该拖垮静态分析
                print(f"queue sandbox failed {sha}: {exc}", file=sys.stderr, flush=True)
            took = time.time() - started
            cl = report.get("clamav") or {}
            cl_note = cl.get("status", "-")
            if cl.get("signature"):
                cl_note += ":" + str(cl.get("signature"))
            print(f"analysed {sha} verdict={report.get('verdict')} risk={report.get('risk')} "
                  f"{'partial' if report.get('partial') else 'full'} clam={cl_note} {took:.1f}s", flush=True)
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
