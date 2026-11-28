#!/usr/bin/env python3
"""云查 worker：从 Redis 队列取 sha256，跑 YARA，把判定写回 Postgres。

跑法：/opt/yara/bin/python worker.py
规则目录里改动 manifest 后会自动重编译（看 mtime）。
"""
import json
import os
import sys
import time

import psycopg
import redis
import yara

PG = os.environ.get("C2H6O_PG", "host=127.0.0.1 port=5432 dbname=c2h6o user=c2h6o password=c2h6o")
REDIS_URL = os.environ.get("C2H6O_REDIS", "redis://127.0.0.1:6379/0")
DATA = os.environ.get("C2H6O_DATA", "/data")
RULES = os.environ.get("C2H6O_RULES", "/data/rules")
QUEUE = "c2h6o:samples"

# severity -> (verdict, tier, score) 跟客户端 RiskFusion 的四档对齐
SEVERITY = {
    "high": ("malicious", "block", 90),
    "medium": ("suspicious", "sandbox", 60),
    "low": ("suspicious", "observe", 40),
}
DEFAULT = ("suspicious", "observe", 50)


def load_rules():
    files = [
        f for f in os.listdir(RULES)
        if f.endswith((".yar", ".yara"))
    ]
    if not files:
        return None
    return yara.compile(filepaths={f: os.path.join(RULES, f) for f in files})


def sample_path(sha: str) -> str:
    return os.path.join(DATA, "samples", sha[:2], sha + ".bin")


def analyse(cur, sha: str, rules):
    path = sample_path(sha)
    if not os.path.exists(path):
        cur.execute(
            "update samples set status='error', report=%s::jsonb, last_seen=now() where sha256=%s",
            (json.dumps({"error": "sample file missing"}, ensure_ascii=False), sha),
        )
        return

    matches = rules.match(path) if rules else []
    if not matches:
        cur.execute(
            "update samples set status='done', verdict='clean', tier='clean', score=95,"
            " report=%s::jsonb, last_seen=now() where sha256=%s",
            (json.dumps({"rules": []}), sha),
        )
        return

    top = None
    for m in matches:
        sev = (m.meta or {}).get("severity", "").lower()
        if top is None or severity_rank(sev) > severity_rank(top[1]):
            top = (m, sev)

    rule, sev = top
    verdict, tier, score = SEVERITY.get(sev, DEFAULT)
    report = {
        "rules": [
            {"rule": m.rule, "namespace": m.namespace, "tags": m.tags, "meta": m.meta}
            for m in matches
        ]
    }
    cur.execute(
        "update samples set status='done', verdict=%s, tier=%s, score=%s,"
        " report=%s::jsonb, last_seen=now() where sha256=%s",
        (verdict, tier, score, json.dumps(report, ensure_ascii=False), sha),
    )


def severity_rank(sev: str) -> int:
    return {"high": 3, "medium": 2, "low": 1}.get(sev, 0)


def main():
    r = redis.from_url(REDIS_URL)
    conn = psycopg.connect(PG, autocommit=False)
    cur = conn.cursor()

    rules = load_rules()
    stamp = os.path.getmtime(RULES)
    print(f"worker ready, rules={'yes' if rules else 'none'}", flush=True)

    while True:
        try:
            if os.path.getmtime(RULES) != stamp:
                rules = load_rules()
                stamp = os.path.getmtime(RULES)
                print("rules reloaded", flush=True)

            item = r.brpop([QUEUE], timeout=5)
            if not item:
                continue

            sha = item[1].decode()
            try:
                analyse(cur, sha, rules)
                conn.commit()
                print(f"analysed {sha}", flush=True)
            except Exception as exc:  # noqa: BLE001 - worker 不能因为单个样本死掉
                conn.rollback()
                print(f"failed {sha}: {exc}", file=sys.stderr, flush=True)
        except KeyboardInterrupt:
            break
        except Exception as exc:  # noqa: BLE001
            print(f"loop error: {exc}", file=sys.stderr, flush=True)
            time.sleep(3)

    conn.close()


if __name__ == "__main__":
    main()
