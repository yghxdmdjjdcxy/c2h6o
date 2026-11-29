#!/usr/bin/env python3
"""把旧的 YARA-only 报告重新跑一遍静态分析（一次性迁移脚本）。

用法：cd /opt/c2h6o-cloud && venv/bin/python backfill_analysis.py
"""
import json
import os
import sys

import psycopg
import yara

from analyzer import analyze

PG = os.environ.get("C2H6O_PG", "host=127.0.0.1 port=5432 dbname=c2h6o user=c2h6o password=c2h6o")
DATA = os.environ.get("C2H6O_DATA", "/data")
RULES = os.environ.get("C2H6O_RULES", "/data/rules")


def main():
    files = [f for f in os.listdir(RULES) if f.endswith((".yar", ".yara"))]
    rules = yara.compile(filepaths={f: os.path.join(RULES, f) for f in files}) if files else None

    conn = psycopg.connect(PG, autocommit=True)
    cur = conn.cursor()
    cur.execute("select sha256 from samples where report is null or not (report ? 'schema')")
    rows = [r[0] for r in cur.fetchall()]
    print(f"backfill candidates: {len(rows)}", flush=True)

    done = skipped = 0
    for sha in rows:
        path = os.path.join(DATA, "samples", sha[:2], sha + ".bin")
        if not os.path.exists(path):
            skipped += 1
            continue
        report = analyze(path, sha256=sha, yara_rules=rules)
        cur.execute(
            "update samples set verdict=%s, tier=%s, score=%s, report=%s::jsonb, last_seen=now()"
            " where sha256=%s",
            (report["verdict"], report["tier"], report["score"],
             json.dumps(report, ensure_ascii=False), sha),
        )
        done += 1
        print(f"{sha} -> {report['verdict']} risk={report['risk']}", flush=True)

    print(f"done={done} skipped={skipped}", flush=True)
    conn.close()
    return 0 if skipped == 0 else 0


if __name__ == "__main__":
    sys.exit(main())
