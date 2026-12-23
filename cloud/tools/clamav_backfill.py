#!/usr/bin/env python3
"""给历史样本补 ClamAV 观察结果：只更新 report.clamav，不触碰 verdict/score。"""
import json
import os
import sys

import psycopg

from clamav_engine import scan_file

PG = os.environ.get("C2H6O_PG", "host=127.0.0.1 port=5432 dbname=c2h6o user=c2h6o password=c2h6o")
DATA = os.environ.get("C2H6O_DATA", "/data")


def sample_path(sha: str) -> str:
    return os.path.join(DATA, "samples", sha[:2], sha + ".bin")


def main() -> int:
    retry = "--retry" in sys.argv[1:]
    with psycopg.connect(PG, autocommit=True, connect_timeout=5) as conn:
        with conn.cursor() as cur:
            if retry:
                cur.execute("select sha256 from samples where report is not null and report->'clamav'->>'status' in ('error','offline','skipped') order by first_seen")
            else:
                cur.execute("select sha256 from samples where report is not null and not (report ? 'clamav') order by first_seen")
            shas = [r[0].strip() if isinstance(r[0], str) else r[0] for r in cur.fetchall()]
            done = hit = clean = missing = err = 0
            for sha in shas:
                path = sample_path(sha)
                if not os.path.exists(path):
                    missing += 1
                    continue
                res = scan_file(path, sha256=sha)
                cur.execute(
                    "update samples set report = jsonb_set(coalesce(report,'{}'::jsonb), '{clamav}', %s::jsonb, true) where sha256=%s",
                    (json.dumps(res, ensure_ascii=False), sha),
                )
                done += 1
                st = res.get("status")
                if st == "hit":
                    hit += 1
                    print(f"HIT {sha[:12]} {res.get('signature')}", flush=True)
                elif st == "clean":
                    clean += 1
                elif st in ("error", "offline"):
                    err += 1
                    print(f"{st.upper()} {sha[:12]} {res.get('error')}", flush=True)
            print(f"backfill done={done} clean={clean} hit={hit} error={err} missing={missing} total={len(shas)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
