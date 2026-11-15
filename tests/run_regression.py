#!/usr/bin/env python3
"""c2h6o/tests/run_regression.py — 攻击链判定回归跑测

设计要点：
  - 不引入第三方依赖（expected.yaml 用扁平 key: value 迷你解析器读取）
  - 只调用本地已构建的 c2h6o-engine，不联网、不写仓库外文件
  - 偏差一律打印，退出码非 0；不自动"修"样本

用法：
  python3 tests/run_regression.py [--only benign|malicious|stress] [--engine PATH]
"""

import argparse
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)  # c2h6o/
DEFAULT_ENGINE = os.path.join(ROOT, "engine", "build", "c2h6o-engine")

CAND_RE = re.compile(
    r"cand\s+(\S+)\s+stages=(\d+)\s+high=(\w+)\s+chain_score=([0-9.]+)\s+passed=(\w+)\s+rule=(\S+)"
)
PASSED_RE = re.compile(r"passed=(\d+)")


def parse_expected(path):
    """扁平 key: value 解析；支持 note: | 多行块。"""
    out, block_key = {}, None
    with open(path, encoding="utf-8") as f:
        for raw in f:
            line = raw.rstrip("\n")
            if block_key:
                if line.startswith("  ") or not line.strip():
                    out[block_key] += (line.strip() + "\n")
                    continue
                block_key = None
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            m = re.match(r"^([A-Za-z_]+):\s*(.*)$", line)
            if not m:
                continue
            k, v = m.group(1), m.group(2).strip()
            if v == "|":
                out[k], block_key = "", k
            else:
                out[k] = v.strip('"').strip("'")
    return out


def run_engine(engine, events):
    try:
        proc = subprocess.run(
            [engine, "--explain", events],
            capture_output=True, text=True, timeout=30
        )
    except subprocess.TimeoutExpired:
        return None, "TIMEOUT"
    if proc.returncode != 0:
        return None, f"engine exit={proc.returncode} stderr={proc.stderr.strip()[:200]}"
    return proc.stdout, None


def parse_output(stdout):
    cands = []
    for m in CAND_RE.finditer(stdout):
        cands.append({
            "id": m.group(1),
            "stages": int(m.group(2)),
            "high": m.group(3) == "true",
            "chain_score": float(m.group(4)),
            "passed": m.group(5) == "true",
            "rule": m.group(6),
        })
    return cands


def discover(only):
    cases = []
    for cat in ("benign", "malicious", "stress"):
        if only and only != cat:
            continue
        d = os.path.join(HERE, "chains", cat)
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            cd = os.path.join(d, name)
            ev = os.path.join(cd, "events.jsonl")
            yml = os.path.join(cd, "expected.yaml")
            if os.path.isfile(ev) and os.path.isfile(yml):
                cases.append((cat, name, ev, yml))
    return cases


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", choices=["benign", "malicious", "stress"])
    ap.add_argument("--engine", default=DEFAULT_ENGINE)
    args = ap.parse_args()

    if not os.path.isfile(args.engine):
        print(f"FATAL: engine 不存在: {args.engine}（先跑 make -C engine all）", file=sys.stderr)
        return 2

    cases = discover(args.only)
    if not cases:
        print("FATAL: 未发现用例", file=sys.stderr)
        return 2

    rows, fails = [], 0
    print(f"engine = {args.engine}")
    print(f"{"类别":<11}{"用例":<26}{"期望":<7}{"实际":<7}{"规则":<46}{"结果"}")
    print("-" * 100)

    for cat, name, ev, yml in cases:
        exp = parse_expected(yml)
        stdout, err = run_engine(args.engine, ev)
        if err:
            print(f"{cat:<11}{name:<26}{'-':<7}{'-':<7}{'-':<46}ENGINE_ERR: {err}")
            fails += 1
            continue

        cands = parse_output(stdout)
        passed = [c for c in cands if c["passed"]]
        actual_chain = len(passed) > 0
        actual_stages = max((c["stages"] for c in passed), default=0)
        actual_rule = passed[0]["rule"] if passed else (cands[0]["rule"] if cands else "-")

        want_chain = str(exp.get("expect_chain", "")).strip().lower() == "true"
        want_stages = int(exp.get("expect_stages", "0") or 0)
        want_rule = exp.get("expect_rule")

        ok = (actual_chain == want_chain)
        if ok and want_chain and want_stages:
            ok = (actual_stages == want_stages)
        if ok and want_chain and want_rule:
            ok = (actual_rule == want_rule)

        status = "PASS" if ok else "FAIL"
        if not ok:
            fails += 1
        rule_show = actual_rule if len(actual_rule) <= 44 else actual_rule[:41] + "..."
        print(f"{cat:<11}{name:<26}{str(want_chain):<7}{str(actual_chain):<7}"
              f"{rule_show:<46}{status}")
        if not ok:
            print(f"            ↳ 期望 stages={want_stages} rule={want_rule}；"
                  f"实际 stages={actual_stages} rule={actual_rule}")
            if not cands:
                print("            ↳ 引擎未产出任何候选（检查样本是否可解析）")
            else:
                for c in cands:
                    print(f"            ↳ cand {c['id']} stages={c['stages']} "
                          f"high={c['high']} chain_score={c['chain_score']} passed={c['passed']} rule={c['rule']}")
        rows.append(ok)

    total = len(rows)
    print("-" * 78)
    print(f"合计 {total} 例，通过 {total - fails}，失败 {fails}")
    if fails:
        print("\n失败用例需归因：是规则问题，还是样本标注问题。**不要为全绿改样本。**")
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
