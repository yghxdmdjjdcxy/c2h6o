#!/usr/bin/env python3
"""重启台的状态文件读写。root 脚本和 c2h6o 服务都读这一个文件。

state.json 结构：
{
  "id": "20261215-221500",
  "mode": "restart" | "dry-run",
  "reason": "...",
  "by": "...",
  "requestedAt": "2026-12-15T22:15:00+08:00",
  "phase": "queued|preflight|stopping|flushing|rebooting|booting|starting|done|failed",
  "startedAt": "...", "bootedAt": "...", "finishedAt": "...", "error": "...",
  "steps": [{"key","label","state","at","note"}]
}
"""

from __future__ import annotations

import json
import os
import sys
import time

DIR = "/var/lib/c2h6o/restart"
STATE = os.path.join(DIR, "state.json")
LOG = "/var/log/c2h6o/restart.log"

STEPS = [
    ("preflight", "校验请求与运行环境"),
    ("record", "记录原因并落盘"),
    ("stop-data", "停止数据面（worker / 沙箱 / 校验器 / relay / noVNC）"),
    ("stop-api", "停止接入面（cloud API / cloudreve）"),
    ("stop-db", "停止 postgres / redis"),
    ("flush", "刷新文件系统缓冲（sync）"),
    ("reboot", "进入重启"),
    ("boot", "系统启动完成"),
    ("start", "按顺序拉起服务"),
    ("verify", "校验服务与接口"),
]


def now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S%z")


def clock() -> str:
    return time.strftime("%H:%M:%S")


def load() -> dict:
    try:
        with open(STATE, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:
        return {}


def save(data: dict) -> None:
    os.makedirs(DIR, exist_ok=True)
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    tmp = STATE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.chmod(tmp, 0o644)  # c2h6o 服务要能读
    os.replace(tmp, STATE)
    os.chmod(STATE, 0o644)


def note(text: str) -> None:
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    with open(LOG, "a", encoding="utf-8") as fh:
        fh.write(f"{now()} {text}\n")


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print("usage: restart_state.py init|step|phase|field|fail ...", file=sys.stderr)
        return 2
    cmd = argv[1]

    if cmd == "init":
        opts = dict(zip(argv[2::2], argv[3::2]))
        data = {
            "id": opts.get("--id", ""),
            "mode": opts.get("--mode", "restart"),
            "reason": opts.get("--reason", ""),
            "by": opts.get("--by", ""),
            "requestedAt": opts.get("--requestedAt") or now(),
            "phase": "queued",
            "steps": [{"key": k, "label": l, "state": "pending", "at": "", "note": ""} for k, l in STEPS],
        }
        save(data)
        note(f"[{data['id']}] 收到{'演练' if data['mode'] == 'dry-run' else '重启'}请求：{data['reason']}（{data['by']}）")
        return 0

    data = load()
    if not data:
        print("没有 state.json，先 init", file=sys.stderr)
        return 3
    steps = data.setdefault("steps", [])

    if cmd == "step":
        key, state = argv[2], argv[3]
        text = argv[4] if len(argv) > 4 else ""
        for s in steps:
            if s.get("key") == key:
                s["state"] = state
                s["at"] = s.get("at") or clock()
                if text:
                    s["note"] = text
                break
        data["updatedAt"] = now()
        save(data)
        note(f"[{data.get('id')}] {key} → {state} {text}".rstrip())
        return 0

    if cmd == "phase":
        data["phase"] = argv[2]
        stamp = {"queued": "requestedAt", "running": "startedAt", "done": "finishedAt"}.get(argv[2])
        if argv[2] == "done":
            data["finishedAt"] = now()
        if argv[2] == "failed":
            data["finishedAt"] = now()
        if argv[2] == "booting" or argv[2] == "starting":
            data.setdefault("bootedAt", now())
        save(data)
        note(f"[{data.get('id')}] phase = {argv[2]}")
        return 0

    if cmd == "field":
        data[argv[2]] = argv[3]
        save(data)
        return 0

    if cmd == "fail":
        msg = argv[2] if len(argv) > 2 else "失败"
        data["phase"] = "failed"
        data["error"] = msg
        data["finishedAt"] = now()
        save(data)
        note(f"[{data.get('id')}] 失败：{msg}")
        return 0

    print(f"未知命令 {cmd}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))