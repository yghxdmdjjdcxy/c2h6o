#!/usr/bin/env python3
"""事件日历：按日期决定首页要不要被专题页接管。

规则很简单——
  · 今天落在某个事件的 [from, to] 里  → 把 events/<name>.html 复制成 events/active.html，首页整体换成它
  · 今天不在任何窗口里              → 删掉 active.html，首页回到默认 index.html
基础功能不受影响：nginx 只换首页这一个位置，其他路由、接口、下载、后台一律不动。

用法：
  python3 scripts/event-auto.py                       # 按今天
  python3 scripts/event-auto.py --now 2026-12-31      # 指定日期（演练用）
  python3 scripts/event-auto.py --status              # 只看当前状态，不改文件
  python3 scripts/event-auto.py --site /srv/c2h6o-site # 服务器上的站点根
  python3 scripts/event-auto.py --deploy=root@host    # 本地改完推到服务器（再在远端跑一次）
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

SITE_DEFAULT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "cloud", "site")
MARKER = ".active.json"


def load_calendar(events_dir: str) -> dict:
    path = os.path.join(events_dir, "calendar.json")
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def today_in_tz(tz_name: str) -> dt.date:
    try:
        from zoneinfo import ZoneInfo

        return dt.datetime.now(ZoneInfo(tz_name)).date()
    except Exception:
        # 服务器上总归是 UTC+8；拿不到时区库时退化成固定偏移
        return (dt.datetime.utcnow() + dt.timedelta(hours=8)).date()


def pick(calendar: dict, day: dt.date) -> dict | None:
    hits = []
    for ev in calendar.get("events", []):
        try:
            start = dt.date.fromisoformat(ev["from"])
            end = dt.date.fromisoformat(ev["to"])
        except Exception:
            print(f"[calendar] 跳过格式不对的条目：{ev}", file=sys.stderr)
            continue
        if start <= day <= end:
            hits.append((start, ev))
    if not hits:
        return None
    # 同日重叠时，取开始得更晚的那个（更具体的那件事）
    hits.sort(key=lambda x: x[0])
    return hits[-1][1]


def html_links_bad(path: str) -> list[str]:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    return re.findall(r'(?:href|src)="(/[a-z0-9-]+\.html[^"]*)"', text)


def write_marker(events_dir: str, data: dict) -> None:
    tmp = os.path.join(events_dir, MARKER + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, ensure_ascii=False, indent=2)
    os.replace(tmp, os.path.join(events_dir, MARKER))


def main() -> int:
    ap = argparse.ArgumentParser(add_help=True)
    ap.add_argument("--site", default=os.environ.get("C2H6O_SITE", SITE_DEFAULT))
    ap.add_argument("--now", help="YYYY-MM-DD，演练用")
    ap.add_argument("--status", action="store_true", help="只报告，不切换")
    ap.add_argument("--deploy", help="root@host，切换后同步到服务器")
    args = ap.parse_args()

    site = os.path.abspath(args.site)
    events_dir = os.path.join(site, "events")
    if not os.path.isdir(events_dir):
        print(f"[event-auto] 找不到 {events_dir}", file=sys.stderr)
        return 2

    calendar = load_calendar(events_dir)
    day = dt.date.fromisoformat(args.now) if args.now else today_in_tz(calendar.get("timezone", "Asia/Shanghai"))

    active_path = os.path.join(events_dir, "active.html")
    current = None
    if os.path.exists(active_path):
        try:
            with open(os.path.join(events_dir, MARKER), encoding="utf-8") as fh:
                current = json.load(fh).get("name")
        except Exception:
            current = "(未登记)"

    chosen = pick(calendar, day)
    target = chosen["name"] if chosen else None

    if args.status:
        print(f"{day} 首页当前={current or '默认 index.html'}  日历命中={target or '无'}")
        return 0

    if target is None:
        if os.path.exists(active_path):
            os.remove(active_path)
            write_marker(events_dir, {"name": None, "day": day.isoformat(), "switchedAt": dt.datetime.now().isoformat(timespec="seconds")})
            print(f"{day} 无事件窗口，已撤下 active.html，首页恢复 index.html")
        else:
            print(f"{day} 无事件窗口，首页保持 index.html")
        return 0

    src = os.path.join(events_dir, f"{target}.html")
    if not os.path.isfile(src):
        print(f"[event-auto] 日历里有 {target}，但 events/{target}.html 不存在", file=sys.stderr)
        return 3

    bad = html_links_bad(src)
    if bad:
        print(f"[event-auto] {target}.html 里还有站内 .html 链接，先把它们改成无后缀：{bad[:5]}", file=sys.stderr)
        return 4

    with open(src, "rb") as fh:
        payload = fh.read()
    tmp = active_path + ".tmp"
    with open(tmp, "wb") as fh:
        fh.write(payload)
    try:
        os.chmod(tmp, 0o644)
    except Exception:
        pass
    os.replace(tmp, active_path)

    write_marker(events_dir, {
        "name": target,
        "title": chosen.get("title"),
        "from": chosen.get("from"),
        "to": chosen.get("to"),
        "day": day.isoformat(),
        "switchedAt": dt.datetime.now().isoformat(timespec="seconds"),
    })
    print(f"{day} 首页已切换为 {target}（{chosen.get('title')}），窗口 {chosen.get('from')} ~ {chosen.get('to')}")

    if args.deploy:
        host = args.deploy
        subprocess.run(["scp", "-q", active_path, f"{host}:/srv/c2h6o-site/events/active.html"], check=True)
        subprocess.run(["ssh", host, "chown 1234:1234 /srv/c2h6o-site/events/active.html"], check=True)
        print(f"已同步到 {host}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())