#!/usr/bin/env bash
# 重启请求的入口：由 c2h6o-restart-trigger.path 监听 request.json 后拉起。
# 职责只有三件：校验请求、写初始状态、把真正的活丢给独立单元去跑。
# 这样 c2h6o 服务（无 root、NoNewPrivileges）从头到尾没碰过特权。
set -uo pipefail

D=/var/lib/c2h6o/restart
R="$D/request.json"
ST=/usr/local/lib/c2h6o/restart_state.py

[ -f "$R" ] || exit 0

mapfile -d '' -t F < <(/usr/bin/python3 - "$R" <<'PY'
import json, sys
try:
    d = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    d = {}
reason = (d.get("reason") or "").strip()
mode = d.get("mode") or "restart"
valid = len(reason) >= 8 and mode in ("restart", "dry-run")
vals = [d.get("id") or "", mode, "ok" if valid else "bad", d.get("by") or "",
        d.get("requestedAt") or "", reason]
sys.stdout.write("\0".join(v.replace("\n", " ").replace("\t", " ") for v in vals) + "\0")
PY
)

ID="${F[0]:-}"; MODE="${F[1]:-restart}"; VALID="${F[2]:-bad}"; BY="${F[3]:-}"; REQAT="${F[4]:-}"; REASON="${F[5]:-}"
[ -z "$ID" ] && ID="$(date +%Y%m%d-%H%M%S)"

if [ "$VALID" != "ok" ]; then
  /usr/bin/python3 "$ST" init --id "$ID" --mode "$MODE" --reason "${REASON:-（空）}" --by "$BY" --requestedAt "$REQAT" >/dev/null 2>&1
  /usr/bin/python3 "$ST" fail "请求不合格：原因至少 8 个字，mode 只能是 restart / dry-run" >/dev/null 2>&1
  rm -f "$R"
  exit 0
fi

/usr/bin/python3 "$ST" init --id "$ID" --mode "$MODE" --reason "$REASON" --by "$BY" --requestedAt "$REQAT"
rm -f "$R"
sync

exec /usr/bin/systemd-run --collect --quiet \
  --unit=c2h6o-restart \
  --description="C2H6O clean restart $ID" \
  /usr/local/sbin/c2h6o-restart \
  --id "$ID" --mode "$MODE" --reason "$REASON" --by "$BY"