#!/usr/bin/env bash
# 开机后把上一轮重启停掉的服务按依赖顺序拉回来，并校验。
# 只有在 state.phase == rebooting 时才会动手，平时是空跑。
set -uo pipefail

STATE=/var/lib/c2h6o/restart/state.json
ST=/usr/local/lib/c2h6o/restart_state.py
step() { /usr/bin/python3 "$ST" step "$1" "$2" "${3:-}"; }
phase() { /usr/bin/python3 "$ST" phase "$1"; }

PHASE=$(/usr/bin/python3 -c "import json;print(json.load(open('$STATE',encoding='utf-8')).get('phase',''))" 2>/dev/null || echo "")
[ "$PHASE" = "rebooting" ] || exit 0

UP=$(awk '{printf "%d", $1}' /proc/uptime)
step boot ok "系统已启动：内核 $(uname -r)，开机 ${UP}s"
phase booting

ORDER="postgresql redis-server c2h6o-cloud c2h6o-worker@1 c2h6o-worker@2 c2h6o-sandbox c2h6o-validator c2h6o-winvm-relay c2h6o-novnc cloudreve"

step start running "按依赖顺序拉起 10 个单元"
for u in $ORDER; do
  timeout 60 systemctl start "$u" 2>/dev/null
  sleep 1
done

BAD=""
GOOD=0
for u in $ORDER; do
  if [ "$(systemctl is-active "$u" 2>/dev/null)" = "active" ]; then
    GOOD=$((GOOD + 1))
  else
    BAD="$BAD $u"
  fi
done

if [ -n "$BAD" ]; then
  step start ok "已拉起 ${GOOD}/10；未 active：${BAD# }"
else
  step start ok "10/10 全部 active"
fi

step verify running "请求 /healthz 与首页"
HEALTH=$(curl -fsS --max-time 8 http://127.0.0.1:5080/healthz 2>/dev/null | head -c 160 | tr '\n' ' ')
HOME_CODE=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 8 -H "Host: $(hostname -f 2>/dev/null || echo localhost)" https://127.0.0.1/ 2>/dev/null || echo 000)

if [ -n "$HEALTH" ] && [ -z "$BAD" ]; then
  step verify ok "healthz 正常；首页 ${HOME_CODE}"
  phase done
  /usr/bin/python3 "$ST" field finishedAt "$(date -Iseconds)"
  exit 0
fi

if [ -n "$HEALTH" ]; then
  step verify ok "healthz 正常；首页 ${HOME_CODE}；但有单元没起来：${BAD# }"
  phase done
  /usr/bin/python3 "$ST" field finishedAt "$(date -Iseconds)"
  exit 0
fi

step verify fail "healthz 没有响应（首页 ${HOME_CODE}），服务未完全恢复"
/usr/bin/python3 "$ST" fail "重启后 healthz 无响应，需人工检查：$ORDER"
exit 1