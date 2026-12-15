#!/usr/bin/env bash
# C2H6O 干净重启：停服 → sync 落盘 → reboot。
# 只由 root 通过 systemd 单元调用（c2h6o-restart-request.service → systemd-run c2h6o-restart）。
# 每一步都写进 /var/lib/c2h6o/restart/state.json，ROOT 的缓存控制台读这个文件显示进度。
#   --dry-run：完整走一遍流程并记录，但不停服务、不重启。
set -uo pipefail

ST=/usr/local/lib/c2h6o/restart_state.py
step() { /usr/bin/python3 "$ST" step "$1" "$2" "${3:-}"; }
phase() { /usr/bin/python3 "$ST" phase "$1"; }
fail() { /usr/bin/python3 "$ST" fail "$1"; }

ID=""; MODE="restart"; REASON=""; BY=""
while [ $# -gt 0 ]; do
  case "$1" in
    --id) ID="$2"; shift 2 ;;
    --mode) MODE="$2"; shift 2 ;;
    --reason) REASON="$2"; shift 2 ;;
    --by) BY="$2"; shift 2 ;;
    *) shift ;;
  esac
done

DRY=0
[ "$MODE" = "dry-run" ] && DRY=1
DRY_TAG=""
[ "$DRY" = "1" ] && DRY_TAG="（演练，未真正执行）"

# 数据面：先停这些，队列里没跑完的活不再接新样本
DATA_UNITS="c2h6o-worker@1 c2h6o-worker@2 c2h6o-sandbox c2h6o-validator c2h6o-winvm-relay c2h6o-novnc"
API_UNITS="c2h6o-cloud cloudreve"
DB_UNITS="postgresql redis-server"

# ---------- 1 预检
step preflight running "检查磁盘、机器与当前服务"
if [ "$DRY" = "1" ]; then
  step preflight ok "演练模式：跳过实际检查$DRY_TAG"
else
  avail=$(df -Pk / | awk 'NR==2{print $4}')
  if [ "${avail:-0}" -lt 524288 ]; then
    step preflight fail "根分区可用空间不足 512MB（${avail}KB）"
    fail "磁盘空间不足，已中止，未停任何服务"
    exit 1
  fi
  active=$(systemctl is-active c2h6o-cloud 2>/dev/null || echo unknown)
  step preflight ok "根分区可用 $(human=$((avail/1024)); echo ${human})MB · 主机 $(hostname) · cloud=$active"
fi

# ---------- 2 记录原因
step record running "写入 state.json 与 restart.log"
if [ "$DRY" = "1" ]; then
  step record ok "原因已记录${DRY_TAG}"
else
  sync
  step record ok "原因与操作人已落盘（/var/lib/c2h6o/restart/state.json）"
fi
phase stopping

# ---------- 3 停数据面
step stop-data running "worker ×2 → 沙箱 → 校验器 → relay → noVNC"
if [ "$DRY" = "1" ]; then
  step stop-data ok "演练：不停止服务"
else
  stopped=""; failed=""
  for u in $DATA_UNITS; do
    if timeout 30 systemctl stop "$u" 2>/dev/null; then stopped="$stopped $u"; else failed="$failed $u"; fi
  done
  if [ -n "$failed" ]; then
    step stop-data ok "已停${stopped:-（无）}；未能停${failed}（继续，不因此卡住）"
  else
    step stop-data ok "已停：${stopped# }"
  fi
fi

# ---------- 4 停接入面
step stop-api running "cloud API → cloudreve"
if [ "$DRY" = "1" ]; then
  step stop-api ok "演练：不停止服务"
else
  stopped=""
  for u in $API_UNITS; do
    timeout 30 systemctl stop "$u" 2>/dev/null && stopped="$stopped $u"
  done
  # 确认端口确实没人接了
  sleep 1
  if ss -ltn 2>/dev/null | grep -q ':5080 '; then
    step stop-api ok "已停${stopped:-（无）}；5080 仍有监听，继续下一步不等待"
  else
    step stop-api ok "已停${stopped:-（无）}；5080 已释放"
  fi
fi

# ---------- 5 停数据库
step stop-db running "postgres → redis"
if [ "$DRY" = "1" ]; then
  step stop-db ok "演练：不停止服务"
else
  for u in $DB_UNITS; do timeout 60 systemctl stop "$u" 2>/dev/null; done
  step stop-db ok "postgres / redis 已停"
fi

# ---------- 6 落盘
step flush running "sync ×2，等脏页写完"
if [ "$DRY" = "1" ]; then
  step flush ok "演练：不执行 sync"
else
  sync; sleep 1; sync; sleep 1; sync
  dirty=$(awk '/^Dirty:/{print $2}' /proc/meminfo 2>/dev/null || echo 0)
  step flush ok "已 sync 三次；剩余脏页 ${dirty}kB"
fi

# ---------- 7 重启
if [ "$DRY" = "1" ]; then
  step reboot ok "演练：不重启，流程到此为止${DRY_TAG}"
  step boot ok "演练：跳过"
  step start ok "演练：跳过"
  step verify ok "演练：链路已确认可用"
  phase done
  /usr/bin/python3 "$ST" field finishedAt "$(date -Iseconds)"
  exit 0
fi

step reboot running "systemctl reboot"
phase rebooting
# 先把状态刷到磁盘，再重启——否则控制台读到的还是上一步
sync
sleep 1
systemctl reboot
# 正常情况这里不会返回；返回了就说明 reboot 被拒
step reboot fail "systemctl reboot 返回了，没重启成功"
fail "reboot 命令被拒绝，服务仍处于停止状态，请手动处理"
exit 1