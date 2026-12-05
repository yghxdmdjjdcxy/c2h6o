#!/bin/bash
# 无人值守安装完成后的收尾：切到硬盘启动、确认 agent 自启、打 clean 快照。
# 必须在 ISO 安装已经跑完（guest 首次报到）之后执行。
set -u
LOG=/data/sandbox/log/provision.log
RELAY=http://127.0.0.1:8899
VMCTL="/usr/bin/python3 /opt/c2h6o-cloud/tools/winvm/vmctl.py"

say() { echo "[$(date -Is)] $*" >> "$LOG"; }
health() { curl -s -m 4 "$RELAY/health"; }

say "provision start"

# ---- 1. 等 guest 首次报到（说明 Windows 已经装完、agent 跑起来了）----
ok=0
for i in $(seq 1 360); do
  h=$(health)
  if echo "$h" | grep -q '"at":[ ]*[1-9]'; then ok=1; break; fi
  sleep 10
done
[ "$ok" = 1 ] || { say "guest never checked in, abort"; exit 1; }
say "guest checked in: $(health | head -c 200)"

# ---- 2. 等 Sysmon 装好（agent 上报 ready）----
ok=0
for i in $(seq 1 180); do
  if [ "$(health | grep -o '"ready":[a-z]*' | cut -d: -f2)" = "true" ]; then ok=1; break; fi
  sleep 5
done
if [ "$ok" = 1 ]; then say "sysmon provisioned"
else say "sysmon not confirmed, continuing anyway"; fi

# ---- 3. 必须停掉带光驱的安装态虚拟机，否则重启会再次从 CD 启动并重装 ----
say "stopping install-mode qemu"
$VMCTL stop >> "$LOG" 2>&1
sleep 3

# ---- 4. 从硬盘干净启动 ----
say "booting from disk"
$VMCTL start >> "$LOG" 2>&1
$VMCTL wait_monitor 30 2>/dev/null || sleep 5

# ---- 5. 等 agent 通过 onstart 计划任务再次上线 ----
ok=0
for i in $(seq 1 120); do
  if [ "$(health | grep -o '"at":[ ]*[1-9]' | head -1)" != "" ]; then ok=1; break; fi
  sleep 5
done
if [ "$ok" = 1 ]; then say "agent back online after cold boot"
else say "agent did not come back, snapshot aborted"; exit 1; fi

sleep 5  # 让代理进入稳定轮询

# ---- 6. 打 clean 快照，之后每个样本都从这里回滚 ----
say "saving clean snapshot"
$VMCTL save >> "$LOG" 2>&1
$VMCTL snapshots >> "$LOG" 2>&1
say "provision done"
