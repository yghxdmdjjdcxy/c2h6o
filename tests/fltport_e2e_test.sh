#!/usr/bin/env bash
# c2h6o/tests/fltport_e2e_test.sh
# fltport 适配器端到端（Linux 分支）：
#   port_sim --listen 模拟"内核端口" → consumer --listen fltport:<sock> 作为客户端连入
# 验证点：2 条 v2 记录完整送达、命令行命中 impact.shadow_copy、exception.impact 成链。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/c2h6o-fltport-XXXXXX")"
SOCK="$WORK/kernel-port.sock"
SIM_LOG="$WORK/sim.log"
CON_LOG="$WORK/consumer.log"

cleanup() {
    if [[ -n "${SIM_PID:-}" ]] && kill -0 "$SIM_PID" 2>/dev/null; then
        kill "$SIM_PID" 2>/dev/null || true
    fi
    rm -rf "$WORK"
}
trap cleanup EXIT

gcc -std=c11 -Wall -Wextra -Wpedantic -I"$ROOT/driver" -DC2H6O_PORT_SIM_MAIN \
    "$ROOT/driver/c2h6o_port_sim.c" "$ROOT/driver/c2h6o_sha256.c" -o "$WORK/port_sim"
"$WORK/port_sim" --listen "$SOCK" >"$SIM_LOG" 2>&1 &
SIM_PID=$!

for _ in $(seq 1 100); do
    [[ -S "$SOCK" ]] && break
    sleep 0.05
done
if [[ ! -S "$SOCK" ]]; then
    echo "FAIL: port_sim 未创建监听 socket"
    exit 1
fi

"$ROOT/engine/build/c2h6o-consumer" --listen "fltport:$SOCK" --explain >"$CON_LOG" 2>&1
wait "$SIM_PID" || true

fails=0
check() {
    if grep -q "$1" "$CON_LOG"; then
        echo "  PASS $1"
    else
        echo "  FAIL $1"
        fails=$((fails + 1))
    fi
}
echo "--- consumer ---"
cat "$CON_LOG"
check "summary valid=2 v1=0 v2=2"
check "hit impact.shadow_copy +30"
check "rule=exception.impact"
check "chains=1/1"

if [[ $fails -ne 0 ]]; then
    echo "fltport_e2e_test: FAIL ($fails)"
    exit 1
fi
echo "fltport_e2e_test: PASS"
