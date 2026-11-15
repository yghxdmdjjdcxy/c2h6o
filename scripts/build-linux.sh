#!/usr/bin/env bash
# scripts/build-linux.sh — Linux 用户态构建 + 自测
# 安全性：只调用 make 与本地二进制，不联网、不 sudo、不改系统。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

echo "== 构建 Linux 引擎 =="
make -C engine all

echo
echo "== 自测：samples/demo-events.jsonl =="
./engine/build/c2h6o-engine samples/demo-events.jsonl

echo
echo "== scanner stub 语法检查（C 接口，不产生业务行为）=="
if command -v gcc >/dev/null 2>&1; then
  gcc -std=c11 -Wall -Wextra -c scanner/src/clamav_adapter_stub.c \
      -I scanner/include -o /tmp/c2h6o_scan_stub.o
  echo "scanner stub: OK"
else
  echo "scanner stub: SKIP (gcc 缺失)"
fi

echo
echo "完成。"
