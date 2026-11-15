#!/usr/bin/env bash
# scripts/bootstrap-toolchain.sh — 环境重置后的第一步
#
# 背景：本开发容器是**易失**的。已实测两次（2026-11-14 夜、2026-11-15 晨）：
#   容器重启后 mingw 工具链与 /var/lib/apt/lists 全部消失，项目目录（持久挂载）保留。
# 因此任何时候开始工作，先跑本脚本把工具链恢复到**确定的版本**。
#
# 特性：
#   - set -euo pipefail，任何环节失败立即退出
#   - apt 索引为空则先 apt-get update
#   - 12 个包逐个比对版本，已装且版本一致的跳过（幂等）
#   - 版本锁定：pkg=version 形式，版本号取自当前 apt 元数据
#   - 失败时**打印真实 apt 输出**，不静默吞错
#   - 末尾自检：--version + 编译最小 hello 到 /tmp
#
# 用法：
#   bash scripts/bootstrap-toolchain.sh              # 严格锁版本
#   bash scripts/bootstrap-toolchain.sh --allow-drift  # 版本下架时接受任意可用版本（会告警）
#   bash scripts/bootstrap-toolchain.sh --dry-run    # 只打印将执行的动作，不安装
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

ALLOW_DRIFT=0
DRY_RUN=0
for arg in "$@"; do
  case "$arg" in
    --allow-drift) ALLOW_DRIFT=1 ;;
    --dry-run) DRY_RUN=1 ;;
    *) echo "未知参数: $arg" >&2; exit 2 ;;
  esac
done

SUDO=""
if [ "$(id -u)" -ne 0 ]; then SUDO="sudo"; fi

LOG="${TMPDIR:-/tmp}/c2h6o-bootstrap-apt.log"
log()  { printf '[bootstrap] %s\n' "$*"; }
die()  { printf '[bootstrap][ERROR] %s\n' "$*" >&2; exit 1; }

# ---------------------------------------------------------------- 版本锁定表
# 版本号取自本环境 apt 元数据（Ubuntu 22.04 jammy），与 2026-11-14 实测一致。
# 若某天这些版本从 archive 下架，严格模式会失败并要求你显式选择 --allow-drift。
PINNED=(
  "binutils-mingw-w64-x86-64=2.38-3ubuntu1+9build1"
  "gcc-mingw-w64-base=10.3.0-14ubuntu1+24.3"
  "mingw-w64-common=8.0.0-1"
  "mingw-w64-x86-64-dev=8.0.0-1"
  "gcc-mingw-w64-x86-64=10.3.0-14ubuntu1+24.3"
  "gcc-mingw-w64-x86-64-posix=10.3.0-14ubuntu1+24.3"
  "gcc-mingw-w64-x86-64-posix-runtime=10.3.0-14ubuntu1+24.3"
  "gcc-mingw-w64-x86-64-win32=10.3.0-14ubuntu1+24.3"
  "gcc-mingw-w64-x86-64-win32-runtime=10.3.0-14ubuntu1+24.3"
  "g++-mingw-w64-x86-64=10.3.0-14ubuntu1+24.3"
  "g++-mingw-w64-x86-64-posix=10.3.0-14ubuntu1+24.3"
  "g++-mingw-w64-x86-64-win32=10.3.0-14ubuntu1+24.3"
)
EXPECTED_COUNT=12

# ---------------------------------------------------------------- 1. apt 索引
LISTS_COUNT="$(ls -1 /var/lib/apt/lists 2>/dev/null | wc -l | tr -d ' ')"
if [ "$LISTS_COUNT" -eq 0 ]; then
  log "apt 索引为空（$LISTS_COUNT 条）→ 执行 apt-get update"
  if [ "$DRY_RUN" -eq 0 ]; then
    $SUDO DEBIAN_FRONTEND=noninteractive apt-get update 2>&1 | tail -3 \
      || die "apt-get update 失败（真实输出见上）"
  else
    log "[dry-run] 跳过 apt-get update"
  fi
else
  log "apt 索引已存在（$LISTS_COUNT 条），跳过 update"
fi

# ---------------------------------------------------------------- 2. 差异比对
MISSING=()
for spec in "${PINNED[@]}"; do
  name="${spec%%=*}"
  want="${spec#*=}"
  have="$(dpkg-query -W -f='${Version}' "$name" 2>/dev/null || true)"
  if [ -n "$have" ] && [ "$have" = "$want" ]; then
    continue
  fi
  if [ -n "$have" ]; then
    log "版本不符: $name 已装 $have，期望 $want（将重装锁定版本）"
  fi
  MISSING+=("$spec")
done

if [ "${#MISSING[@]}" -eq 0 ]; then
  log "12 包已全部就绪且版本一致，跳过安装"
else
  log "需安装/重装 ${#MISSING[@]} 个包："
  for m in "${MISSING[@]}"; do printf '          %s\n' "$m"; done

  if [ "$DRY_RUN" -eq 1 ]; then
    log "[dry-run] 不执行安装"; exit 0
  fi

  set +e
  $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      "${MISSING[@]}" 2>&1 | tee "$LOG"
  rc=${PIPESTATUS[0]}
  set -e

  if [ "$rc" -ne 0 ]; then
    echo
    log "安装失败（apt 退出码 $rc），完整输出已保存: $LOG"
    if [ "$ALLOW_DRIFT" -eq 1 ]; then
      log "--allow-drift 已启用：改用不锁版本重试（将接受 archive 当前可用版本）"
      names=()
      for m in "${MISSING[@]}"; do names+=("${m%%=*}"); done
      set +e
      $SUDO DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
          "${names[@]}" 2>&1 | tee -a "$LOG"
      rc2=${PIPESTATUS[0]}
      set -e
      [ "$rc2" -ne 0 ] && die "不锁版本重试仍失败（退出码 $rc2），见 $LOG"
      log "已用漂移模式安装完成；注意工具链版本可能与本仓库基线不一致，需重新核实 C++20/ABI 行为"
    else
      die "锁定版本安装失败。若确认是版本已下架，可显式使用 --allow-drift 重试。"
    fi
  fi
fi

# ---------------------------------------------------------------- 3. 包数核对
COUNT="$(dpkg -l 2>/dev/null | grep -c -i mingw || true)"
log "已装 mingw 相关包数: $COUNT（期望 $EXPECTED_COUNT）"
if [ "$COUNT" -lt "$EXPECTED_COUNT" ]; then
  die "包数不足（$COUNT < $EXPECTED_COUNT），不要继续后续构建"
fi

# ---------------------------------------------------------------- 4. 自检
log "自检 1/3：编译器版本"
command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1 || die "x86_64-w64-mingw32-g++ 不存在"
x86_64-w64-mingw32-g++ --version | head -1
printf '          dumpfullversion=%s dumpversion=%s\n' \
  "$(x86_64-w64-mingw32-g++ -dumpfullversion)" "$(x86_64-w64-mingw32-g++ -dumpversion)"

log "自检 2/3：最小 Windows 用户态 hello 编译"
HELLO_SRC="$(mktemp /tmp/c2h6o-hello-XXXXXX.cpp)"
HELLO_OUT="${HELLO_SRC%.cpp}.exe"
cat > "$HELLO_SRC" <<'EOF'
#include <cstdio>
int main() { std::printf("bootstrap hello\n"); return 0; }
EOF
x86_64-w64-mingw32-g++ -std=c++17 -O2 -static "$HELLO_SRC" -o "$HELLO_OUT" \
  || die "hello 交叉编译失败（真实错误见上）"
file "$HELLO_OUT"
case "$(file -b "$HELLO_OUT")" in
  *"PE32+ executable"*) log "自检 3/3：产物为 PE32+ ✓" ;;
  *) die "产物不是 PE32+，工具链异常" ;;
esac
rm -f "$HELLO_SRC" "$HELLO_OUT"

log "完成：工具链已就绪（GCC 10.3.0-14ubuntu1+24.3 / binutils 2.38-3ubuntu1+9build1）"
log "下一步：make -C c2h6o all"
