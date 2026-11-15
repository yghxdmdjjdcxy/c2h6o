#!/usr/bin/env bash
# scripts/cross-build-windows.sh — 交叉编译 Windows 用户态组件
# 工具链：x86_64-w64-mingw32-g++ (GCC 10.3-win32, mingw-w64 8.0.0)
# 产物：PE32+ x86-64，静态链接，拷到 Windows 测试机即可运行。
# 明确不含：驱动构建（必须 Windows+WDK）、签名动作（人工/组织流程）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

command -v x86_64-w64-mingw32-g++ >/dev/null 2>&1 || {
  echo "ERR: x86_64-w64-mingw32-g++ 不存在。请先安装 gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64" >&2
  exit 1
}

echo "== 工具链 =="
x86_64-w64-mingw32-g++ --version | head -1

# 标准基线：C++17（本工具链默认是 C++14，必须显式指定）
STD="-std=c++17"

echo
echo "== 最小链路验证 hello.exe =="
mkdir -p engine/win/build
x86_64-w64-mingw32-g++ $STD -O2 -Wall -Wextra -static \
  engine/win/hello.cpp -o engine/win/build/hello.exe
file engine/win/build/hello.exe

echo
echo "== 产品入口 c2h6o-engine-win.exe =="
x86_64-w64-mingw32-g++ $STD -O2 -Wall -Wextra -static \
  -I engine/include \
  engine/win/main_win.cpp engine/src/score.cpp engine/src/chain.cpp \
  -o engine/win/build/c2h6o-engine-win.exe
file engine/win/build/c2h6o-engine-win.exe

echo
echo "== 导入表（应仅见 KERNEL32 / msvcrt 等系统 DLL）=="
x86_64-w64-mingw32-objdump -p engine/win/build/c2h6o-engine-win.exe | grep "DLL Name" || true

echo
echo "完成。两个 .exe 均为 PE32+ x86-64，可投放至 Windows 测试机。"
