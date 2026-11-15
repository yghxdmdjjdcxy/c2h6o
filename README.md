# C2H6O AV — 设计骨架（Linux 侧）

> **状态**：骨架 / 设计稿。本仓库在 Linux 容器内只能构建**用户态组件**；
> 内核驱动（Minifilter）的构建与测试**只能在外部 Windows 测试机 + VS/WDK** 完成。
> 本仓库**不产出可加载的内核驱动**，也**不包含任何签名、测试签名开关或绕过机制**。

## 为什么这样分层

当前开发主机是 Ubuntu 容器（Kata 微VM 沙箱），已实测：

| 条件 | 实测 | 结果 |
|---|---|---|
| `/dev/kvm` | 不存在 | 无法运行任何硬件虚拟化的 VM |
| `vmx`/`svm` CPU 标志 | 0 命中 | 无嵌套虚拟化透传 |
| `cap_sys_module` / `cap_sys_admin` | 不在 CapBnd 边界集 | 即便 sudo 也无法加载内核模块 |
| 内存 / 根分区 | 3.94 GiB / 10 G | 低于 Windows VM 最低门槛 |
| `modprobe` / `insmod` / kernel headers | 均缺失 | 连模拟器路径所需的 `vboxdrv` 也无法构建 |

结论：**本机不能跑 VirtualBox，也不能跑 QEMU 客户机**。因此仓库形态定为：

- Linux 侧 = **分析与编排的产出地**（可编译、可单元测试、可交叉编译 Windows 用户态 exe）
- Windows 侧 = **驱动构建场与运行验证场**（人肉/CI 在真实 Windows 上执行）

## 目录

```
c2h6o/
  engine/            用户态分析引擎（C++17）：启发式评分 + 攻击链关联
    include/c2h6o/   公共头（score.hpp / chain.hpp / event.hpp）
    src/             实现（纯逻辑，无系统特权调用）
    win/             Windows 版入口（mingw 交叉编译目标）
  scanner/           ClamAV 集成预留（接口 + stub，不含真实引擎调用）
  sandbox/           Sandboxie Plus 编排说明（只描述如何调用，不实现隔离）
  driver/            Minifilter **设计稿**：接口契约头 / DriverEntry 骨架 / INF 模板 / 构建说明
  ui/                攻击链可视化前端占位（静态，无外部请求）
  scripts/           构建、交叉编译、Windows 侧签名提交说明（说明性，非可执行）
  docs/              架构、威胁模型、回滚设计、Windows 测试机接入
  .github/workflows/ CI 占位：Linux 用户态 job 与 Windows 驱动 job **分离**
```

## 构建

> **环境重置后第一步（必做）**：本开发容器是易失的——已实测两次重启后 mingw 工具链与
> `/var/lib/apt/lists` 全部消失，只有项目目录（持久挂载）保留。因此先跑：
> ```bash
> bash c2h6o/scripts/bootstrap-toolchain.sh
> ```
> 该脚本幂等：apt 索引为空则先 update；按锁定版本安装 12 个包（已装且版本一致则跳过）；
> 失败打印真实 apt 输出；末尾自检编译器并交叉编译一个最小 hello。
> 版本下架时可显式 `--allow-drift`（会告警），或 `--dry-run` 只看动作。

```bash
# Linux 用户态（需要 g++）
make -C c2h6o engine          # → build/c2h6o-engine + build/c2h6o-consumer

# Windows 用户态 exe（需要 mingw-w64，已装：GCC 10.3-win32）
make -C c2h6o engine-win      # → hello.exe / c2h6o-engine-win.exe / c2h6o-consumer-win.exe

# 全部用户态
make -C c2h6o all
```

## 测试

```bash
python3 c2h6o/tests/run_regression.py        # 攻击链判定回归（10 例：4 良性 + 5 恶意 + 1 压力）
python3 c2h6o/tests/event_pipeline_test.py   # 通道端到端（v1/v2、截断、hash、异常输入）
gcc -std=c11 -Idriver c2h6o/tests/event_layout_test.c -o /tmp/t && /tmp/t   # 协议布局（v2=912）
gcc -std=c11 -Idriver c2h6o/tests/sha256_test.c c2h6o/driver/c2h6o_sha256.c -o /tmp/sha && /tmp/sha
python3 c2h6o/tests/v1_smoke_test.py          # v1 唯一 smoke（一条记录能解码，不做链判定）
bash c2h6o/tests/fltport_e2e_test.sh                                      # fltport 适配器端到端
python3 c2h6o/tests/fltport_timeout_test.py    # 策略 A：5s 超时 + 存活探测（约 7s）
```

## 工具链基线（实测）

| 项 | 值 |
|---|---|
| 交叉编译器 | `x86_64-w64-mingw32-gcc/g++` → **GCC 10.3.0**（`10-win32 20220113`），mingw-w64 runtime 8.0.0 |
| 默认标准 | `__cplusplus = 201402L`（**C++14**，故构建脚本一律显式 `-std=c++17`） |
| C++20 | 可用（`concepts` / `ranges` 实测通过），但**不作基线** |
| 产物校验 | `PE32+ executable (console) x86-64`，`-static` 后仅依赖 `KERNEL32.dll` + `msvcrt.dll` |

## 明确不做的事

- 不安装 VirtualBox / QEMU / clang（clang 的 `-target x86_64-pc-windows-msvc` 缺 WDK 头，
  只是把必然失败换个编译器再失败一次，无信息价值）
- 不写 `signtool` 调用、不写 `bcdedit /set testsigning`、不写任何驱动签名绕过
- 不实现真实的文件 I/O 拦截逻辑（`driver/` 只有契约与骨架，实现留给 Windows 侧评审）
