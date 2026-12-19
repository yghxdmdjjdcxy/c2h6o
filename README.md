# C2H6O 用户态防护

> **定位**：Windows 用户态威胁检测与处置——本地特征库 / YARA / 模型 + 云查 + Sandboxie 实跑 + 隔离 + 目录级回滚。
> **0.5.1 起不再分发内核驱动**：Windows 只接受微软回签的 `.sys`，没有 EV 证书就装不进正常系统。`driver\` 源码保留，签得动的那天再接回。

## 为什么是用户态

内核态能做"打开前拒绝"，用户态不能——这是必须承认的边界。换来的是**在正常系统上真的能装、能跑**：

- 没有测试模式、没有桌面水印、不需要重启
- 不依赖任何驱动签名绕过
- 安装包 1.8 MB，装完即用

代价是处置方式变了：不是"拦住它"，而是"发现它、终止它、把改动退回去"。产品叙事也就从拦截型杀软变成检测+处置型 EDR。

## 处理流程

```text
文件落地 / 手动扫描 / 计划扫描
  → 本地特征库（SHA-256 名单 + YARA 子集 + 轻量模型）判定
  → 未命中 → 云查（哈希优先，2.5s 超时，结果缓存 10 分钟）
  → 仍未命中且可疑 → 上传样本做云端静态分析（PE 头/节区/导入表/IOC）
  → 需要实跑 → Sandboxie-Plus 隔离运行，比对文件与进程行为后评分
  → 危险：移入隔离区，Defender 复扫确认后删除
  → 未知：控制台弹窗四选一（阻止 / 仅本次 / 始终允许 / 继续观察）
  → 已发生的改动：按快照逐文件预演，确认后写回
```

## 内置查杀引擎

Windows Defender 不可用（被策略禁用、被卸载、`MpCmdRun.exe` 丢失/被替换）时，不把文件当成干净，而是切到内置引擎：

- **签名哈希库**：`signatures/c2h6o-signatures.json` + RSA-SHA256 签名；服务用内置公钥校验，校验失败回退到内置 EICAR 规则。
- **模式匹配**：EICAR、PowerShell 可疑组合等，命中按 `malicious` / `suspicious` 分级。
- **PE 静态**：节区 RWX、高熵、入口点越界、Overlay 等，只给 `suspicious`，不单独触发删除。
- **状态呈现**：GUI 设置页显示 Defender 可用性和内置签名库版本；`unknown` 不会被显示成 `clean`。
- 签名库可放在 `C:\C2H6O\signatures`（用户更新）或安装目录 `signatures`；只加载签名数据，不执行其中的代码。

## 行为分析引擎（实验中）

服务内置用户态 ETW 行为采集与会话特征提取（`Behavior/`），默认 audit-only：输出 `C:\C2H6O\logs\behavior\` 下的原始事件、会话特征和可疑告警，不直接拦截。规则评分 + 本地逻辑回归模型共用 `shared/behavior-features.json`；模型训练与部署流程见 [docs/behavior-engine.md](docs/behavior-engine.md) 和 `tools/behavior-train/`。

## 安装包

| 包 | 体积 | 说明 |
| --- | --- | --- |
| `C2H6O-Online-0.5.1.exe` | 1.8 MB | 自绘界面的在线安装器。启动只取 `/dl/manifest.txt`，按需从自有 VPS 下核心负载，边下边算 SHA-256；装到哪块盘可以点选 |
| `C2H6O-Setup-0.5.1.exe` | 94 MB | 离线整包，断网环境用；内容与在线装出来的完全一致 |

在线安装器不是 Inno 标准向导：窗口、进度环、开关全是自己画的（原生 Win32 + GDI+，静态链接，不依赖 .NET）。
清单是行式文本，故意不用 JSON——安装器要能在最破的环境里解析：

```
version=0.5.1
base=https://c2h6o-antivirus.ccwu.cc/dl/0.5.1/
item=core|core-0.5.1.7z|71808742|<sha256>|1
```

## 快速使用

1. 运行 `C2H6O-Online-0.5.1.exe`，选安装位置，点开始。
2. 打开 `C2H6O 防护中心`，左下角应显示「引擎 用户态 / 服务 在线」。
3. 把 EICAR 测试文件放到 Downloads，在控制台点「快速查杀」。
4. 预期：本地特征库命中 `malicious`，进隔离区；点「彻底清除」删掉样本。
5. 未知样本会先走云查，再进 Sandboxie 实跑，控制台给出四选一。

> 驱动不再参与安装：没有测试模式、没有证书导入、不需要重启。

## 为什么这样分层

当前开发主机是 Ubuntu 容器（Kata 微VM 沙箱），已实测：

| 条件 | 实测 | 结果 |
|---|---|---|
| `/dev/kvm` | 不存在 | 无法运行任何硬件虚拟化的 VM |
| `vmx`/`svm` CPU 标志 | 0 命中 | 无嵌套虚拟化透传 |
| `cap_sys_module` / `cap_sys_admin` | 不在 CapBnd 边界集 | 即便 sudo 也无法加载内核模块 |
| 内存 / 根分区 | 3.94 GiB / 10 G | 低于 Windows VM 最低门槛 |
| `modprobe` / `insmod` / kernel headers | 均缺失 | 连模拟器路径所需的 `vboxdrv` 也无法构建 |

结论：**本机不能跑 VirtualBox，也不能跑 QEMU 客户机**。因此仓库在 B 形态下定为：

- Linux 侧 = **离线分析引擎的产出地**（可编译、可单元测试、可交叉编译 Windows 用户态 exe）
- Windows 侧 = **未来 A 路径的构建场与运行验证场**；当前只保留设计稿，没有可运行组件

## 目录

```
c2h6o/
  engine/            用户态分析引擎（C++17）：启发式评分 + 攻击链关联
    include/c2h6o/   公共头（score.hpp / chain.hpp / event.hpp）
    src/             实现（纯逻辑，无系统特权调用）
    win/             Windows 版入口（mingw 交叉编译目标）
  scanner/           ClamAV 集成预留（接口 + stub；当前不参与分析器定位）
  sandbox/           Sandboxie Plus 编排设计参考（只描述如何调用，无编排代码）
  driver/            冻结的内核驱动源码（VS/WDK 工程）；0.5.1 起不再分发，签得动再接回
  ui/                攻击链可视化静态占位（硬编码样例，未连接引擎）
  scripts/           构建、交叉编译、Windows 侧签名提交说明（说明性，非可执行）
  docs/              架构、威胁模型、回滚设计、Windows 测试机接入
  .github/workflows/ Windows 构建：服务 + 控制台 + 安装包 + 在线负载（不再编译驱动）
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
                              # 只产出用户态 PE，不产出 .sys

# 全部用户态
make -C c2h6o all
```

`engine-win` 的目标是交叉编译验证与离线分析入口，不是驱动构建入口。

## 测试

> 测试验证的是**分析逻辑**在合成 JSONL、模拟端口和本机编译下的自洽性，不是 Windows 采集链路；
> 当前仓库没有任何真实驱动事件可供测试。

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
| 交叉编译器 | `x86_64-w64-mingw32-gcc/g++` → **GCC 10.4.0**（`10-win32 20.2.213`），mingw-w64 runtime 8.0.0 |
| 默认标准 | `__cplusplus = 201402L`（**C++14**，故构建脚本一律显式 `-std=c++17`） |
| C++20 | 可用（`concepts` / `ranges` 实测通过），但**不作基线** |
| 产物校验 | `PE32+ executable (console) x86-64`，`-static` 后仅依赖 `KERNEL32.dll` + `msvcrt.dll` |

## 当前限制

- **没有事前拦截**：用户态拿不到文件系统 veto，只能事后终止、隔离、回滚。唯一的"事前"点是 AMSI，只覆盖脚本与 .NET 加载。
- **回滚要有事前快照**：VSS 建快照需要管理员；非管理员只能回滚已经纳入快照的目录，做不到任意路径。
- **自保护有限**：受保护进程（PPL）同样要签名，管理员仍可结束进程；靠 SCM 服务 + 看门狗 + 重启恢复兜底。
- 脚本（`.ps1/.bat`）、DLL 劫持、驱动级 rootkit 的覆盖仍不完整。
- 签名状态仍是 `unchecked`，没有 WinVerifyTrust；"安全"主要来自 allowlist / 已知安全缓存。
- 策略服务是 SCM 管理的 `C2H6OAgent`（LocalSystem）；Sandboxie 由服务用当前控制台用户令牌在用户会话中启动。

## 许可证

MIT License —— 见 [LICENSE](LICENSE)。可以自由使用、修改、分发（含商用），保留版权与许可声明即可。
官方安装包与云端服务（云查、样本分析、开放平台、UI 工作室）另受[用户协议](https://c2h6o-antivirus.ccwu.cc/terms)约束，其中明确写了默认会上传「本地可疑且云端无记录的样本原件（≤24 MB）」以及如何关掉；源码本身仍只按 MIT。
