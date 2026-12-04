# C2H6O 自动沙箱防护 MVP

> **定位**：Windows 文件执行门禁 + 自动沙箱 + 行为判定 + Defender 查杀/隔离/消毒。
> 未知可执行文件在真实系统被拦下，原程序不启动；样本送 Sandboxie-Plus 隔离运行并采集行为，按危险 / 未知 / 安全三态处理。
>
> **状态**：驱动、策略服务、WPF 控制台和 Inno Setup 7 安装包均已实现；`dotnet build` 通过，Windows CI 产出安装包。当前驱动覆盖 `Desktop / Downloads / Temp / Windows\Temp` 下的 `.exe/.scr/.com/.pif` 执行门禁；脚本、DLL、注册表、网络、进程级覆盖仍未实现。

## 防护流程

```text
未知 .exe 启动
  → 驱动 PreCreate 拒绝 FILE_EXECUTE（返回 STATUS_ACCESS_DENIED）
  → 服务收到 blocked 事件，计算 SHA-256
  → Windows Defender 预查杀（可在设置里关闭；EICAR 有内置签名兜底）
  → 未命中 → Sandboxie-Plus 隔离运行 /silent /wait
  → 对比沙箱文件变更并评分
  → 危险：移入隔离区，调用 MpCmdRun 复扫，确认威胁后删除（消毒）
  → 未知：GUI 弹窗四选一（阻止 / 仅本次 / 始终允许 / 继续观察）
  → 安全：下发路径 allow，关闭沙箱并重新启动样本，继续监控写/改名
```

## 内置查杀引擎（0.4.0）

Windows Defender 不可用（被策略禁用、被卸载、`MpCmdRun.exe` 丢失/被替换）时，不把文件当成干净，而是切到内置引擎：

- **签名哈希库**：`signatures/c2h6o-signatures.json` + RSA-SHA256 签名；服务用内置公钥校验，校验失败回退到内置 EICAR 规则。
- **模式匹配**：EICAR、PowerShell 可疑组合等，命中按 `malicious` / `suspicious` 分级。
- **PE 静态**：节区 RWX、高熵、入口点越界、Overlay 等，只给 `suspicious`，不单独触发删除。
- **状态呈现**：GUI 设置页显示 Defender 可用性和内置签名库版本；`unknown` 不会被显示成 `clean`。
- 签名库可放在 `C:\C2H6O\signatures`（用户更新）或安装目录 `signatures`；只加载签名数据，不执行其中的代码。

## 两种安装包（0.4.0）

| 包 | 体积 | 适合 |
| --- | --- | --- |
| `C2H6O-Online-0.4.0.exe` | 约 3 MB | 在线安装。先取回主体，校验 SHA-256 再静默调起离线安装包；校验不过不落盘、不安装 |
| `C2H6O-Setup-0.4.0.exe` | 约 94 MB | 离线安装。断网环境、机房批量部署 |

在线包不是"少装东西"的简化版：它下载的就是同一个离线包，装出来的东西一模一样，只是把 94 MB 挪到了安装时。
下载走 Inno 的原生下载页（有进度条和取消按钮），失败会给一次镜像重试，再失败提示改用离线包。

## 快速使用

1. 安装 Sandboxie-Plus（安装包会检测 `Start.exe`）。
2. 运行 `C2H6O-Online-0.4.0.exe` 或 `C2H6O-Setup-0.4.0.exe`，勾选安装测试证书，完成安装。
3. 打开 `C2H6O 防护中心`，在“设置”切到 `block` 模式，保存。
4. 把 EICAR 测试文件放到 Downloads 并双击；预期被拦下、Defender/内置签名判危险、进入隔离区并被清除。
5. 在“隔离区”可执行“重新查杀 / 彻底清除”，在主界面可执行“快速查杀 / 一键消毒”。

> 详细构建、安装和已知限制见 `installer/README-build.txt` 与 `docs/`。旧版离线分析引擎仍在 `engine/`、`ui/`，不属于本轮防护链路。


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
  driver/            观察型 Minifilter MVP（VS/WDK 工程、事件端口、consumer）
  ui/                攻击链可视化静态占位（硬编码样例，未连接引擎）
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

- 驱动执行门禁只覆盖 `\Users\` 下的 Desktop / Downloads / Temp / `AppData\Local\Temp` 以及 `\Windows\Temp` 的 `.exe/.scr/.com/.pif`；`\C2H6O\`、`\Sandbox\` 排除。
- 脚本（`.ps1/.bat` 等）、DLL 加载、注册表、网络、进程级覆盖尚未实现。
- 驱动在策略服务断开时 fail-open，避免服务崩溃锁死整机。
- 签名状态仍是 `unchecked`，没有 WinVerifyTrust；“安全”主要来自 allowlist / 已知安全缓存。
- 策略服务已改为 SCM 管理的 Windows Service `C2H6OAgent`（LocalSystem）；Sandboxie 由服务使用当前控制台用户令牌在用户会话中启动。
- 不实现任何驱动签名绕过；测试签名仅用于本地验证。
