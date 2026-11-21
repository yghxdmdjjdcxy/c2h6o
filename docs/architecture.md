# 架构说明

> **定位声明**：当前仓库只包含用户态分析引擎 + 事件协议设计稿 + 模拟通道。
> `driver/`、`sandbox/`、`ui/` 为实现设计参考，**不是可运行组件**。
> 产品定位为离线事件分析器，不是 AV/EDR，不做采集、阻断、消毒、回滚。

## 一句话
本仓库把外部采集器导出或历史回放的 JSONL / 二进制事件转成评分、阶段映射与攻击链判定；
Windows 驱动、隔离编排与实时 UI 只保留设计稿，供未来 A 路径使用。

## 为什么是这个形状（不是设计偏好，是环境约束逼出来的）

| 约束 | 实测证据 | 架构后果 |
|---|---|---|
| 无 `/dev/kvm`、无 `vmx/svm` | `/dev` 无 kvm；`/proc/cpuinfo` 中 vmx/svm 命中 0 次 | 不可能在本机跑 Windows 客户机 → 测试机必须在外部 |
| 无 `cap_sys_module` / `cap_sys_admin` | `CapBnd=00000000a80c25fb`，IAB `!cap_sys_module !cap_sys_admin` | 即便 sudo 也无法 insmod / mount → 驱动只能 Windows 构建 |
| 无 kernel headers、无 WDK 头 | `/lib/modules/$(uname -r)/build` 缺失；mingw 8.0.0 无 `fltKernel.h` | 驱动"语法级近似检查"无判定力 → `driver/` 只放设计稿 |
| 内存 3.94 GiB / 根分区 10 G | `MemTotal 4129428 kB`；`overlay 9.8G` | 排除"轻量 VM 凑合跑"的侥幸路径 |

## 分层

```
┌──────────────────────────────────────────────────────────────┐
│ Windows 测试机（外部）                                        │
│  Sandboxie Plus 隔离  →  样本运行  →  事件导出(JSONL)         │
│  VS + WDK 构建 C2H6O.sys（观察者模式，不拦截内容）            │
└───────────────────────────┬──────────────────────────────────┘
                            │ JSONL（EventBatch 契约）
┌───────────────────────────▼──────────────────────────────────┐
│ 开发主机（Linux，本仓库）                                     │
│  engine/   评分(score) + 关联(chain)  ← 纯逻辑，可单测        │
│  scanner/  ClamAV 适配接口（stub，不联网）                    │
│  ui/       静态可视化占位                                     │
│  scripts/  构建 / 交叉编译 / 回滚（说明性）                   │
└──────────────────────────────────────────────────────────────┘
```

> 上图是 A 路径的设计参考；当前仓库只运行下半部分的 `engine/`，上半部分的驱动、Sandboxie 与真实采集均未实现。

## 组件定位

### driver/

本节为实现设计稿，当前仓库无可运行的对应组件。
`driver/` 只有接口契约、`DriverEntry` 骨架、INF 模板和构建说明；没有 WDK 编译产物，
也**没有可加载的 `C2H6O.sys`**。`DriverEntry` 未注册 filter、未注册回调、未创建通信端口。

### sandbox/

本节为编排设计稿，当前仓库无可运行的对应组件。
`sandbox/` 只有两份调用说明，没有建盒、投样、取证据的编排代码；真实隔离必须在 Windows 侧
由 Sandboxie Plus 提供。当前仓库不运行真实恶意样本。

### ui/

本节为静态界面占位，当前仓库无可运行的对应组件。
`ui/index.html` 是硬编码样例，未连接引擎，也没有 `fetch`；引擎当前只输出文本，没有 JSON 输出。
它只用于评审布局与信息层次，不构成实时或可交互的分析界面。

## 关键设计选择

### 1) 事件契约先行（`driver/c2h6o_event.h` ↔ `engine/include/c2h6o/event.hpp`）
两侧唯一的硬约定是**事件字段与枚举顺序**。契约用定长 POD（v2=912 字节；8 字节记录头 + 载荷；v1=624 为历史前缀），
既可直接映射共享内存环，也能被任意语言绑定。`static_assert` 锁定 `sizeof`、11 个 `offsetof`
与枚举首尾值，`tests/event_layout_test.c` 在 Linux / mingw / C++ 三种编译下验证——
不一致就是 ABI 事故，编译期即失败。

传输三层（L1 协议 / L2 用户态 consumer / L3 内核端口）分开验证，状态见
`docs/windows-testbed-onboarding.md` 5.4：**Linux 侧端到端已通，Windows 内核侧待接线**。

### 2) 观察者模式，不做内容拦截
驱动只观察 `IRP_MJ_CREATE` / `WRITE` / `SET_INFORMATION` 的元数据，不阻断、不改写。
理由：拦截型驱动是蓝屏与文件系统死锁的头号来源，而本版本的目标是**取证与评分**，
不需要阻断能力。能力越小，可验证性越高。

### 3) 可解释评分优先于 ML
`score.cpp` 是规则加权，每条命中都带 `feature_id` 与 `rationale`。
对取证场景，**"为什么"比"多少分"重要**——评审者要能反驳一个具体特征，而不是反驳一个黑箱。

特征判定原语统一放在 `features.cpp`（`is_system_path` / `is_recovery_destruction`），
由 `score.cpp`（打分）与 `chain.cpp`（阶段映射）共用一份实现，避免两处拷贝各自漂移。
每条规则的匹配精度与过宽风险登记在 `docs/feature-precision-audit.md`：
- `impact.shadow_copy` 已按修法 1 收窄为"卷影/恢复点/引导恢复项"的精确形态；
- `write.system_path` 仍是 9 个任意位置子串（4 个 HIGH），是下一轮首选收窄目标。

### 4) 背压而非阻塞
内核环满时丢弃并计数（`c2h6o_stats.dropped_total`），绝不阻塞文件系统 I/O。
用户态据此判断证据是否完整；**"证据不全"必须显式暴露**，不能假装完整。

### 5) 交叉编译只做用户态
mingw 产出的是 Windows 用户态 exe（`engine/win/`），不是驱动。
驱动构建是 Windows 侧职责，边界清晰到不需要解释。

## 已知缺口
1. `FltRegisterFilter` / `FltStartFiltering` 未实现（刻意留空，避免设计稿变产品）；
   `C2H6OPortCreate` 已写好真实 `FltCreateCommunicationPort` 调用，但**未接入 DriverEntry**
2. Altitude 已填 `321000`（`driver/C2H6O.inf` 的 AddReg 写入 Instances 键），但**未经微软正式分配**，发布前需申请
3. `engine` 的 JSONL 解析是演示级（不做 RFC 完备 JSON）
4. `scanner` 只有 stub，返回 `ERROR` 而非伪 `CLEAN`
5. **Windows 用户态客户端未在 Windows 编译**：`c2h6o_port_client_win.c` 已实现
   `FilterConnectCommunicationPort` + `FilterGetMessage`（超时/重连/错误码），`fltport:` 适配器
   也已在 `channel_win.cpp` 的 `_MSC_VER` 分支接好（Linux 上用 port_sim 模拟端口，已端到端通过）；
   缺的只是 MSVC/WDK 下的真实编译与驱动端建端口
6. ~~定长记录不含 `detail`~~ —— **v2 已解决**：`command_line_digest[256]` + `CMD_TRUNCATED`
7. `write.system_path` 已按段边界收窄（原 4 个 HIGH marker 的"中间子串"误命中被消除）；
   残余风险是"合法写入系统目录"仍命中，见审计表 F-02
8. 协议双版本（v1 兼容）增加了解码分支；v1 的废弃时间点见 `docs/event-format.md`
