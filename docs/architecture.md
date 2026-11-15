# 架构说明

## 一句话
**Linux 侧做分析与编排，Windows 侧做驱动构建与运行验证**；两侧通过 JSONL 事件契约解耦。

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
