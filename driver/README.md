# driver/ — Minifilter 设计稿（不可加载）

## 这个目录是什么
**设计稿**，不是驱动源码。它给出接口契约、DriverEntry 骨架、INF 模板与 Windows 侧构建说明，
让 Windows 侧工程师能直接接手，而**不**在本仓库产出任何可加载的内核组件。

## 为什么只有设计稿
| 阻断项 | 实测 | 后果 |
|---|---|---|
| `cap_sys_module` 不在 CapBnd | `00000000a80c25fb`，`!cap_sys_module` | 无法 `insmod`，本机加载不了任何自编模块 |
| kernel headers | `/lib/modules/$(uname -r)/build` 不存在 | 无法编译内核模块 |
| WDK 头（`fltKernel.h` / `ntddk.h`） | mingw-w64 8.0.0 **不含** | 交叉编译必失败，且**不允许伪造** |

结论：`driver/` 的裁判只能是 **Windows + VS/WDK**。Linux 侧做"语法级近似检查"没有判定力，
故**留空**，标注"交 Windows CI 构建"。

## 文件
| 文件 | 性质 | 说明 |
|---|---|---|
| `c2h6o_event.h` | **协议头（第 1 层）** | v1=624 / v2=912 定长记录 POD：magic/version/size + 载荷；`static_assert` 锁偏移/尺寸/枚举首尾；Linux 与 Windows 双端可编 |
| `c2h6o_interface.h` | 契约头 | vtable 回调原型；事件类型/结构体已统一为 `c2h6o_event.h` 的别名，避免两套定义漂移 |
| `c2h6o_driver.c` | 骨架（第 3 层） | `_MSC_VER` 分支含真实 `FltCreateCommunicationPort`/`FltSendMessage`；`DriverEntry` 仍**故意不接线**，不可加载 |
| `c2h6o_port_sim.h/.c` | Linux 模拟（第 3 层非 Windows 分支） | Unix socket；支持两种模式：`port_sim <sock>`（连 consumer）/ `port_sim --listen <sock>`（模拟内核端口，供 `fltport:` 通道连入） |
| `c2h6o_sha256.h/.c` | 协议 v2 摘要 | 纯 C SHA-256（FIPS 180-4），内核/用户态共用；`command_line_hash` 的唯一算法来源。**仅 PASSIVE/APC 可调用**，高 IRQL 必须投 work item（见头文件） |
| `c2h6o_port_client.h` | 客户端接口（第 3 层） | 平台无关 API：connect / recv(超时) / probe(零长度存活探测) / reconnect(退避) / destroy；默认 5s 超时（策略 A） |
| `c2h6o_port_client_linux.c` | 客户端 Linux 实现 | Unix socket + `SO_RCVTIMEO`；可 `-DC2H6O_PORT_CLIENT_MAIN` 编译成自测 CLI |
| `c2h6o_port_client_win.c` | 客户端 Windows 实现（**未编译**） | `FilterConnectCommunicationPort` + `FilterGetMessage`（OVERLAPPED 超时）；仅 `_MSC_VER` 分支，mingw 无 `fltlib.h` |
| `C2H6O.inf` | 模板 | 含测试签名相关**注释说明**，不含任何签名命令 |
| `build-windows.md` | 说明 | Windows 侧如何用 VS + WDK 构建；测试签名仅限开发机 |

## 事件通道三层状态

| 层 | 状态 | 证据 |
|---|---|---|
| L1 协议 + 断言 | ✅ 已验证 | `tests/event_layout_test.c` 在 gcc / mingw-gcc / g++ 下断言全过（v1=624 / v2=912、hash@880） |
| L2 用户态 consumer | ✅ Linux 端到端已验证 | `tests/event_pipeline_test.py`：v1/v2/hash/截断全路径，magic/version/截断全部拒绝不崩溃；`tests/v1_smoke_test.py` 保 v1 解码 |
| L2 Windows 命名管道 | ⚠️ 仅交叉编译 | `c2h6o-consumer-win.exe` 为 PE32+，运行行为 0 证据 |
| L3 内核端口 | ⚠️ 代码已写、未接线 | `FltCreateCommunicationPort` 未被 `DriverEntry` 调用；Linux 分支 socket 模拟已实测送 2 条记录进 consumer。**IRQL 分层骨架已写**（PASSIVE work item），未在 WDK 编译 |

**关键提醒**：Win32 命名管道 ≠ minifilter 通信端口。连 `\C2H6OEventPort` 必须用
`FilterConnectCommunicationPort`（fltlib）——代码已在 `c2h6o_port_client_win.c` 写好，
但**从未在 Windows 编译**；Linux 侧已接入 consumer 的 `make_channel()`（`fltport:` 前缀），Windows 侧待编。
详见 `docs/windows-testbed-onboarding.md` 第 5.4 / 5.6 节。


## 设计要点（供 Windows 侧评审）
1. **最小拦截面**：只观察 `IRP_MJ_CREATE` / `IRP_MJ_WRITE` / `IRP_MJ_SET_INFORMATION` 的元数据，
   不阻断、不修改、不缓存文件内容——本版本定位为**观察者**，避免影响系统稳定性。
2. **事件出站通道**：`FltCreateCommunicationPort` + 用户态 consumer；内核侧只做序列化，不做判定。
3. **背压**：环形缓冲区满时**丢弃并计数**，绝不阻塞文件系统 I/O（可选阻塞是稳定性事故的常见来源）。
4. **卸载安全**：`DriverUnload` 必须先断开通信端口、等待 in-flight 回调归零，再释放。

## 明确不做
- 不写文件内容拦截/改写逻辑（不做"内容过滤"）
- 不写自我保护、反卸载、隐藏自身
- 不含任何签名命令或测试签名开关
