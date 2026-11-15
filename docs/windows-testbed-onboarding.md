# Windows 测试机交接包（Task B）

> **性质**：本文件是**交接说明书**，供 Windows 测试机负责人执行。
> 全程只在**隔离测试机**上进行；不含任何生产发布步骤，不含任何签名绕过。
> 本仓库在 Linux 容器内**无法**验证本文任何一步——所有结论以测试机回执为准。

## 为什么必须外部 Windows 机
本开发主机已实测不可行（证据见 `docs/architecture.md`）：无 `/dev/kvm`、无 `vmx/svm`、
无 `cap_sys_module`（`CapBnd=00000000a80c25fb`）、内存 3.94 GiB、根分区 10 G。
→ 无法承载 Windows 客户机，也无法加载/编译内核模块。

---

## 1. 前置条件

### 1.1 操作系统
| 项 | 要求 |
|---|---|
| 版本 | Windows 10 **21H2 或更新**，或 Windows 11（x64） |
| 架构 | x64（本文与 INF/工程均只覆盖 x64；ARM64 未验证） |
| 用途 | **专用测试机/测试 VM**，不加入生产域，不与生产网段互通 |
| 权限 | 本地 **Administrators** 组成员（`signtool`、`bcdedit`、`sc`、`fltmc` 均需提权） |
| 快照 | 已建 `clean-wdk` 基线快照（装完 VS+WDK 后拍），便于一键复原 |

### 1.2 工具链版本（必须成对匹配）
| 组合 | Visual Studio | WDK / SDK |
|---|---|---|
| **A（推荐，当前最新）** | Visual Studio **2026** | WDK **28000.2526** |
| **B（沿用 VS2022）** | Visual Studio **2022**（17.x） | WDK **26100.6584** |

**硬规则**：`SDK 的 build number` 必须与 `WDK 的 build number` 一致（QFE 可不同）。
不一致会直接导致 `msbuild` 找不到 `ntddk.h` / `fltKernel.h` 或链接失败。

安装时在 VS Installer 的"单个组件"里补齐（缺一项都可能编译失败）：
- `MSVC v143 - VS 2022 C++ x64/x86 Spectre-mitigated libs (latest)`
- `C++ ATL for latest v143 build tools with Spectre Mitigations (x86 & x64)`
- `C++ MFC for latest v143 build tools with Spectre Mitigations (x86 & x64)`
- `Windows Driver Kit (WDK)`

参考：<https://learn.microsoft.com/windows-hardware/drivers/download-the-wdk>

### 1.3 Secure Boot 与测试签名：两条路径（选一）

| 路径 | 做法 | 适用性 |
|---|---|---|
| **A. 关闭 Secure Boot**（推荐给隔离测试机） | 进 UEFI/BIOS 关闭 Secure Boot → 存盘重启 → 再执行第 4 节的 `bcdedit /set testsigning on` | 需要物理/控制台访问；测试机专用，**不得在生产设备上做** |
| **B. 保留 Secure Boot + 注册自定义密钥** | 把自签代码签名证书导入 UEFI **db**（需掌控 PK/KEK，通常需清空平台密钥后自建），再由固件信任链放行 | OEM 机器基本做不到（PK 被厂商锁定）；多见于自建裸机/实验室平台 |

**注意**：
- 若执行 `bcdedit /set testsigning on` 报 `The value is protected by Secure Boot policy and cannot be modified or deleted`，
  说明 Secure Boot 策略在保护该值 → 必须先走路径 A（关闭 Secure Boot），或路径 B（导入 db）。
- 用户提到的 **MOK（Machine Owner Key）属于 Linux/UEFI 体系，Windows 无此机制**；
  Windows 的等价做法是上面的**路径 B（UEFI db 注册）**。不要把 MOK 流程照搬到 Windows。
- **BitLocker** 可能阻止修改启动配置；测试机若开了 BitLocker，先挂起保护再操作。
- **内存完整性 / HVCI** 开启时：**未签名二进制不受支持**，必须走测试签名（或正式签名）。

---

## 2. 构建步骤（逐条可复制粘贴）

> 前提：`driver/` 源码已拷贝到 `C:\c2h6o\driver\`，且已按 VS 模板创建 `C2H6O.vcxproj`
> （工程类型选 **Driver → Empty WDM Driver** 或 **Minifilter**，加入 `c2h6o_driver.c` + `c2h6o_interface.h`）。

### 2.1 打开正确的命令环境
开始菜单搜索并运行（**不要**用普通 cmd，环境变量不全）：
```
x64 Native Tools Command Prompt for VS 2022
```
若用 EWDK（无需装 VS）：
```
LaunchBuildEnv.cmd
```

### 2.2 编译
```bat
cd /d C:\c2h6o
msbuild C2H6O.vcxproj /p:Configuration=Debug /p:Platform=x64
```

### 2.3 确认产物
```bat
dir driver\build\x64\Debug\C2H6O.sys driver\build\x64\Debug\C2H6O.inf driver\build\x64\Debug\C2H6O.cat
```
期望路径：
```
driver\build\x64\Debug\C2H6O.sys
driver\build\x64\Debug\C2H6O.inf
driver\build\x64\Debug\C2H6O.cat
```

### 2.4 架构自检（防止"编成 x86 却拿去 x64 装"）
```bat
dumpbin /headers driver\build\x64\Debug\C2H6O.sys | findstr /i "machine"
```
期望含 `x64`。若显示 `x86`，说明 Platform 参数或工程配置错了，**停下来修工程，不要继续**。

---

## 3. Altitude 替换（已在本仓库完成）

### 3.1 先纠正一个易错点
| 组名 | 区间 |
|---|---|
| `FSFilter Activity Monitor` | **360000 – 389999** |
| `FSFilter Anti-Virus` | **320000 – 329998** |

原任务描述写作"Activity Monitor 组（320000–329999）"——**组名与区间错配**。
本项目是 AV 观察者，正确归属是 **`FSFilter Anti-Virus`（320000–329998）**，数字对、组名原先写错。

### 3.2 选值与依据
已占用的值（摘自微软 Allocated Altitudes 表，2026-11 快照，节选 320000 段）：

`320005` `320060` `320061` `320070` `320085.5` `320160` `322000` `322050` `322161` `328200` `328400` `328900`
（另有历史分配 `328000`、`328010`，同样避开）

**选定 `321000`**，理由：
1. 落在 `320000–329998` 合法区间内；
2. 上述表格中**未出现**该值，也未与常见系统/厂商值（`328010` WdFilter 等）冲突；
3. 位于 `320160` 与 `322000` 之间的稀疏段，未来插入新 filter 时留有余量。

⚠️ 该表**每年只更新 1–2 次**，可能漏掉近期分配。因此：
- 开发/测试期可用 `321000`；
- **正式发布前必须向微软申请官方 altitude**（否则与其他产品冲突时加载顺序不确定，表现为随机行为）。
- 参考：<https://learn.microsoft.com/windows-hardware/drivers/ifs/allocated-altitudes>

### 3.3 写入位置（INF 已改好）
Altitude **不是** Service 段的直接字段，而是注册表值：
```
HKLM\SYSTEM\CurrentControlSet\Services\C2H6O\Instances\C2H6O Instance\Altitude = "321000"（REG_SZ）
```
`driver/C2H6O.inf` 中已通过 `AddReg` 写入：
```ini
HKR,"Instances","DefaultInstance",0x00000000,"C2H6O Instance"
HKR,"Instances\C2H6O Instance","Altitude",0x00000000,"321000"
```
并已补 `LoadOrderGroup = "FSFilter Anti-Virus"` 与 `Dependencies = FltMgr`。

### 3.4 安装后核对
```bat
fltmc filters
```
输出中 `C2H6O` 那行的 Altitude 必须是 `321000`；若为 `0` 或空白，说明 INF 的 `AddReg` 未生效
（常见原因：走了 `sc create` 手工路径而没建 `Instances` 键）。

---

## 4. 测试签名流程（**仅测试机；这是开发联调路径，不是发布路径**）

> ⚠️ **风险声明**：`testsigning` 会放宽内核驱动加载门槛。
> 只允许在**隔离测试机**启用；用完立即关闭；**任何情况下不得在共享设备、办公机、生产设备上启用**。
> 本仓库不提供自动化脚本，以下命令由测试机负责人逐条执行并留痕。

### 4.1 生成测试证书（二选一）

**方式 A：PowerShell（推荐，Windows 10/11 自带）**
```powershell
$cert = New-SelfSignedCertificate -Type CodeSigningCert `
  -Subject "CN=C2H6O Test Signing" `
  -KeyUsage DigitalSignature `
  -FriendlyName "C2H6O Test" `
  -CertStoreLocation "Cert:\LocalMachine\My"
$pwd = ConvertTo-SecureString -String "TestOnly-ChangeMe" -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath C:\c2h6o\test.pfx -Password $pwd
```

**方式 B：makecert（旧工具，来自旧版 SDK/WDK）**
```bat
makecert -r -pe -ss PrivateCertStore -n "CN=C2H6O Test Signing" C:\c2h6o\C2H6OTest.cer
```
> `makecert` 已逐步被弃用；若环境里没有该工具，直接用方式 A。

### 4.2 签名
```bat
signtool sign /fd SHA256 /f C:\c2h6o\test.pfx /p TestOnly-ChangeMe C:\c2h6o\driver\build\x64\Debug\C2H6O.sys
```
说明：
- `/a`（自动选最佳证书）在测试机上常选错证书，**测试期更稳妥的是 `/f` 显式指定 pfx**；
- 签完用 `signtool verify /v /pa C2H6O.sys` 复核（测试签名应显示 `Test Certificate`）。

### 4.3 启用测试签名模式
```bat
bcdedit /set testsigning on
```
然后**重启**。重启后桌面右下角应出现"**测试模式**"水印；`bcdedit /enum {current}` 中 `testsigning` 应为 `Yes`。

若报错 `The value is protected by Secure Boot policy...` → 回到 1.3 节，先关闭 Secure Boot。

### 4.4 用完复原（**必做**）
```bat
bcdedit /set testsigning off
shutdown /r /t 0
```
复原后确认水印消失；删除 `C:\c2h6o\test.pfx` 与测试证书（`certlm.msc` → 个人 → 证书）。

### 4.5 发布路径（**不在本仓库执行**）
正式分发需经由组织签名流程：EV 代码签名证书 + 微软 Partner Center 提交
（Attestation 或 HLK/WHQL，取决驱动类型）。测试签名产物**永远不得作为发布物**。

---

## 5. 加载与验证

### 5.1 安装（两条路，优先 A）
**A. INF 安装（推荐，会一并写入 Instances/Altitude）**
```bat
RUNDLL32.EXE SETUPAPI.DLL,InstallHinfSection DefaultInstall 132 C:\c2h6o\driver\build\x64\Debug\C2H6O.inf
```
（等价操作：右键 INF → "安装"）

**B. 手工服务（仅实验台排障用）**
```bat
sc create C2H6O type= filesystem start= demand error= normal binPath= "C:\c2h6o\driver\build\x64\Debug\C2H6O.sys" group= "FSFilter Anti-Virus"
```
⚠️ 手工 `sc create` **不会**创建 `Instances` 子键与 `Altitude`，直接 `fltmc load` 会失败。
必须补注册表：
```bat
reg add "HKLM\SYSTEM\CurrentControlSet\Services\C2H6O\Instances" /v DefaultInstance /t REG_SZ /d "C2H6O Instance" /f
reg add "HKLM\SYSTEM\CurrentControlSet\Services\C2H6O\Instances\C2H6O Instance" /v Altitude /t REG_SZ /d "321000" /f
```

### 5.2 加载
```bat
fltmc load C2H6O
```

### 5.3 验证清单
```bat
fltmc filters            :: 应出现 C2H6O，Altitude=321000，Frame 与其他 filter 不冲突
fltmc instances          :: 应至少有一个卷实例（如 C:）
sc query C2H6O           :: STATE 应为 RUNNING
```

### 5.4 事件通道连通性（**当前状态：协议与用户态已验证；内核侧待接**）

层状状态（三层分开记，避免"整块说通了"或"整块说阻塞"）：

| 层 | 内容 | 状态 | 证据 |
|---|---|---|---|
| L1 协议 | `driver/c2h6o_event.h`：v1=624 / v2=912 定长记录、magic `0x43324836`、version 1/2、kind 0..9 显式赋值 | ✅ **已验证** | `tests/event_layout_test.c` 在 Linux(gcc)、mingw(x86_64-w64-mingw32-gcc)、g++ 三种编译下 static_assert 全过；`sizeof` 624/912、`offsetof(digest)=624`、`offsetof(hash)=880` 断言通过 |
| L2 用户态 | 传输抽象（Linux unix socket / Windows named pipe）+ 解码校验 + consumer 投递引擎 | ✅ **Linux 端到端已验证** | `tests/event_pipeline_test.py`：v2 正常批、v1→v2、v2→v1 拒绝、截断命令行、hash 路径全部覆盖；magic 错/version 不匹配/截断记录被拒绝且退出码 0（无崩溃）。`tests/v1_smoke_test.py` 单独保 v1 解码 smoke |
| L2 用户态（Windows） | `c2h6o-consumer-win.exe`（命名管道服务端） | ⚠️ **仅交叉编译通过，从未在 Windows 运行** | `PE32+ executable (console) x86-64`，导入仅 KERNEL32/msvcrt；运行行为 0 证据 |
| L3 内核 | `FltCreateCommunicationPort` / `FltSendMessage` 骨架 | ⚠️ **代码已写，未接线、不可加载** | `c2h6o_driver.c` 的 `_MSC_VER` 分支含真实调用，但 `DriverEntry` **刻意不调用**；Linux 分支用同名 socket 模拟，已实测把 2 条记录送进 consumer |
| L3 客户端 | `c2h6o_port_client.h` + win/linux 两个实现 | ⚠️ **Linux 分支已实测；Windows 分支未编译** | Linux：Unix socket + `SO_RCVTIMEO`（默认 5s）+ 超时零长度 `send` 探测，实测 6.5s 保持连接不退出、对端关闭后正常结束；Windows：`FilterConnectCommunicationPort` + `FilterGetMessage`（`WaitForSingleObject` 默认 5s）+ `FilterSendMessage` 零长度探测，仅 `_MSC_VER`，mingw 因缺 `fltlib.h` 必然编译失败（已如实记录） |
| L3 适配器 | `fltport:` 通道（consumer 作为客户端） | ✅ **Linux 已端到端；Windows MSVC 分支已写待编** | Linux：`--listen fltport:/tmp/k.sock` → `port_sim --listen` 模拟内核端口，实测 2 条记录、`impact.shadow_copy` 命中、`chains=1/1`。Windows：`_MSC_VER` 下走 `c2h6o_port_client_win.c`（策略 A：5s + probe）；mingw 下明确返回不支持（不能伪造 fltlib） |

**在 Windows 测试机上，本节目前仍不可执行**，阻塞点已经具体化（不再是"全都没实现"）：

1. **内核未接线**：`DriverEntry` 不调用 `FltRegisterFilter` / `C2H6OPortCreate` / `FltStartFiltering`，
   因此 `\C2H6OEventPort` 在系统里**不存在**。这是有意为之（避免设计稿变成可加载组件），
   接线必须由 Windows 侧工程师评审后完成。
2. **用户态已有客户端代码，但未接入 consumer、也未在 Windows 编译**：
   `driver/c2h6o_port_client_win.c` 已实现 `FilterConnectCommunicationPort` +
   `FilterGetMessage`（OVERLAPPED 超时 / 断线重连 / 错误码映射），但：
   (a) 尚未在 VS+WDK 下编译；(b) `fltport:` 适配器已就绪：Linux 分支端到端通过，
   Windows 分支在 `_MSC_VER` 下直接调 `FilterConnectCommunicationPort`（mingw 构建明确不支持）。
   **Windows 侧要连通，只差"用 MSVC 编出客户�� + 驱动真的建端口"这两步。**
   Win32 命名管道 ≠ minifilter 通信端口，两者不可混用。
   两者名字相近但机制不同：命名管道 ≠ minifilter 通信端口，不要混用。

**Windows 侧可先做的自测（不依赖驱动）**：
```bat
:: 在一个终端起消费端（命名管道模式，与 Linux 侧 test 等价）
c2h6o-consumer-win.exe --listen pipe:c2h6o-events --explain
:: 另一端用测试桩发记录（需另行编写；协议见 driver/c2h6o_event.h）
```
这只能验证"用户态协议/评分/判定"在 Windows 上跑得起来，**不能证明内核链路**。

**要真正点亮本节的验收条件**（三条同时满足才算通过）：
- `fltmc filters` 里 C2H6O 已加载且 altitude=321000；
- 用户态用 `FilterConnectCommunicationPort(L"\\C2H6OEventPort")` 连上，收到至少 1 条 `seq=1` 合成事件；
- 收到的记录 `magic/version/size_bytes` 三项与 `driver/c2h6o_event.h` 一致（否则说明双侧头文件不同源）。


### 5.5 卸载
```bat
fltmc unload C2H6O
sc delete C2H6O
```
卸载后检查：`fltmc filters` 无 C2H6O；`C:\Windows\System32\drivers\C2H6O.sys` 已删除；
`setupapi.dev.log` 无新增错误。

### 5.6 Windows CI 首跑预期错误（**预期内，不是缺陷**）

首次在 Windows + WDK 编译/运行本仓库代码时，大概率遇到下面几类错误。先按此表定位，不要急着改代码：

| # | 现象 | 根因 | 正确处理 |
|---|---|---|---|
| 1 | `C2664`：`FltCreateCommunicationPort` 参数不匹配 / 回调函数指针类型不符 | WDK 版本间回调签名用 `_In_opt_ PVOID` 与 `PVOID` 的 SAL 标注差异；`PFLT_PORT_CONNECT`/`PFLT_PORT_DISCONNECT`/`PFLT_PORT_MESSAGE` 的 typedef 随 WDK 版本微调 | 以本机 WDK 的 `fltKernel.h` 声明为准调整形参；**不要**用强转掩盖（强转会让调用约定错误变成运行时蓝屏） |
| 2 | `FltSendMessage` 返回 `STATUS_INVALID_PARAMETER`，或发送后用户态收不到完整记录 | 该 API 的 `ReplyLength`/`OutputBuffer` 语义：第 5 个参数是**回复缓冲**，第 6 个是**回复长度指针**（入参给容量、出参给实际）。只发不收时应传 `NULL` + `NULL`，传 `&length` 会被当成"要回复" | 本仓库 `C2H6OSendEvent` 已按"无回复"写：`FltSendMessage(..., NULL, &timeout)`；若 WDK 报参数错误，先核对第 5/6 参数是否都被误传 |
| 3 | `LNK2019` / `LNK2001`：`FilterConnectCommunicationPort` 未解析，或加入 `fltlib.lib` 后内核项目出现库冲突 | **`fltlib.lib` 是用户态库**（`FilterConnectCommunicationPort`/`FilterGetMessage` 只能在用户态 exe 里用）；内核驱动链接的是 WDK Minifilter 默认库（`FltMgr.lib` 由项目属性带入），两者不能混在同一个项目里 | 用户态 `c2h6o-consumer.exe` 项目：**同时加入** `driver/c2h6o_port_client_win.c`、`driver/c2h6o_sha256.c` 并链接 `fltlib.lib`；内核 `C2H6O.sys` 项目：**不要**加 `fltlib.lib`。注意顺序：用户态项目里 `fltlib.lib` 放在 `kernel32.lib` 之后即可，无需与 `ntoskrnl.lib` 比较（内核项目根本没有 `ntoskrnl.lib` 的直接引用） |
| 4 | 把 `FilterConnectCommunicationPort` 当 NTSTATUS 判断（`if (hr == STATUS_SUCCESS)` 永远不成立/编译告警） | 该 API 返回 **HRESULT**（`S_OK` = 0），不是 NTSTATUS；`ERROR_FILE_NOT_FOUND` 需用 `HRESULT_FROM_WIN32()` 比较 | 本仓库 `port_client_win.c` 已用 `map_hresult()` 统一映射；排障时打印 `HRESULT` 的十六进制值 |
| 5 | 用户态收到的事件长度对不上（`ReplyLength` 校验失败） | `ReplyLength` 是**含 `FILTER_MESSAGE_HEADER` 的总长度**，不是事件体长度；不同 WDK 的 header 对齐可能变化 | 用 `sizeof(FILTER_MESSAGE_HEADER) + sizeof(C2H6OEvent)` 校验；若 WDK 结构变化，改这一处即可，不要按固定数字 912 硬比 |
| 6 | consumer 在 `FilterGetMessage` 上**永久阻塞**、驱动卸载后不退出（旧 `INFINITE` 策略） | `INFINITE` + 没有取消机制，驱动失效时客户端无法感知 | **已改为策略 A**：默认 5s 超时（`C2H6O_PORT_DEFAULT_TIMEOUT_MS`）；超时后调用 `c2h6o_port_client_probe()` 做零长度探测（Windows 实现为 `FilterSendMessage(handle, NULL, 0, NULL, 0, &bytes)`；`FilterGetMessage` 不接受 0 长度缓冲）——句柄失效则按正常 EOF 退出，存活则继续等待。`timeout_ms=0` 仍表示无限等待，只留给显式需要的调用方 |

另有两个**环境类**预期问题（非代码）：
- `FilterConnectCommunicationPort` 返回 `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`：驱动没加载或端口没建——回去查 `fltmc filters` / `DriverEntry` 是否调用 `C2H6OPortCreate`。
- 返回 `ERROR_ACCESS_DENIED`：用户态进程不是管理员，或会话隔离（服务会话 vs 交互会话）。

---

## 6. 回执模板（Windows 侧跑完必须回填）

```yaml
# C2H6O Windows 测试机回执
testbed:
  hostname:            # 机器名/别名
  os_version:          # 如 Windows 11 24H2 (26100.x)
  secure_boot:         # enabled / disabled；若走 db 注册请注明
  hvci_memory_integrity:  # on / off
toolchain:
  visual_studio:       # 如 VS 2022 17.14
  wdk_version:         # 如 10.0.26100.6584
  sdk_version:         # 必须与 wdk build number 一致
build:
  configuration:       # Debug / Release
  platform:            # x64
  result:              # success / failed
  warnings:            # 逐条列出（含 C2220/C4100 等）
  log_path:            # 构建日志绝对路径
signing:
  method:              # test-pfx / 无（未签名）
  verify_output:       # signtool verify 关键行
  testsigning_state:   # Yes / No（事后是否已复原）
load:
  fltmc_filters:       # 粘贴 C2H6O 那行（含 Altitude 与 Frame）
  fltmc_instances:     # 粘贴实例列表
  sc_query:            # STATE 行
  load_result:         # success / failed + 错误码
event_channel:
  port_connect:        # success / failed
  sample_event_recv:   # 是否收到 seq=1（当前预期：无法验证）
unload:
  unload_result:       # success / failed
  residue_check:       # 驱动文件/服务项/日志残留
stability:
  bsod:                # none / 有（附 dump 文件名与 bugcheck code）
  uptime_hours:        # 观察时长
sandboxie:
  orchestration_result:  # 见第 7 节，当前无法验证
notes:                 # 任何异常现象（含随机卡顿、资源占用）
```

**回执判定规则**：
- 构建有 warning 不等于失败，但必须逐条列出；新增 warning 需说明原因。
- 加载失败时**不要**反复重试或改安全策略"让它过"——先取 `setupapi.dev.log` 与 `!analyze -v` 结果。
- 出现 BSOD：立即停止后续用例，保留 dump，回到 `clean-wdk` 快照。

---

## 7. 明确未验证项（本仓库无任何证据）

| 项 | 当前状态 | 阻塞原因 |
|---|---|---|
| **Sandboxie Plus 编排在 Windows 侧的实际行为** | 未验证，0 证据 | 只有调用说明（`sandbox/sandboxie-invocation.md`），无编排器实现 |
| **驱动加载/卸载稳定性** | 未验证 | 本机无 WDK、无 `cap_sys_module`，驱动从未被编译过；`DriverEntry` 故意未实现过滤注册 |
| **事件通道在高负载下的丢包率** | 未验证 | 通道未实现；背压只有字段定义（`c2h6o_stats`），无实现 |
| Altitude `321000` 是否与现网其他产品冲突 | 未验证 | 依赖微软最新分配表与测试机 `fltmc` 实测 |
| HVCI 开启场景下的加载行为 | 未验证 | 需测试机实测（预期：必须测试签名，未签名直接拒绝） |
| 多 minifilter 叠加时的顺序/稳定性 | 未验证 | 需在装有其他 AV/EDR 的机器上测，风险高，建议单独机器 |

> 结论：**本文所有步骤都是"待执行说明书"，不是"已验证流程"**。任何"应该可以"的表述都不构成结论，
> 只有第 6 节回执才算证据。
