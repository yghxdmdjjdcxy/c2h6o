# 生产路径覆盖审计

> 审计日期：2026-11-15  
> 审计对象：`c2h6o/` 当前仓库（未新增功能、未改测试）  
> 审计目的：支撑「继续投入 Windows 测试机 / 降级为纯用户态分析器 / 暂停」的决策，不是让项目看起来更完整。

## 审计结论（先给结论）

**当前形态不具备上生产条件。**

> **本审计日期 2026-11-15，决定：走 B，降级为离线事件分析器。**
>
> 本审计中的 A 路径（Windows 驱动/采集）内容保留为未来选项，不代表当前承诺；B 形态下不启动驱动、沙箱、消毒、回滚或实时 UI 接线。

- 任务指定的 **11 项能力**中，生产路径端到端可用项为 **0/11**。
- Linux 侧有可复现证据的是：攻击链判定、启发式评分、v2 命令行编解码、SHA-256 向量、端口模拟、
  事件协议 L1/L2；这些证据全部来自 **合成 JSONL、`port_sim` 模拟端口或本机编译**，
  没有一条来自 Windows 驱动真实采集。
- Windows 驱动：`DriverEntry` **未注册 filter、未注册回调、未创建端口**；当前真实事件产量为 **0 条**。
- 扫描、沙箱、消毒、回滚、UI 接线：**0 实现或仅文档/占位**。
- 证据完整性（seq 缺口 / `dropped_total`）：协议有字段，**引擎和驱动都没有实现检测**。

`make -C c2h6o test` 当前 **8 段全绿、攻击链回归 10/10**。这只证明"用户态逻辑在合成输入上自洽"，
不能证明 C2H6O 能在 Windows 上采到一条真实事件，更不能证明它能做 AV 产品。

---

## 1. 能力覆盖矩阵

状态口径（避免模糊词）：

- ✅ **有可复现证据**：本机命令跑过，结果可复现。
- ⚠️ **仅部分验证**：只验证了链路的一段，或只编译不运行。
- ❌ **零实现 / 零证据**：没有代码，或代码从未在目标环境运行。

阻塞类型：`采集` / `Windows-WDK` / `外部组件` / `产品设计` / `发布`。

| 能力 | Linux 验证状态 | 生产路径状态 | 阻塞类型 | 缺失环节 |
|---|---|---|---|---|
| 攻击链判定 | ✅ 10/10 回归通过（4 良性 + 5 恶意 + 1 压力）；`--explain` 可逐事件看阶段与候选 | ❌ 只在合成 JSONL 上跑过；Windows 无运行记录，真实事件 0 条 | 采集 / 数据 | 真实事件流；真实样本与 ground truth；seq 缺口校验 |
| 启发式评分 | ✅ 7 个特征、原始分、`--explain`；10 例回归覆盖 benign/malicious/stress | ❌ 7/7 特征都依赖采集端字段/事件；驱动当前产 0 条事件 | 采集 / 数据 | 驱动事件到特征的映射；真实数据校准；`unsigned_image` 的可信来源 |
| 扫描引擎（ClamAV） | ⚠️ 只有 `scanner/src/clamav_adapter_stub.c`，`scan()` 固定返回 `C2H6O_SCAN_ERROR`；仅做过编译检查 | ❌ 0 次真实扫描；无 `clamd`/`libclamav`、无病毒库、无调度 | 外部组件 | ClamAV 后端、病毒库更新、扫描队列、结果归一与超时处理 |
| 沙箱编排（Sandboxie） | ❌ 只有 `sandbox/README.md` 与 `sandboxie-invocation.md` 两份文档；无编排代码 | ❌ 0 次 Sandboxie 运行；0 个盒创建/投样/取证据记录 | Windows-WDK / 外部组件 | Windows 编排器、盒生命周期、样本投放通道、证据导出 |
| 事件采集 | ⚠️ L1 协议布局、L2 解码/管线、`port_sim` 模拟端口有测试；驱动未产事件 | ❌ 驱动 `DriverEntry` 明确不注册 filter/回调/端口；真实事件 0 条 | Windows-WDK | `FltRegisterFilter`、回调注册、事件环、背压/丢弃计数、卸载顺序 |
| 命令行检测 | ✅ v2 `command_line_digest[256]` + `command_line_hash[32]` 编解码与 hash 路径有测试 | ❌ 驱动从未填充命令行；进程回调只有空骨架，work item 未采集/未验证 | Windows-WDK | 进程命令行来源、PASSIVE work item 实际投递、截断标志、真实命令样本 |
| SHA-256 / IRQL | ✅ FIPS 已知向量通过（空串/`abc`/56B）；栈实测 240 + 384 ≈ 624 字节 | ❌ 未在 WDK/MSVC 编译；IRQL 只有注释约束，0 次内核运行/压力测试 | Windows-WDK | WDK 编译、MSVC 栈复测、IRQL 分层实测、work item 并发/卸载测试 |
| 通信端口 | ✅ `port_sim --listen` + `fltport` 端到端通过（2 条记录、`chains=1/1`）；超时策略 A 通过（6.5s 保持连接） | ❌ Windows 客户端未编译；驱动端口未创建；`c2h6o-consumer-win.exe` 是 mingw 命名管道版，不是 fltport 版 | Windows-WDK | `.vcxproj`、MSVC 编译 `port_client_win.c`、`FltCreateCommunicationPort` 接线、Windows 实机连通 |
| 消毒 | ❌ 0 行实现；仓库内无 quarantine/remove/restore 逻辑 | ❌ 0 次消毒动作 | 产品设计 / 代码 | 隔离区、样本处置、可恢复删除、审计留痕 |
| 回滚 | ❌ 只有 `docs/rollback-design.md` 与 `scripts/rollback.md` 文档；无运行时回滚代码 | ❌ 未做过 Windows 驱动/服务卸载回滚验证；无系统还原点集成 | 产品设计 / 发布 | Windows 卸载验证、快照/还原点编排、回滚验收自动化 |
| 攻击链 UI | ❌ `ui/index.html` 是硬编码样例；页面明示"未连接引擎"，无 `fetch` | ❌ 0 次真实数据渲染；引擎也没有 JSON 输出 | 产品设计 | 引擎 JSON schema、前后端接线、案件/证据展示 |
| 证据完整性（seq 缺口 / 丢弃计数） | ❌ 无测试；`c2h6o_stats.dropped_total` 只有字段定义；引擎不检查 seq 缺口或 dropped | ❌ 驱动不维护环/不计数；consumer 不告警 | 采集 / Windows-WDK | 事件环、`dropped_total` 上报、consumer "证据不完整"标记、缺口测试 |
| 结果导出 / 报告 | ❌ 仅 stdout 文本；无 JSON/CSV/SARIF；UI 用硬编码数据 | ❌ 无机器可读报告，无法对接工单/SIEM | 产品设计 | 稳定输出 schema、报告导出、字段脱敏 |
| 签名 / 部署 | ❌ 只有 INF 模板与流程文档；无签名产物、无正式 altitude | ❌ 无签名、无安装/卸载验收、无发布通道 | 发布 | 官方 altitude、代码签名、安装包/回滚、Partner Center/组织流程 |

### 1.1 矩阵读数

- **算法层不是当前瓶颈**：评分、链判定、codec、SHA 都有可复现的 Linux 测试。
- **瓶颈在"从 Windows 内核拿到第一手事件"**：没有真实事件，后面的评分/链/UI 都只是空转。
- **"测试全绿"容易造成错觉**：10/10 回归的输入是 `tests/chains/**/events.jsonl`，不是驱动产出。
- **安全产品能力缺口是成体系的**：采集、扫描、隔离、处置、回滚、报告六条线都没有生产级闭环。

---

## 2. 生产路径最小闭环

这里定义的是**"能证明链路跑通"的最小闭环（MVP-0）**，不是"能当 AV 卖"的最小产品。两者差距见 2.3。

### 2.1 必须实现的最小驱动功能（MVP-0）

**必须采集（只采元数据）：**

| 事件 | 字段 | 用途 |
|---|---|---|
| `process_start` | pid / ppid / 映像路径 / 命令行 digest + 全文 hash / 时间戳 | 执行阶段；`vssadmin` 等 impact 命令识别；进程树 |
| `file_write` | pid / 完整路径 / 时间戳 | collection 阶段；系统目录写入特征 |
| `file_delete` | pid / 完整路径 / 时间戳 | 删日志弱信号；卷影/恢复点破坏的 impact 判定 |
| 传输元数据 | `seq` / `dropped_total` / 环容量 | 证据完整性；缺口可见 |

**必须接线：**

1. `FltRegisterFilter` 取得 filter handle；
2. 注册 `IRP_MJ_CREATE` / `IRP_MJ_WRITE` / `IRP_MJ_SET_INFORMATION` 的元数据回调；
3. `PsSetCreateProcessNotifyRoutineEx` 注册进程创建回调（PASSIVE 读命令行）；
4. `C2H6OPortCreate` 创建 `\C2H6OEventPort`；
5. `FltStartFiltering` 开始过滤；
6. `DriverUnload`：断端口 → 等在飞回调归零 → 注销 → 释放。

**必须不采集 / 不做：**

- 不读文件内容、不读内存、不抓网络载荷；
- 不修改/阻断 I/O，不做自我保护、反卸载；
- 不采集注册表值内容（MVP-0 连 registry 事件都不采）；
- 不做签名验证的"结论"——没有可靠验签时不要把 `unsigned=false` 当成"已签名"（见第 4 节）；
- 不在生产机加载未签名/测试签名驱动。

**MVP-0 的验收边界：**

- 用**合成事件序列**（例如现有 `vssadmin-shadow-delete` 样本）从驱动端口送到 consumer；
- 断言 `summary valid=1 v2=1`、`exception.impact`、`chains=1/1`；
- 这只能证明"驱动→端口→consumer→engine"链路通，**不能证明真实恶意样本可检出**。

**MVP-0 明确检测不到：**

- 服务安装/注册表持久化（没有 service/registry 事件）；
- 网络外联（没有 network_connect）；
- 未签名映像（没有 image_load + 验签）；
- 提权（没有 privilege_change）；
- 绝大多数需要 3 阶段/高可疑阶段的链。

### 2.2 必须接入的最小外部组件

| 组件 | MVP-0 是否必需 | 说明 |
|---|---|---|
| Windows 测试机 + WDK | **必需** | 驱动只能在这里编译/加载；Linux 无 WDK、无 `cap_sys_module` |
| 隔离测试 VM / 快照 | **必需（跑真实样本时）** | 防蓝屏/样本逃逸；快照是回滚前提 |
| Sandboxie Plus | **非必需（合成事件阶段）**；跑真实样本时必需或等效隔离 | 当前只有调用文档，0 编排代码；它不能替代测试 VM 快照 |
| ClamAV | **非必需**（如果产品定位是行为检测） | 当前 stub 固定 `ERROR`，接进来才有静态扫描；不接则明确"无文件扫描能力" |
| UI / 报告前端 | 非必需 | 可用 `--explain` 文本先验收 |
| 外部数据库/消息队列 | 非必需 | MVP-0 单机单 consumer 足够 |

**结论**：MVP-0 的最小外部依赖是 **Windows 测试机 + WDK + 隔离快照**；
Sandboxie 和 ClamAV 都可以先砍，但砍掉 Sandboxie 意味着不能安全跑真实恶意样本，
砍掉 ClamAV 意味着产品不能宣称"扫描/杀毒"。

### 2.3 可以砍掉的功能（按"是否影响首个闭环"排序）

| 功能 | 可否砍 | 砍掉的代价 |
|---|---|---|
| 攻击链 UI | **可直接砍** | 不影响检测；验收用 `--explain` 文本 |
| ClamAV / scanner | **可砍** | 失去静态扫描；行为检测仍可独立成立 |
| Sandboxie 编排 | **合成阶段可砍；真实样本不可砍** | 真实恶意样本没有隔离，风险不可接受 |
| 消毒 | **可砍（但产品定位必须改）** | 只能检测/取证，不能清除；不能叫 AV |
| 回滚自动化 | **可砍（保留人工快照回滚）** | 测试机恢复靠快照/人工，不能承诺自动恢复 |
| 网络采集 | **MVP-0 可砍** | 失去 `net.egress` 特征与 exfiltration 阶段 |
| 服务/注册表采集 | **MVP-0 可砍** | 失去 persistence 阶段，链判定能力大幅下降 |
| 未签名映像验签 | **MVP-0 可砍** | 失去 `unsigned.image` 特征；且要明确"未采集 ≠ 已签名" |
| v1 回放兼容 | **B 形态下保留** | 离线回放需要读取历史 v1 日志；若未来启动 A 路径，再定废弃日期 |
| 多用户/多租户/权限体系 | 可砍 | 单机分析器不需要 |

---

## 3. 决策建议

### A. 接 Windows 测试机继续推进

#### A.1 需要的机器与工具链

| 项 | 要求 |
|---|---|
| OS | Windows 10 **21H2 或更新** / Windows 11，**x64**；专用测试机或测试 VM，不加入生产域 |
| 权限 | 本地 Administrators；能改启动配置、加载驱动、执行 `fltmc` |
| 快照 | 装完 VS+WDK 后建 `clean-wdk` 基线快照；每次加载驱动前可一键复原 |
| Secure Boot | 路径 1：关闭 Secure Boot 后开 `testsigning`；路径 2：保留 Secure Boot + 自签证书导入 UEFI **db**（MOK 是 Linux 机制，Windows 不适用） |
| VS / WDK | 组合 B：VS 2022 17.x + WDK **26100.6584**（SDK build 必须与 WDK 一致）；组合 A：VS 2026 + WDK **28000.2526** |
| 建议配置 | 仓库未定义 CPU/RAM 下限；VS+WDK 构建建议至少 4 vCPU / 16 GB，属工程建议，不是实测门槛 |
| 网络 | 隔离网段；样本/证据通过受控通道进出 |

#### A.2 首跑大概率遇到什么

按当前代码，**首跑很可能停在构建，而不是运行**：

1. 仓库没有 `C2H6O.vcxproj`；Windows 侧必须先建 Driver/Empty WDM 或 Minifilter 工程。
2. `c2h6o_driver.c` 从未在 WDK 编译：`ExInitializeWorkItem` 单参 worker、`ExAllocatePoolWithTag(NonPagedPoolNx)`、`PS_CREATE_NOTIFY_INFO` 回调/SAL 签名都可能要按本机 WDK 调整。
3. `FltSendMessage` 的第 5/6 参数（回复缓冲/回复长度）容易传错；`ReplyLength` 含 `FILTER_MESSAGE_HEADER`，不能按 912 硬比。
4. `fltlib.lib` 只能进用户态项目；内核驱动项目不要链接它。`c2h6o_port_client_win.c` 还没进任何 MSVC 工程。
5. 就算编译通过，`DriverEntry` 不调用 `FltRegisterFilter` / `C2H6OPortCreate` / `FltStartFiltering`，**加载后 0 事件、端口不存在**；consumer 会得到 `ERROR_FILE_NOT_FOUND`。
6. 开测试签名/装 INF/加载驱动可能触发蓝屏或 `setupapi.dev.log` 错误；必须靠快照回滚，不能在共享机重试。
7. Altitude `321000` 未正式分配；与其他 filter 冲突时表现为加载顺序随机。
8. 没有真实样本集与 ground truth；首跑只能拿合成事件验收链路。

#### A.3 代价

- 一台可反复快照的 Windows 测试机（或 VM）+ Windows/WDK 许可；
- 一个能写 WDK 驱动、会看蓝屏转储的 Windows 工程师；
- 安全评审/测试机使用授权；正式发布还要签名与官方 altitude；
- 至少四段闭环：**工程与编译 → 驱动接线 → 事件采集 → 端到端验收**，每段都可能循环。
- 不能从 Linux 侧给出可靠工时；任何"几天完成"的估计都没有证据支撑。

#### A.4 收益

- 唯一能拿到真实事件、验证 IRQL/端口/驱动稳定性的路径；
- 只有走完 A，才谈得上"端点检测"；否则永远是离线分析器。

---

### B. 降级形态：只保留用户态引擎 + JSONL 回放

#### B.1 产品定位

**"离线事件审计 / 攻击链规则验证器"**，不是 AV、不是 EDR、不是实时防护。

输入是外部采集器导出的 JSONL（或历史 v1/v2 二进制回放）；输出是评分、阶段、链判定与 `--explain` 文本。
数据采集、样本执行、隔离、清除、回滚全部由上游/人工负责。

#### B.2 保留什么

- 启发式评分（7 特征、原始分、可解释 `rationale`）；
- 攻击链判定（三条件 + 两例外，10 例回归可复现）；
- v2 编解码与 hash 关联（可用于分析外部导出的二进制记录）；
- `port_sim`/`fltport` 模拟器（用于联调 consumer，不冒充内核）；
- 现有 Linux 测试体系（8 段，10/10）。

#### B.3 放弃什么

- 驱动采集、Windows 内核验证、IRQL/端口实测；
- ClamAV 扫描、Sandboxie 隔离、消毒、自动回滚；
- UI 实时接线（可保留静态报告或后续另做）；
- 任何"实时/阻断/终端防护"的产品承诺。

#### B.4 代价与限制

- **成本低**：不需要 Windows 测试机、不需要 WDK、不需要签名；当前仓库已经能跑。
- **上限明确**：没有采集就没有新证据；分析质量完全取决于上游 JSONL 的完整性与字段可信度。
- 上游如果丢事件/漏字段/错标 `unsigned`，引擎无法自行发现；当前也没有 seq 缺口告警。
- 不能跑真实恶意样本，不能清除，不能回滚系统；不能作为合规意义上的 AV 产品。
- 适合：规则开发、取证复核、教学/演练、对已有 EDR 导出日志做二次分析。
- 不适合：宣称"防病毒/实时防护/自动处置"。

#### B.5 选择判据

| 如果你的目标是… | 选 |
|---|---|
| 真实端点采集、实时检测、后续可能阻断 | **A**（没有捷径） |
| 演示攻击链判定、验证规则、分析已有日志 | **B** |
| 近期要交付"能用的 AV" | **A + 大幅补功能**；当前形态两者都不满足 |
| 只想冻结当前成果、避免 Windows 投入 | **B + 明确降级定位** |

**建议**：先按 B 冻结产品定位与规则，只有在明确需要"实时端点采集"时才启动 A；
不要用 A 的驱动骨架去假装生产可用，也不要用 B 的分析器去宣称 AV 能力。

---

## 4. 不可逆点

| 决策 | 现在状态 | 状态（B 形态） | 为什么现在定 | 以后改的代价 |
|---|---|---|---|---|
| **协议 v2 = 912 字节定型** | `sizeof(C2H6OEvent)=912`，`digest@624`、`hash@880`，static_assert 锁死 | **保留，作为设计参考**；当前仓库只做编解码/回放，不部署驱动 | 驱动尚未部署；现在加字段/改语义成本最低 | 若未来部署后改布局要出 **v3**，双端解码/迁移/旧日志兼容 |
| **事件 kind 枚举 0..9** | 显式赋值 + 首尾断言；新增 kind 会改变 ABI 语义 | **保留，作为设计参考**；当前判定表按 0..9 读取 | 采集端与判定表已按 0..9 写死 | 新增 kind 要 v3 + 双端升级；旧 consumer 会拒或误判 |
| **v1 废弃日期（原 2027-02-15）** | 原定 2027-02-15；B 形态下不设硬废弃 | **若未来启动 A 路径再启用**；当前不是硬承诺，v1 回放保留 | 当前 B 形态依赖历史日志回放；现在不必为 A 设截止日 | 若启动 A，需重新定废弃日期并评估旧日志支持窗口 |
| **Altitude `321000` 是占位** | INF 已填，微软 Allocated Altitudes 表未正式分配 | **仅设计占位，未申请**；当前无安装产物 | 一旦有安装基座，改 altitude 影响加载顺序/冲突 | 必须向微软申请正式值；已部署环境要迁移 |
| **驱动架构：minifilter 观察者** | `DriverEntry` 未接线；当前只是设计稿 | **仅 A 路径约束，当前不生效** | 接线即承诺 minifilter 架构；换 ETW/WFP/用户态采集是重写 | 驱动、端口、IRQL、卸载逻辑全部重做 |
| **只观察、不阻断** | 当前无阻断/无消毒/无回滚 | **当前形态仍有效**；离线分析器不承诺阻断 | 如果产品承诺"防病毒/阻断"，当前架构不满足 | 加阻断要重新做同步/死锁/性能/回滚设计，风险等级跳升 |
| **`unsigned_image` 是布尔，无 unknown 三态** | `flags` 只有 `UNSIGNED_IMAGE`；`false` 同时可能是"已签名"或"未检查" | **仅 A 路径采集约束**；当前 JSONL 输入仍沿用该布尔语义 | 一旦开始采集，错误语义会进入历史证据 | 要区分三态需 v3 或旁路字段；旧记录无法追溯 |
| **命令行 digest 256 / hash 32 的边界** | v2 只存前 256 字节 + 全文 hash | **当前形态仍有效**；作为输入格式兼容约束保留 | 长命令（`powershell -enc`、长 URI）无法还原全文 | 要全文需 v3/驱动侧摘要；旧记录只能靠 hash 关联 |
| **服务名/INF 身份** | `C2H6O`、`C2H6O.sys`、INF 模板 | **仅 A 路径约束**；当前无安装/服务产物 | 安装后服务名/路径成为系统状态 | 改名要迁移服务项/注册表/卸载逻辑 |
| **命令行的数据与隐私策略** | 采集命令行 digest/hash；可能含路径、口令、URL | **当前形态仍有效**；输入 JSONL/回放仍可能含敏感命令行 | 一旦采集即产生敏感数据；合规/留存策略不能事后补 | 需在部署前定保留期、访问控制、脱敏/删除流程 |

---

## 5. 审计证据（本机可复现）

```bash
# 8 段测试：当前全绿
make -C c2h6o test
# → 回归 10/10；pipeline / v1 smoke / layout / codec hash / SHA / fltport / timeout 全 PASS

# 驱动未接线：DriverEntry 明确不调用 filter/port
grep -n "DriverEntry" -A 20 driver/c2h6o_driver.c

# 扫描只有 stub，固定返回 ERROR；本机编译通过（无业务行为）
gcc -std=c11 -Wall -Wextra -Wpedantic -c scanner/src/clamav_adapter_stub.c \
  -I scanner/include -o /tmp/c2h6o-scan-stub.o
sed -n '1,40p' scanner/src/clamav_adapter_stub.c

# 沙箱/回滚只有文档，无编排/回滚代码
find sandbox scripts docs -type f | sort

# UI 硬编码，无 fetch
grep -n "硬编码\|未连接引擎\|fetch" ui/index.html ui/README.md

# Windows CI 是占位：只打印 TODO，不编译
cat .github/workflows/windows-driver.yml

# 生产产物：只有 mingw 用户态 exe；无 C2H6O.sys
find . -name '*.sys' -o -name '*.vcxproj'
```

补充事实：

- `c2h6o-consumer-win.exe` 是 **mingw 交叉编译的命名管道版**；`_MSC_VER` 下的 fltport 分支没有被这个产物编译进去。
- `c2h6o_port_client_win.c` 从未在 Windows 编译；mingw 缺 `fltlib.h`，这是已记录的预期失败，不是可绕过的问题。
- `driver/c2h6o_driver.c` 的 work item 骨架从未在 WDK 编译；`C2H6OSendEvent` 也未被任何真实回调调用。
- `docs/threat-model.md` 已明确"不承诺实时阻断/对抗规避"；本审计与该边界一致。

---

## 6. 停止点与决策

审计到此为止。**决策已定：走 B，降级为离线事件分析器。**
当前仓库冻结为用户态分析引擎 + JSONL/二进制回放；不启动驱动、沙箱、消毒、回滚或实时 UI 接线。

- **当前形态**：评分、阶段映射、链判定与 `--explain` 可用；输入由外部采集器或历史日志提供。
- **不承诺**：实时采集、阻断、消毒、回滚、AV/EDR 产品能力。
- **A 路径**：仅保留为设计参考；若未来启动，需重新评估第 2 节 MVP-0 与第 4 节约束，而不是沿用当前承诺。

在 B 形态下，不应把当前仓库描述为"可上生产的 AV"或"实时防护产品"。
