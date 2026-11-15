# 特征精度审计（Feature Precision Audit）

> 目的：把引擎里每一条"字符串匹配"规则摊开，标出**过宽风险**与**建议**。
> 本文件按轮次累积：修法 1（`impact.shadow_copy` 收窄）→ 协议 v2 + 全文 hash →
> F-02 `write.system_path` 段边界 → F-07 日志删除弱信号。每条都留"改前/改后"可追踪。
> 代码位置：`engine/src/features.cpp`（判定原语）、`engine/src/score.cpp`（加权）、
> `engine/src/chain.cpp`（阶段映射）、`engine/src/main.cpp`（调试格式解析）。

## 0. 单位约定（全仓库统一）

**所有特征分值一律用"原始分"整数**（`+5 / +10 / +15 / +20 / +25 / +30`，总分 0..100）。
判定阈值（`benign<30`、`malicious>=70`、链 `>=40`）直接与原始分比较；
归一化**只在展示层做一次**（置信度/百分比），不参与任何判定。
审计表、`--explain` 输出、`ScoreConfig` 字段统一使用该单位，不再出现 0..1 权重表述。

`--explain` 的两个分数口径（不要混用）：
- `feature_score`：**整批事件**的原始分，含 weak 弱信号（末尾标 `(不计入 chain_score)`）。
- `chain_score`：**最高候选链**的强特征原始分，不含 weak；没有候选链时为 0。
  它才是阶段判定/例外规则实际比较的值；`feature_score` 只用于展示整批可疑程度。

## 0.1 风险分级定义

| 等级 | 含义 | 判据 |
|---|---|---|
| **HIGH** | 单个常见良性输入即可误命中，直接改变判定 | 任意位置子串，且词元在正常路径/命令里普遍存在 |
| **MEDIUM** | 需要特定场景组合才误命中，或只影响分数不影响阶段 | 多 token 组合、或命中后仅 +分不产阶段 |
| **LOW** | 误命中面极窄，或命中本身即强证据 | 精确路径/设备前缀、布尔标记、精确枚举 |

## 1. 特征级规则

| ID | 特征名 | 匹配方式 | 匹配对象 | 过宽风险 | 建议 |
|---|---|---|---|---|---|
| F-01 | `unsigned.image` | **精确**（布尔标记） | `Event.unsigned_image` | **LOW** | 保持。但标记由采集端给出，引擎不做验签；采集端漏标即漏检，需在驱动侧补签名的**事实**而非结论 |
| F-02 | `write.system_path` | **目录前缀 + 段边界**（v2026-11-15 已收窄） | `Event.object`（路径） | **MEDIUM** | 已按 §2 实施段边界；残余风险是"合法写入系统目录"（如 ProgramData 配置）仍会命中，属语义层问题，需按子树细分 |
| F-03 | `net.egress` | **精确**（事件类型） | `Event.kind == kNetworkConnect` | **HIGH**（语义上） | 任何出站连接都 +15，浏览器样本已靠分数门槛压住。建议后续按目标分档：外网非白名单/非常见端口才计分 |
| F-04 | `persist.service` | **精确**（事件类型） | `Event.kind == kServiceInstall` | **MEDIUM** | 合法安装器也会装服务。建议区分"用户目录下的服务二进制"与"Program Files 签名二进制" |
| F-05 | `priv.change` | **精确**（事件类型） | `Event.kind == kPrivilegeChange` | **MEDIUM** | 保持；原始分仅 +10，单独不足以成链 |
| F-06 | `impact.shadow_copy` | **多 token 组合 + 精确路径标记**（本轮已收窄） | `Event.object` / `Event.detail` | **LOW**（收窄后） | 已修；残余风险见 §3 |

## 2. F-02 `write.system_path`：9 个 marker 逐条评估（收窄前）

`features.cpp` **收窄前**的 marker 表（全部为"任意位置子串"，保留作历史对照）：

| # | marker | 命中示例（良性） | 风险 | 说明 |
|---|---|---|---|---|
| 1 | `\windows\system32` | 系统更新写 DLL | MEDIUM | 需要 `\` 分隔符；Unix 风格路径不会命中（双端语义不一致，见 §4） |
| 2 | `\windows\syswow64` | 32 位安装器 | MEDIUM | 同上 |
| 3 | `\windows\tasks` | 计划任务创建（常见于合法软件） | **HIGH** | 计划任务是持久化常用手法，但合法软件也用 |
| 4 | `\programdata\` | 任何把配置写到 ProgramData 的软件 | **HIGH** | 该目录是**公开可写**的常规位置，不是敏感目录 |
| 5 | `\start menu\programs\startup` | 启动项快捷方式 | MEDIUM | 命中即"开机自启"，值得看，但合法安装常见 |
| 6 | `\system32\drivers\` | 驱动安装（含合法） | MEDIUM | 与 1 重叠（`\windows\system32\drivers\` 会被 1 命中） |
| 7 | `/etc/` | Linux 侧配置写入 | **HIGH** | 正常 `apt install` 也会写 `/etc`（回归集 `benign/apt-install` 已覆盖） |
| 8 | `/usr/lib/systemd/` | 服务单元安装 | MEDIUM | 与 F-04 语义重叠 |
| 9 | `/boot/` | 内核/引导文件写入 | **LOW** | 罕见，且本身高可疑 |

**实施结果（本次已改，见 `features.cpp::is_system_path`）**：
- Windows 侧：`/` 归一为 `\` 后按**完整目录段**匹配（左边界为串首或 `\`，右边界为 `\` 或串尾）。
- POSIX 侧：只认**根目录**下的完整前缀（`/etc`、`/usr/lib/systemd`、`/boot`），
  因此 `/home/u/etc/passwd` 不再命中。
- 实测（单路径单事件）：

| 路径 | 收窄前 | 收窄后 |
|---|---|---|
| `C:\Users\x\my-programdata\a.txt` | 命中（中间子串） | **不命中** |
| `C:\ProgramData\evil.dll` | 命中 | 命中（合法语义位置） |
| `/home/u/etc/passwd` | 命中 | **不命中** |
| `/etc/shadow` | 命中 | 命中 |
| `C:/Windows/System32/x.dll` | 不命中（分隔符差异） | **命中**（归一化后） |
| `/boot/vmlinuz` | 命中 | 命中 |

**残余风险**：`\ProgramData` 仍是"合法软件也常写"的位置，段边界只能挡掉"名字里带 programdata"的误命中，
挡不掉"真写进 ProgramData"的良性行为。要彻底降风险必须按**子树/文件类型**细分（如只算 `.dll/.exe/.sys` 落盘），
这需要更多样本，不在本轮。

## 3. F-06 `impact.shadow_copy`：修法 1 前后对照

### 修法前（已废弃）
```cpp
// score.cpp（旧）
if (o.find("shadow") != npos || o.find("backup") != npos) ++n_shadowdel;
```
误命中实测：`D:\Backups\old\backup-2025.zip` 命中 → +30 → `impact` 阶段 →
`exception.impact`（阶段≥2 即豁免分数）放行 → 良性备份轮转被判成攻击链。

### 修法后（当前）
路径形态（大小写不敏感）：
- `system volume information` —— 卷影副本存储目录
- `harddiskvolumeshadowcopy` —— `\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopyN`
- `device\harddiskvolume` + `shadowcopy` 组合

命令行形态（`Event.detail`，**多 token 同时出现**）：
- `vssadmin` + `delete` + `shadow(s)`
- `wmic` + `shadowcopy` + `delete`
- `diskshadow` + `delete` + `shadows`
- `bcdedit` + (`recovery` \| `deletevalue` \| `/delete`)

配套改动（不改这里就没有"impact 阶段消失"）：
- `chain.cpp`：`file_delete` 不再无条件映射 `impact`，只有 `is_recovery_destruction(e)` 才映射；否则 `unknown`
- `chain.cpp`：破坏恢复能力的 `process_start`（携带该类命令行）映射为 `impact`，否则 `execution`
- `main.cpp`：调试格式补解析 `detail` 键（此前命令行形态根本无法被看到）

### 实测差分（同一批样本，未改 `events.jsonl`）

| 样本 | 修法前 | 修法后 |
|---|---|---|
| `stress/backup-cleanup` | feature_score=**30** / chain_score=**30**，stages=3，`exception.impact` → 成链（假阳性） | feature_score=**0** / chain_score=**0**，stages=2，`reject:stages=2<3,no_high_suspicion,chain_score=0<40` |
| `malicious/impact-ransom` | feature_score=30 / chain_score=30，stages=3，`exception.impact` | feature_score=**30** / chain_score=**30**，stages=3，`exception.impact`（**不变**，回归通过） |

### 残余风险（诚实记录）
1. ~~详情字段依赖~~ —— **v2 协议已解决**：`command_line_digest[256]` 进定长记录，超长置 `CMD_TRUNCATED`。
   剩余前提是**驱动侧真的填这个字段**；当前 Windows 内核分支尚未实现采集逻辑，
   因此生产环境能否识别 `vssadmin` 取决于驱动实现（本轮只保证协议与用户态通路）。
   调试回放（v1/v2 均可）与 Linux 模拟已验证该特征可用。
2. **未覆盖的破坏形态**：`cipher /w`（覆写空闲空间）、物理磁盘擦除、`fsutil usn deletejournal` 等未纳入，
   它们属于 impact 但不在本轮要求内 → 见 §5 待办。
3. **`bcdedit` 组合仍可能过宽**：`bcdedit /delete` 用于删除旧引导项是运维常规动作；
   命中后仍要靠阶段数与分数门槛兜底，单独一条不足以成链（原始分 +30，需 exception.impact 且阶段≥2）。

## 3.5 F-07 `file_delete → unknown` 的影响面与弱信号（已实现）

修法 1 之后，**普通 `file_delete` 不再产生任何阶段**（映射 `unknown`）。当前会落入 unknown 的删除场景：

| 场景 | 例子 | 现判定 | 风险 | 建议 |
|---|---|---|---|---|
| 备份轮转清理 | `D:\Backups\old\backup-2025.zip` | unknown | **正确**（修法 1 要解决的假阳性） | 保持 |
| 临时文件/缓存清理 | `%TEMP%\*.tmp`、浏览器缓存 | unknown | 低（正常行为） | 保持 |
| 用户文档删除 | `C:\Users\u\Documents\x.docx` | unknown | **中**：勒索软件删文档无 impact 阶段 | 后续加 `impact.mass_delete`（需单位时间计数） |
| 日志/审计删除 | `C:\Windows\System32\winevt\Logs\Security.evtx`、`/var/log/auth.log` | unknown | **中高**：典型反取证 | 见下方建议 |
| 影子/备份删除 | `System Volume Information`、`HarddiskVolumeShadowCopy` | **impact** | 无（已覆盖） | 保持 |
| 可执行文件自删 | 自身 `.exe` | unknown | 低 | 保持 |

**已实现（本轮）：`anti_forensics.log_delete` 弱信号**
- 判定：`kind == file_delete` **且** `is_log_path(object)` **且** 不属于 `is_recovery_destruction`
  （后者已是 impact，不重复计弱信号）。
- 覆盖范围：`...\Windows\System32\winevt\Logs\*.evtx`、`/var/log/*.log`（根目录限定）。
- 分值：**+5 原始分**，`FeatureHit.weak=true`；总分可见（例如删日志 → `feature_score=5`、`chain_score=0`），
  但**不产生阶段**（stage 仍是 `unknown`）、不计入高可疑阶段集合、
  **不参与链判定**（`chain.cpp` 在汇总链分时显式剔除 `weak`，防止 +5 把 35 分链推过 40）。
- 输出：`--explain` 打 `[weak] anti_forensics.log_delete  +5  (...)`；JSON 消费端同格式。
- 未做（仍待决策）：**批量删除** `impact.mass_delete`，必须带"窗口内 N 条"计数；
  单条删除永不计 impact，否则等于把修法 1 回退。
- 底线不变：**不要**把 `file_delete` 恢复成无条件 impact：`stress/backup-cleanup` 已证明代价。

## 4. 非特征类但影响精度的地方

| 位置 | 规则 | 风险 | 说明 |
|---|---|---|---|
| `main.cpp` `parse_line` | `kind` 字符串**精确**匹配 9 个值，其余→unknown | LOW | 拼错即静默降级为 unknown，调试时不易察觉；建议加 `--strict` 报未知 kind |
| `main.cpp` `unescape()` | 还原 `\\`、`\"` 等 JSON 转义 | MEDIUM | 仅调试格式使用；生产走二进制，不应再依赖文本转义 |
| `main.cpp` `unsigned` | 字面量 `"unsigned":true` 子串 | LOW | 仅调试格式；`true ` 带空格或键序变化会漏判——这正是生产改用 POD 位标记的原因 |
| `event_codec.cpp` | 定长记录校验 magic/version/size/kind | LOW | 边界输入已由 `tests/event_pipeline_test.py` 覆盖 4 类异常 |

## 5. 待办（按优先级，不在本轮范围）

1. ~~F-02 收窄~~ —— **已完成**（段边界 + POSIX 根目录约束）；残余风险见 §2。
2. ~~协议 v2~~ —— **已完成**（command_line_digest[256] + CMD_TRUNCATED；v1 向前兼容）；见 `docs/event-format.md`。
3. **impact 家族扩展**：`cipher /w`、磁盘擦除、`fsutil usb deletejournal`。
4. **F-03 分档**：目标地址白名单/端口分档，替代"有连接就 +15"。
5. ~~F-07 弱信号~~ —— **`anti_forensics.log_delete` 已实现**（+5 原始分、不产阶段、不入链）；
   剩余：`impact.mass_delete`（需窗口计数）。

## 6. 复核方式（可重复）

```bash
make -C c2h6o/engine all
python3 c2h6o/tests/run_regression.py            # 期望 10/10（含新增 vssadmin 样本）
c2h6o/engine/build/c2h6o-engine --explain c2h6o/tests/chains/stress/backup-cleanup/events.jsonl
c2h6o/engine/build/c2h6o-engine --explain c2h6o/tests/chains/malicious/impact-ransom/events.jsonl
```
