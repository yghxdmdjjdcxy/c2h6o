# 事件格式：v1（调试回放兼容）与 v2（设计参考协议）

> **B 形态说明**：本文是协议设计参考。当前仓库不部署 Windows 驱动；v2 作为定长事件格式与历史二进制回放的设计依据，不代表已经上生产。

## 一句话
生产路径传的是**定长 POD**，**v2 = 912 字节**；**v1 = 624 字节**保留为历史/调试回放的兼容格式。
字段布局唯一来源是 `driver/c2h6o_event.h`，由编译期 `static_assert` 强制，不靠人工约定。

## 为什么分两种格式

| 维度 | JSONL（调试夹具） | 定长二进制 POD（生产） |
|---|---|---|
| 传输位置 | 文件 / 测试夹具 | 内核通信端口 → 用户态 consumer |
| 长度 | 变长（每行不等） | 定长（v2 = 912，v1 = 624） |
| 解析成本 | 字符串扫描 + 转义还原 | 按偏移取值，零解析 |
| 转义问题 | 存在（Windows 路径 `\\` 必须还原） | **不存在**（原始字节） |
| 丢事件检测 | 靠 `seq` 缺口人工比对 | `seq` 缺口 + `c2h6o_stats.dropped_total` |
| 命令行 | `detail` 自由文本 | v2 的 `command_line_digest[256]`（截断并显式标记）+ `command_line_hash[32]`（全文 SHA-256） |
| 适用 | 回归测试、样例构造、故障复现 | 真实采集链路 |

内核侧不可能做 JSON 序列化：在文件系统回调里拼字符串既有分配开销，又可能阻塞 I/O。
**生产链路里没有 JSON，也没有 unescape。**

## 版本演进与兼容矩阵

| 版本 | 长度 | 命令行 | 状态 |
|---|---|---|---|
| v1 | 624 | 无 | 调试回放兼容。本仓库**已无 v1 生产者**（`port_sim`/`consumer` 均写 v2）；仅用于回放外部采集的历史记录 |
| v2 | 912 | `command_line_digest[256]` + `command_line_hash[32]` + `CMD_TRUNCATED` 位 | **设计参考协议**；B 形态下用于历史二进制回放，不部署驱动 |

`v1` 记录是 `v2` 布局的**严格前缀**（前 624 字节同构，`offsetof(digest) == 624` 由断言锁定），因此：

| 生产者 → 消费者 | v2 consumer | v1 consumer |
|---|---|---|
| v1 记录 | ✅ 正常解析（命令行视为空，`CMD_TRUNCATED=false`） | ✅ 正常解析 |
| v2 记录 | ✅ 正常解析 | ❌ **明确拒绝**：`unsupported_version`，不做 624 字节硬切 |
| version=3 | ❌ `bad_version` | ❌ `bad_version` |

### v1 的定位与废弃（B 形态：保留回放）
- **Windows 首版驱动只产 v2**。v1 **不是**"将来可能还有人用"的生产格式；该驱动本身仍属 A 路径设计稿。
- v1 分支**仅用于回放历史日志**：旧二进制采集文件、外部工具导出的 v1 记录。
- **B 形态下不设硬废弃日期**：v1 回放分支保留，`tests/v1_smoke_test.py` 继续作为唯一 smoke 测试；
  原 `2027-02-15` 仅作为**未来启动 A 路径时的候选日期**，需重新评审后再启用，不再是当前承诺。
- 废弃前**不改布局**，避免双端同时变更；v1 记录始终是 v2 的严格前缀。
- **v1 维护成本 = 1 个 smoke test**：`tests/v1_smoke_test.py`（一条 v1 记录能解码即过，不做链判定）。
  v2 跑全量 10 例回归；若未来启动 A 并废弃 v1，再删除该 smoke test 与 `event_codec` 的 v1 解码分支。

## 契约字段（`driver/c2h6o_event.h`）

记录头 8 字节 + 载荷：

| POD 字段 | 类型 | 偏移 | 对应 JSONL 键 | 说明 |
|---|---|---|---|---|
| `magic` | `uint32_t` | 0 | — | `0x43324836`（'C''2''H''6'） |
| `version` | `uint16_t` | 4 | — | 1 或 2；必须与 `size_bytes` 匹配 |
| `size_bytes` | `uint16_t` | 6 | — | 624（v1）/ 912（v2），用于自校验与帧定界 |
| `kind` | `uint32_t` | 8 | `kind`（字符串） | 枚举值 0..9，与 `EventKind` 对齐 |
| `flags` | `uint32_t` | 12 | `unsigned` / — | bit0 `UNSIGNED_IMAGE`；bit1 `CMD_TRUNCATED` |
| `seq` | `uint64_t` | 16 | `seq` | 单调递增；缺口 = 证据缺失 |
| `timestamp_100ns` | `uint64_t` | 24 | `ts`（毫秒） | POD 用 100ns，调试格式用 ms；`ms = 100ns/10000` |
| `pid` | `uint32_t` | 32 | `pid` | 主体进程 |
| `ppid` | `uint32_t` | 36 | `ppid` | 父进程 |
| `subject[64]` | `char[]` | 40 | `subject` | 定长，超长截断 |
| `object[520]` | `char[]` | 104 | `object` | 定长，超长截断（对齐 Windows 长路径上限） |
| `command_line_digest[256]` | `char[]` | **624** | `detail` | **仅 v2**；UTF-8，超长截到 255 字节并置 `CMD_TRUNCATED` |
| `command_line_hash[32]` | `uint8_t[]` | **880** | — | **仅 v2**；命令行**全文** SHA-256（未截断时也算），用于跨事件关联/去重 |

### 命令行截断的语义与边界
- 分析员必须能区分"命令行完整"与"命令行被截断"——否则会把"没看到"误当成"没发生"。
- v2 消费者把 `command_line_digest` 映射为内部 `Event.detail`，把 `flags` 的 bit1 映射为
  `Event.command_line_truncated`，把 `command_line_hash` 原样保留；`--explain` 会打印
  `[CMD_TRUNCATED]` 与 `hash=<64 hex>`。
- v1 解码时 `detail` 明确为空、`command_line_truncated=false`、hash 全 0，**不猜测**。

**256 字节 digest 的能力边界（设计边界，不是缺陷）**：
| 命令形态 | digest 是否足够 | 依赖 |
|---|---|---|
| `vssadmin delete shadows /all /quiet` | ✅ 完整 | — |
| `wmic shadowcopy delete` / `bcdedit /delete {...}` | ✅ 完整 | — |
| `diskshadow` 脚本式删除（`delete shadows ...`） | ✅ 典型形态可覆盖 | — |
| `powershell -EncodedCommand <base64>` | ❌ 只看到前缀 | **靠 `command_line_hash` 关联**（同命令同 hash；改一位即不同） |
| 超长 URI / 超长路径参数 | ❌ 只看到前缀 | 同上；需要还原全文必须回采集端 |
| 需要"全文语义"的检测（如解析 base64 参数） | ❌ 不在 v2 范围 | 驱动侧做摘要/额外字段，属于后续协议版本 |

即：**digest 负责"人眼可读的短命令"，hash 负责"长命令的同一性"**。
两者都不足以还原长命令全文——这是定长记录的固有取舍，不是实现遗漏。

## IRQL 与 hash 计算时机（Windows 内核约束）

`command_line_hash` 是"在正确的 IRQL 下算出来的"摘要，不是"任何回调里随手算"的：
- **进程创建回调**（`PS_CREATE_NOTIFY_INFO`）：IRQL = **PASSIVE_LEVEL**，可直接读命令行并调用
  `c2h6o_sha256`。
- **文件 pre/post-operation 回调**：IRQL 可能为 PASSIVE 到 **DISPATCH_LEVEL**；
  **禁止就地调用** `c2h6o_sha256`（该实现只在 PASSIVE/APC 合法，见 `driver/c2h6o_sha256.h`）。
  正确做法：把事件 + 命令行投递到 **PASSIVE_LEVEL work item**（`C2H6OQueueEventWithHash`），
  在 worker 里算 hash、写回事件、再 `FltSendMessage`。
- 队列必须有上限与丢弃计数（`dropped_total`）；高事件率下宁可丢事件，也不能在 DISPATCH_LEVEL 算 hash。

**hash 全 0 的语义**：表示**未计算**，不是"空命令行"。
`SHA-256("") = e3b0c442...b855` 是非零值，因此全 0 与"空串"可区分。
分析员看到 `hash=0000...` 时应按"该记录没有可用关联摘要"处理，不能据此推断命令行内容或"没有命令"。

**代价**：每个事件多 32 字节（624→912 的其中一部分），并引入一次 work item 调度；
这两项都已在容量规划/背压设计中计入。

## `unescape()` 的定位
`engine/src/main.cpp` 的 `unescape()` **只服务调试格式**：JSONL 里 `C:\\Windows\\...` 写的是双反斜杠，
必须还原成单反斜杠才能做路径匹配。它不进入生产路径（POD 是原始字节，没有转义层）。
源码已标注"仅调试格式使用"。

## 时间戳为什么两套单位
- 内核侧：`FILETIME` 风格 100ns 粒度，免费拿到，不额外换算；
- 调试侧：毫秒更贴近人读样例、回归用例也好写。
- 转换只在用户态边界做一次（`decode_record` 里 `/10000`），链路中间不来回转。

## 容量规划（设计估算，非实测）

前提：环形缓冲按**记录条数**存定长记录，生产者持续写入、消费者按批取走；
滞留时间 = 缓冲字节数 ÷（记录大小 × 事件率）。下列数字是**算出来的**，不是压测结果。

| 缓冲 | 记录 | 1000 条/s | 5000 条/s | 10000 条/s |
|---|---|---|---|---|
| 1 MB | v1 624B | 1.68 s | 0.34 s | 0.17 s |
| 1 MB | v2 912B | **1.15 s** | **0.23 s** | **0.11 s** |
| 4 MB | v1 624B | 6.72 s | 1.34 s | 0.67 s |
| 4 MB | v2 912B | **4.60 s** | **0.92 s** | **0.46 s** |
| 16 MB | v1 624B | 26.89 s | 5.38 s | 2.69 s |
| 16 MB | v2 912B | **18.40 s** | **3.68 s** | **1.84 s** |

**结论（按"至少扛 5 秒突发"的设计目标）**：
- **1 MB 任何事件率下都不可接受**：1000/s 只有 1.15 秒，一次日志刷盘/杀软扫描就能填满。
- **4 MB 只在 1000/s 勉强可用**（4.60 s），5000/s 起跌破 1 秒——不可接受。
- **16 MB 在 1000/s 充裕（18.4 s）、5000/s 勉强（3.68 s）、10000/s 不足（1.84 s）**。
- 10000/s 要扛 5 秒，v2 需要 **≈43.5 MB**（`912 × 10000 × 5`），建议直接配 **64 MB**。
- 作为对照，旧 v2=880 时：1MB/1000=1.19s、4MB/1000=4.76s、16MB/5000=3.81s——
  与 912 处于**同一档位**，结论（1MB/4MB 不可接受、16MB 仅够 1000~5000）不变。
- 记录从 624→912（+46%）使**同一缓冲的滞留时间下降 31.6%**（624/912）。
  这不是"缩记录"能解决的：digest 256 与 hash 32 是两种不同能力，砍掉任一个都会丢掉
  "短命令可读"或"长命令可关联"。**结论是加缓冲，不是缩记录。**

**配套要求**（未全部实现，列入 Windows 侧验收）：
- `seq` 缺口检测 + `dropped_total` 计数：缓冲满时**显式丢弃并计数**，不允许静默覆盖。
- 高事件率场景优先保 `file_write/file_delete/process_start`，`process_exit` 可采样丢弃。
- 上述数字需在 Windows 测试机用真实负载复核；本表只用于选缓冲档位。

## 缩略与截断的代价
`subject[64]` / `object[520]` 定长，超长路径会被截断，影响"同一路径不同事件"的归并判断。
缓解：截断保留目录前缀、尾部用 `...` 标记，并在 `flags` 里置"已截断"位——**该位尚未实现**（`flags` 目前只用 bit0/bit1）。

## ABI 保护现状
- `tests/event_layout_test.c` 在 Linux / mingw / C++ 三种编译下断言：
  `sizeof(C2H6OEvent)==912`、`offsetof(command_line_digest)==624`、`offsetof(command_line_hash)==880`、
  11 个前缀字段偏移、`kind` 首值 0 / 末值 9、`v2 - v1 == 256+32`、flags 位不冲突。
- `tests/sha256_test.c` 用 FIPS 已知向量锁 SHA-256 实现（空串 / "abc" / 56 字节），
  防止 hash 字段"有值但算错"这种最难发现的问题。
- 仍然**不能**自动发现：在枚举中间插入一个**取值重复**的新成员（首尾不变，断言不报）。
  这类改动只能靠评审；后续可加"枚举全量快照"生成式校验。
- **头文件依赖**：`engine` 与 `engine/win` 的 Makefile 已启用 `-MMD -MP`。
  这不是形式主义——本轮改 `event.hpp` 时曾因旧对象未重编导致跨 TU 的 `Event` 布局错配，
  表现为"flag 明明是 true 却打印不出来"。改 POD 后必须全量重编。

## 验证方式
```bash
# 调试格式（JSONL）
./c2h6o/engine/build/c2h6o-engine --explain c2h6o/tests/chains/malicious/impact-ransom/events.jsonl

# 布局断言（编译期 + 运行期）：912 字节 / hash 偏移 880
gcc -std=c11 -Ic2h6o/driver c2h6o/tests/event_layout_test.c -o /tmp/event_layout && /tmp/event_layout

# SHA-256 已知向量
gcc -std=c11 -Ic2h6o/driver c2h6o/tests/sha256_test.c c2h6o/driver/c2h6o_sha256.c -o /tmp/sha && /tmp/sha

# 通道端到端：v2 正常 / v1→v2 兼容 / v2→v1 拒绝 / 截断标记 /
#             同全文 hash 稳定、同 digest 前缀的长命令 hash 可区分 / magic/version/截断
python3 c2h6o/tests/event_pipeline_test.py

# fltport 适配器（消费端作为客户端连"内核端口"模拟）
bash c2h6o/tests/fltport_e2e_test.sh
```

Windows 侧 consumer 已交叉编译（命名管道模式），但**连接 minifilter 端口必须用
`FilterConnectCommunicationPort`**（`driver/c2h6o_port_client_win.c`，尚未在 Windows 编译）。
状态见 `docs/windows-testbed-onboarding.md` 5.4 / 5.6。
