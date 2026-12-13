# C2H6O 静态检测引擎 v2

日期：2026-12-13。引擎标识：`static-v2.0`；模型标识：`heuristic-static-v2`。

## 这次改变了什么

### 1. 一次读取，多路复用

`Detection/ScanContent.cs` 在一次顺序读取中完成 SHA-256 和静态内容缓冲。规则、签名 Pattern、PE 结构和模型共享同一个 `ScanContent`，不再分别打开文件。PE 特征对象也只解析一次，同时供结构策略和模型使用。

- 内容缓冲上限：32 MiB；大文件哈希仍读到 EOF。
- 调用方已提供哈希时，只读取静态引擎需要的有界前缀。
- `filesize` 使用真实文件长度，不再把 16 MiB 截断后的长度误当文件大小。
- 已知恶意/良好哈希、内置精确 EICAR 签名会提前结束，不等待云查或 Defender。

### 2. 编译规则，而不是逐条暴力滑窗

`YaraLite.cs` 改为编译式规则集：

- 所有文本和十六进制字符串进入 Aho–Corasick 多模式自动机；区分大小写和 ASCII 忽略大小写各扫一次。
- `??` 十六进制通配使用最长固定片段作锚点，再做完整掩码校验。
- 条件解析支持括号、`not` / `and` / `or`、`any/all/N of them`、`N of ($id*)`、字符串列表、`filesize`、`uint16/uint32(0)`。
- `wide` 不再隐式匹配 ASCII；只有 `ascii wide` 才同时匹配两种编码。
- 不支持的条件会拒绝该条规则并写日志，不再“加载成功但永远不命中”。
- 编译后的规则集可并发只读；规则目录指纹每 2 秒检查一次，变更时原子替换。

当前发布规则共 15 条：原基线 8 条（其中两条已收窄误报条件）加 7 条复合内容规则。新增覆盖 BITS 下载执行、CertUtil 远程解码、宏自启动写入、JS ActiveX 投放、MSHTA 脚本协议、进程镂空 API 序列和 Defender 篡改组合。

### 3. 降低启发式误报

- 单独出现 `DownloadString`、`Invoke-Expression`、`-EncodedCommand` 不再产生可疑判定；两个弱 Pattern 才形成低分组合，并且最终只 Observe，不直接阻断。
- PowerShell 下载规则要求下载和执行证据组合，不再以任意两个宽泛 token 判高危。
- 凭据转储不再以 `MiniDumpWriteDump + lsass.exe` 两个词直接判高危；要求专用标记，或转储 API、目标与 dbghelp 的组合。
- 启动管理器仅出现 `bootmgr`、`MBR` 等词不再命中 raw-disk 规则，必须有原始磁盘访问证据。
- UPX、API 和节结构只对真实 PE 提取，不再扫描普通文本里的相同单词。
- PE32 与 PE32+ 的调试目录均正确读取，避免把解析器遗漏当成恶意证据。

### 4. 明确证据等级

`RiskFusion` 新增精确本地证据分支：已知恶意哈希、内置精确签名和 Defender 的明确威胁名，不再因为脚本没有 PE/模型分而落回 Clean。可信签名与已知恶意哈希冲突时进入 Sandbox 复核，而不是静默放行。

模型仍是 10 维手工启发式评分器，**不是训练完成的 AI 模型**。v2 降低高熵、加壳和 overlay 的权重，并清除非 PE 文件上的 PE 专属特征。真实训练样本数仍为 0；后续可在 `C:\C2H6O\ml\weights.json` 放置经训练的权重覆盖。

## 实测

环境：Linux VM，.NET 8 Release。固定数据为 24 个确定性生成的非 PE 文件，每个 256 KiB；每轮 24 个文件，共 3 轮/72 次扫描。云查与 Defender 均关闭，测量本地静态路径。旧版 8 条规则，新版 15 条发布规则。

| 指标 | 旧引擎 | v2 最终三次 | 变化 |
| --- | ---: | ---: | --- |
| 72 次扫描耗时 | 11,507.238 ms | 183.277 / 183.802 / 186.596 ms | 中位耗时降至 1.60% |
| 吞吐 | 1.564 MiB/s | 98.212 / 97.931 / 96.465 MiB/s | 中位约 62.6 倍 |
| 托管分配 | 78.351 MiB | 27.838 MiB | 下降约 64.47% |

复现：

```bash
C2H6O_RULES_DIR=<repo>/rules dotnet run -c Release --project tests/detection-smoke
C2H6O_RULES_DIR=<repo>/rules dotnet run -c Release --project tests/engine-benchmark -- 24 262144 3
```

验证结果：

- 静态检测、规则语法、误报和融合断言：41/41 通过，含真实签名包加载。
- 行为链回归：10/10 通过。
- 事件通道端到端：通过。
- `C2H6O.Service`、`ScanProbe`、`C2H6O.UI`：Windows 目标交叉编译通过。

## 不能从这些数字推出什么

这些样本是固定构造的回归夹具，不是有代表性的真实恶意/良性软件语料库。因此本报告不宣称真实世界检出率或误报率百分比，也不把吞吐数字外推到云查、Defender 进程、慢速磁盘或整盘扫描。

当前只有 Linux VM 可用；尚未做 Windows 实机服务替换、驱动联动、Defender 联动与 GUI 操作复测。下一阶段应使用经授权、分区隔离的样本库统计检出率/误报率，并记录 P50/P95 延迟、整盘吞吐、CPU 和内存峰值。
