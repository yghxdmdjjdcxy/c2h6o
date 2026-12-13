# 检测层：静态引擎 v2、规则与模型

当前静态检测入口为 `ScanEngine.ScanFile`，实现分为：

- `ScanEngine.cs`：签名包加载、Defender 健康检查与调用。
- `ScanEngineV2.cs`：共享内容主管线、哈希索引、Pattern/PE 汇总与提前退出。
- `Detection/ScanContent.cs`：一次读取中的 SHA-256 与有界内容缓冲。
- `Detection/YaraLite.cs`：编译式规则和多模式匹配。
- `Detection/PeReader.cs`：共享 PE 特征。
- `Detection/MlModel.cs`：10 维手工启发式评分，不是已训练模型。
- `Detection/RiskFusion.cs`：精确证据、启发式、信誉、云查和用户允许的最终门禁。

完整改动、基准数据和限制见 [engine-v2.md](engine-v2.md)。

## 规则语法

支持文本 `ascii` / `wide` / `nocase`、带 `??` 的十六进制字符串；条件支持括号、`not` / `and` / `or`、`any/all/N of them`、`N of ($id*)`、字符串列表、`filesize`、`uint16/uint32(0)`。不支持的条件会拒绝该规则并记录日志。

发布规则共 15 条。弱脚本 token 不单独判可疑；高危规则优先要求行为组合。规则变更通过目录指纹触发热编译，编译后的规则集可并发读取。

## 模型与门禁

模型输出仅作为启发式一票。模型单独不 Block；高熵、UPX 或 overlay 也不直接等于恶意。精确恶意哈希、内置精确签名和 Defender 明确威胁名走独立证据分支，不要求模型补分。可信签名、known-good、audit 模式和云查失败的保护继续保留。

## 自测

```bash
C2H6O_RULES_DIR=<repo>/rules dotnet run -c Release --project tests/detection-smoke
C2H6O_RULES_DIR=<repo>/rules dotnet run -c Release --project tests/engine-benchmark -- 24 262144 3
```

当前静态回归为 41 项断言；行为链另有 10 个合成用例。它们用于防止回归，不代表真实样本库检出率或误报率。
