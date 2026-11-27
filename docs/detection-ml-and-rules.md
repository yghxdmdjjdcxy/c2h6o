# 检测层：规则引擎 + 机器学习基线

这两个模块是这次加进来的第二、第三意见，排在哈希签名后面、Defender 前面/并列。
它们都不改变门禁的最终决定方式，只是给同一次判定多加两票。

## 规则引擎（YARA 子集）

实现是 `service/C2H6O.Service/Detection/YaraLite.cs`，不依赖 libyara，纯托管代码。

支持的语法只有这么多，超出范围直接不解析：

- `strings:` 里的 `$id = "文本"`（可加 `ascii` / `wide` / `nocase`）
- `strings:` 里的十六进制 `$id = { 4D 5A ?? ?? }`
- `condition:` 支持 `any of them`、`all of them`、`N of them`、`$id`、`not $id`、
  `and` / `or`、`filesize < 200KB`、`uint16(0) == 0x5A4D`
- `meta:` 只读 `severity`（high / medium / low）和 `description`

severity 直接换算成分数：high 95（判恶意）、medium 55、low 25（判可疑）。

规则目录按顺序读，可写的那份优先：

1. `C:\C2H6O\rules`（安装时从程序目录复制一份过来，用户可以自己改）
2. `<安装目录>\rules`（随安装包发布的基线，只读）

文件时间戳变化会触发重新加载，不用重启服务。

基线规则在 `rules/c2h6o-baseline.yar`，目前 6 条：

| 规则 | 判断依据 | 级别 |
| --- | --- | --- |
| EICAR_Test_String | EICAR 测试串 | high |
| Ps_Download_Cradle | DownloadString / FromBase64String / -ExecutionPolicy Bypass 等 | high |
| Credential_Dump_Strings | sekurlsa、MiniDumpWriteDump、lsass 等 | high |
| Injection_Api_Trio | VirtualAllocEx + WriteProcessMemory + CreateRemoteThread | medium |
| Ransomware_Note_Text | 勒索信常见措辞 | high |
| Tiny_Packed_Pe | MZ + <200KB + UPX/.vmp 标记 | medium |

## 机器学习基线

`Detection/MlModel.cs` 是一个 10 维特征的逻辑回归，输出 0–100 的可疑度。

特征：文件大小对数、整体熵、最高节熵、RWX 节数量、可疑 API 字符串数量、
加壳标记、overlay 占比、链接器年份过早、无调试目录、节数量过少。

**必须说清楚的限制**：权重是手调的，不是训练出来的，训练样本数 = 0。
它在 UI 上标的是 "内置手调权重"，不会冒充训练模型。真正的训练要等样本回流
（隔离区 + 遥测）积累起来之后再做，届时把拟合好的权重放到
`C:\C2H6O\ml\weights.json` 即可覆盖，不用改代码：

```json
{
  "version": "logistic-2027-01",
  "bias": -3.1,
  "weights": { "file_entropy": 1.7, "rwx_sections": 1.5 }
}
```

未列出的特征继续用内置默认值。

融合方式：ML ≥ 65 记为"可疑"一票；规则命中按 severity 记恶意或可疑。
两者都不会单独把文件判成恶意——最终仍由 `ScanEngine` 汇总所有 provider 的最高结论，
门禁/沙箱流程不变。

## 扫描进度

`Detection/ScanSession.cs` 保存一次扫描的实时状态（总数、当前文件、干净/可疑/恶意/
模型标记/规则命中、耗时、最近 40 条命中）。UI 每秒轮询一次 `get_state`，
`StateDto.Scan` 就是这份快照，因此不需要额外的推送通道。

同一时刻只允许一个扫描任务；重复请求会被忽略并记日志。
`scan_defaults` 现在把 Desktop / Downloads / Temp / Windows\Temp 合成一次扫描，
不再并发跑四份。最多 4000 个文件，扩展名限定为可执行与脚本类。

## 自测

```bash
C2H6O_RULES_DIR=<repo>/rules dotnet run -c Release --project tests/detection-smoke
```

覆盖：EICAR 规则命中、小体积加壳 PE 命中、普通文件不误报、ML 分数与特征输出。
