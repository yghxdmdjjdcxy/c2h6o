# 行为分析引擎（Behavior Engine）

> 目标：在 C2H6O 现有用户态防护上增加真实行为采集、会话聚合、特征提取、规则评分与本地模型推理。
> 第一阶段默认 **audit-only（只记录、不强杀）**，先把真实事件和误报基线跑出来，再逐步接入处置。

## 数据流

```text
Windows ETW（服务以 LocalSystem 运行）
  Kernel-Process / Kernel-File / Kernel-Registry / Kernel-Network / ImageLoad
  DNS-Client / PowerShell（可选 Provider）
        │
        ▼
BehaviorEtwCollector ── ETW 未运行时由 ProcessWatchdog 兜底补 process_start
        │
        ▼
BehaviorEvent（统一 JSONL 事件格式）
        │
        ├── behavior-events-YYYYMMDD.jsonl（原始事件按天落盘）
        │
        ▼
BehaviorSession（按 PID 聚合 60s 会话：子进程、文件、注册表、网络、脚本、镜像加载）
        │
        ▼
BehaviorFeatures（53 维固定特征，shared/behavior-features.json 唯一定义）
        │
        ├── BehaviorRules（可解释规则链，0~100 分）
        ├── BehaviorModel（本地逻辑回归权重，纯 C# 推理；缺失时退化为规则）
        │
        ▼
behavior-sessions.jsonl（每次会话一行：原始上下文 + 特征 + 规则/模型分数）
behavior-alerts.jsonl（仅 suspicious / malicious 会话）
```

## 代码位置

| 文件 | 作用 |
| --- | --- |
| `service/C2H6O.Service/Behavior/BehaviorEvent.cs` | 统一事件模型、异步 JSONL 写入器、JSONL 工具 |
| `service/C2H6O.Service/Behavior/BehaviorFeatures.cs` | 特征 schema 加载、路径/命令行/网络指标原语 |
| `service/C2H6O.Service/Behavior/BehaviorSession.cs` | 进程会话聚合与 53 维特征提取 |
| `service/C2H6O.Service/Behavior/BehaviorRules.cs` | 规则链评分 + 本地模型加载/推理（逻辑回归） |
| `service/C2H6O.Service/Behavior/BehaviorEtwCollector.cs` | 用户态 ETW 采集（TraceEvent） |
| `service/C2H6O.Service/Behavior/BehaviorEngine.cs` | 引擎编排、会话过期结算、统计信息 |
| `shared/behavior-features.json` | C# 与 Python 共用特征顺序 |
| `tools/behavior-train/` | 离线事件 → 会话特征 → 训练/导出模型 |

## 配置（`C:\C2H6O\config.json`）

新增配置项（均有默认值，旧配置可直接反序列化）：

| 键 | 默认 | 说明 |
| --- | --- | --- |
| `BehaviorEngineEnabled` | `true` | 是否启动行为引擎；起不来只会降级，不影响策略服务 |
| `BehaviorEtwEnabled` | `true` | 是否启用 ETW；关闭后仅用进程看护兜底 |
| `BehaviorWindowSeconds` | `60` | 会话空闲结算窗口（10~300 秒） |
| `BehaviorAutoResponse` | `false` | 是否自动处置；当前代码只审计，预留开关 |
| `BehaviorLogDir` | `C:\C2H6O\logs\behavior` | 原始事件、会话特征、告警 JSONL 目录 |
| `BehaviorModelPath` | `C:\C2H6O\models\behavior-model.json` | 本地模型文件；不存在时规则单独工作 |

服务状态接口（`get_state`）新增 `behavior` 字段，包含 ETW 运行状态、原始/写入/丢弃事件数、分析会话数、可疑/恶意会话数、模型版本与加载错误等，便于后续 GUI 直接展示。

## 判读与日志

- `behavior-events-YYYYMMDD.jsonl`：ETW 原始行为事件（统一字段：`seq/ts/kind/pid/ppid/image/parentImage/commandLine/target/detail/remoteIp/remotePort/source`）。
  每批事件写入后执行 `FlushFileBuffers` 落盘；断电最多留下最后一条半截 JSON 行，下次启动写入前会先补换行隔离，读取/回放脚本会跳过损坏行；未结算的会话可用 `featurize_events.py` 从原始事件重建。
- `behavior-sessions.jsonl`：每次进程会话结束或空闲超时输出一行（逐行 `FlushFileBuffers` 落盘），包含 `ruleScore`、`ruleReasons`、`mlScore`、`mlThreshold`、`finalScore`、`verdict` 与完整 53 维 `features`。
- `behavior-alerts.jsonl`：仅 `suspicious`（≥40）或 `malicious`（≥75）会话。
- 告警同时写一条 `EventLog.Watch("behavior-suspicious" | "behavior-malicious", ...)` 到 `watchdog.jsonl`。

## 训练与接入模型

详见 `tools/behavior-train/README.md`。简要流程：

```bash
# 1) 用服务采集的 behavior-events-*.jsonl 还原会话特征
python3 tools/behavior-train/featurize_events.py --events C:/C2H6O/logs/behavior --out sessions.jsonl

# 2) 准备标签文件 labels.jsonl：{"sessionId":"...","label":0|1}

# 3) 训练并导出 behavior-model.json
python3 tools/behavior-train/train_behavior_model.py --sessions sessions.jsonl --labels labels.jsonl --out behavior-model.json

# 4) 放到 C:\C2H6O\models\behavior-model.json，重启 C2H6OAgent 服务
```

模型文件是纯 JSON（标准化均值/方差、偏置、权重、阈值），服务端无需 Python/ONNX 运行时；加载失败会自动退化为纯规则。

## 当前限制与下一步

- **ETW 事件量**：Kernel-File 的 FileIO 关键字包含大量读写事件，当前在回调里做早期过滤；后续可改用自定义 ETW Provider 或 Sysmon 补充，减少无效事件。
- **无脚本内容级 AMSI**：PowerShell ScriptBlock 通过 ETW 采集，尚未接入 AMSI Provider；脚本内容可能被截断到 1024 字符。
- **无内核事前拦截**：延续用户态定位，行为判定只能事后记录/终止/隔离/回滚；`BehaviorAutoResponse` 暂未接线。
- **模型仍是基线**：逻辑回归用于跑通采集-特征-训练-推理闭环；有足够真实标签后可替换为 LightGBM/ONNX，只需要保持 `shared/behavior-features.json` 与模型输入输出契约不变。
- **ParentImage 获取**：优先取 ETW 载荷，缺失时尝试 `ProcessGuard.ImagePath(ppid)`；进程快速退出时可能为空。
- **无 GUI 面板**：状态已通过 `get_state.behavior` 暴露，下一步在控制台加「行为分析」页展示统计与最近会话。

## 自测

```bash
# C# 规则/模型冒烟（Linux 上也可跑）
dotnet run -c Release --project tests/behavior-smoke

# 服务编译（Linux 交叉编译 Windows 目标）
dotnet build service/C2H6O.Service/C2H6O.Service.csproj -c Release -p:EnableWindowsTargeting=true
```
