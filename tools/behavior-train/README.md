# 行为模型训练工具

与 `C2H6O.Service/Behavior` 共用 `shared/behavior-features.json` 特征顺序，无第三方依赖（纯 Python 标准库）。

## 1. 采集良性 / 恶意会话

- 服务运行后会在 `C:\C2H6O\logs\behavior\` 生成 `behavior-events-YYYYMMDD.jsonl` 和 `behavior-sessions.jsonl`。
- 良性数据：在测试机/本机正常使用浏览器、Office、编译器、安装程序等，至少跑几天，覆盖常用软件。
- 恶意/可疑数据：只在隔离的 Windows 测试 VM 或现有 Sandboxie 沙箱中运行测试样本，采集会话后拷出日志。**不要在日常开发机上执行样本。**
- 会话 ID 在 `behavior-sessions.jsonl` 的 `sessionId` 字段；事件回放生成的会话也会有稳定 ID。

## 2. 准备标签

`labels.jsonl` 每行一个会话：

```json
{"sessionId":"<sessionId>","label":1}
{"sessionId":"<sessionId>","label":0}
```

`label=1` 为恶意/可疑，`0` 为良性。也可以直接把 `label` 写进 sessions 文件每行再训练。

## 3. 如果只有原始事件

```bash
python3 tools/behavior-train/featurize_events.py \
  --events C:/C2H6O/logs/behavior \
  --out sessions.jsonl
```

## 4. 训练并导出

```bash
python3 tools/behavior-train/train_behavior_model.py \
  --sessions sessions.jsonl \
  --labels labels.jsonl \
  --out C:/C2H6O/models/behavior-model.json
```

输出包含训练指标（`testAuc`、`test.precision`、`test.recall`、`test.fpr`）和标准化参数。把模型文件放到 `C:\C2H6O\models\behavior-model.json` 后重启 `C2H6OAgent` 服务即可加载；模型缺失或损坏时自动退回纯规则评分。

## 5. 数据集切分注意事项

- 当前脚本按会话随机 8/2 切分，适合冒烟验证；真实数据请按**样本家族或采集日期**切分，避免同一样本泄漏到测试集。
- 至少先积累几百条良性与恶意会话，再看指标；不要用规则分自动生成标签当作真实评估。
- 误报优先：在误报率 0.1% 以下看召回率，不要只看准确率。
