# sandbox/ — Sandboxie Plus 编排说明

> 本目录为 Sandboxie 编排设计参考，无编排代码。

## 边界声明
本目录**只写"如何调用"的说明**，不实现隔离、不内置沙箱绕过、不提供任何逃逸手法。
真实隔离由 **Sandboxie Plus** 在 Windows 侧提供；本仓库不重造轮子。

## 为什么不在 Linux 侧实现
已实测本机无 `/dev/kvm`、无 `vmx/svm`、无 `cap_sys_module`、内存 3.94 GiB、
根分区 10 G —— 无法承载 Windows 客户机。任何"在 Linux 里模拟 Sandboxie"的方案
都是假隔离，风险高于收益。

## 调用契约（面向 Windows 侧编排器）
编排器（`sandboxie-invocation.md` 中的形态）只需完成三件事：

1. **建盒**：为每个样本分配独立 sandbox 名，避免样本间串扰。
2. **投样**：把样本放入盒内可写区，宿主侧保持只读基线。
3. **取证据**：运行结束后导出盒内文件变更清单与进程事件流（喂给 `engine/`）。

## 证据清单格式
与 `engine/include/c2h6o/event.hpp` 的 `EventBatch` 对齐：JSONL，一行一事件，
字段 `seq / ts / pid / ppid / kind / subject / object / unsigned`。
`engine/samples/demo-events.jsonl` 是格式示例。

## 明确不做
- 不提供 Sandboxie 配置注入脚本（避免误改测试机全局策略）
- 不提供"检测沙箱并反制"的任何内容
- 不把沙箱当安全边界来"跑真实恶意样本"——样本执行策略由测试机负责人决定
