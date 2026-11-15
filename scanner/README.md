# scanner/ — ClamAV 集成预留

## 定位
本模块**只定义接口**，不实现真实扫描，也不内置任何病毒库。真实 ClamAV 引擎的接入
（`clamd` 套接字 / `libclamav`）在 Windows 侧或独立扫描节点完成后端实现。

## 为什么放在 Linux 侧
ClamAV 在 Linux 上是一等公民（`clamd` + `freshclam`），把"调度与结果归一"放在 Linux，
可以让 Windows 测试机只负责产生样本与事件，而不必再背一套杀毒引擎运维负担。

## 接口约定
见 `include/scan_types.h`：

- `ScanRequest`  — 待扫描对象（路径 + 期望的最大体积 + 超时）
- `ScanResult`   — 归一化结论（`clean` / `malicious` / `error`，附签名名与引擎版本）
- `IClamavAdapter` — 后端抽象，具体实现由部署方注入

## 明确不做
- 不下载病毒库、不访问 `freshclam` 服务
- 不解析 PE、不解压归档（交给 ClamAV 本体）
- 不做样本外传
