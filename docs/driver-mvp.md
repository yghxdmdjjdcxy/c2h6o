# C2H6O observation minifilter MVP

> 目标：在干净 Windows 10 22H2 测试 VM 上完成一个**只观察、不阻断**的
> minifilter：注册过滤器、采集 create / write / setinfo、通过通信端口上报。
> 参考 `https://github.com/87owo/PYAS` 的 minifilter 注册与通信端口结构；
> 事件 ABI、路径编码、回调范围和用户态 consumer 为本项目实现。

## 数据路径

```
IRP_MJ_CREATE / WRITE / SET_INFORMATION
        │
        ▼
C2H6OPreCreate / PreWrite / PreSetInformation   (FLT_PREOP_SUCCESS_NO_CALLBACK)
        │  C2H6OFillBaseEvent + C2H6OFillObjectPath
        ▼
FltSendMessage(\C2H6OEventPort, C2H6OEvent 912B, timeout=0)
        │
        ▼
C2H6O_Consumer.exe  FilterConnectCommunicationPort + FilterGetMessage
```

驱动不修改 `Data`、不设置 completion context、不返回 blocking 状态。事件发送
失败（没有 consumer 或队列满）只增加 dropped 计数，不影响文件系统 I/O。

## 已实现

| 项 | 实现 |
|---|---|
| 过滤器注册 | `FltRegisterFilter` + `FltStartFiltering` + `FltUnregisterFilter` |
| 通信端口 | `FltCreateCommunicationPort`，名称 `\C2H6OEventPort`，MaxConnections=1 |
| 安全描述符 | `FltBuildDefaultSecurityDescriptor(FLT_PORT_ALL_ACCESS)` |
| create 事件 | `IRP_MJ_CREATE` → `FILE_WRITE` + `C2H6O_FLAG_FILE_CREATE (0x10)` |
| write 事件 | 非 paging / 非 no-cache、长度非 0 的 `IRP_MJ_WRITE` |
| setinfo 事件 | delete disposition → `FILE_DELETE`；rename → `FILE_WRITE` + `SETINFO/RENAME` |
| 路径 | `FltGetFileNameInformation(NORMALIZED)` → UTF-8，写入 `object[520]` |
| 进程 | PID + `SeLocateProcessImageName` 的 basename（PASSIVE only） |
| 背压 | 无 consumer / 高 IRQL / 分配失败 → dropped，不阻塞 |
| 卸载 | 关闭端口 → `FltUnregisterFilter` |

## 明确未做

- 不阻断、不修改、不隔离、不删除文件。
- 不做自我保护、反卸载、隐藏驱动、进程注入。
- 不采集文件内容，不计算文件哈希；`command_line_hash` 留空。
- 不采集进程创建/退出、注册表、网络、服务安装；这些留给下一阶段。

## 构建证据（2026-11-20）

GitHub Actions `windows-driver-build` run
[44756094310](https://github.com/yghxdmdjjdcxy/c2h6o-production-audit/actions/runs/44756094310)
在 `windows-2022` 上安装 SDK/WDK 26100 并构建成功：

| 产物 | 大小 | 架构 |
|---|---:|---|
| `C2H6O.sys` | 9,728 B | PE32+ x86-64 |
| `C2H6O_Consumer.exe` | 13,312 B | PE32+ x86-64 |
| `C2H6O.inf` | 2,695 B | INF |

导入表已检查：`FLTMGR.SYS` 的 `FltRegisterFilter`、`FltStartFiltering`、
`FltCreateCommunicationPort`、`FltSendMessage` 等均在。

## 测试状态

- ✅ Linux 协议/布局测试：`tests/event_pipeline_test.py` 通过。
- ✅ Windows 编译：CI 通过，产物可下载。
- ⏳ Windows 加载与事件验证：需要在测试 VM 上完成测试签名 +
  `fltmc load` + `C2H6O_Consumer.exe` + probe 文件；脚本为
  `driver/sign-test.ps1` 与 `driver/load-test.ps1`。
- ⚠️ 该驱动未做正式签名；`Altitude=321000` 是开发占位值，发布前需微软分配。
