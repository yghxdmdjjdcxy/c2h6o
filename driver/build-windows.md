# Windows 侧构建说明（唯一的驱动构建场）

> 本文件是**文档**。所有步骤在 Windows 测试机（或 Windows CI Runner）上执行。
> Linux 容器**不参与**驱动构建——已实测无 `cap_sys_module`、无内核头、mingw 无 WDK 头，
> 任何"Linux 侧近似编译"都是伪验证。

## 环境要求
| 项 | 要求 |
|---|---|
| OS | Windows 10 22H2 / Windows 11（x64），**测试机**，非生产机 |
| VS | Visual Studio 2022，勾选 "Desktop development with C++" |
| SDK | Windows SDK（与 WDK 版本匹配） |
| WDK | Windows Driver Kit（含 `fltKernel.h`、`ntddk.h`、`Wdf*`） |
| 架构 | `x64`（本项目不支持 x86/ARM64，未验证） |

## 构建步骤（人工或 CI）
1. 用 VS 打开 `driver/` 下的工程（需在 Windows 侧新建 `.vcxproj`，本仓库只给源码与 INF 模板）
2. 工程类型选 **Driver / Empty WDM Driver** 或 **Minifilter** 模板，把
   `c2h6o_driver.c` + `c2h6o_interface.h` 加入工程
3. 编译配置：`Release | x64`，输出 `C2H6O.sys`
4. 构建产物落 `driver/build/`（已在 `.gitignore` 中忽略）

## 关于签名（仅说明，不含命令）
- 开发期联调：**由测试机负责人**按组织规定决定是否启用测试签名环境；
  本仓库**不提供**任何开关命令、不提供 `signtool` 调用脚本。
- 正式分发：由组织的代码签名流程（内部 CA 或 Partner Center 硬件/EV 证书）完成，
  **不在本仓库**。仓库只保留 `scripts/sign-submit-windows.md` 的流程说明。
- 未签名/测试签名的驱动**只允许**存在于隔离测试机，不得进入任何生产或共享环境。

## 联调前自检（Windows 侧）
- [ ] `C2H6O.sys` 的架构为 x64（`dumpbin /headers` 可查 Machine = x64）
- [ ] INF 中 `ServiceBinary` 路径与 `CopyFiles` 段一致
- [ ] 未启用任何"永久测试签名"状态；用完后由负责人复原
- [ ] 加载失败时先看 `%SystemRoot%\inf\setupapi.dev.log`，不要反复重试加载

## 已知设计缺口（需 Windows 侧评审后填）
1. `FltRegisterFilter` / `FltStartFiltering` 未实现（`driver/c2h6o_driver.c` 中明确留空）
2. Altitude 已填 `321000`（FSFilter Anti-Virus 组；依据见 `docs/windows-testbed-onboarding.md` 第 3 节）。
   该值在微软 Allocated Altitudes 表中未出现，但**未经正式分配**，发布前必须申请
3. 通信端口 consumer 的 vtable 实现在用户态尚未接线（`driver/c2h6o_interface.h` 只给形状）
4. 事件环背压策略只定义了字段（`c2h6o_stats`），未实现丢弃计数逻辑
