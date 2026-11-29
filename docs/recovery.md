# 恢复模块（卷影快照 + 可撤销写回）

## 为什么单独做一层

`RollbackGuard` 已经规定了"什么情况下才允许回滚"，但它要求一条前提：**必须存在可信的感染前快照**。
这一层就是补上那个前提，并把"回滚"从口号变成可验证的动作。

对标产品的失败模式很明确：把回滚当成通用响应，一次误报就把用户整机状态推回去。
所以这里的设计反过来——**先有快照，才谈恢复；先有预演，才允许写入；写入之前，先留反悔包。**

## 四个组件

| 文件 | 职责 |
|---|---|
| `VssSnapshotProvider.cs` | 创建/删除卷影副本。WMI `Win32_ShadowCopy` 为主，`vssadmin` 为备，创建后验证影子卷可访问 |
| `SnapshotStore.cs` | 快照台账，只记本产品创建的副本，按保留数裁剪（默认 3） |
| `RestorePlanner.cs` | 纯计算：目标路径 → 恢复 / 跳过 / 拒绝，产出可读的预演报告 |
| `RestoreExecutor.cs` | 执行写回：先存反悔包、再拷贝、再校验哈希，落审计 JSON |

`RecoveryFileSystem.cs` 把文件操作抽象成接口，让计划器和执行器能在没有管理员权限、
没有 Windows 的机器上被单元测试覆盖。

## 安全规则（硬编码，不可通过参数关掉）

1. **只恢复允许目录内的文件**：默认 `%USERPROFILE%`、`%PUBLIC%`、`%USERPROFILE%\Documents`。
2. **系统目录一律拒绝**：`C:\Windows`、`Program Files*`、`ProgramData`、`C:\C2H6O`。
3. **可执行类文件不还原**：`.exe/.dll/.sys/.ps1/.bat/...`，避免把样本"恢复"回用户目录造成二次感染。
4. **单文件 512MB、单次 2000 文件 / 4GB** 上限。
5. **预演默认开启**：`restore` 不加 `--apply` 只出报告。
6. **恢复可撤销**：覆盖前把当前内容存进 `undo/<恢复编号>/`，`undo` 命令写回。
7. **每次执行落审计**：`audit/restore-<编号>.json`，含快照、计划、逐文件结果。

## 命令行

```
c2h6o-recovery snapshot --reason "开启防护" --data-root C:\C2H6O\data
c2h6o-recovery list
c2h6o-recovery plan    --snapshot {GUID} --paths list.txt
c2h6o-recovery restore --snapshot {GUID} --paths list.txt --apply
c2h6o-recovery undo    --restore 20261129-221500-ab12cd
c2h6o-recovery selftest --dir D:\tmp\recovery-demo
```

`selftest` 是一条自证链路：造 6 个文件 → 建快照 → 模拟加密（4 个改名 + 2 个原地改写）
→ 预演 → 恢复 → 校验哈希 → 撤销 → 校验回退，全程打印 PASS/FAIL。

## 还没做的

- 自动触发：等驱动/行为引擎给出证据后，把 `RollbackGuard` 的决策接到 `RestorePlanner`。
- 反勒索诱饵与"新增加密文件"识别：属于检测层，不在本模块。
- 卷影副本的增量/差异恢复：现在按文件整份拷贝，够用且可校验。
