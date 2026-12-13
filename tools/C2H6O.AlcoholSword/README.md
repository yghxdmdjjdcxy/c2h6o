# 酒精之剑（C2H6O 独立急救）

独立单文件 EXE，不依赖 C2H6O 服务或内核驱动。

## 能做什么

- 修复 `C2H6OAgent` 策略服务：恢复注册表、自动启动、ImagePath，并尝试启动。
- 修复 `C2H6O` 过滤驱动：恢复服务键、Instances/Altitude，复制驱动并用 `fltmc load` 加载。
- 修复网络栈：`ipconfig /flushdns`、`netsh winsock reset`、`netsh int ip reset`、WinHTTP 代理重置。
- 修复引导：`bootrec /fixmbr`、`/fixboot`，可选 `/rebuildbcd`；执行前导出 BCD 备份。
- **MBR 备份/恢复**：`--mbr-backup` 把 `PhysicalDrive0` 的 LBA0 保存到 `C:\ProgramData\C2H6O\rescue\mbr`，同时记录引导代码/分区表哈希；`--mbr-status` 对比当前磁盘；`--mbr-restore` 默认只回写引导代码和 `55AA`，保留当前分区表；只有 `--mbr-full` 才整扇区写回。
- 调用 Windows Defender 扫描文件/目录/全盘（使用本机离线特征）。
- 在线更新病毒库：拉取 `defs.json` + `defs.sig`，RSA 验签、SHA-256 校验、ZIP 安全解包。
- 收集服务/系统诊断日志并打包；联网时 POST 到 `/v1/rescue/report`，离线保留本地 ZIP。

## 构建

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build-rescue.ps1
```

产物：`installer\stage\rescue\C2H6O.AlcoholSword.exe`。安装器会把它复制为桌面上的 `酒精之剑.exe`，并在 `Program Files\C2H6O\rescue` 留一份。

## 安全边界

- 所有注册表/引导修改前备份到 `C:\ProgramData\C2H6O\rescue\backups`。
- 引导修复不是一键急救的默认动作，必须单独选择并输入 `YES`。
- MBR 恢复默认不写分区表；`--mbr-full` 会覆盖分区表，必须确认备份来自同一块盘。
- MBR 备份建议复制到 U 盘；备份留在系统盘上时，磁盘无法启动后仍需要 WinPE 读取。
- 病毒库包只解压签名文件与 `rules/*.yar`，不执行包内任何内容。
- 日志上传使用内置令牌，只存 ZIP，不在服务端执行。
