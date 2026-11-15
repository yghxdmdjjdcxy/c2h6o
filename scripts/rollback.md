# scripts/rollback.md — 回滚设计（本仓库侧）

分四层，按"改动越小越先回滚"的顺序。

## L1 构建产物（零风险）
```bash
make -C c2h6o clean            # 删除 engine/build 与 engine/win/build
rm -f c2h6o/engine/win/hello.exe c2h6o/engine/win/c2h6o-engine-win.exe
```

## L2 仓库文件（低风险）
本仓库创建时**无基线**（目录原本为空）。如需完全撤销：
```bash
rm -rf c2h6o                   # 仅删本任务创建的内容，确认无他人文件后执行
```
> 执行前先 `find c2h6o -type f | wc -l` 核对数量，避免误删后续人工新增文件。

## L3 工具链（中风险，需 sudo）
```bash
sudo apt-get purge gcc-mingw-w64-x86-64 g++-mingw-w64-x86-64
sudo apt-get autoremove --purge
dpkg -l | grep -i mingw       # 残留核查，逐个 purge
```
> 注：`apt-get update` 写入的 `/var/lib/apt/lists` 属**索引缓存**，保留不影响系统，
> 不建议删除（下次安装仍需要它）。

## L4 Windows 测试机侧（高风险，不在本机执行）
- 卸载 `C2H6O.sys` 前先确认无句柄引用；卸载顺序：停服务 → 确认无 in-flight 回调 → 删服务 → 删文件
- 若曾为联调临时调整过签名策略，**必须由测试机负责人复原**；本仓库不提供开关命令
- 回滚后复核：系统启动正常、无 BSOD 记录、`setupapi.dev.log` 无残留错误

## 回滚验收清单
- [ ] `make clean` 后 `git status` 干净（如后续 git 化）
- [ ] `x86_64-w64-mingw32-g++` 已移除或确认保留的理由
- [ ] Windows 测试机无残留服务项与驱动文件
- [ ] 测试机签名策略已复原并记录在变更单
