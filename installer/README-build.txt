C2H6O 0.5.1 — 构建与安装说明

1. 环境要求
   - Windows 10 x64 22H2 / Windows 11
   - .NET 8 SDK（只用来编译服务与控制台；发布是自包含的，用户机器不需要装）
   - Inno Setup 7（64 位 ISCC 推荐）——只用来打离线整包
   - 已经不需要测试模式、不需要任何证书导入：0.5.1 起不再分发内核驱动

2. 构建安装包
   - 先让 installer\stage 准备好：
       stage\service\...      自包含策略服务（dotnet publish -r win-x64 --self-contained true）
       stage\gui\...          自包含控制台
       stage\signatures\...   带签名的特征库
       stage\rules\...
       stage\rules\...       YARA 子集
       stage\rescue\...      酒精之剑独立急救 EXE（单文件）
   - 编译：
       "C:\Program Files\Inno Setup 7\ISCC.exe" installer\c2h6o.iss
     或直接双击 build-installer.bat
   - 产物：dist\installer\C2H6O-Setup-0.5.1.exe

3. 安装
   - 双击运行，安装程序会：停掉旧的服务与控制台 → 释放文件 → 注册并启动
     C2H6OAgent → 建快捷方式与卸载项。
   - 没有驱动、没有重启要求。策略服务起不来会直接弹窗提示并给出日志路径，
     不会再出现“装完了但界面一直显示服务离线”的空壳。
   - 默认 audit 模式；确认事件正常后可在设置里切到 block。

4. 在线安装器（另一条渠道，不在本目录构建）
   - online\ 下是自绘界面的在线安装器源码（原生 Win32 + GDI+，静态链接，约 1.8 MB）。
   - 它读 https://c2h6o-antivirus.ccwu.cc/dl/manifest.txt，按需下载 core-<ver>.7z，
     边下边校验 SHA-256，解包用内嵌的 7zr。
   - 构建：online\build.bat（需要 mingw-w64 的 g++ / windres）

5. 卸载
   - 用“应用和功能”或开始菜单的卸载项。
   - 卸载会停掉并删除 C2H6OAgent，清理 shortcuts、卸载登记，以及旧版本可能残留的
     driver 目录（升级自 0.4.x 的机器）。
