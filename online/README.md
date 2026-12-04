# C2H6O 在线安装器

不在 Inno 里套标准向导，自己画的安装界面（原生 Win32 + GDI+，约 1.9 MB，静态链接，无需 .NET）。
0.5.1 起界面按设计稿重做：左侧深蓝品牌栏 + 右侧五步向导（欢迎 → 安装方式 → 组件 → 安装中 → 完成），
浅色底、单一品牌蓝，全部矢量绘制（无位图资源，DPI 放大不糊）。

## 它做什么

1. 取 `https://c2h6o-antivirus.ccwu.cc/dl/manifest.txt`（行式清单，`version` / `base` / `item=key|name|size|sha256|required`）。
2. 按需从自有 VPS 下载组件：核心 `core-<ver>.7z`、可选 `sandboxie-*.exe`。
3. 边下边算 SHA-256，校验不过直接删文件重来。
4. 非管理员时先下完再 `runas` 起自己，UAC 只弹一次；解包用内嵌的 `7zr.exe`。
5. 注册策略服务、写卸载项、建公共桌面/开始菜单快捷方式；装完删掉缓存里的负载。

## 安装位置

界面上「安装到 …」可点，C 盘满可以直接装到别的盘（会装到 `<所选目录>\C2H6O`）。命令行也能指定：`--app "E:\C2H6O"`。

## 调试参数

| 参数 | 说明 |
| --- | --- |
| `--manifest <url>` | 换清单地址 |
| `--app <dir>` | 指定安装目录 |
| `--auto` | 启动后自动开始（跳过点按钮） |
| `--apply --cache <dir> --app <dir> --sandbox 0|1 --desktop 0|1` | 提权后的第二阶段 |
| `--shot <png> --screen <welcome\|options\|components\|working\|done\|error>` | 离屏渲染某一屏，用来在没有桌面的环境里比对设计稿 |

## 五屏预览

设计稿（1536×1024，六格）→ 实际渲染（860×640，96 DPI）。下面这几张是 `--shot` 直接出的，不是手绘：

| 欢迎 | 安装方式 | 组件 |
| --- | --- | --- |
| ![欢迎](screenshots/welcome.png) | ![安装方式](screenshots/options.png) | ![组件](screenshots/components.png) |

| 安装中 | 完成 | 失败 |
| --- | --- | --- |
| ![安装中](screenshots/working.png) | ![完成](screenshots/done.png) | ![失败](screenshots/error.png) |

## 界面结构

- `PaintScene(Graphics&, W, H)` 是唯一的绘制入口，窗口和 `--shot` 共用同一份代码，所以截图就是真实界面。
- 布局集中在 `BuildLayout()`，所有尺寸都过 `S()` 做 DPI 缩放；业务逻辑（下载/校验/解包/注册）在 `DownloadWorker`、`RunApply`，与界面解耦。
- 组件页第三项是「沙箱行为分析」（内置 Sandboxie）。**驱动级防护已从产品里拿掉**，界面上不再出现这一项。

## 构建

```
online\build.bat [mingw64\bin]
```

## 为什么是自包含 + 7z

`framework-dependent` 在部分机器上起不来（dotnet 注册表被清理时 host 找不到运行时，服务直接 1053），
所以负载带完整运行时；用 LZMA2 压到 ~72 MB，比 zip 小三分之一。
