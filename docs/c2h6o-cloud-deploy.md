# C2H6O 云查 / 云病毒库 —— 部署实录（2026-11-28）

## 一、当前状态：已上线

| 项目 | 值 |
| --- | --- |
| 对外地址 | https://c2h6o-antivirus.ccwu.cc |
| 服务器 | 香港 Lite-Lv3，Ubuntu 24.04.1，8C / 8G / 70G |
| 公网 IP | 154.219.110.51（内网 10.1.74.2，商家 NAT） |
| TLS | Let's Encrypt，2026-11-28 签发，2027-02-26 到期，自动续期 |
| 云查 API | `c2h6o-cloud.service`，监听 127.0.0.1:5080，nginx 反代 |
| YARA worker | `c2h6o-worker.service`，消费 Redis 队列 |
| 数据库 | PostgreSQL 16，库 `c2h6o` |
| 队列 | Redis，键 `c2h6o:samples` |
| 80 端口 | 301 跳 https |

五个组件（nginx / c2h6o-cloud / c2h6o-worker / postgresql / redis-server）均已 `enable`，重启后自起。

## 二、接口与实测

| 方法 | 路径 | 鉴权 | 说明 |
| --- | --- | --- | --- |
| GET | `/healthz` | 免 | `{"ok":true,"db":true,"redis":true}` |
| POST | `/v1/lookup` | Bearer | `{"sha256":"..."}`，未知返回 `known:false` |
| POST | `/v1/samples` | Bearer | 原始 body 上传，落盘 + 入队，返回 202 |
| GET | `/v1/rules/manifest` | Bearer | 清单 + base64(DER) 签名 |
| GET | `/v1/rules/{name}` | Bearer | 规则分片，带 ETag |

实测（公网 HTTPS，2026-11-28 22:06 北京时间）：

```
# 健康检查
{"ok":true,"db":true,"redis":true}

# 上传 EICAR 测试文件 → 2 秒后查哈希
{"known":true,"sha256":"275a021b...f651fd0f","verdict":"malicious","tier":"block","score":90}

# 上传普通文本 → clean
{"known":true,"sha256":"e64b2dfa...4b96c2f8","verdict":"clean","tier":"clean","score":95}

# 规则清单（已签名）
{"keyId":"c2h6o-rules-v1","manifest":{"schema":1,"version":"2026.11.28","files":[3 个]},
 "signature":"MEUCIQDiyaEB..."}
```

定档规则（worker 里写死，跟客户端 RiskFusion 四档对齐）：

| YARA severity | verdict | tier | score |
| --- | --- | --- | --- |
| high | malicious | block | 90 |
| medium | suspicious | sandbox | 60 |
| low | suspicious | observe | 40 |
| 未命中 | clean | clean | 95 |

## 三、凭据（只放在本机，别往外发）

| 用途 | 值 / 位置 |
| --- | --- |
| API 令牌 | `09aa5af9df2a9b6ca4e40d352d1b6007b7bcd29606598a0d` |
| Postgres 密码 | `21be280e7f9bcf4460fda9d5fb004683` |
| 服务端配置 | `/etc/c2h6o/cloud.env`（root:c2h6o 640） |
| worker 配置 | `/etc/c2h6o/worker.env` |
| SSH 私钥（本机/云主机） | `C:\Users\admin\.ssh\c2h6o_deploy` / `~/.ssh/c2h6o_deploy` |
| 规则签名私钥 | `cloud/tools/rules-private.pem`（**不在服务器**，已被 .gitignore） |
| 规则验签公钥 | `cloud/tools/rules-public.pem`（已提交，客户端内嵌这份） |

SSH 现状：root 仅密钥登录（`PermitRootLogin prohibit-password`），密码登录已关；`c2h6o` 普通账号仍可密码登录。

前一组证书（`证书.cer / .pvk / .spc`）是 SHA-1 自签、无 Code Signing EKU，不能用于签 exe，已弃用。

## 四、云病毒库：规则怎么发

规则目录在服务器 `/data/rules`，签名清单在打包机（本机）生成：

```bash
# 1. 改 / 加规则（cloud/rules/*.yar）
# 2. 出清单
python3 cloud/tools/make-manifest.py cloud/rules --version 2026.11.28
# 3. 签名（用 cloud/tools/rules-private.pem）
bash cloud/tools/sign-manifest.sh cloud/rules
# 4. 上传 3 个规则 + manifest.json + manifest.json.sig 到 /data/rules
# 5. chown c2h6o:c2h6o /data/rules/*，worker 检测到 mtime 变化会自动重编译
```

当前规则包（`cloud/rules/`，已提交 `a87e87d`）：

- `eicar.yar` —— EICAR 测试串，high
- `powershell_encoded.yar` —— `-EncodedCommand` + `FromBase64String`，medium
- `ransom_note.yar` —— 通用勒索话术，low（粗筛，容易误报）

客户端必须验签后再落地，验签不过就拒绝更新——这是整条链路唯一不能省的一步。

## 五、客户端接入要点

```csharp
// 1) 云查：拿到哈希先问一句，未知就回落到本地启发式
var r = await http.PostAsJsonAsync($"{Base}/v1/lookup", new { sha256 });
// known=false → 走本地 ML/YARA；known=true → verdict/tier/score 直接融合

// 2) 规则更新：manifest + base64(DER) 签名，公钥内嵌（rules-public.pem）
using var ecdsa = ECDsa.Create();
ecdsa.ImportSubjectPublicKeyInfo(pemToDer(publicPem), out _);
if (!ecdsa.VerifyData(manifestBytes, sigDer, HashAlgorithmName.SHA256))
    throw new InvalidDataException("manifest 验签失败，拒绝更新");
```

上传样本：`POST /v1/samples`，body 就是文件原始字节，上限 24MB（`C2H6O_MAX_SAMPLE_MB`）。超限返回 400，不落盘。

## 六、运维手册

```bash
systemctl status c2h6o-cloud c2h6o-worker        # 状态
journalctl -u c2h6o-cloud -f                     # 接口日志
journalctl -u c2h6o-worker -f                    # 分析日志
systemctl restart c2h6o-cloud                    # 改完 env 重启
certbot renew --dry-run                          # 续期演练
```

- 改令牌：`sed -i 's/C2H6O_TOKEN=.*/C2H6O_TOKEN=<新值>/' /etc/c2h6o/cloud.env && systemctl restart c2h6o-cloud`
- 清样本：`/data/samples/<前2位>/<sha>.bin`，按天清理脚本还没上，磁盘现在用了 21%
- 备份：`pg_dump -U c2h6o c2h6o | gzip > /root/backup-$(date +%F).sql.gz`，建议加 cron + 异地拉走

## 七、⚠️ 域名这条路：ccwu.cc 被你这侧网络做了 SNI 拦截

DNS 面板那条记录是对的（`c2h6o-antivirus.ccwu.cc A 154.219.110.51`，代理状态「仅 DNS」），解析现在也正确返回 154.219.110.51。

但实测（你这台机器，昆明家宽，2026-11-28 22:2x）：

| 测试 | 结果 |
| --- | --- |
| `https://154.219.110.51/healthz`（无 SNI） | **8/8 成功** |
| SNI=`example.com` 指向同一 IP | **8/8 成功** |
| SNI=`abc123.notexist.zz` 指向同一 IP | **6/6 成功** |
| SNI=`c2h6o-antivirus.ccwu.cc` | 2/8 ～ 1/5，其余 TLS 握手被 RST |
| SNI=`ccwu.cc` / `www.ccwu.cc` / 随便造的 `x.ccwu.cc` | 同样是 2/5、3/5、1/5 忽通忽断 |
| 从北京云主机连同一域名 | **8/8 成功** |

**结论**：服务端、证书、DNS 全部正常；是你这侧的网络链路对 `*.ccwu.cc` 这个「免费二级域名」整段做了按 SNI 的拦截/重置。域名换不换都一样——`antivirus` 不是关键词，`ccwu.cc` 本身才是。

顺着这条线我曾把 nginx 临时降到只有 TLS 1.2（怀疑 1.3 握手被拦），结果 curl/curl 依旧时通时断，已**恢复 TLSv1.2 + TLSv1.3**，不是协议版本的问题。

**怎么办（按优先级）**：

1. **换一个自己的域名**（最干净）。新域名 A 记录直接指 `154.219.110.51`（不要开 CDN），然后重跑一次：
   `certbot --nginx -d 新域名 --agree-tos --register-unsafely-without-email --redirect`
   服务端什么都不用改。
2. **客户端先用 IP + 证书指纹钉死**：`https://154.219.110.51` 在这条线路上 8/8 稳定，C# 里用 `ServerCertificateCustomValidationCallback` 校验固定指纹即可，适合只有 C2H6O 自己的客户端调用的场景。
3. 坚持用 ccwu.cc：家里能打开，但会时通时断，手机流量/别的网络大概率正常——不适合当生产入口。

### 补记（同日 23:30）：走 Cloudflare 的那条域名其实是通的

`c2h6o.ccwu.cc` 在 Cloudflare 上是**橙云代理**，解析到 `104.21.22.18 / 172.67.201.215`，不是面板里那条「仅 DNS」的 `c2h6o-antivirus`。所以浏览器连的是 Cloudflare 边缘：边缘证书是 Let's Encrypt（`CN=*.ccwu.cc`，SAN 含 `c2h6o.ccwu.cc`），浏览器不会报警；从北京云主机带 SNI 访问该域名 → **200**，拿到的正是我们的 `docs.html`（9211 字节），源站日志里也能看到 CF 边缘 IP 回源（含 `POST /v1/samples`）。

此前「家宽把域名解析到 192.168.31.60、返回 unauthorized」的判断按现状已不成立，本机现在解析到的是 Cloudflare 边缘地址。

但命令行并不通：同一台 Windows 上 `curl https://c2h6o.ccwu.cc/docs.html` 仍然是 `Recv failure: Connection was reset`——DPI 照旧按 SNI 重置 TCP，浏览器大概率走了 QUIC/ECH 才绕过去。**结论不变：官网吃域名，API 与客户端继续走 IP + 指纹钉死**。客户端若把 `CloudBaseUrl` 改成域名，pin 会失效，样本上传还会先经过第三方。

## 八、已知限制

1. **上传速度取决于客户端出口**。服务器侧实测（VPS 回环公网）8MB 上传 70MB/s；从云主机走公网只有 166KB/s，是那台机器的代理出口限速，不是服务端问题。真实客户端受用户宽带上限约束。
2. **商家在 80 端口前面挂了 `Server: Proxy-1.15.0`**（直连源站可见），HTTP-01 仍能过，排障时别把它的响应当成 nginx 的。
3. 云侧只做静态分析（YARA + 哈希库），动态沙箱还在本地 Win10 测试机——便宜 KVM 没有嵌套虚拟化，这条线别挪。
4. `fail2ban` 已重开（`backend=polling` 绕开 socket 那个坑），sshd 5 次失败封 1 小时；上线即封了 1 个扫描 IP。
5. 规则版本号现在是手填（`--version`），日更的话建议在 CI 里用日期自动生成。

## 九、2026-11-28 晚 收尾补记（IP 通道 + 运维）

这一轮把「域名被拦」的坑正面解决了，并把服务端补成能长期无人值守的状态：

**双入口**

| 入口 | 证书 | 说明 |
| --- | --- | --- |
| `https://c2h6o-antivirus.ccwu.cc` | Let's Encrypt（2027-02-26，自动续期） | 公网入口，部分家宽线路会按 SNI 拦 |
| `https://154.219.110.51` | 自签，带 `IP:154.219.110.51` SAN，2029-11-27 | `default_server` 兜底，客户端按指纹钉死 |

钉死参数（客户端硬编码，不要从服务器下发）：

```
SHA-256 指纹：80382315C470B0BD21D7F77F580D35D0480FE0EB85168EC36A56140DC8F9CD2E
SPKI pin   ：+wlhkWa/7fanA0bO8ij2e2oghacDqKvlxGLiay20+vg=
```

实测（用户本机、昆明家宽，走 IP 通道）：

- `/healthz` 连测 10 次 **10/10**
- `POST /v1/lookup` 查 EICAR → `malicious / block / 90`
- `GET /v1/rules/manifest` → 带签名，`keyId=c2h6o-rules-v1`
- 不带令牌 → `401`

**运维件（全部已 enable + 首跑验证）**

- `c2h6o-backup.timer` 每天 03:30：`pg_dump` + `/data/rules` 打包到 `/var/backups/c2h6o`，保留 14 天（dump 有非空校验）
- `c2h6o-purge.timer` 每周日 04:00：删 `/data/samples` 里 45 天未动的原文，DB 行保留
- `c2h6o-health.timer` 每 5 分钟：探 `/healthz`，失败写 `/var/log/c2h6o-health.log`
- `fail2ban` 启用（polling backend），journald 上限 300M，`/v1/samples` 走 `limit_req` 20r/s + burst 10
- 多令牌：`C2H6O_TOKEN` 支持逗号分隔，轮换期新旧并存（已在 5099 临时端口验证后热替换发布包）

脚本与 nginx 配置归档在仓库 `cloud/deploy/ops/`，提交 `a5151be`、`a3c4aeb` 已 push。

**注意**：`/etc/c2h6o/cloud.env` 里的值带分号，shell 里 `source` 会被分号截断（备份脚本踩过这个坑，已改成按行解析）。

## 十、官网 + 云查接入客户端（2026-11-28 深夜）

**官网（同域根路径，多页面）**

- 六页：`/`（概览）、`/features.html`（能力）、`/console.html`（界面）、`/docs.html`（API）、`/download.html`（下载与校验）、`/changelog.html`（更新）
- 设计系统抽到 `/assets/site.css`：`--bg:#0f1117`、`--accent:#00d4aa`，卡片/表格/窗口组件复用
- 界面示意用纯 CSS 画（主控台 / 拦截确认 / 隔离区 / 云查详情 / 设置），不依赖截图，换肤只改变量
- nginx：`location = /` → index；`~ ^/(index|features|console|docs|changelog|download)\.html$` → 静态；`/assets/` 缓存 7 天；`/v1/*` 反代；其余 404
- IP 通道同样托管，但走自签证书，浏览器会警告——那是给客户端 API 用的
- 源码在仓库 `cloud/site/`，改完 scp + `chown www-data:www-data`，静态文件即时生效

**云查接进服务（`service/C2H6O.Service/Detection/CloudLookup.cs`）**

- 位置：`ScanEngine.ScanFile` 在本地规则/模型之后、Defender 之前查一次云端哈希库，结果以 `provider=cloud` 进 `ScanReport.Results`
- 证书：只比指纹（`CloudPinnedSha256`），不查系统 CA
- 缓存：10 分钟（含"未收录"），避免同一文件反复问
- 失败语义：超时 / 401 / 5xx / 证书不对 → 返回 null，等于没接入，本地行为完全不变
- 融合口径（`RiskFusion`）：
  - 云端 malicious + 可信签名 → Sandbox 62（冲突时先复核）
  - 云端 malicious + 模型 ≥30 → Block 93；模型 <30 → Sandbox 78
  - 云端 suspicious ≥55 且本地有特征 → Sandbox 55
  - 云端 clean 且无高危规则、模型 <65 → Clean 86
- 冒烟测试新增 4 条用例，`tests/detection-smoke` 全绿（含"没有云结果时行为与之前一致"）

**配置开关**（`C:\C2H6O\config.json`）：

```json
{ "CloudLookupEnabled": true,
  "CloudBaseUrl": "https://154.219.110.51",
  "CloudToken": "<服务端 C2H6O_TOKEN>",
  "CloudTimeoutMs": 2500 }
```

**规则版本号 CI**（`.github/workflows/cloud-rules.yml`）

- 触发：`cloud/rules/**` 变更、每天 09:30 CST、手动
- 版本号 = `UTC日期.r<run号>`，天然单调递增，不再手填
- 私钥从仓库 Secret `C2H6O_RULES_KEY` 注入，签完立刻用公钥验签，验签不过就失败
- 配了 `C2H6O_DEPLOY_KEY` 才推 VPS（scp 到 `/data/rules` + 重启 worker），没配只出 artifact

## 十一、下一步建议

- 规则包走 CDN（Cloudflare 免费档）或直接放对象存储，别吃 VPS 的 30Mbps
- 每天 `pg_dump` + `/data/rules` 打包，异地留一份（服务器挂了规则和哈希库是唯一不可再生的）
- 客户端把 `rules-public.pem` 内嵌后，把公钥指纹也钉死，防止被换包
- 云查批量接口（一次问多个哈希）能省往返，等客户端接上再补

## 十二、2026-11-29 云端静态分析（static-1.0）

云查从"只查哈希库"扩成"查库 + 现场解剖"。worker 取到样本后不再只跑 YARA，而是走 `analyzer.py` 的静态流水线，产出结构化报告存进 `samples.report`。

**分析内容**

| 维度 | 做法 |
| --- | --- |
| PE | 手写解析：机器/子系统/时间戳/入口点/签名目录/.NET、节区权限与熵、附加数据、导入表、导出表 |
| 字符串 | URL、IPv4、注册表路径、命令行、Base64 段、钱包地址，去重截断 |
| 行为画像 | 注入三件套、进程镂空、下载执行（联网 API + URL）、持久化（Run 键 + 注册表写）、勒索（加密 API + 文本）、反分析、UPX/高熵、W+X 节区 |
| YARA | 沿用 `/data/rules`，命中带 severity；high 直接 malicious |
| 评分 | 风险分 0–100：≥55 或 YARA high → malicious/block 88；≥30 → suspicious/sandbox 62；≥12 → observe 45；否则 clean 95 |

**接口**

- `GET /v1/samples/{sha}`：queued / done / error
- `GET /v1/analysis/{sha}`：完整 JSON 报告（401 / 400 / 404 语义齐全）
- `/v1/lookup`：命中时额外带 `analysis` 摘要（fileType、risk、4 条 reasons、behavior 标签、yaraHits）与 `reportUrl`

**实测**

- 合成 PE（注入 + 下载 + Run 键 + 加密 + 反调试导入）→ `malicious/block 88`，行为标签 5 项，理由按严重度排序
- 正常内部 exe（无签名）→ `clean 95`，只留一条"无签名"理由
- EICAR（非 PE）→ YARA high 直接 `malicious`
- 畸形输入（0 字节/截断 MZ/随机字节）→ 只记录 parseError，worker 不退出

**踩坑**

- 旧报告是 YARA-only 格式（`{"rules":[]}`），已用 `backfill_analysis.py` 回填 5 条；API 摘要对旧格式返回 null 而不是报错
- worker 原来的 Redis 连接会偶发 `Timeout reading from 127.0.0.1:6379` 并空转，改成 keepalive + health_check + 断线重连
- Python 的 bytes 正则不能直接写中文，勒索文本改成 ASCII 规则 + UTF-8 关键词两路匹配
- API 函数名匹配要注意 ANSI/Unicode 后缀（`RegSetValueExA` / `URLDownloadToFileA`），否则会漏掉一半导入

---

## 十三、2026-11-29 未知样本上云 + 运行后看护

这一节是假蓝屏屏幕锁事件之后的补强：门禁只在进程创建时判一次，样本一旦被放行就没有第二道防线；云端也只有哈希查询。现在补上两条。

### 1. 未知样本自动上云

触发条件：本地融合结论是 `Sandbox`（可疑、需要沙箱），且开启了云查。

流程（`CloudLookup.AnalyzeFile`）：

1. 读文件，大小 0 < size ≤ `CloudUploadMaxMb`（默认 8 MB）
2. `POST /v1/samples`（`application/octet-stream`，Bearer 构建令牌）上传原件
3. 轮询 `GET /v1/samples/{sha}`，间隔 400 ms，上限 `CloudUploadWaitMs`（默认 12 s）
4. 状态 `done` 后拉 `GET /v1/analysis/{sha}`，转成 `CloudVerdict`
5. 云端 `malicious` → 直接按危险处置并拉黑路径；云端 `clean ≥85` → 记入 GoodCache 放行；其它按本地结论继续

配置项（`ServiceConfig`）：

```json
"cloudAutoUpload": true,
"cloudUploadMaxMb": 8,
"cloudUploadWaitMs": 12000
```

实测：14 KB 合成 PE 上传到出报告约 1 s（worker 常驻、规则已热加载），结论 `malicious/block 88`，行为标签 5 项。上传失败或超时只记日志，不改本地判定。

### 2. 运行后看护

**屏幕锁 / 全屏置顶（GUI 侧）**

服务跑在 session 0，`EnumWindows` 看不到用户桌面，所以看护放在 `C2H6O.UI` 的 `ScreenGuard`：

- 每 1.4 s 枚举顶层窗口，取 `GetWindowRect` 与 `GetMonitorInfo` 判断是否铺满显示器，`WS_EX_TOPMOST` 判断置顶
- 命中伪造蓝屏/锁屏文案（`Windows Update`、`Your computer is not working`、`reinstall the system`、`STOP: Null`、勒索声明等）→ 立即终止
- 通用兜底：全屏 + 置顶 + 启动 10 分钟内，标题像系统告警或镜像在 `Temp/Downloads/AppData`，且 `TrustStore` 判定无签名 → 终止
- 终止走管道 `kill_pid`，由 SYSTEM 服务 `OpenProcess + TerminateProcess`；管道失败则 GUI 自己 `Process.Kill()` 兜底
- 已处置 PID 记 15 分钟，避免重复弹窗/重复杀

**批量改写熔断（服务侧）**

驱动本来就上报每条 `IRP_MJ_WRITE`，所以不用改内核：

- `RansomGuard` 按 PID 统计 10 s 窗口内**去重**的文档/图片/压缩包写入路径数
- 阈值 `ransomBurstFiles`（默认 80）→ `ransom-burst`，终止进程并写 `C:\C2H6O\logs\watchdog.jsonl`
- 同一文件反复写只算一次，避免 Word 自动保存误伤；镜像已签名（OneDrive、网盘、备份工具）直接跳过
- 配置项：`ransomGuardEnabled` / `ransomBurstFiles` / `ransomBurstSeconds`

### 验证与包

- `dotnet build service/C2H6O.Service`、`dotnet build gui/C2H6O.UI` 均 0 warning 0 error
- CI run `46210595343` 成功，产物 `C2H6O-Setup-0.2.2-cloudon-v4.exe`，SHA-256 `c1330e4b49cb7fd8da3fe4dd747f9c2652493cbb1e296014cc0bb4877bc6a301`
- 下载：`https://154.219.110.51/dl/C2H6O-Setup-0.2.2-cloudon-v4.exe`（`/srv/c2h6o-dl/` 已同步）

### 残余缺口

- 屏幕锁窗口若自绘文本（标题为空），文案规则拿不到，只能靠"全屏+置顶+无签名+投放目录"兜底；再往下要接 OCR 或窗口像素采样
- 批量改写只按扩展名计数，内存映射写（section 对象）不一定走 `IRP_MJ_WRITE`
- 自动上传默认开，会占用上行带宽；大文件（>8 MB）不上传，需要手动提交或调高上限

---

## 十四、2026-11-29 MBR 篡改（bootkit）补强

前面把假蓝屏当成"运行期屏幕锁"处理，方向错了：用户确认那次是 **MBR 被改写**，蓝屏画面是 bootkit/伪引导程序在 Windows 启动之前画出来的，不是某个窗口。这解释了为什么进程门禁、Sandboxie、`EnumWindows` 看护都拦不住——它们都跑在 Windows 起来之后。

### 云端静态检测（已上线）

- 新规则 `Raw_Disk_Bootkit_Writer`（`rules/` 与 `cloud/rules/` 各一份，VPS `/data/rules` 已同步）：
  - `PhysicalDrive`（ascii/wide）、`IOCTL_DISK_SET_DRIVE_LAYOUT`、`IOCTL_DISK_UPDATE_PROPERTIES`、`bootkit`、`BootMgr`、`MBR`、`boot sector`
  - 条件：PE 且（2 个 raw 特征 或 raw + 1 个 boot 特征 或 2 个 boot 特征）
- `analyzer.py` 新增行为标签：
  - `raw-disk`（原始磁盘访问，+16）
  - `bootkit`（raw-disk + 引导区关键词/扇区写入 API，+20）
- 实测：在合成 PE 末尾追加 `\\.\PhysicalDrive0 / MBR / bootkit / IOCTL_DISK_SET_DRIVE_LAYOUT` → `malicious/block 88`、`risk 100`、标签 `raw-disk` + `bootkit`、YARA 命中 `Raw_Disk_Bootkit_Writer`

### 本地 MBR/GPT 完整性看护（BootGuard）

minifilter 接不到物理磁盘裸写，所以放在服务里做**启动后比对**：

- 服务启动 60 s 后首次检查，之后每 `bootGuardIntervalMinutes`（默认 5）分钟一次
- 依次读 `\\.\PhysicalDrive0..7` 的 LBA0（512 B）和 LBA1（GPT 头）
- 首次运行写基线 `C:\C2H6O\data\boot-baseline.json`（base64 保存原始扇区）
- 之后逐项比对：
  - 分区表（偏移 446..509）变了 → `分区表被改`
  - 引导代码（0..445）变了 → `MBR 引导代码被改`
  - 签名（510..511）异常 → `引导扇区签名异常`
  - GPT 头变了 → `GPT 头被改`
- 命中后写 `C:\C2H6O\logs\watchdog.jsonl`，并在控制台事件列表产生一条 `boot-integrity` 事件（Pid 0）
- 可选自动回写：`bootGuardRestoreMbr`（默认 **false**）。只有"引导代码变、分区表没变、签名正常"才回写，避免把分区表写坏
- 配置：`bootGuardEnabled` / `bootGuardIntervalMinutes` / `bootGuardRestoreMbr`

### 边界

- 这一层是**事后发现**，拦不住"写入 MBR 后立刻重启"的样本；要拦裸写，需要磁盘过滤驱动（不是 minifilter），挂到 `\Device\HarddiskN\DR0` 上拦 `IRP_MJ_WRITE`/带写权限的 `IRP_MJ_CREATE`
- 首次基线必须在干净系统上采集；已感染机器装上去只会把感染后的 MBR 当基线
- 真正的 pre-boot 可信要靠 Secure Boot + BitLocker（TPM/PIN）+ 测量启动，软件层只能做完整性和恢复
- 恢复现场：WinPE/安装盘里 `bootrec /fixmbr`、`/fixboot`、`/rebuildbcd`；虚拟机直接回滚快照最稳，先别在原盘上反复跑样本

### 包

`C2H6O-Setup-0.2.2-cloudon-v5.exe`，SHA-256 `66113dfb262715b8507c4c5c6b88df63a48d052b06f1639d128d9b8d13e58f97`，CI run `46211358900`。

---

## 十五、2026-11-29 磁盘过滤驱动（C2H6ODiskGuard）

minifilter 只挂卷，看不到 `\\.\PhysicalDriveN` 的裸写；MBR 投放器正是走这条路径。所以新增第二个内核驱动，直接挂到磁盘设备 `\Device\HarddiskN\DR0` 上。

### 驱动策略

- `IRP_MJ_CREATE`：请求带 `FILE_WRITE_DATA / FILE_APPEND_DATA / GENERIC_WRITE / GENERIC_ALL` 的写打开，非白名单进程一律 `STATUS_ACCESS_DENIED`
- `IRP_MJ_WRITE`：非白名单进程的裸盘写一律拒绝
- `IRP_MJ_DEVICE_CONTROL`：
  - `IOCTL_DISK_SET_DRIVE_LAYOUT_EX`、`IOCTL_DISK_SET_PARTITION_INFO_EX`、`IOCTL_DISK_UPDATE_PROPERTIES`、`IOCTL_DISK_GROW_PARTITION` 全部拒绝
  - `IOCTL_SCSI_PASS_THROUGH` / `_DIRECT`：解析 CDB，WRITE(6/10/12/16)、WRITE SAME、FORMAT UNIT、SANITIZE、UNMAP 拒绝；只读 CDB 放行
  - `IOCTL_ATA_PASS_THROUGH` / `_DIRECT`：非白名单一律拒绝
- 白名单按**完整路径**校验，不是只比文件名：
  - `C2H6O.Service.exe` 必须在 `\Program Files\C2H6O\`（含 x86）
  - 系统工具必须在 `\Windows\System32\`：`diskpart`、`chkdsk`、`format`、`bootrec`、`bcdboot`、`dism`、`wbadmin`、`defrag`、`repair-bde`、`manage-bde`、`vssadmin`、`svchost`、`mmc`、`dfrgui`、`WmiPrvSE`、`vds`、`diskshadow`
  - 额外放行项：`HKLM\SYSTEM\CurrentControlSet\Services\C2H6ODiskGuard\Parameters\AllowedImages`（REG_MULTI_SZ，文件名后缀匹配，管理员自行维护）
- 控制设备 `\\.\C2H6ODiskGuard` 暴露 `IOCTL_C2H6O_DISKGUARD_STATS`（blocked / allowed / attached / last pid / last ioctl）；服务每 5 秒轮询，变化时写事件列表 `disk-guard`

### 安装与加载

- 驱动服务名 `C2H6ODiskGuard`，`type= kernel`、`start= system`，由 `install-driver.ps1` 创建并立即 `sc start`
- `DriverEntry` 同步挂载 `PhysicalDrive0..15`；挂载数写到服务键 `Parameters\AttachedDisks`，安装脚本校验 ≥1 才算成功
- 卸载：`sc stop/delete`，删 `C2H6ODiskGuard.sys`
- 依赖测试签名（与 minifilter 同一张证书）

### 边界（必须知道）

- 这是**运行期**防护：驱动加载前、或引导区代码执行时它管不到；MBR 写入后立刻重启仍可能先于安全启动完成
- 只挂载 DriverEntry 时已经存在的磁盘；热插拔的新磁盘不在覆盖内（没有注册 PnP class filter）
- 手工 `IoAttachDeviceToDeviceStack` 不是微软推荐的 class upper filter 安装方式，兼容性需在目标机型验证；`sc start` 成功但 `AttachedDisks=0` 时安装脚本会直接失败
- 管理员级恶意驱动可以绕过（加载到本驱动之下，或把自身放进 System32 白名单目录）；它防的是普通提权后的用户态投放器
- 会拦掉未列入白名单的第三方分区/镜像/备份工具；需要时把进程名加进 `AllowedImages`
- 已在 CI 编译、签名、打包；**尚未在真机/VM 上装驱动验证**，首次测试必须在快照 VM 里做，避免影响宿主

### 验证步骤（快照 VM）

1. `bcdedit /set testsigning on` + 重启（已有环境）
2. 安装 v7，检查：
   - `sc query C2H6ODiskGuard` → RUNNING
   - `(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\C2H6ODiskGuard\Parameters').AttachedDisks` → ≥1
3. 反向测试（应失败）：
   ```powershell
   [IO.File]::Open('\\.\PhysicalDrive0','Open','ReadWrite')
   ```
   PowerShell 不在白名单 → 应抛 Access denied
4. 正向测试：`diskpart` → `list disk` 正常；`Get-CimInstance Win32_DiskDrive` 正常（只读）
5. 样本测试：在快照里跑 MBR 投放器，预期在写 `PhysicalDrive0` 时失败；控制台应出现 `disk-guard` 事件

### 包

`C2H6O-Setup-0.2.2-cloudon-v7.exe`，SHA-256 `25ecabf77b2eac6994c631b84e78e1ed8dca7c37fd058bad7f1b1244f04462ea`，CI run `46214761071`。

## 在线安装器的清单与负载发布（2026-12-06）

在线安装器直接 GET `https://c2h6o-antivirus.ccwu.cc/dl/manifest.txt`，但 `/dl/` 在 443 段原本是 `internal;`（只给后端 `X-Accel-Redirect` 用，安装包下载要过验证码）。结果安装器拿到 404，界面报「取不到组件清单：请求失败（12030）」。

修法是在 `snippets/c2h6o-proxy.conf` 的 `location /dl/ { internal; ... }` **之前**加两条公开路由，其余 `/dl/` 仍保持 internal：

```nginx
location = /dl/manifest.txt {
    alias /srv/c2h6o-dl/manifest.txt;
    default_type text/plain;
    add_header Cache-Control "no-store" always;
    add_header Access-Control-Allow-Origin "*" always;
}
location ~ ^/dl/([0-9]+\.[0-9]+\.[0-9]+/.+)$ {
    alias /srv/c2h6o-dl/$1;
    default_type application/octet-stream;
    add_header Cache-Control "no-cache" always;
    add_header Accept-Ranges bytes always;
}
```

发布新版本的步骤：

1. 负载放 `/srv/c2h6o-dl/<ver>/{core-<ver>.7z,sandboxie-*.exe}`
2. 写 `/srv/c2h6o-dl/manifest.txt`（行式，`version` / `base` / `item=key|name|size|sha256|required`）
3. `sha256sum` 与 `stat -c %s` 必须跟清单一致，安装器边下边校验，不一致会删文件重来
4. 自测：
   ```bash
   curl -s https://c2h6o-antivirus.ccwu.cc/dl/manifest.txt
   curl -s -r 0-65535 -o /dev/null -w '%{http_code}\n' https://c2h6o-antivirus.ccwu.cc/dl/0.5.3/core-0.5.3.7z
   ```

注意：`/dl/C2H6O-Online-<ver>.exe` 这类根目录文件仍然 internal（验证码通道），不要为了“能下”把整个 `/dl/` 放公开。

## 0.5.4：控制台「联系不上策略服务」的根因与修法（2026-12-06）

现象：安装完成后控制台右上角红「服务离线」，主区「联系不上策略服务」，`sc query C2H6OAgent` 却是 Running，service.log 里每隔 6 秒一条 `control pipe client connected (wN)`，但整份日志里 **一条 `pipe request cmd=` 都没有**。

根因是管道两端的打开方式不一致：

- 服务端 `NamedPipeServerStreamAcl.Create(..., PipeOptions.Asynchronous, 0, 0, ...)` —— 重叠句柄 + 0 字节缓冲；
- 客户端 `CreateFileW(..., flags: 0)` + `FileStream(isAsync: false)` —— 同步句柄。

同步客户端往异步服务端写请求时，`WriteFile` 会把数据压在缓冲里不投递，服务端 `ReadLineAsync` 等满 8 秒超时都收不到一行，回 `pipe client timed out waiting for a request line`；控制台每 5 秒重连一次，次次如此。另外服务端 `StreamWriter(Encoding.UTF8)` 回包会先写 3 字节 BOM，客户端 `JsonSerializer` 就算收到也会解析失败。

本机最小复现（同一台机器、两个进程）：同步客户端 6 秒收不到任何东西，异步客户端 0 毫秒送达。

修法：

1. 客户端改 `NamedPipeClientStream(..., PipeOptions.Asynchronous)` + `ConnectAsync(1.5s)`，收发全走 `ReadAsync/WriteAsync`；
2. 服务端缓冲从 `0/0` 改 `64KB/64KB`，handler 不再用 `StreamReader/StreamWriter`，改成裸字节读到 `\n` + `JsonSerializer.SerializeToUtf8Bytes` 回包（无 BOM）；
3. 两端都支持 `C2H6O_PIPE_NAME` 环境变量，便于起 dev 实例做并行验证。

验证（dev 实例 + 新控制台）：`pipe request cmd=get_state` 稳定 1 次/秒，每次 `done in 0ms`，界面从「服务离线」变为在线。
