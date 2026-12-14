# C2H6O 云查 / 云病毒库

给 C2H6O 客户端做两件事：

- **云查**：客户端把文件 SHA-256 发上来，问"这个样本你见过吗、判成什么"
- **云病毒库**：规则 / 模型包的版本清单与下载，客户端验签后再更新

样本上传后由 worker 做**静态分析**：PE 头与节区、导入表、可打印字符串、YARA，再按行为组合打分，产出结构化报告。全程不执行样本，所以不依赖嵌套虚拟化。动态沙箱仍留在本地 Windows 测试机。

## 接口

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/healthz` | 存活 + Postgres/Redis 连通性，免鉴权 |
| POST | `/v1/lookup` | `{"sha256":"..."}` → 判定结果，未知返回 `known:false` |
| POST | `/v1/samples` | 原始 body 上传样本，落盘 + 入队，返回 sha256 |
| GET | `/v1/samples/{sha}` | 分析进度（queued / done / error） |
| GET | `/v1/analysis/{sha}` | 完整静态分析报告（PE / 导入 / 字符串 / 行为 / YARA） |
| GET | `/v1/rules/manifest` | 清单 + base64(DER) 签名 |
| GET | `/v1/rules/{name}` | 规则/模型分片，带 ETag，支持 `If-None-Match` |

除 `/healthz` 外全部要求 `Authorization: Bearer $C2H6O_TOKEN`。`C2H6O_TOKEN` 可写逗号分隔的多个令牌（轮换期新旧并存），比对仍是定长比较。

## 服务器初始化

```bash
# 1. 数据库
sudo -u postgres psql -c "create user c2h6o with password '改成你的库密码';"
sudo -u postgres psql -c "create database c2h6o owner c2h6o;"

# 2. 目录
sudo mkdir -p /data/samples /data/rules /opt/c2h6o-cloud /etc/c2h6o
sudo chown -R c2h6o:c2h6o /data /opt/c2h6o-cloud

# 3. 发布（在你本机或 CI 上编译后 scp 上去）
dotnet publish cloud/C2H6O.Cloud -c Release -o out/cloud
scp -r out/cloud/* root@服务器:/opt/c2h6o-cloud/

# 4. 配置 + 服务
sudo cp cloud/.env.example /etc/c2h6o/cloud.env   # 改密码和 token
sudo cp cloud/deploy/c2h6o-cloud.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now c2h6o-cloud

# 5. worker
sudo cp cloud/tools/worker.py /opt/c2h6o-cloud/
sudo -u c2h6o /opt/yara/bin/python /opt/c2h6o-cloud/worker.py
```

建表在下发首次启动时自动执行（`samples` / `rule_catalog`）。

## 邮件：验证码发信与反馈收信

`/etc/c2h6o/cloud.env` 分两组：

- `C2H6O_SMTP_*`：注册验证、管理员审核、反馈处理结果。DNShe 的 465 端口是隐式 TLS，`Mailer` 用 MailKit 而不是 `System.Net.Mail`。
- `C2H6O_IMAP_*`：反馈邮箱。`MailInbox` 每 `C2H6O_IMAP_POLL_SECONDS` 秒拉一次最近 100 封，按 `Message-ID` 去重，写入 `feedback(kind='mail')`，后台“反馈”页显示为“邮件”。

补充约定：

- DNShe 要求 `MAIL FROM` 与登录邮箱一致；用 `feedback-...` 的凭据不能冒充 `c2h6o@v.cd` 发信（会返回 553）。
- 邮件正文优先取 `text/plain`；只有 HTML 时去掉标签和 script，附件只提示、不入库。
- `Reply-To` 指向 `C2H6O_IMAP_USER`，用户直接回复会回到反馈邮箱；`List-Unsubscribe` 仍指向发件箱，避免退订请求混进反馈。
- IMAP 账号的客户端凭据只放 env，权限 600，不写仓库。

## 规则包签名

私钥只在离线机器上，服务器只有公钥和签好的 manifest。

```bash
# 离线机器：生成密钥（一次性）
./cloud/tools/gen-keys.sh

# 打包机：生成清单并签名
python3 cloud/tools/make-manifest.py /data/rules --version 2026.11.28
./cloud/tools/sign-manifest.sh /data/rules
```

客户端验签（C#）：

```csharp
var manifest = await File.ReadAllBytesAsync("manifest.json");
var sig = Convert.FromBase64String(sigBase64);          // manifest.json.sig
using var ecdsa = ECDsa.Create();
ecdsa.ImportSubjectPublicKeyInfo(pemToDer(publicPem), out _);
if (!ecdsa.VerifyData(manifest, sig, HashAlgorithmName.SHA256))
    throw new InvalidDataException("manifest 验签失败，拒绝更新");
```

**验签不过就不许更新规则**——这是整条链路上唯一不能省的一步，否则等于给所有端点开了个远程写规则的口子。

## 判定口径

worker 把 YARA 命中按 `severity` 映射到客户端 `RiskFusion` 的四档：

| severity | verdict | tier | score |
| --- | --- | --- | --- |
| high | malicious | block | 90 |
| medium | suspicious | sandbox | 60 |
| low | suspicious | observe | 40 |
| 无命中 | clean | clean | 95 |

分数只是给客户端的初始值，客户端仍会跟本地模型、签名、已知良好缓存一起融合，不会单凭云查就阻断。

## 容量与保留

- 样本原文默认长期留在 `/data/samples/<前两位>/<sha>.bin`，按 70G 盘算大约能放 8 万个 500KB 样本；到 80% 就该加盘或改成 7 天保留。
- `samples` 表只存哈希和判定，删原文不影响查历史。
- 规则包与 manifest 每天异地备份一份，别和数据库放同一块盘。

## 双入口：域名 + IP 直连（2026-11-28 起）

`ccwu.cc` 在部分家宽线路上会被按 Host/SNI 重置（实测同一 IP 换 Host 立刻恢复），所以服务端同时挂了两套证书：

| 入口 | 证书 | 用途 |
| --- | --- | --- |
| `https://c2h6o-antivirus.ccwu.cc` | Let's Encrypt，2027-02-26 自动续期 | 能给外部用的公网入口 |
| `https://154.219.110.51` | 自签（IP SAN，2029-11-27 到期，`/etc/c2h6o/tls/ip.crt`） | 客户端走**证书指纹钉死**的备用通道 |

41 号 nginx 配置里 IP 走 `default_server`，不挑 SNI；HTTP 80 一律 301 到 `https://$host$request_uri`。

IP 通道的钉死参数（客户端硬编码，不许从服务器下发）：

```text
SHA-256 指纹：80382315C470B0BD21D7F77F580D35D0480FE0EB85168EC36A56140DC8F9CD2E
SPKI pin   ：+wlhkWa/7fanA0bO8ij2e2oghacDqKvlxGLiay20+vg=
```

C# 写法（只认指纹，不走系统 CA）：

```csharp
var handler = new HttpClientHandler
{
    ServerCertificateCustomValidationCallback = (_, cert, _, _) =>
        cert is not null &&
        Convert.ToHexString(SHA256.HashData(cert.GetRawCertData()))
               .Equals(PINNED_SHA256, StringComparison.OrdinalIgnoreCase)
};
```

自签证书 2029 年到期前必须换，换的时候客户端指纹要同步发版——这是这条通道唯一的运维成本。

## 运维定时器（systemd）

| 单元 | 时间 | 干什么 |
| --- | --- | --- |
| `c2h6o-backup.timer` | 每天 03:30 | `pg_dump` + `/data/rules` 打包到 `/var/backups/c2h6o`，保留 14 天 |
| `c2h6o-purge.timer` | 每周日 04:00 | 删 `/data/samples` 里 45 天未动的原文（DB 行保留，默认值可用 `C2H6O_SAMPLE_DAYS` 改） |
| `c2h6o-health.timer` | 每 5 分钟 | 探 `/healthz`，失败写 `/var/log/c2h6o-health.log` |

配套：`fail2ban` 已启用（`backend=polling`，绕开 systemd socket 那个坑），sshd 5 次失败封 1 小时；journald 上限 300M；`/v1/samples` 走 `limit_req` 20r/s + burst 10。

脚本与单元文件都在 `cloud/deploy/ops/`，改完 `systemctl daemon-reload` 即可。

## 客户端接入（`cloud/client/CloudClient.cs`）

一个可直接拖进 `C2H6O.UI` 的类库文件（net8.0，已用 `dotnet build` 校验 0 警告 0 错误）：

```csharp
var cloud = new C2H6O.Cloud.Client.CloudClient("https://154.219.110.51", token);
var r = await cloud.LookupAsync(sha256);
if (r.Known && r.Tier == "block") { /* 走本地阻断流程 */ }
```

- 证书校验只认 `CloudPinnedSha256`，不查系统 CA；换证书时改常量并发版
- 规则更新流程：`RulesManifestAsync()` → 本地 `ECDsa.VerifyData` 验签 → 通过才覆盖规则文件
- 断网/超时都会抛 `HttpRequestException`，调用方按"未知"处理，绝不能因为云查失败就放行或误杀

## 官网（同域根路径，`cloud/site/`）

同一个域名下分两块地：

- `https://c2h6o-antivirus.ccwu.cc/` → 官网静态页（`/srv/c2h6o-site/index.html`，nginx 直接 `try_files`，不经过 .NET）
- `https://c2h6o-antivirus.ccwu.cc/v1/*` → 云查 API（反代 127.0.0.1:5080）

IP 通道（`https://154.219.110.51/`）同样托管这份官网，但用的是自签证书，浏览器会提示风险——它是给客户端 API 走的，不是给人看的。

改官网：直接改 `cloud/site/index.html`，`scp` 到 `/srv/c2h6o-site/`，`chown www-data:www-data`，不用 reload nginx（静态文件即时生效）。

### URL 不带 `.html`

对外地址统一是 `/docs`、`/download` 这种，磁盘上仍然是 `*.html`。nginx 负责两件事（`cloud/deploy/ops/nginx-proxy.conf`）：

- 无后缀路径 `try_files $uri.html`，把 `/docs` 映射到 `/docs.html`
- 旧地址 `/docs.html` 301 到 `/docs`，外部引用和书签不会断

所以**页面里写链接一律用 `/docs`**，不要再写 `/docs.html`。协作编辑器改的还是 `*.html` 文件，不受影响。

`/download` 是页面，`/download/` 才是受控下载接口，两者靠精确匹配分开。

### 活动页：跨年、春节这类临时页面

`cloud/site/events/` 下放活动页，首页 `try_files /events/active.html /index.html`：

```bash
cp cloud/site/events/_template.html cloud/site/events/spring.html   # 写
./scripts/set-event.sh spring                                      # 上线到首页
./scripts/set-event.sh --off                                       # 下线，恢复默认首页
```

预览不占用首页：`/event/spring`。脚本加 `--deploy=root@<vps>` 会同步到服务器。

### 专题合集

所有专题页都放在 `cloud/site/events/`，入口是 `/special`（`events/index.html`），页脚只留这一条。
12·13 纪念页从 `/memorial` 进，文件是 `events/memorial.html`，旧地址 `/memorial.html` 301 过去。
新增专题不用改导航：写文件 → 在 `/special` 里加一张卡片 → 需要的话 `set-event.sh` 接管首页。
换活动只是换一个文件，不改全站、不 reload nginx。

## 云端静态分析（static-1.0）

`worker.py` 调 `analyzer.py`，对 `/data/samples/<前2位>/<sha>.bin` 做：

- **PE**：机器/子系统/时间戳/入口点/签名目录/.NET，节区权限与熵，附加数据大小，导入表与导出表
- **字符串**：URL、IP、注册表路径、命令行、Base64 段、钱包地址
- **行为画像**：注入（VirtualAllocEx + WriteProcessMemory + CreateRemoteThread）、镂空、下载执行（联网 API + URL）、持久化（Run 键 + 注册表写）、勒索（加密 API + 勒索文本）、反分析、加壳/高熵、W+X 节区
- **评分**：风险分 0–100 → malicious/block（≥55 或 YARA high）、suspicious/sandbox（≥30）、observe（≥12）、clean

报告存在 `samples.report`（jsonb），API 的 `/v1/lookup` 会带 4 条理由与行为标签的摘要，`/v1/analysis/{sha}` 返回完整 JSON。

旧样本迁移：`cd /opt/c2h6o-cloud && C2H6O_PG=... venv/bin/python backfill_analysis.py`。

分析器单测：`python3 -c "from analyzer import analyze; print(analyze('样本.exe'))"`，畸形 PE 只记录 `parseError`，不抛出。
