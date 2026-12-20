# 线上运维件归档

这份目录是服务器上实际生效文件的副本，不是模板。改线上之前先看这里，改完线上再覆盖回来。

| 归档文件 | 线上路径 |
| --- | --- |
| `nginx-site.conf` | `/etc/nginx/sites-enabled/c2h6o-cloud` |
| `nginx-proxy.conf` | `/etc/nginx/snippets/c2h6o-proxy.conf` |
| `nginx-vnc.conf` | `/etc/nginx/snippets/c2h6o-vnc.conf` |
| `nginx-host-guard.conf` | `/etc/nginx/conf.d/c2h6o-host-guard.conf` |
| `nginx-ref-guard.conf` | `/etc/nginx/conf.d/c2h6o-ref-guard.conf` |
| `nginx-ratelimit.conf` | `/etc/nginx/conf.d/` 下的限流 zone（`limit_req_zone`） |
| `c2h6o-backup.*` / `c2h6o-purge.*` / `c2h6o-health.*` | `/etc/systemd/system/` |
| `fail2ban-jail.local` | `/etc/fail2ban/jail.local` |
| `c2h6o-event.service` / `c2h6o-event.timer` | `/etc/systemd/system/`（每小时检查事件日历，命中就接管首页） |
| `event-auto.py` | `/usr/local/bin/c2h6o-event-auto` |
| `c2h6o-restart-state.py` | `/usr/local/lib/c2h6o/restart_state.py` |
| `c2h6o-restart.sh` | `/usr/local/sbin/c2h6o-restart` |
| `c2h6o-restart-request.sh` | `/usr/local/sbin/c2h6o-restart-request` |
| `c2h6o-restart-resume.sh` | `/usr/local/sbin/c2h6o-restart-resume` |
| `c2h6o-restart-trigger.path` / `c2h6o-restart-request.service` / `c2h6o-restart-resume.service` | `/etc/systemd/system/` |
| `gatus-config.yaml` | `/opt/gatus/config.yaml`（Gatus 服务拨测，数据 `/opt/gatus/data/gatus.db`，监听 `127.0.0.1:3301`） |
| `gatus.service` | `/etc/systemd/system/gatus.service`（二进制 `/opt/gatus/gatus`，运行用户 `gatus`） |
| `/etc/c2h6o/gatus.env` | SMTP 口令（`GATUS_SMTP_PASSWORD`），由 systemd `EnvironmentFile` 注入，不进仓库 |

约定：

- 归档里的内容必须与线上逐字节一致，同步后可以用 `sha256sum` 比对。
- 两个 guard 文件是 2026-12-11 加的：`host-guard` 只认自己的域名和 IP，陌生 Host 返回 `444`；`ref-guard` 把站外 Referer 的页面 302 到 `/guard.html`。
- 该目录不含证书、私钥和 `cloud.env`，别把密钥往这里放。

## 拨测与邮件告警

`gatus` 服务监听 `127.0.0.1:3301`，数据在 `/opt/gatus/data/gatus.db`（sqlite，60 秒一次，保留约 25 小时）。
nginx 把 `/uptime/api/` 反代到它，前端 `/uptime` 是站内浅色页面。

邮件告警走项目自有的 `smtp.mail.v.cd:465`（`c2h6o@v.cd`），收件人是
`chenxuanyuan557@gmail.com` 和 `18088255969@163.com`。规则：连续 2 次失败才发信，
连续 2 次成功判恢复并补一封。13 个 endpoint 都要显式写 `alerts: - type: email`，否则不会发。

两个坑：

- `alerting.email.from` 不能带显示名（`名字 <addr>` 会被 gomail 二次编码成非法地址），只写纯地址。
- 口令只放 `/etc/c2h6o/gatus.env`（`640 root:gatus`），配置里用 `${GATUS_SMTP_PASSWORD}` 引用。

```bash
# 改完配置
sudo systemctl restart gatus
journalctl -u gatus -f | grep -E "Sending|Failed to send"
```

## 异常请求告警

`c2h6o-cloud` 内置 `AbnormalRequestMonitor` 后台服务，1 秒一次跟随 `/var/log/nginx/access.log`（首次启动从文件末尾开始，只监测新请求；logrotate 后自动从头读新文件）。命中以下高置信情况才会发邮件给告警收件人：

- 敏感路径探测且真的返回 2xx：`/.env`、`/.git`、`/wp-admin`、`/phpmyadmin`、`/vendor/`、`/actuator` 等（404/400/444/301 等背景扫描只静默计数）；
- 疑似攻击载荷且真的返回 2xx：`../`、`union select`、`<script`、`;wget` 等（被拒绝的 4xx 只静默计数）；
- 接口鉴权失败：1 分钟内 3 次 401，或对 `/admin/api` 等后端接口的 403；
- 触发限流（429）、服务端错误（5xx）、请求洪泛（单 IP 60 秒 ≥ 120 次）。

非法 Host（444）、畸形请求（400）、非常规请求方法（如扫描器/垃圾流量）只静默计数，每 30 分钟在服务日志里汇总一次，不再发邮件。

去重与限流：同一来源 + 同一类异常 30 分钟内只提醒一次；告警邮件最快 60 秒一封、每小时最多 6 封；内网/回环/源站自身请求直接忽略。

```bash
# 收件人：/etc/c2h6o/cloud.env 里的 C2H6O_ALERT_EMAIL（逗号分隔）；不填则发给在任超级管理员
echo 'C2H6O_ALERT_EMAIL=18088255969@163.com,chenxuanyuan557@gmail.com' >> /etc/c2h6o/cloud.env

# 日志读取权限：service 里给 c2h6o 补 SupplementaryGroups=adm（access.log 是 640 www-data:adm）
grep -n 'SupplementaryGroups=adm' /etc/systemd/system/c2h6o-cloud.service || \
  sed -i '/^Group=c2h6o$/a # adm 组授予 /var/log/nginx/access.log 的只读权限（异常请求监测）\nSupplementaryGroups=adm' /etc/systemd/system/c2h6o-cloud.service
systemctl daemon-reload && systemctl restart c2h6o-cloud

# 验证：普通 404 背景扫描（如 /.env）不再发邮件；只有命中 2xx 的敏感路径或 5xx/401/429/洪泛才会告警
curl -s -o /dev/null -w '%{http_code}\n' https://c2h6o-antivirus.ccwu.cc/.env
journalctl -u c2h6o-cloud -n 30 | grep -E '异常请求告警|邮件已发往'
```

环境变量：`C2H6O_ALERT_EMAIL`（收件人列表，可选）、`C2H6O_NGINX_LOG`（默认 `/var/log/nginx/access.log`）。

## 网站安全扫描

后台「安全扫描」界面可选择扫描目标：`C2H6O 官网（本站）`（取 `C2H6O_PUBLIC_URL`）或 `同学网站 · 小游戏合集`（`C2H6O_FRIEND_SITE_URL`，默认 `https://game.justpassingby.us.ci`）。后端只允许这两个域名，避免把扫描接口变成任意地址 SSRF；外部站点只按首页实际链接爬取，不会把本站专有路径当成死链探测。

## 重启台的权限链路

后台「服务器重启」不是应用自己重启机器。`c2h6o-cloud` 以 `c2h6o` 运行且 `NoNewPrivileges=yes`，它只做一件事：把请求写进 `/var/lib/c2h6o/restart/request.json`。root 侧的 `c2h6o-restart-trigger.path` 监视这个文件，1 秒内拉起 `c2h6o-restart-request.service` 校验参数，再用 `systemd-run` 跑 `c2h6o-restart`：停服 → `sync` → `reboot`。开机后 `c2h6o-restart-resume.service` 检查 `state.json` 的 `phase` 是否为 `rebooting`，是才拉起 10 个单元并校验 `http://127.0.0.1:5080/healthz`。

每一步写进 `/var/lib/c2h6o/restart/state.json`（root 写、644 让应用可读），后台页和控制台页都读这一份。验证链路用 `dry-run`：完整记录十步，不停服务也不重启。

```bash
# 演练（不重启）
sudo c2h6o-restart --mode dry-run --reason "演练：验证链路可用" --by cli

# 线上状态
sudo python3 -c "import json;d=json.load(open('/var/lib/c2h6o/restart/state.json'));print(d['phase']);[print(s['key'],s['state']) for s in d['steps']]"
```

## 仓库与双远端

- `origin` → `https://github.com/yghxdmdjjdcxy/c2h6o`（**公开**源码仓库，站点页脚的"源码仓库/问题反馈"指向这里）。
- `audit` → `https://github.com/yghxdmdjjdcxy/c2h6o-production-audit`（**私有**，内部审计与设计稿快照，继续保留推送）。

日常：`git push origin <分支>`（公开），内部审计另推一次 `git push audit <分支>:driver-observation-mvp`。

注意：公开库里 `windows-installer-build`、`cloud-rules` 两个工作流已手动禁用（签名证书/部署密钥只放在私有库）；需要公开库出包时，把 `C2H6O_SIGNING_CER_BASE64`、`C2H6O_SIGNING_PFX_BASE64`、`C2H6O_SIGNING_PFX_PASSWORD`、`C2H6O_RULES_KEY`、`C2H6O_DEPLOY_KEY` 同步过去再 `gh workflow enable`。

## 在线支付（零启支付 0qpay）

支付走子平台 API：`https://pay.0qpz.com`，认证头 `X-Platform-Id` + `X-Api-Key`。凭证只放 `/etc/c2h6o/cloud.env`（600 root:c2h6o），**不进仓库**：

```
C2H6O_PAY_KEY=<api_key>
C2H6O_PAY_PLATFORM_ID=<platform_id>
C2H6O_PAY_BASE=https://pay.0qpz.com   # 可省，默认就是这个
```

两个凭证配齐才会打开「扫码支付」；缺任意一个时 `/account/billing` 返回 `payEnabled:false`，购买按钮退回兑换码提示。

### 下单链路

1. 前端 `POST /account/billing/order {plan, channel}` → 落一张 pending 订单（订单号形如 `CH-20261218-ABC123`，同时就是平台的 `merchant_order_no`）
2. 服务端调 `POST /api/v1/pay/create`（`scene=native`，金额取订单 `fen`，**只发** `product_title` / `merchant_order_no` / `amount` / `channel` / `scene`）→ 拿 `code_url`
3. `code_url` 存进 `orders.code_url`；前端用 `/account/billing/order/{id}/qr.png` 展示（服务端 QRCoder 现画，不依赖外部图床）
4. 用户扫码付款 → 平台回调 → 入账；前端同时轮询 `POST /account/billing/order/{id}/sync`，回调没到也能靠 `POST /api/v1/pay/query/status` 自愈补账

### 对支付平台的数据最小化（硬约束）

支付平台是「中间商」，**不能让它拿到能反查到站内账号的任何东西**。`CreateAsync` 的参数表里已经没有 `attach` / `client_ip` / `device` 了，别再传：

| 字段 | 处理 | 原因 |
| --- | --- | --- |
| `merchant_order_no` | 发，就是 `orders.id` | 形如 `CH-20261218-ABC123`，随机串，不含账号、邮箱 |
| `product_title` | 发，固定文案「C2H6O 云端服务」 | 不带套餐名/购买意图 |
| `amount` / `channel` / `scene` | 发 | 收款必需 |
| `attach` | **不发**（曾传账户 UUID，已去掉） | 等于把站内账号直接交给平台；对账只靠 `merchant_order_no` 就够了，回调验签里 `attach` 为空按空串处理 |
| `client_ip` | **不发**（曾传用户真实 IP，已去掉） | 平台看到的是请求来源 IP，也就是我们自己的 VPS `154.219.110.51` |
| `device` / `is_mobile` 以外的 UA 信息 | **不发** | 终端信息不出站；`is_mobile` 只是微信内置浏览器跳转用的布尔值 |

改完可以放心验证：`POST /api/v1/pay/create` 的请求体里出现 `attach`、`client_ip`、`device` 任一字段都算回归。

### 回调

- 路由：`POST /account/billing/notify/{动态令牌}`（平台每单追加不同令牌，必须通配）；不带 token 的 `/notify` 留给自测与手工补单
- 控制台「回调网关」填：`https://c2h6o-antivirus.ccwu.cc/account/billing/notify`
- 验签严格按文档，不做多拼法猜测：

  ```
  platform_order_no|merchant_order_no|payment_method|amount(两位小数)|status|transaction_id|sign_nonce|attach|sign_timestamp
  ```

  HMAC-SHA256(API Key) → 小写十六进制，与 `sign` 定长比较；再校验 `sign_timestamp` 与服务器时间相差 ≤ 900 秒（防重放）。
- 增强验签：回调若带 `sign_rsa`，用 `GET /api/v1/site/callback-public-key` 拉公钥（按 `sign_key_id` 缓存 1 小时）对同一签名串做 RSA-SHA256 验签，失败即拒。**API Key 泄露也伪造不了回调。**
- 幂等：`orders.status in ('pending','expired')` 的原子 UPDATE 当闸门，重复回调不再加额度；`cancelled` 的订单不给货，留人工。
- 额度只认订单行的 `credits`；回调金额与订单金额对不上会写进日志 `note` 提醒核对。
- 审计：每次回调（含验签失败）追加一行到 `/data/pay-callbacks.jsonl`；`GET /v1/pay/callbacks` 看最近 50 条（Bearer 内置令牌；注意 `C2H6O_TOKEN` 支持逗号分隔多个令牌，取其中一个，别把整串当 Bearer）。
- 平台重试：5s / 30s / 2min / 10min / 30min 共 5 次；**必须回 HTTP 200**，我们回纯文本 `success`。

### 控制台侧要配的

| 项 | 值 |
| --- | --- |
| 回调网关 | `https://c2h6o-antivirus.ccwu.cc/account/billing/notify` |
| 回调域名白名单 | `c2h6o-antivirus.ccwu.cc` + `*.ccwu.cc` |
| IP 白名单 | 留空；若要锁，填 VPS 出口 IP `154.219.110.51`（我们调平台 API 的源站） |
| 交易限额 | 单笔 1–500 元、单日 2000 元 |
| 子平台状态 | 必须是「正常」。显示「禁用」时列表开关点不动，下单/自检一律 404「子平台不存在」，只能删掉重建 |

配完用 `POST /api/v1/platform/self-check`（只读、不产生订单）自查：IP、密钥、回调节点域名、HTTPS 哪一项没过。

> **2026-12-18 重建记录**：原子平台 `sz4rqqrmlk77` 变成「禁用」且开关点不动，`POST /api/v1/platform/self-check` 和控制台「自检」按钮都返回 404「子平台不存在」。新建子平台 `dr7jcd7472th`（状态正常）后，同一张凭证直接调 `POST /api/v1/pay/create` 立刻返回 `code_url`，站点侧 `payEnabled:true`、下单拿到二维码并出 PNG，说明链路本身没问题——**控制台「自检」按钮对任何子平台都 404，属控制台自身缺陷，不能用来判断凭证是否有效**。
>
> 判断凭证是否可用的正确姿势：`POST /api/v1/pay/create` 看有没有 `code_url`；站点侧看 `/account/billing` 的 `payEnabled` 与 `POST /account/billing/order` 返回的 `codeUrl`。
>
> 重建子平台时 API Key 只在「创建成功」弹窗里显示一次，关闭后无法再看，**当场抄进 `cloud.env`**；旧子平台若还留着「禁用」状态不影响新平台。

### 自测

```bash
# 1) 造一张 pending 订单
sudo -u postgres psql -d c2h6o -c "insert into orders (id,account_id,plan,fen,credits,status)
  values ('CH-20261218-ABC123','<account uuid>','starter',900,20000,'pending');"
```

```python
# 2) 按文档算签名，输出一行 JSON（amount 两位小数、attach 为空要留空段）
import hmac, hashlib, json, time
key = open('/etc/c2h6o/pay.key','rb').read().strip()
p = {"platform_order_no":"WX1","merchant_order_no":"CH-20261218-ABC123","payment_method":"wxpay_native",
     "amount":9.00,"status":"PAID","transaction_id":"T1","attach":"","sign_nonce":"n1",
     "sign_timestamp":int(time.time())}
s = "|".join([p["platform_order_no"],p["merchant_order_no"],p["payment_method"],f'{p["amount"]:.2f}',
              p["status"],p["transaction_id"],p["sign_nonce"],p["attach"],str(p["sign_timestamp"])])
p["sign"] = hmac.new(key, s.encode(), hashlib.sha256).hexdigest()
print(json.dumps(p, separators=(',',':')))
```

```bash
# 3) 投递（token 段随便写，验证通配路由）
curl -sS -X POST https://c2h6o-antivirus.ccwu.cc/account/billing/notify/test \
  -H 'Content-Type: application/json' --data-binary '<第 2 步输出>'
```

## 全站数据安全加固（2026-12-18）

背景：Cloudflare 保留不动（之前的 CC 攻击就是它扛下来的）。在其后把其余所有能摸到用户数据的口子收掉。

**nginx（VPS `/etc/nginx`，仓库对应 `cloud/deploy/ops/nginx-*.conf`）**

- `conf.d/00-c2h6o-realip.conf`（仓库 `nginx-realip.conf`）：`set_real_ip_from` 只列 Cloudflare 官方网段 + `real_ip_header CF-Connecting-IP`。之前 `c2h6o-ratelimit.conf` 无条件信任请求头 `CF-Connecting-IP`，而访问日志里 `$remote_addr` 一直是 CF 边缘 IP —— 后端 `X-Real-IP` 拿到的是 CF 节点 IP，登录/注册限流桶按 CF 节点分，审计日志也是 CF IP。现在 `$remote_addr` 全站即真实客户端 IP，直连源站伪造该头无效。
- `c2h6o-proxy.conf`：server 级 + 每个自带 `add_header` 的 location（nginx 的 add_header 不继承）补 `Strict-Transport-Security` / `X-Content-Type-Options` / `X-Frame-Options` / `Referrer-Policy`。
- Cloudreve 面板（存恶意样本镜像）原来公网 `:8443` 可访问、进程监听 `*:5212`。现在 cloudreve `Listen = 127.0.0.1:5212`，nginx `listen 127.0.0.1:8443`，ufw 删除 8443 放行；后端 `C2H6O_CDRIVE_URL=https://127.0.0.1:8443`。要进面板请走 SSH 隧道：`ssh -i ~/.ssh/c2h6o_deploy -L 8443:127.0.0.1:8443 root@154.219.110.51` 后开 `https://127.0.0.1:8443`。

**后端（C2H6O.Cloud）**

- 新增 `Net.cs`：`Net.IsHttps(ctx)`（看 `X-Forwarded-Proto`）与 `Net.ClientIp(ctx)`（看 nginx 写的 `X-Real-IP`）。此前 Kestrel 只见明文 HTTP，`ctx.Request.IsHttps` 恒为 false → 所有登录 Cookie 没带 `Secure`；管理后台审计日志的 IP 恒为 `127.0.0.1`。已全部替换。
- `Accounts.cs`：`sessions.sid` 与 `email_tokens.token` 入库改为存 SHA-256（库或备份被读走不能直接当会话/验证链接用）。**升级后旧的登录会话与未使用的验证/重置链接会失效，需重新登录/重发。**
- `AdminApi.cs` 注册：写死的 `SuperEmail` 只在库里没有任何在任超管时才给 super（一次性引导）；已有超管时该邮箱按普通申请处理并因重复而 409。此前公开仓库里的邮箱是一个可自助提权为 active super 的后门（现因该邮箱已存在而未被利用）。

**主机**

- `chmod -R go-rwx /data`（样本、vault、规则、回调日志等不再全局可读）。
- `/var/backups/c2h6o` 改 700、备份文件 600（原来 755/644，本机任意用户可读含密码哈希的整库 dump）；`c2h6o-backup.sh` 开头加 `umask 077`。
- 未改动但已知：SSH `PasswordAuthentication yes`；Postgres/Redis 仅监听回环、口令非默认；仓库无密钥泄露。

## 站内通知（2026-12-19）

- 后端 `NoticeApi.cs`：表 `site_notices(level, content, active, created_by, created_at, updated_at)`；公开只读 `GET /notice/active`（匿名、`Cache-Control: no-store`，只返回生效中的，按 urgent→important→info 排序，最多 5 条，不含发布人）；后台 `GET/POST /admin/api/notices`、`POST /admin/api/notices/{id}`（改内容/等级/上下线）、`DELETE /admin/api/notices/{id}`，全部要求管理员会话（普通管理员与超级管理员都可以发），写操作记 `admin_audit`（`notice_create/update/delete`）。正文 1~500 字，纯文本，前端不拼 HTML。
- nginx：`c2h6o-proxy.conf` 新增 `location /notice/` 反代到后端。
- 前端：`cloud/site/assets/notice.js`，已注入全部公开页面（含 `events/*`，不含 admin/studio/系统页/older 归档）。每次页面加载都拉一次 `/notice/active`：`urgent` 在文档流最顶部显示红色通栏（会把页头推下去，不遮挡导航），`important` 右下角常驻卡片，`info` 右下角卡片 25 秒自动收起；关闭仅在本次页面生效，下次访问再出现。
- 后台：`admin.html` 新增「站内通知」视图：选等级 → 写一句话 → 立即发布；列表支持上线/下线、编辑内容、删除。
- 资源带 `?v=` 缓存参数（当前 v=2），改 notice.js 后要同步把 23 个页面的版本号加一，否则 nginx 的 7 天 `/assets/` 缓存会继续发旧文件。

## 快速维护页与维护报备审批（2026-12-20）

- 后端新增 `QuickMaintenanceApi.cs`（表 `maintenance_requests`）：后台 `/admin/api/maintenance/overview` 返回身份、KPI、功能列表、报备列表与最近维护流水；`POST /admin/api/maintenance/requests` 提交报备；`POST /admin/api/maintenance/requests/{id}/review` 仅超级管理员审批；`POST /admin/api/maintenance/requests/{id}/cancel` 撤销自己的报备；`POST /admin/api/maintenance/execute` 执行。
- 权限：超级管理员可直接执行任意白名单维护动作；普通管理员不能直接执行，必须先提交维护报备（原因至少 6 字、申请有效期 5~180 分钟），提交后邮件通知全部在任超级管理员；超级管理员批准后，报备变为限时一次性授权，申请人（或超管代执行）在有效期内执行一次后即置为 `used`，过期自动置为 `expired`。所有提交、审批、撤销、执行写入 `admin_audit`（`maint-*`）。
- 白名单动作：临时关闭功能开关、恢复功能开关、发布维护公告（info/important/urgent）、同步云病毒库索引、立即镜像样本到 Cloudrive、刷新 IP 封禁名单、清理过期数据（过期 admin/user sessions、过期封禁、180 天前 status_probe）、启动站点安全体检（本站/同学网站）。所有目标与参数服务端校验；普通管理员执行时使用报备时存储的参数，不能篡改。
- 后台 `admin.html` 新增「快速维护」视图（所有管理员可见）：8 个快捷动作卡片、维护报备与审批表、维护流水；普通管理员点击动作为“提交报备”弹窗；超管审批/代执行；每 5 秒刷新。
- 部署：VPS 更新 `/opt/c2h6o-cloud/C2H6O.Cloud.dll` 与 `/srv/c2h6o-site/admin.html`，重启 `c2h6o-cloud`。

## 代码维护工作区与受控发版（2026-12-20）

- 后端 `CodeMaintenanceApi.cs`：提供 `/admin/api/code/*` 接口（overview / tree / file 读写 / search / diff / discard / commit / pull / patch / revoke / deploy status）。代码工作区位于 VPS `/opt/c2h6o-code/repo`（由 GitHub `main` 初始化，属主 `c2h6o`），提交只保存在本机工作区；GitHub 未配置推送凭据，可用页面「下载补丁」导出 `.patch` 再同步仓库。
- 权限：超级管理员可直接编辑、提交与发版；普通管理员默认只读，需要在后台「快速维护」或代码页提交 `code_maintenance` 报备，经超级管理员批准后在有效期（5~180 分钟）内可编辑/提交（每次保存服务端重新校验授权）；发版需要单独提交 `code_deploy` 报备（目标为当前工作区 HEAD 提交），批准后限时一次性执行；超管也可直接执行 `code_deploy` 或代执行报备。保存/丢弃/提交/同步/发版写入 `admin_audit`（`code-*` / `maint-*`）。
- 前端 `cloud/site/code.html`：`/admin/code` 提供类 VS Code 深色工作界面（活动栏、文件树、搜索、Git 更改、标签页、行号编辑器、输出 / Git Diff / 发版日志 / 报备授权面板），支持 Ctrl+S 保存、Ctrl+P 筛选文件、提交、同步 `origin/main`（要求工作区干净、快进合并）、下载补丁、发版。`admin.html` 导航与「快速维护」页新增代码维护入口。
- 固定发版链路（root 侧）：页面/接口只写 `/var/lib/c2h6o/code/deploy-request.json`，由 `c2h6o-code-deploy.path` 触发 `c2h6o-code-deploy.service` 执行 `/usr/local/sbin/c2h6o-code-deploy`（仓库 `cloud/deploy/ops/c2h6o-code-deploy`，Python3，无任何外部参数）：校验请求/工作区干净/HEAD 一致 → 以 `c2h6o` 运行 `dotnet publish cloud/C2H6O.Cloud/C2H6O.Cloud.csproj -c Release -o /opt/c2h6o-code/publish` → 备份线上 `/opt/c2h6o-cloud` 与 `/srv/c2h6o-site` 将被覆盖的文件到 `/var/lib/c2h6o/code/backups/<时间>-<id>` → `rsync` 替换（静态站点 `cloud/site/` → `/srv/c2h6o-site`，保留 `*.bak*`，不删除既有备份文件）→ `systemctl restart c2h6o-cloud` → 轮询 `127.0.0.1:5080/healthz` 25 秒 → 失败自动回滚旧文件并重启 → 写 `/var/lib/c2h6o/code/deploy-status.json` 与 `deploy.log`（保留最近 5 份备份）。
- VPS 首次安装（root）：
  ```bash
  install -o root -g root -m 755 cloud/deploy/ops/c2h6o-code-deploy /usr/local/sbin/c2h6o-code-deploy
  install -m 644 cloud/deploy/ops/c2h6o-code-deploy.path /etc/systemd/system/c2h6o-code-deploy.path
  install -m 644 cloud/deploy/ops/c2h6o-code-deploy.service /etc/systemd/system/c2h6o-code-deploy.service
  systemctl daemon-reload && systemctl enable --now c2h6o-code-deploy.path
  mkdir -p /opt/c2h6o-code/{publish,.nuget,.dotnet} /var/lib/c2h6o/code/backups
  chown -R c2h6o:c2h6o /opt/c2h6o-code /var/lib/c2h6o/code
  chown -R c2h6o:c2h6o /opt/c2h6o-code/repo
  # nginx 在 /etc/nginx/snippets/c2h6o-proxy.conf 加 location = /admin/code（见仓库副本），nginx -t && systemctl reload nginx
  ```
