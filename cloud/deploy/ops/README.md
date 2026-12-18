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

## 支付回调（子平台）

云查额度目前只有两条进账路径：管理员发兑换码，以及支付子平台的回调。**下单/生成支付链接还没接**，所以现阶段回调只在平台侧发起时才可能到。

- 入口：`POST /account/billing/notify`（公网 `https://c2h6o-antivirus.ccwu.cc/account/billing/notify`），JSON + HMAC-SHA256，成功回纯文本 `success`。
- 口令：`C2H6O_PAY_KEY`（写进 `/etc/c2h6o/cloud.env`，600 root:c2h6o，**不进仓库**）。没配这把钥匙时回调一律 401。
- 验签：平台文档没写死拼法，所以对 `body` / `body+token` / `token+body` / `k=v&` 排序串（±token）各试 hex、HEX、base64，命中即过；**命中的是哪种会写进日志**（`how` 字段）。跑通一笔之后建议按日志收紧成单一拼法。
- 幂等：`orders.status in ('pending','expired')` 的原子 UPDATE 当闸门，重复回调第二次更新不到行 → 记「重复回调」，不再加额度。已 `cancelled` 的订单不给货，留给人工。
- 额度只认订单行里的 `credits`，**不采信回调里的金额**；金额对不上会写进 `note` 提醒人工核对。
- 审计：每次回调（含验签失败）追加一行到 `/data/pay-callbacks.jsonl`；`GET /v1/pay/callbacks`（Bearer 内置令牌）可看最近 50 条。

自测（本机造一张 pending 订单再打一次回调）：

```bash
# 1) 造单
sudo -u postgres psql -d c2h6o -c "insert into orders (id,account_id,plan,fen,credits,status)
  values ('CH-20261218-ABC123','<account uuid>','starter',900,20000,'pending');"

# 2) 签名并投递（KEY 从环境取，别写进命令历史）
python3 - <<'PY'
import hmac,hashlib,json
key=open('/etc/c2h6o/pay.key','rb').read().strip()
body=json.dumps({"order_id":"CH-20261218-ABC123","amount":"9.00","status":"success"},separators=(',',':'))
print(hmac.new(key,body.encode(),hashlib.sha256).hexdigest()); print(body)
PY
curl -sS -X POST https://c2h6o-antivirus.ccwu.cc/account/billing/notify \
  -H 'Content-Type: application/json' -H "X-Signature: <上一步的签名>" --data-binary '<上一步的 body>'
```

注意：`C2H6O_TOKEN` 支持逗号分隔多个令牌，`/v1` 要的是**其中一个**，别把整串当 Bearer 发。
