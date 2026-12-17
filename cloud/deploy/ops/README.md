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

约定：

- 归档里的内容必须与线上逐字节一致，同步后可以用 `sha256sum` 比对。
- 两个 guard 文件是 2026-12-11 加的：`host-guard` 只认自己的域名和 IP，陌生 Host 返回 `444`；`ref-guard` 把站外 Referer 的页面 302 到 `/guard.html`。
- 该目录不含证书、私钥和 `cloud.env`，别把密钥往这里放。

## 重启台的权限链路

后台「服务器重启」不是应用自己重启机器。`c2h6o-cloud` 以 `c2h6o` 运行且 `NoNewPrivileges=yes`，它只做一件事：把请求写进 `/var/lib/c2h6o/restart/request.json`。root 侧的 `c2h6o-restart-trigger.path` 监视这个文件，1 秒内拉起 `c2h6o-restart-request.service` 校验参数，再用 `systemd-run` 跑 `c2h6o-restart`：停服 → `sync` → `reboot`。开机后 `c2h6o-restart-resume.service` 检查 `state.json` 的 `phase` 是否为 `rebooting`，是才拉起 10 个单元并校验 `http://127.0.0.1:5080/healthz`。

每一步写进 `/var/lib/c2h6o/restart/state.json`（root 写、644 让应用可读），后台页和控制台页都读这一份。验证链路用 `dry-run`：完整记录十步，不停服务也不重启。

```bash
# 演练（不重启）
sudo c2h6o-restart --mode dry-run --reason "演练：验证链路可用" --by cli

# 线上状态
sudo python3 -c "import json;d=json.load(open('/var/lib/c2h6o/restart/state.json'));print(d['phase']);[print(s['key'],s['state']) for s in d['steps']]"
```
