# 活动页：跨年、春节这类临时页面

站点对外已经是无后缀 URL（`/download`、`/docs`），所以换活动页只是换一个文件，**不用改全站、不用重做页面、不用 reload nginx**。

## 目录约定

```
events/
  index.html       专题与纪念合集，地址 /special
  memorial.html    12·13 纪念页，地址 /memorial
  active.html      正在生效的活动页；存在就接管首页 /
  newyear.html     跨年示例
  _template.html   新活动页从这份复制
```

页面文件都在这里，入口统一走 `/special`，页脚只留一条链接。

| 页面 | 地址 | 日子 |
|---|---|---|
| 圣诞临时主页 | `/event/christmas` | 2026-12-25 → 12-27 |
| 开站满月 | `/event/firstmonth` | 2026-12-28 |
| 跨年值守 | `/event/newyear` | 2026-12-31 |
| 春节值守 | `/event/spring` | 2027-02-06 → 02-20（元宵） |
| 清明 | `/event/qingming` | 2027-04-05 |
| 劳动节 | `/event/labor` | 2027-05-01 → 05-05 |
| 端午 | `/event/dragonboat` | 2027-06-09 |
| 中秋 | `/event/midautumn` | 2027-09-15 |
| 12·13 纪念 | `/memorial` | 每年 12-13 |

农历日期用 `CalendarConvert` 核对过：2027-02-06 正月初一、02-20 正月十五、06-09 五月初五、09-15 八月十五。

样式统一在 `/assets/events.css`，新页面只写内容，不再各带一份内联样式。

## 三个动作

1. **写**：`cp events/_template.html events/spring.html`，改标题和正文。
   站内链接写 `/download`、`/docs` 这种，不要写 `.html`。
2. **预览**：`https://c2h6o-antivirus.ccwu.cc/event/spring`，只影响这个地址，首页不变。
3. **上线 / 下线**：

```bash
./scripts/set-event.sh spring     # 复制成 active.html，首页立即变成活动页
./scripts/set-event.sh --off      # 删掉 active.html，首页立即恢复默认
```

脚本默认改 `cloud/site/events/`。加 `--deploy root@<vps>` 会同时推到服务器上的 `/srv/c2h6o-site/events/`。

## 规则

- `/event` 永远指向当前活动页；没有活动页时 302 回首页。
- 首页 `try_files /events/active.html /index.html`：文件在就用活动页，不在就用 `index.html`，不会 404。
- 活动页里的相对链接要指回正式页（`/features` 等），否则用户进来出不去。
- `events/` 不参与协作编辑器白名单，改活动页仍然走仓库提交。
## 到日子自动接管首页

`calendar.json` 是事件窗口表（含头含尾日期），`scripts/event-auto.py` 装在服务器上作为 `c2h6o-event-auto`，由 `c2h6o-event.timer` 每小时跑一次：当天落在某个窗口里，就把对应的 `events/<slug>.html` 复制成 `events/active.html` 并写 `.active.json` 记录来源；不落在窗口里就删掉 `active.html`。nginx 的 `location = /` 用 `try_files /events/active.html /index.html` 接管，所以文档、下载、开放平台、后台这些路径完全不受影响。

手动操作：

```bash
sudo c2h6o-event-auto --status          # 看今天是哪个窗口、当前接管的是谁
sudo c2h6o-event-auto --now 2026-12-31  # 按指定日期演练一次
sudo c2h6o-event-auto                 # 立即按今天重算
```

活动页里不能有站内 `.html` 链接（脚本会拒绝），一律写成 `/docs`、`/download` 这样的无后缀路径。
