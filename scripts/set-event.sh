#!/usr/bin/env bash
# 活动页开关：把一个 events/<名字>.html 顶到首页，或者撤下来。
# 用法：
#   ./scripts/set-event.sh newyear                  # 首页变成跨年页
#   ./scripts/set-event.sh --off                    # 首页恢复默认
#   ./scripts/set-event.sh spring --deploy=root@1.2.3.4   # 同时推到服务器
set -euo pipefail

SITE="$(cd "$(dirname "$0")/../cloud/site" && pwd)"
EVENTS="$SITE/events"
DEPLOY=""
NAME=""

for arg in "$@"; do
  case "$arg" in
    --off) NAME="--off" ;;
    --deploy=*) DEPLOY="${arg#--deploy=}" ;;
    -h|--help) sed -n '2,8p' "$0"; exit 0 ;;
    -*) echo "未知参数：$arg" >&2; exit 2 ;;
    *) NAME="$arg" ;;
  esac
done

if [ -z "$NAME" ]; then
  echo "用法：$0 <活动名> | --off [--deploy=root@host]" >&2
  echo "现有活动页：" >&2
  find "$EVENTS" -maxdepth 1 -name '*.html' ! -name '_template.html' ! -name 'active.html' \
    -printf '  %f\n' 2>/dev/null | sed 's/\.html$//' >&2
  exit 2
fi

if [ "$NAME" = "--off" ]; then
  rm -f "$EVENTS/active.html"
  echo "已下线：首页恢复 index.html"
  if [ -n "$DEPLOY" ]; then
    ssh "$DEPLOY" 'rm -f /srv/c2h6o-site/events/active.html'
    echo "已同步到 $DEPLOY"
  fi
  exit 0
fi

case "$NAME" in
  *[!a-z0-9-]*) echo "活动名只能用小写字母、数字和短横线：$NAME" >&2; exit 2 ;;
esac

SRC="$EVENTS/$NAME.html"
[ -f "$SRC" ] || { echo "没有这个活动页：$SRC" >&2; exit 2; }

# 活动页里不该再出现站内 .html 链接，否则又把老习惯带回来
if grep -nE '(href|src)="/[a-z0-9-]+\.html' "$SRC" >/dev/null 2>&1; then
  echo "活动页里还有 .html 链接，先改成无后缀再上线：" >&2
  grep -nE '(href|src)="/[a-z0-9-]+\.html' "$SRC" >&2
  exit 1
fi

cp "$SRC" "$EVENTS/active.html"
echo "已上线：$NAME → 首页 /"
echo "预览地址：https://c2h6o-antivirus.ccwu.cc/event/$NAME"

if [ -n "$DEPLOY" ]; then
  scp -q "$SRC" "$DEPLOY:/srv/c2h6o-site/events/$NAME.html"
  ssh "$DEPLOY" "cp /srv/c2h6o-site/events/$NAME.html /srv/c2h6o-site/events/active.html && chown 1234:1234 /srv/c2h6o-site/events/*.html"
  echo "已同步到 $DEPLOY"
fi