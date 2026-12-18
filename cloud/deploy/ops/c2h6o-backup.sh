#!/usr/bin/env bash
set -euo pipefail
umask 077   # 备份里有密码哈希与会话数据，只给 root 读
# 备份 Postgres + 规则包，保留 14 天
BK=/var/backups/c2h6o
mkdir -p "$BK"
chmod 700 "$BK"
# 注意：cloud.env 里的值带分号，不能用 source，直接取行
PG_LINE=$(grep -m1 '^C2H6O_PG=' /etc/c2h6o/cloud.env | cut -d= -f2-)
PW=$(printf '%s' "$PG_LINE" | sed -n 's/.*Password=\([^;]*\).*/\1/p')
[ -n "$PW" ] || { echo "no password parsed" >&2; exit 1; }
OUT="$BK/db-$(date +%F).sql.gz"
PGPASSWORD="$PW" PGCONNECT_TIMEOUT=5 pg_dump -w -h 127.0.0.1 -U c2h6o -d c2h6o \
  --no-owner --clean --if-exists | gzip -9 > "$OUT"
# 校验 dump 非空
[ "$(gzip -dc "$OUT" | wc -c)" -gt 1000 ] || { echo "dump too small" >&2; exit 1; }
tar -C /data -czf "$BK/rules-$(date +%F).tar.gz" rules
find "$BK" -type f -mtime +14 -delete
echo "backup ok: $(ls -1 "$BK" | wc -l) files, $(du -sh "$BK" | cut -f1)"
