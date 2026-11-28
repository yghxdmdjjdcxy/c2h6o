#!/usr/bin/env bash
# 每 5 分钟自检，失败写日志
R=$(curl -sS -m 8 http://127.0.0.1:5080/healthz 2>/dev/null || true)
case "$R" in
  *'"ok":true'*) : ;;
  *) echo "$(date -Is) healthz FAIL: ${R:-no response}" >> /var/log/c2h6o-health.log ;;
esac
