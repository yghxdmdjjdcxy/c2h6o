#!/bin/bash
# 真机沙箱端到端验证：良性样本不该误报，恶意样本要被抓到并入库。
set -u
BASE=${BASE:-https://c2h6o-antivirus.ccwu.cc}
WORK=${WORK:-/data/sandbox/test}

probe() {  # probe <file> <expect>
  local f="$1" want="$2"
  local name sha resp verdict
  name=$(basename "$f")
  sha=$(sha256sum "$f" | cut -d' ' -f1)
  echo "=== $name  sha=$sha  expect=$want"
  resp=$(curl -s -m 120 -X POST --data-binary "@$f" "$BASE/scan?name=$name")
  echo "upload: $(echo "$resp" | head -c 200)"

  for i in $(seq 1 60); do
    resp=$(curl -s -m 20 "$BASE/scan/$sha")
    verdict=$(echo "$resp" | python3 -c 'import sys,json; d=json.load(sys.stdin); print(d.get("verdict"), "|", (d.get("sandbox") or {}).get("status"), "|", (d.get("sandbox") or {}).get("engine"))' 2>/dev/null)
    echo "  [$i] $verdict"
    case "$verdict" in
      *"done"*) break ;;
    esac
    sleep 5
  done

  echo "--- final ---"
  echo "$resp" | python3 -c '
import sys, json
d = json.load(sys.stdin)
sb = d.get("sandbox") or {}
print("verdict      :", d.get("verdict"))
print("score        :", d.get("score"))
print("sandbox      :", sb.get("status"), sb.get("engine"), "score=", sb.get("score"))
print("vm           :", sb.get("vm"))
print("filed        :", sb.get("filed"))
print("counts       :", sb.get("counts"))
print("signals      :", sb.get("signals"))
print("indicators   :", sb.get("indicators"))
print("error        :", sb.get("error"))
'
  echo
}

probe "$WORK/benign.ps1" clean
probe "$WORK/malicious.ps1" malicious

echo "=== DB 检查 ==="
sudo -u postgres psql -d c2h6o -Atc \
  "select left(sha256,12), verdict, sandbox_status, coalesce(sandbox_report->>'engine','-'), coalesce(sandbox_report->>'filed','-') from samples where sha256 in (select sha256 from samples order by last_seen desc limit 5)"
