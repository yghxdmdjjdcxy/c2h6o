#!/bin/bash
# 等 ISO 下完（aria2 会删掉 .aria2 控制文件），校验可读后再启动无人值守安装
LOG=/data/sandbox/log/install.log
say() { echo "[$(date -Is)] $*" >> "$LOG"; }

say "waiting for iso"
for i in $(seq 1 900); do
  if [ ! -f /data/sandbox/iso/win10-ltsc-eval.iso.aria2 ]; then break; fi
  if ! pgrep -f "aria2c.*win10-ltsc-eval" > /dev/null; then
    cd /data/sandbox/iso || exit 1
    aria2c -x 16 -s 16 -k 1M --min-split-size=1M --continue=true --file-allocation=none -q \
      -o win10-ltsc-eval.iso "https://go.microsoft.com/fwlink/?linkid=2195280" > /dev/null 2>&1
  fi
  sleep 10
done
say "download loop finished"

if ! isoinfo -d -i /data/sandbox/iso/win10-ltsc-eval.iso > /tmp/isoinfo.txt 2>&1; then
  say "iso not readable, abort: $(head -2 /tmp/isoinfo.txt)"
  exit 1
fi
grep -i "Volume id" /tmp/isoinfo.txt >> "$LOG"

say "starting unattended install"
cd /opt/c2h6o-cloud/tools/winvm || exit 1
/usr/bin/python3 vmctl.py install >> "$LOG" 2>&1
say "qemu launched"
