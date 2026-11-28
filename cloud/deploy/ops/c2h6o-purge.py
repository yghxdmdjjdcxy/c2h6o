#!/usr/bin/env python3
"""清理过期样本文件：/data/samples 下超过 45 天未访问的二进制删掉，DB 行保留。"""
import os, time
ROOT = "/data/samples"
DAYS = int(os.environ.get("C2H6O_SAMPLE_DAYS", "45"))
cut = time.time() - DAYS * 86400
n = 0; freed = 0
for d in os.listdir(ROOT):
    p = os.path.join(ROOT, d)
    if not os.path.isdir(p):
        continue
    for f in os.listdir(p):
        fp = os.path.join(p, f)
        try:
            st = os.stat(fp)
            if st.st_mtime < cut:
                freed += st.st_size; os.remove(fp); n += 1
        except FileNotFoundError:
            pass
print(f"purged {n} files, freed {freed/1048576:.1f} MB (older than {DAYS}d)")
