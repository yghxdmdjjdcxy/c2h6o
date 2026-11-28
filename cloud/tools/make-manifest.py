#!/usr/bin/env python3
"""把规则目录扫成 manifest.json，供客户端增量比对与验签。

用法：
    python3 make-manifest.py /data/rules --version 2026.11.28
"""
import argparse
import hashlib
import json
import os
import time

SKIP = {"manifest.json", "manifest.json.sig"}
SKIP_EXT = {".pem", ".sig"}


def sha256_of(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("rules_dir")
    ap.add_argument("--version", default=time.strftime("%Y.%m.%d"))
    args = ap.parse_args()

    files = []
    for name in sorted(os.listdir(args.rules_dir)):
        path = os.path.join(args.rules_dir, name)
        if not os.path.isfile(path) or name in SKIP:
            continue
        if os.path.splitext(name)[1].lower() in SKIP_EXT:
            continue
        files.append(
            {
                "name": name,
                "sha256": sha256_of(path),
                "size": os.path.getsize(path),
            }
        )

    manifest = {
        "schema": 1,
        "version": args.version,
        "generatedAt": int(time.time()),
        "files": files,
    }

    out = os.path.join(args.rules_dir, "manifest.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
        f.write("\n")

    print(f"wrote {out}: {len(files)} files, version {args.version}")


if __name__ == "__main__":
    main()
