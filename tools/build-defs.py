#!/usr/bin/env python3
"""打包并签名 C2H6O 病毒库。

用法（在仓库根目录）：
    python3 tools/build-defs.py --version 2026.12.06.1 --key .keys/defs-private.pem

产物写到 dist/defs/<version>/：
    defs-<version>.zip   压缩后的库（signatures json+sig、rules/*.yar、meta.json）
    defs.json            清单（版本、大小、sha256、下载地址、条目数）
    defs.sig             defs.json 的 RSA-2048 PKCS#1 v1.5 SHA-256 签名（base64）

客户端只认钉在服务里的公钥；私钥不要进仓库、不要上网页目录。
"""
import argparse
import base64
import hashlib
import json
import os
import sys
import zipfile
from datetime import datetime, timezone, timedelta

BASE_URL = "https://c2h6o-antivirus.ccwu.cc/defs"
CST = timezone(timedelta(hours=8))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", required=True, help="如 2026.12.06.1")
    ap.add_argument("--key", default=".keys/defs-private.pem")
    ap.add_argument("--out", default="dist/defs")
    ap.add_argument("--extra-hashes", default="", help="云端导出的哈希列表 json，合并进库")
    args = ap.parse_args()

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    pack_json = os.path.join(root, "signatures", "c2h6o-signatures.json")
    pack_sig = os.path.join(root, "signatures", "c2h6o-signatures.sig")
    rules_dir = os.path.join(root, "rules")
    if not os.path.exists(pack_json):
        print("missing signatures/c2h6o-signatures.json", file=sys.stderr)
        return 1

    data = open(pack_json, "rb").read()
    pack = json.loads(data)

    if args.extra_hashes and os.path.exists(args.extra_hashes):
        extra = json.load(open(args.extra_hashes, encoding="utf-8"))
        known = {h.get("sha256", "").lower() for h in pack.get("hashes") or []}
        added = 0
        for item in extra:
            sha = (item.get("sha256") or "").strip().lower()
            if len(sha) != 64 or sha in known:
                continue
            pack.setdefault("hashes", []).append(
                {
                    "name": item.get("name") or "云沙箱命中样本",
                    "sha256": sha,
                    "verdict": item.get("verdict") or "malicious",
                    "score": int(item.get("score") or 100),
                }
            )
            known.add(sha)
            added += 1
        print(f"merged {added} cloud hashes")
    pack["version"] = args.version
    generated = datetime.now(CST).isoformat(timespec="seconds")
    pack["generated"] = generated
    data = json.dumps(pack, ensure_ascii=False, indent=2).encode("utf-8")

    # 用病毒库私钥重签 JSON（LF 字节，和客户端校验口径一致）
    lf = data.replace(b"\r\n", b"\n")
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import padding

    key = serialization.load_pem_private_key(open(args.key, "rb").read(), password=None)
    signature = key.sign(lf, padding.PKCS1v15(), hashes.SHA256())
    sig_b64 = base64.b64encode(signature)

    out_dir = os.path.join(root, args.out, args.version)
    os.makedirs(out_dir, exist_ok=True)
    zip_name = f"defs-{args.version}.zip"
    zip_path = os.path.join(out_dir, zip_name)

    rules = []
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
        z.writestr("c2h6o-signatures.json", data)
        z.writestr("c2h6o-signatures.sig", sig_b64.decode("ascii"))
        if os.path.isdir(rules_dir):
            for name in sorted(os.listdir(rules_dir)):
                if name.lower().endswith(".yar"):
                    z.write(os.path.join(rules_dir, name), "rules/" + name)
                    rules.append(name)
        z.writestr(
            "meta.json",
            json.dumps(
                {
                    "format": 1,
                    "version": args.version,
                    "generated": generated,
                    "hashes": len(pack.get("hashes") or []),
                    "patterns": len(pack.get("patterns") or []),
                    "rules": len(rules),
                },
                ensure_ascii=False,
                indent=2,
            ),
        )

    blob = open(zip_path, "rb").read()
    sha = hashlib.sha256(blob).hexdigest()
    manifest = {
        "format": 1,
        "version": args.version,
        "generated": generated,
        "size": len(blob),
        "sha256": sha,
        "url": f"{BASE_URL}/{args.version}/{zip_name}",
        "hashes": len(pack.get("hashes") or []),
        "patterns": len(pack.get("patterns") or []),
        "rules": len(rules),
        "notes": "哈希、特征与 YARA 规则，纯数据包",
    }
    manifest_bytes = json.dumps(manifest, ensure_ascii=False, indent=2, sort_keys=False).encode("utf-8")
    open(os.path.join(out_dir, "defs.json"), "wb").write(manifest_bytes)
    msig = key.sign(manifest_bytes, padding.PKCS1v15(), hashes.SHA256())
    open(os.path.join(out_dir, "defs.sig"), "w", encoding="ascii").write(base64.b64encode(msig).decode("ascii"))

    print(f"version   {args.version}")
    print(f"zip       {zip_path}  {len(blob)} bytes  sha256={sha}")
    print(f"entries   hashes={manifest['hashes']} patterns={manifest['patterns']} rules={manifest['rules']}")
    print(f"manifest  {os.path.join(out_dir, 'defs.json')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
