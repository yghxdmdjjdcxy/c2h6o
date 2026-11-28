#!/usr/bin/env bash
# 对 manifest.json 签名，产出 base64(DER) 的 manifest.json.sig
# 用法：./sign-manifest.sh /data/rules
set -euo pipefail

RULES_DIR="${1:-/data/rules}"
KEY="${RULES_KEY:-$(dirname "$0")/rules-private.pem}"
SIG_DER="$(mktemp)"

openssl dgst -sha256 -sign "$KEY" -out "$SIG_DER" "$RULES_DIR/manifest.json"
base64 -w0 "$SIG_DER" > "$RULES_DIR/manifest.json.sig"
rm -f "$SIG_DER"

echo "signed: $RULES_DIR/manifest.json.sig"
echo "客户端用 rules-public.pem 验：ECDsa.VerifyData(manifestBytes, derSig, SHA256)"
