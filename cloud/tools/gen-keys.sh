#!/usr/bin/env bash
# 生成规则签名用的密钥对：私钥留在本地/离线机器，公钥内嵌进客户端
set -euo pipefail
cd "$(dirname "$0")"

openssl ecparam -name prime256v1 -genkey -noout -out rules-private.pem
openssl ec -in rules-private.pem -pubout -out rules-public.pem

echo "已生成："
echo "  rules-private.pem  （只留在离线环境，绝不上服务器）"
echo "  rules-public.pem   （客户端内置，用于验签 manifest）"
