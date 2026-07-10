#!/usr/bin/env bash
# ============================================================
# gen-cert.sh - 生成自签名证书 (仅供测试 Squid https_port 使用)
# 用法: bash scripts/gen-cert.sh [CN]
# 输出: certs/proxy.crt  certs/proxy.key
# 默认 CN = proxy.yourcompany.com
# ============================================================
set -euo pipefail

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT_DIR="$REPO_DIR/certs"
mkdir -p "$OUT_DIR"

CN="${1:-proxy.yourcompany.com}"
CERT="$OUT_DIR/proxy.crt"
KEY="$OUT_DIR/proxy.key"

if ! command -v openssl >/dev/null 2>&1; then
  echo "[ERROR] 未找到 openssl, 请先安装 (apt/dnf install openssl)" >&2
  exit 1
fi

openssl req -x509 -newkey rsa:2048 -nodes \
  -keyout "$KEY" -out "$CERT" -days 365 \
  -subj "/CN=$CN" \
  -addext "subjectAltName=DNS:$CN"

chmod 644 "$CERT" "$KEY"

echo "[OK] 自签名证书已生成:"
echo "     证书: $CERT"
echo "     私钥: $KEY"
echo "     主题: CN=$CN"
echo
echo "[注意] 这是自签名证书, 仅用于测试。生产环境请替换为"
echo "       proxy.yourcompany.com 的正式证书 (覆盖 certs/proxy.crt / proxy.key)。"
echo "       客户端需信任该证书 (安装 CA, 或 curl 加 --proxy-insecure)。"
