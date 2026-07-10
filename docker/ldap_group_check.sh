#!/bin/bash
# ============================================================
# ldap_group_check.sh — Squid external ACL helper (AD 组校验)
#
# 功能: 接收 Squid 传入的用户名, 通过 ldapsearch 查询该用户的
#       memberOf 属性, 判断是否属于指定 AD 组.
#       等价于 Squid 编译版 ext_ldap_group_acl 二进制.
#
# 协议 (Squid external_acl_type):
#   stdin 每行格式: "username" (仅用户名, 由 %LOGIN 提供)
#   stdout 每行输出: "OK" (在组内) 或 "ERR" (不在组内/查询失败)
#   必须长运行循环 (Squid 保持子进程池, 退出视为崩溃)
#
# 组 DN 通过 -g 命令行参数传入 (非 stdin), 与原生 ext_ldap_group_acl 行为一致.
#
# 依赖: ldapsearch (OpenLDAP ldap-utils) — 需随镜像安装
#
# 用法 (由 external_acl_type 调用):
#   ldap_group_check.sh -v 3 -b "DC=yourcompany,DC=com" \
#     -D "CN=binduser,..." -w "bindpass" \
#     -h ldap.server.com -p 636 \
#     -g "CN=gppri.ProxyGroup,OU=Email,OU=energy,OU=Groups,DC=yourcompany,DC=com"
# ============================================================
set -euo pipefail

# ---- 解析参数 ----
LDAP_VERSION=""
BASE_DN=""
BIND_DN=""
BIND_PW=""
BIND_PW_FILE=""
LDAP_HOST=""
LDAP_PORT="389"
GROUP_DN=""
TLS_FLAG=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    -v)  LDAP_VERSION="$2"; shift 2 ;;
    -b)  BASE_DN="$2"; shift 2 ;;
    -D)  BIND_DN="$2"; shift 2 ;;
    -w)  BIND_PW="$2"; shift 2 ;;
    -W)  BIND_PW_FILE="$2"; shift 2 ;;
    -h)  LDAP_HOST="$2"; shift 2 ;;
    -p)  LDAP_PORT="$2"; shift 2 ;;
    -g)  GROUP_DN="$2"; shift 2 ;;
    -Z)  TLS_FLAG="-ZZ"; shift ;;   # StartTLS
    *)   shift ;;
  esac
done

# 参数必填检查
if [[ -z "$BASE_DN" || -z "$GROUP_DN" ]]; then
  echo "[ERROR] ldap_group_check.sh: 缺少必填参数 (-b 或 -g)" >&2
  exit 1
fi

# ---- 构建 ldapsearch 基础参数 ----
LDAPSEARCH_ARGS=(-x "-LL" "-o" "ldif-wrap=no")
[[ -n "$LDAP_VERSION" ]] && LDAPSEARCH_ARGS+=(-P "$LDAP_VERSION")
[[ -n "$BIND_DN" ]] && LDAPSEARCH_ARGS+=(-D "$BIND_DN")
if [[ -n "$BIND_PW_FILE" && -f "$BIND_PW_FILE" ]]; then
  LDAPSEARCH_ARGS+=(-y "$BIND_PW_FILE")
elif [[ -n "$BIND_PW" ]]; then
  LDAPSEARCH_ARGS+=(-w "$BIND_PW")
fi

# 构建连接 URI (支持明文/StartTLS/LDAPS 三种模式)
case "${LDAP_HOST}" in
  ldaps://*)
    # LDAPS 模式: host 已含 ldaps:// 前缀 (由 entrypoint 改写)
    LDAPSEARCH_ARGS+=(-H "${LDAP_HOST}:${LDAP_PORT}")
    ;;
  *)
    if [[ -n "$TLS_FLAG" ]]; then
      # StartTLS 模式
      LDAPSEARCH_ARGS+=(-H "ldap://${LDAP_HOST}:${LDAP_PORT}" $TLS_FLAG)
    else
      # 明文模式 (内网 389)
      LDAPSEARCH_ARGS+=(-H "ldap://${LDAP_HOST}:${LDAP_PORT}")
    fi
    ;;
esac

# ---- 长运行主循环 (Squid external ACL 协议) ----
# Squid 发送的 stdin 格式: "username groupdn" (%LOGIN + acl 行的组 DN)
# 脚本版只需第一个字段 (用户名), 组 DN 已通过 -g 参数固定.
while IFS= read -r line; do
  [[ -z "$line" ]] && continue

  # 只取第一个字段作为用户名 (丢弃 Squid 追加的组 DN 参数)
  USERNAME="${line%% *}"

  # 空值防护
  if [[ -z "$USERNAME" ]]; then
    echo "ERR"
    continue
  fi

  # 构建实际过滤器 (%u -> 用户名, %g -> 组DN)
  FILTER="(&(sAMAccountName=${USERNAME})(memberOf=${GROUP_DN})(objectClass=user))"

  # 执行 ldapsearch: 搜索用户并比对 memberOf
  RESULT=$(
    ldapsearch "${LDAPSEARCH_ARGS[@]}" \
      -b "$BASE_DN" \
      "$FILTER" \
      dn 2>/dev/null | grep -c "^dn:" || true
  )

  if [[ "$RESULT" -gt 0 ]]; then
    echo "OK"
  else
    echo "ERR"
  fi
done
