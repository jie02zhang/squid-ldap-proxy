#!/usr/bin/env bash
# ============================================================
# Squid 容器启动脚本
# 依据环境变量实时生成 LDAP 认证配置, 再前台启动 Squid
# 这样密码/连接信息无需打包进镜像, 改 env 重启即生效
# ============================================================
set -euo pipefail

# 确保 squid / helper 在 PATH 中 (源码编译默认装在 /usr/local/squid)
export PATH="/usr/local/squid/sbin:/usr/local/squid/bin:/usr/sbin:/usr/bin:$PATH"

# ---- 自动探测 basic_ldap_auth helper 路径 ----
# 源码编译: /usr/local/squid/libexec ; 包安装: /usr/lib[/64]/squid
HELPER=""
for p in /usr/local/squid/libexec/basic_ldap_auth \
         /usr/local/squid/lib/basic_ldap_auth \
         /usr/lib64/squid/basic_ldap_auth \
         /usr/lib/squid/basic_ldap_auth; do
  if [[ -x "$p" ]]; then HELPER="$p"; break; fi
done
if [[ -z "$HELPER" ]]; then
  echo "[ERROR] 找不到 basic_ldap_auth helper, 请确认 squid 已编译安装" >&2
  exit 1
fi

# ---- 组校验 helper 选择 (external_acl_type) ----
# 脚本版 ldap_group_check.sh (ldapsearch 实现) 为首选: 参数透明, 已验证逻辑正确.
# 编译版 ext_ldap_group_acl 参数语义复杂 (cn vs distinguishedName vs member 属性),
#   AD 环境下容易因操作属性/搜索范围/权限问题报 Operations error.
# 若需要高性能(>200并发), 可将下方优先级改为编译版并调试参数.
GROUP_HELPER=""
GROUP_HELPER_TYPE=""

SCRIPT_HELPER="/usr/local/squid/libexec/ldap_group_check.sh"
COMPILED_HELPER="/usr/local/squid/libexec/ext_ldap_group_acl"

if [[ -x "$SCRIPT_HELPER" ]]; then
  GROUP_HELPER="$SCRIPT_HELPER"
  GROUP_HELPER_TYPE="script"
elif [[ -x "$COMPILED_HELPER" ]]; then
  GROUP_HELPER="$COMPILED_HELPER"
  GROUP_HELPER_TYPE="compiled"
  echo "[WARN] 脚本版 ldap_group_check.sh 不可用, 回退到编译版 ext_ldap_group_acl (参数需仔细调试)"
else
  echo "[ERROR] 找不到组校验 helper ($SCRIPT_HELPER 或 $COMPILED_HELPER)" >&2
  exit 1
fi

# ---- 探测 squid 可执行文件 (源码编译: /usr/local/squid/sbin) ----
SQUID_BIN=""
for p in /usr/local/squid/sbin/squid /usr/sbin/squid /usr/local/sbin/squid; do
  if [[ -x "$p" ]]; then SQUID_BIN="$p"; break; fi
done
if [[ -z "$SQUID_BIN" ]]; then
  echo "[ERROR] 找不到 squid 可执行文件" >&2
  exit 1
fi

# ---- 探测 squid 运行用户 (AL2023: squid, Debian/Ubuntu: proxy) ----
if id squid >/dev/null 2>&1; then
  SQUID_USER=squid
elif id proxy >/dev/null 2>&1; then
  SQUID_USER=proxy
else
  SQUID_USER=nobody
fi

# ---- 必填环境变量检查 ----
: "${LDAP_SERVERS:?环境变量 LDAP_SERVERS 未设置 (例如 ldap.example.com:389)}"
: "${LDAP_BASE_DN:?环境变量 LDAP_BASE_DN 未设置 (例如 dc=example,dc=com)}"

LDAP_VERSION="${LDAP_VERSION:-3}"
LDAP_BIND_DN="${LDAP_BIND_DN:-}"
LDAP_BIND_PW="${LDAP_BIND_PW:-}"
LDAP_USER_FILTER="${LDAP_USER_FILTER:-(&(uid=%s)(objectClass=person))}"
LDAP_GROUP_DN="${LDAP_GROUP_DN:-}"   # AD 组 DN; 设后自动嵌入 memberOf 过滤实现组校验 (无需 ext_ldap_group_acl)
LDAP_TLS_MODE="${LDAP_TLS_MODE:-none}"
LDAP_REALM="${LDAP_REALM:-Squid LDAP Proxy}"
LDAP_CHILDREN="${LDAP_CHILDREN:-20}"
LDAP_CRED_TTL="${LDAP_CRED_TTL:-1 hour}"
LDAP_CASE_SENSITIVE="${LDAP_CASE_SENSITIVE:-off}"

# ---- 可选: 信任企业内部 CA / 不安全模式 (影响 LDAPS 服务器证书校验) ----
# 把企业根 CA 挂载进容器后设 LDAP_CA_CERT, LDAPS 即可正常校验域控证书 (推荐)
if [[ -n "${LDAP_CA_CERT:-}" && -f "$LDAP_CA_CERT" ]]; then
  cp "$LDAP_CA_CERT" /usr/local/share/ca-certificates/ldap-ca.crt 2>/dev/null || true
  update-ca-certificates >/dev/null 2>&1 || true
  mkdir -p /etc/ldap 2>/dev/null
  echo "TLS_CACERT /etc/ssl/certs/ca-certificates.crt" > /etc/ldap/ldap.conf
  echo "[entrypoint] 已载入企业 CA, LDAPS 证书校验已启用: $LDAP_CA_CERT"
elif [[ "${LDAP_TLS_INSECURE:-false}" == "true" ]]; then
  # 仅测试用: 跳过 LDAPS 证书(含主机名)校验, 存在中间人风险
  mkdir -p /etc/ldap 2>/dev/null
  echo "TLS_REQCERT allow" > /etc/ldap/ldap.conf
  echo "[WARN] LDAP_TLS_INSECURE=true: 已跳过 LDAPS 证书校验 (仅测试用, 不安全)"
fi

# ---- TLS 模式处理 (native LDAPS / StartTLS, 由 basic_ldap_auth 的 OpenLDAP 栈直接完成) ----
# 基础镜像 Ubuntu 24.04 的 OpenSSL 3 默认 SECLEVEL=2 会拒绝老旧 AD 的弱 cipher,
# 已在镜像内将全局安全级别降到 SECLEVEL=1 (见 Dockerfile step 4.5), 等价于 20.04 行为,
# 老 AD 能正常完成 LDAPS(636) 握手, 无需 stunnel 等额外隧道。
TLS_FLAG=""
case "$LDAP_TLS_MODE" in
  starttls)
    TLS_FLAG="-Z"   # 在 389 端口上发起 StartTLS
    ;;
  ldaps)
    # 将 host:port 改写为 ldaps://host:port
    LDAP_SERVERS="$(echo "$LDAP_SERVERS" | sed -E 's#([^ ]+):([0-9]+)#ldaps://\1:\2#g')"
    ;;
  none|*)
    TLS_FLAG=""
    ;;
esac

# ---- 绑定 DN (匿名绑定搜索时留空) ----
BIND_ARG=""
if [[ -n "$LDAP_BIND_DN" ]]; then
  BIND_ARG="-D \"$LDAP_BIND_DN\""
fi

# ---- 密码传递: 优先用密码文件 (Docker Secret), 否则命令行 ----
PW_ARG="-w \"$LDAP_BIND_PW\""
if [[ -n "${LDAP_BIND_PW_FILE:-}" && -f "$LDAP_BIND_PW_FILE" ]]; then
  PW_ARG="-W \"$LDAP_BIND_PW_FILE\""
fi

# ---- 生成 basic_ldap_auth 协议兼容 Wrapper ----
# Squid 7.x 编译的 basic_ldap_auth 存在已知问题: 无论认证成功或失败,
#   均返回 "BH" (Broken Helper) 状态码 + notes, 而非标准协议要求的 OK/ERR.
#   此 wrapper 拦截输出, 将 BH+Success 转为 OK, BH+错误信息转为 ERR,
#   使 Squid 能正确识别认证结果, 无需降级到 Squid 6.x 或重新编译.
WRAPPER="/usr/local/squid/libexec/basic_ldap_auth_wrapper.sh"
cat > "$WRAPPER" <<'WRAPPER_EOF'
#!/bin/bash
# basic_ldap_auth protocol compatibility wrapper for Squid 7.x
# Fixes: helper always returns BH instead of OK/ERR
#
# CRITICAL: Squid basic auth helpers must be long-running processes. Squid keeps
# a pool of helper child processes alive and sends one "username password" line
# per request on stdin. A one-shot wrapper that exits after the first request
# makes Squid believe the helper has crashed, causing intermittent auth failures
# (e.g. CONNECT tunnel established but upstream traffic hangs).
REAL_HELPER="$1"
shift
while IFS= read -r line; do
  [ -z "$line" ] && continue
  OUTPUT=$(printf '%s\n' "$line" | "$REAL_HELPER" "$@" 2>/dev/null)
  RC=$?
  if [[ $RC -ne 0 || -z "$OUTPUT" ]]; then
    echo "ERR"
    continue
  fi
  # Squid 7.6 basic_ldap_auth 认证成功时输出 "BH Success" (或 BH notes={message=Success} 变体),
  # 失败时输出 "BH <错误信息>". 直接以 Success 关键词判定放行, 不再依赖精确的消息格式解析,
  # 彻底规避 "BH Success" 解析不到被误判为 ERR 的 bug.
  if echo "$OUTPUT" | grep -qiE "Success|Authentication successful"; then
    echo "OK"
  else
    echo "ERR"
  fi
done
WRAPPER_EOF
chmod +x "$WRAPPER"
echo "[entrypoint] 已生成 BH->OK/ERR 协议兼容 wrapper: $WRAPPER"

# ---- 拼接 auth_param program 行 (逐项追加, 避免空参数产生多余空格) ----
# 认证过滤器仅做「身份验证」(校验 sAMAccountName + 密码), 不含 memberOf.
# 原因: basic_ldap_auth 在「搜索+绑定」模式下, 当按 (含 memberOf 的) 过滤器搜不到用户时,
#   会回退到直接用用户名做 LDAP 绑定, 回退绑定成功即返回 OK, 从而绕过组限制 (已知坑).
# 组授权改由 external_acl_type + ext_ldap_group_acl / ldap_group_check.sh 独立负责 (见下方生成逻辑),
#   以绑定账号搜索并对齐 memberOf, 不回退绑定, 限制可靠.
EFFECTIVE_FILTER="$LDAP_USER_FILTER"
# 组授权策略:
#   优先用编译版 ext_ldap_group_acl (C 二进制, 支持持久连接, 性能好);
#   不可用时回退 ldap_group_check.sh (ldapsearch 脚本, 性能稍差但可靠).
#   两者均不回退绑定, 组限制可靠.
#   若两者均不可用, 则回退为 basic_ldap_auth 内嵌 memberOf (可能不可靠, 仅告警).
USE_EXTERNAL_GROUP=0
if [[ -n "$LDAP_GROUP_DN" && -n "$GROUP_HELPER" ]]; then
  USE_EXTERNAL_GROUP=1
  echo "[entrypoint] 启用 AD 组授权 (external_acl_type -> $GROUP_HELPER -> $LDAP_GROUP_DN)"
elif [[ -n "$LDAP_GROUP_DN" && -z "$GROUP_HELPER" ]]; then
  EFFECTIVE_FILTER="(&(sAMAccountName=%s)(memberOf=$LDAP_GROUP_DN)(objectClass=user))"
  echo "[WARN] 未找到 ext_ldap_group_acl, 组限制回退为 basic_ldap_auth 内嵌 memberOf (可能不可靠)"
fi

# 注意: program 行首部是 wrapper 脚本, 它会把 $HELPER (真实 basic_ldap_auth) 作为第一个参数传入,
#   后续参数原样透传. Squid 7.x 的 BH 输出会被 wrapper 转为标准 OK/ERR.
PROGRAM_LINE="$WRAPPER \"$HELPER\" -v $LDAP_VERSION -b \"$LDAP_BASE_DN\""
[[ -n "$BIND_ARG" ]] && PROGRAM_LINE="$PROGRAM_LINE $BIND_ARG"
PROGRAM_LINE="$PROGRAM_LINE $PW_ARG -f \"$EFFECTIVE_FILTER\""
[[ -n "$TLS_FLAG" ]] && PROGRAM_LINE="$PROGRAM_LINE $TLS_FLAG"
PROGRAM_LINE="$PROGRAM_LINE $LDAP_SERVERS"

cat > /etc/squid/conf.d/10-ldap-auth.conf <<EOF
# 由 entrypoint.sh 依据环境变量自动生成 ($(date '+%F %T'))
# 修改环境变量后重启容器即可生效
auth_param basic program $PROGRAM_LINE
# 200 并发: 提高子进程数 (basic helper 串行处理, 子进程太少会排队);
# startup 抬高以减少登录洪峰时的拉起延迟
auth_param basic children $LDAP_CHILDREN startup=10 idle=2
auth_param basic realm "$LDAP_REALM"
auth_param basic credentialsttl $LDAP_CRED_TTL
auth_param basic casesensitive $LDAP_CASE_SENSITIVE

# 认证缓存: 认证通过后长时间内同一用户不再触发 407 挑战 (减少 Kiro 多域名并发时的间歇 407)
authenticate_ttl 30 days
EOF

# ---- AD 组授权: external_acl_type (编译版优先, 脚本版回退) ----
# 认证与授权分离: basic_ldap_auth 仅校验密码, 组授权由 external_acl_type 独立完成.
#   不回退到直接绑定, 因此不在组内的用户无法绕过限制.
# 编译版 ext_ldap_group_acl:
#   stdin 格式: "username groupdn" (Squid 的 %LOGIN + acl 行的组 DN 自动拼接)
#   -F 用户过滤器: 把 sAMAccountName 转为用户 DN (供 -f 中的 %u 使用)
#   -f 组过滤器: 搜组对象, member 属性含用户 DN 且 distinguishedName 匹配组 DN
# 脚本版 ldap_group_check.sh:
#   stdin 只取第一字段 (用户名), 组 DN 通过 -g 参数传入
if [[ "$USE_EXTERNAL_GROUP" == "1" ]]; then
  # 解析 LDAP 服务器 host:port
  _ldap_host="${LDAP_SERVERS%%:*}"
  _ldap_port="${LDAP_SERVERS##*:}"
  if [[ "$_ldap_port" == "$LDAP_SERVERS" ]]; then _ldap_port=389; fi

  if [[ "$GROUP_HELPER_TYPE" == "compiled" ]]; then
    # ---- 编译版 ext_ldap_group_acl ----
    # 工作流程:
    #   1. Squid 发送 stdin: "<TEST_USER> 组CN名"
    #   2. helper 用 -F 过滤器搜索用户 DN: (&(sAMAccountName=<TEST_USER>)(objectClass=user))
    #   3. helper 用 -f 过滤器搜索组: (&(member=用户DN)(cn=组CN名)(objectClass=group))
    #   4. 找到 -> OK, 未找到 -> ERR
    #
    # 关键: AD 的 distinguishedName 是操作属性, 不能作为 LDAP 搜索过滤条件!
    #   所以 acl 行只传组 CN 名(非完整DN), 过滤器用 cn=%g 匹配.
    _GROUP_CN="${LDAP_GROUP_DN%%,*}"  # 从 "CN=gppri.ProxyGroup,..." 提取 "CN=gppri.ProxyGroup"
    _GROUP_CN="${_GROUP_CN#CN=}"      # 再提取纯名 "gppri.ProxyGroup"
    cat >> /etc/squid/conf.d/10-ldap-auth.conf <<EOF

# AD 组授权 (external ACL, 编译版 ext_ldap_group_acl): 校验用户是否属于 $LDAP_GROUP_DN
#   %LOGIN 提供用户名; acl 行传组 CN 名 (AD 不支持 distinguishedName 过滤, 改用 cn=%g).
#   -B 用户搜索 base  -F 用户过滤器(转 DN)  -f 组过滤器(member=%u=用户DN, cn=%g=组CN)
#   不在组内 -> ERR -> http_access 拒绝.
external_acl_type ldap_group children=10 ttl=300 %LOGIN $GROUP_HELPER \
  -v $LDAP_VERSION \
  -b "$LDAP_BASE_DN" \
  -B "$LDAP_BASE_DN" \
  -D "$LDAP_BIND_DN" $PW_ARG \
  -h "$_ldap_host" -p "$_ldap_port" \
  -F "(&(sAMAccountName=%s)(objectClass=user))" \
  -f "(&(member=%u)(cn=%g)(objectClass=group))"
EOF
    echo "[entrypoint] 已生成 external_acl_type ldap_group (编译版 ext_ldap_group_acl, 组: $_GROUP_CN)"
  else
    # ---- 脚本版 ldap_group_check.sh ----
    cat >> /etc/squid/conf.d/10-ldap-auth.conf <<EOF

# AD 组授权 (external ACL, 脚本版 ldap_group_check.sh): 校验用户是否属于 $LDAP_GROUP_DN
#   %LOGIN 提供用户名; 组 DN 通过 -g 参数传入 (脚本只读 stdin 第一字段).
#   不在组内 -> ERR -> http_access 拒绝.
external_acl_type ldap_group children=10 ttl=300 %LOGIN $GROUP_HELPER \
  -v $LDAP_VERSION -b "$LDAP_BASE_DN" \
  -D "$LDAP_BIND_DN" $PW_ARG \
  -h "$_ldap_host" -p "$_ldap_port" \
  -g "$LDAP_GROUP_DN"
EOF
    echo "[entrypoint] 已生成 external_acl_type ldap_group (脚本版 ldap_group_check.sh, 组: $LDAP_GROUP_DN)"
  fi
fi

# 打印配置 (遮蔽密码, 便于排障)
echo "[entrypoint] 已生成 LDAP 认证配置:"
sed -E 's/(-w|-W) "[^"]*"/\1 "******"/' /etc/squid/conf.d/10-ldap-auth.conf

# ---- TLS 监听 (代理以 https:// 形式对外) ----
# 默认启用: 客户端代理地址填 https://proxy.yourcompany.com:3128
TLS_CONF="/etc/squid/conf.d/10-tls.conf"
SQUID_ENABLE_HTTPS="${SQUID_ENABLE_HTTPS:-true}"
SQUID_TLS_CERT="${SQUID_TLS_CERT:-/etc/squid/ssl/proxy.crt}"
SQUID_TLS_KEY="${SQUID_TLS_KEY:-/etc/squid/ssl/proxy.key}"
OPENSSL_CONF_FILE="/etc/squid/conf.d/openssl-squid.cnf"

if [[ "${SQUID_ENABLE_HTTPS}" == "true" ]]; then
  if [[ -f "$SQUID_TLS_CERT" && -f "$SQUID_TLS_KEY" ]]; then
    # 确保 squid 运行用户能读取证书与私钥 (证书目录建议挂载为可读写)
    chmod 644 "$SQUID_TLS_CERT" 2>/dev/null || true
    chown "$SQUID_USER:$SQUID_USER" "$SQUID_TLS_KEY" 2>/dev/null || true
    chmod 640 "$SQUID_TLS_KEY" 2>/dev/null || true
    cat > "$TLS_CONF" <<EOF
# 由 entrypoint.sh 生成: 代理监听 TLS (https:// 代理)
# 最大兼容 BoringSSL(Chromium/Kiro/Electron) 模式:
#   - OpenSSL 全局 MaxProtocol=TLSv1.2 (由 OPENSSL_CONF 注入, 因为 Squid 的
#     tls-options=NO_TLSv1_3 在当前 OpenSSL 3 构建下不生效)
#   - tls-min-version=1.2 作为辅助声明
#   - 禁用 Session Ticket (避免 ticket 失败导致 RST)
#   - cipher 优先 ECDHE-RSA (证书为 GlobalSign RSA), 兼容 AES-GCM + CHACHA20
#   - sslflags=DELAYED_AUTH 延迟证书校验到握手后
https_port 3128 \
  tls-cert=$SQUID_TLS_CERT tls-key=$SQUID_TLS_KEY \
  tls-min-version=1.2 \
  tls-options=NO_TLSv1,NO_TLSv1_1,NO_SSLv3 \
  options=NO_TICKET \
  sslflags=DELAYED_AUTH \
  cipher=ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:AES128-GCM-SHA256:AES256-GCM-SHA384
EOF
    # 通过 OpenSSL 配置文件强制 TLS 1.2, 解决 BoringSSL/Kiro TLS 1.3 握手 reset
    cat > "$OPENSSL_CONF_FILE" <<'EOF'
openssl_conf = default_conf
[default_conf]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
MaxProtocol = TLSv1.2
CipherString = DEFAULT@SECLEVEL=1
EOF
    export OPENSSL_CONF="$OPENSSL_CONF_FILE"
    echo "[entrypoint] 代理以 HTTPS 监听: https://0.0.0.0:3128 (证书: $SQUID_TLS_CERT)"
    echo "[entrypoint] OpenSSL 已限制 MaxProtocol=TLSv1.2: $OPENSSL_CONF_FILE"
  else
    echo "[WARN] SQUID_ENABLE_HTTPS=true 但未找到证书/私钥, 回退为明文 http_port 3128"
    echo "[WARN] 请将证书挂载到 $SQUID_TLS_CERT 与 $SQUID_TLS_KEY (见 docker-compose.yml)"
    cat > "$TLS_CONF" <<EOF
http_port 3128
EOF
  fi
else
  cat > "$TLS_CONF" <<EOF
http_port 3128
EOF
  echo "[entrypoint] 代理以明文 HTTP 监听: http://0.0.0.0:3128"
fi

# ---- 生成访问控制主链 30-access.conf (认证 + 组授权放行 + 兜底, 每次启动重写) ----
# 认证与授权分离:
#   - basic_ldap_auth 仅校验「用户名+密码」(不查组)
#   - external_acl_type ldap_group (ext_ldap_group_acl / ldap_group_check.sh) 独立校验「是否属于 LDAP_GROUP_DN 组」
#   - 必须两者同时满足 (authenticated + proxy_group) 才放行
#   - 用户不在组内 -> 即便密码正确也拒绝 (不会回退绑定绕过限制)
if [[ "$USE_EXTERNAL_GROUP" == "1" ]]; then
  # 编译版: acl 行传组 CN 名 (配合 -f "cn=%g" 过滤器)
  # 脚本版: acl 行传完整 DN (脚本不用它, 组DN通过 -g 参数传入)
  if [[ "$GROUP_HELPER_TYPE" == "compiled" ]]; then
    _ACL_GROUP_VALUE="$_GROUP_CN"
  else
    _ACL_GROUP_VALUE="$LDAP_GROUP_DN"
  fi
  cat > /etc/squid/conf.d/30-access.conf <<EOF
# 由 entrypoint.sh 自动生成 ($(date '+%F %T'))
# 必须通过 LDAP 认证 (密码正确) \`且\` 属于 AD 组 $LDAP_GROUP_DN -> 放行
acl proxy_group external ldap_group "$_ACL_GROUP_VALUE"
http_access allow authenticated proxy_group
# 未认证 / 不在组 -> 拒绝 (不泄露组成员信息)
EOF
  echo "[entrypoint] 已生成 /etc/squid/conf.d/30-access.conf (认证 + AD 组校验: $LDAP_GROUP_DN)"
else
  cat > /etc/squid/conf.d/30-access.conf <<EOF
# 由 entrypoint.sh 自动生成 ($(date '+%F %T'))
# 已通过 LDAP 认证 -> 放行 (无 AD 组限制, 或回退为 basic_ldap_auth 内嵌 memberOf)
http_access allow authenticated
# 未认证请求 -> 触发 407 认证挑战; 此处兜底拒绝
EOF
  echo "[entrypoint] 已生成 /etc/squid/conf.d/30-access.conf (LDAP 认证通过即可用)"
fi

# ---- 持久化配置目录 (挂载自宿主机 /data/squid/config) 首次运行时植入默认 ACL 模板 ----
# 保证 squid.conf 中的 include /etc/squid/conf.d/20-acl.conf 始终存在, 避免启动报错
if [[ ! -f /etc/squid/conf.d/20-acl.conf ]]; then
  cat > /etc/squid/conf.d/20-acl.conf <<'EOF'
# 默认 ACL 模板 (持久化于宿主机 /data/squid/config)
# 在此追加自定义黑白名单 / 时间段 / 限速规则, 例如:
#   acl blocked_domains dstdomain .example.com
#   http_access deny blocked_domains
EOF
  echo "[entrypoint] 已生成默认 /etc/squid/conf.d/20-acl.conf"
fi

# ---- 确保缓存/日志目录归属正确 ----
chown -R "$SQUID_USER:$SQUID_USER" /var/spool/squid /var/log/squid 2>/dev/null || true

# ---- 初始化缓存目录 ----
"$SQUID_BIN" -z 2>&1 | grep -v "Creating" || true

# ---- 前台运行 ----
echo "[entrypoint] 启动 Squid 正向代理 (端口 3128) ..."
exec "$SQUID_BIN" -N -d 1
