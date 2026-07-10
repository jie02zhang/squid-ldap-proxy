# ============================================================
# Squid 正向代理 + LDAP 认证 (源码编译镜像)
# 基础镜像: Ubuntu 24.04 (noble) -- 长期支持到 2029, 生产推荐
# 编译版本: Squid 7.6 (源码包 src/squid-7.6.tar.xz)
# 特性: HTTPS (--with-openssl) + LDAP basic 认证 (--enable-auth-basic=LDAP)
#       + AD 组校验 (ext_ldap_group_acl 外部 ACL, Squid 7.6 默认编译已含; 回退 ldap_group_check.sh 脚本)
# 代理: https://proxy.yourcompany.com:3128
#
# 关键兼容说明 (AD 域控 LDAPS 握手):
#   Ubuntu 24.04 自带 OpenSSL 3 默认 SECLEVEL=2, 会拒绝老旧 Windows AD 域控
#   的弱协议/弱密码套件, 导致 LDAPS(636) 握手直接 reset (errno=104 / Can't contact).
#   镜像内已将全局 OpenSSL 安全级别降到 SECLEVEL=1 (见下方 step 4.5),
#   等价于 Ubuntu 20.04 的 OpenSSL 1.1.1 行为, 使 Squid 的 LDAP helper 正常完成握手.
#   此放宽仅作用于容器内 TLS 协商, 不削弱 Squid 代理本身的 TLS
#   (客户端代理强制 TLS1.2+ 独立证书).
#
# 构建 (在 Amazon Linux 2023 主机上执行):
#   docker build -t squid-ldap-proxy:1.0.10 --build-arg IMAGE_VERSION=1.0.10 -f docker/Dockerfile .
#   或: docker compose build
# 部署 (必须 Swarm 模式, external secret 仅 Swarm 支持, 不能用 docker compose up):
#   docker stack deploy -c docker-compose.yml squid-ldap
# 排障:
#   docker exec $(docker ps -q -f name=squid-ldap) ldapsearch ...   # 测试 LDAP 连通性
#   docker service logs -f squid-ldap_squid-ldap
# ============================================================
# ---- 镜像版本号 (通过 docker compose build --build-arg 传入) ----
#   不传时默认 "dev", 生产部署必须传版本号 (如 1.0.3).
#   Swarm stack deploy 通过 image 标签变化识别新 spec → 自动滚动更新,
#   彻底避免 latest 标签"重编后不生效"的坑.
ARG IMAGE_VERSION=dev

FROM ubuntu:24.04

LABEL org.opencontainers.image.version="${IMAGE_VERSION}" \
      org.opencontainers.image.title="Squid LDAP Proxy" \
      org.opencontainers.image.description="Squid forward proxy with Active Directory LDAP auth + group ACL"

ENV DEBIAN_FRONTEND=noninteractive \
    TZ=Asia/Shanghai \
    PATH="/usr/local/squid/sbin:/usr/local/squid/bin:${PATH}"

# ---- 0) 替换 apt 源为某内部镜像 (内网环境) ----
# 直接覆盖写入与宿主机一致的 sources.list,
# 跳过内部源 TLS 证书校验 (自签名/企业 CA).
RUN echo 'Acquire::https::mirrors.yourcompany-mirror.com::Verify-Peer "false";' \
      > /etc/apt/apt.conf.d/99-yourcompany-mirror && \
    echo 'Acquire::https::mirrors.yourcompany-mirror.com::Verify-Host "false";' \
      >> /etc/apt/apt.conf.d/99-yourcompany-mirror; \
    rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*.sources \
          /etc/apt/sources.list.d/*.list 2>/dev/null || true; \
    cat > /etc/apt/sources.list << 'SOURCES'
deb https://mirrors.yourcompany-mirror.com/repository/ubuntu-aws noble main restricted universe multiverse
deb https://mirrors.yourcompany-mirror.com/repository/ubuntu-aws noble-updates main restricted universe multiverse
deb https://mirrors.yourcompany-mirror.com/repository/ubuntu-aws noble-backports main restricted universe multiverse
deb https://mirrors.yourcompany-mirror.com/repository/ubuntu-aws noble-security main restricted universe multiverse
SOURCES

# ---- 1) 构建依赖 + 排障工具 ----
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      build-essential \
      libssl-dev \
      libldap2-dev \
      libsasl2-dev \
      libcap-dev \
      libpam0g-dev \
      pkg-config \
      ca-certificates \
      tzdata \
 && rm -rf /var/lib/apt/lists/*

# ---- 2) 复制源码包并编译安装 ----
COPY src/squid-7.6.tar.xz /tmp/squid-7.6.tar.xz
RUN set -eux; \
    mkdir -p /usr/src \
 && tar -xf /tmp/squid-7.6.tar.xz -C /usr/src \
 && cd /usr/src/squid-7.6 \
 && ./configure \
      --prefix=/usr/local/squid \
      --sysconfdir=/etc/squid \
      --localstatedir=/var \
      --with-openssl \
      --without-gnutls \
      --enable-auth-basic=LDAP \
      --disable-auth-digest \
      --disable-auth-ntlm \
      --disable-auth-negotiate \
      --with-large-files \
 && make -j"$(nproc)" \
 && make install \
 && rm -rf /usr/src/squid-7.6 /tmp/squid-7.6.tar.xz

# ---- 3) 锁定运行时依赖, 再清理构建依赖 (保持镜像精简) ----
# 通过 ldd 找出 squid 二进制与 helper 实际依赖的运行时库, 标记为 manual,
# 这样 purge 构建依赖 + autoremove 时不会误删它们.
RUN set -e; \
    BINS="$(find /usr/local/squid -type f -executable)"; \
    LIBS="$(for b in $BINS; do ldd "$b" 2>/dev/null; done | grep -oE '/usr/lib/[^ ]+|/lib/[^ ]+' | sort -u)"; \
    PKGS="$(for l in $LIBS; do dpkg -S "$l" 2>/dev/null | head -1 | cut -d: -f1; done | sort -u)"; \
    if [ -n "$PKGS" ]; then apt-mark manual $PKGS; fi; \
    apt-get purge -y --auto-remove \
      build-essential libssl-dev libldap2-dev libsasl2-dev libcap-dev libpam0g-dev pkg-config \
 && rm -rf /var/lib/apt/lists/*

# ---- 4) 运行时所需的排障/工具 (非构建依赖) ----
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      openssl \
      ldap-utils \
 && rm -rf /var/lib/apt/lists/*

# ---- 4.5) 放宽 OpenSSL 安全级别以兼容老旧 Windows AD 域控 LDAPS(636) ----
# Ubuntu 24.04 自带 OpenSSL 3 默认 SECLEVEL=2, 会拒绝老 AD 的弱协议/弱密码套件,
# 导致 LDAPS 握手直接 reset (errno=104 / Can't contact LDAP server).
# 将全局安全级别降到 SECLEVEL=1 (等价于 Ubuntu 20.04 的 OpenSSL 1.1.1 行为),
# 使 basic_ldap_auth (含 memberOf 组校验) 能正常完成 TLS 握手.
# 仅影响容器内 TLS 协商, 不削弱 Squid 代理本身的 TLS (代理用独立证书 + 强制 TLS1.2+).
# 注意: 以追加方式写入, 保留默认 openssl.cnf 的 [openssl_init] providers 段.
RUN { \
      echo '[openssl_init]'; \
      echo 'ssl_conf = ssl_sect'; \
      echo '[ssl_sect]'; \
      echo 'system_default = tls_sect'; \
      echo '[tls_sect]'; \
      echo 'CipherString = DEFAULT:@SECLEVEL=1'; \
      echo 'Options = +LegacyRenegotiation'; \
    } >> /etc/ssl/openssl.cnf

# ---- 5) 创建运行用户与目录 ----
RUN useradd -r -M -s /usr/sbin/nologin squid \
 && mkdir -p /var/spool/squid /var/log/squid /etc/squid/ssl /etc/squid/conf.d \
 && chown -R squid:squid /var/spool/squid /var/log/squid /etc/squid/ssl

# ---- 6) 复制配置与启动脚本 (覆盖 make install 写入的默认配置) ----
COPY squid.conf /etc/squid/squid.conf
COPY conf.d/20-acl.conf /etc/squid/conf.d/20-acl.conf
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY docker/ldap_group_check.sh /usr/local/squid/libexec/ldap_group_check.sh
RUN chmod +x /usr/local/bin/entrypoint.sh /usr/local/squid/libexec/ldap_group_check.sh

EXPOSE 3128

ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
