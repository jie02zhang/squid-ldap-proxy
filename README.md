# Squid 正向代理 + Active Directory 认证（生产落地手册）

[![License](https://img.shields.io/github/license/jie02zhang/squid-ldap-proxy)](https://github.com/jie02zhang/squid-ldap-proxy/blob/master/LICENSE)
[![Release](https://img.shields.io/github/v/release/jie02zhang/squid-ldap-proxy)](https://github.com/jie02zhang/squid-ldap-proxy/releases)
[![Stars](https://img.shields.io/github/stars/jie02zhang/squid-ldap-proxy)](https://github.com/jie02zhang/squid-ldap-proxy/stargazers)
[![Squid](https://img.shields.io/badge/Squid-7.6-blue)](http://www.squid-cache.org/)
[![Auth](https://img.shields.io/badge/Auth-LDAP%20AD-green)](https://learn.microsoft.com/windows/win32/adsi/active-directory-service-interfaces-adsi)

基于 **Squid 7.6（源码编译）** 的企业正向代理，对接 **Active Directory（yourcompany.com）** 做账号认证与 **AD 组授权**，
对外以 **HTTPS** 形式提供（`https://proxy.yourcompany.com:3128`）。

> ✅ **AD 组授权方案（认证 / 授权分离）**：
> 认证由 `basic_ldap_auth` 校验 **用户名 + 密码（不查组）**；授权由 `ldap_group_check.sh`（external ACL 脚本，用 `ldapsearch` 查 `memberOf`）**独立校验**用户是否属于指定 AD 组。
> 授权阶段 **不回退绑定**，用户不在组 → 直接拒绝（403），组限制可靠。详见下文「组授权」章节。

> **生产传输方案：明文 LDAP 389 端口**
> 经与内部其他 AD 对接系统（JumpServer 类等）对齐，生产采用 **明文 LDAP（389）** 对接 AD，
> 彻底规避老旧 Windows AD 域控的 LDAPS（636）TLS 握手兼容问题。
> 若日后需跨不可信网络加密传输，可在 `.env` 切 `LDAP_TLS_MODE=ldaps`（镜像已内置 OpenSSL `SECLEVEL=1`），无需重改代码。

本手册聚焦**可生产落地**，逐项覆盖以下硬性要求：

| # | 要求 | 落地方式 |
|---|---|---|
| ✔ | 对接 **AD（LDAP 389 明文）** | `basic_ldap_auth` 连 `<LDAP_SERVER_IP>:389` 做用户认证（加密可选 ldaps://636） |
| ✔ | 绑定账号**只读**权限 | `BIND_ACCOUNT` 仅用于 LDAP 绑定/搜索，不修改任何 AD 对象（AD 侧标准只读服务账号） |
| ✔ | 密码用 **Docker Secret** | 密码存于 Swarm Secret 存储，容器内挂 `/run/secrets/ldap_bind`，Squid 以 `-W` 读取；不进 `.env`/镜像/`ps`/`squid.conf` |
| ✔ | 限制 **AD group（gppri.ProxyGroup）** | `ldap_group_check.sh` 外部 ACL 独立校验 `memberOf`，用户不在组则拒绝（403）；认证与授权分离 |
| ✔ | 开启**日志审计** | `access_log` 自定义审计格式，含域账号（`%un`）、客户端 IP、URL、耗时、User-Agent |
| ✔ | Docker 部署 + 认证 | Docker Engine + Swarm 部署，全部持久化于宿主机 `/data` |

---

## 1. 架构

```
客户端 (浏览器 / IDE / curl / CI)
   │  HTTPS  (https://proxy.yourcompany.com:3128)
   ▼
┌──────────────────────────────────────────────────────────┐
│ 容器 squid-ldap-proxy  (ubuntu:24.04 / noble)             │
│   squid 7.6 (源码编译, --with-openssl --enable-auth-basic=LDAP) │
│     ├─ https_port 3128  (STAR 通配符证书)                 │
│     ├─ 认证: auth_param basic → basic_ldap_auth           │
│     │      └─ -W /run/secrets/ldap_bind  ← Swarm Secret   │
│     │      └─ -f "(&(sAMAccountName=%s)(objectClass=user))"│
│     │      └─ <LDAP_SERVER_IP>:389  (仅认证, 不查组)        │
│     ├─ 授权: external_acl_type ldap_group                 │
│     │      └─ ldap_group_check.sh 查 memberOf 校验组       │
│     └─ http_access allow authenticated aiproxy_group      (认证且组内 -> 放行)
└───────────────┬────────────────────────────────────────────┘
                │ LDAP 389 (明文)
                ▼
      AD 域控 (yourcompany.com)
      OU=your-ou,OU=systemaccounts
      绑定账号 BIND_ACCOUNT (只读)

      组 gppri.ProxyGroup (OU=Email,OU=energy,OU=Groups)
        member: CN=<TEST_USER>,...
        member: CN=weigang.chen,...
        ...
```

> ✅ **组校验方式**：认证（`basic_ldap_auth`）与授权（external ACL 脚本 `ldap_group_check.sh`）分离。
> 授权脚本用绑定账号搜索用户、查其 `memberOf` 属性是否包含目标组 DN，不在组则拒绝（403），不回退绑定。

> **为什么基础镜像用 ubuntu:24.04（而非 20.04）？**
> 生产环境应优先使用受支持的操作系统。Ubuntu 20.04 标准支持已于 2025-04 EOL，而 24.04 支持到 2029。
> 此前曾因老旧 AD 域控的 LDAPS（636）握手与 24.04 的 OpenSSL 3.x（默认 `SECLEVEL=2`）不兼容，
> 一度切到 20.04。**最终方案选择明文 LDAP 389 端口**（与内部其他 AD 对接系统一致），
> 彻底绕开 TLS 握手兼容问题——此时 OpenSSL 版本不再影响 LDAP 通信。
> 同时 Dockerfile 仍内置了 `SECLEVEL=1` 配置（`/etc/ssl/openssl.cnf`），
> 若日后需要切换到加密的 LDAPS 636，无需再改镜像即可兼容老 AD。

| 特性 | 说明 |
|---|---|
| 源码编译 | 从 `src/squid-7.6.tar.xz` 编译 Squid 7.6，基础镜像 `ubuntu:24.04`；编译末段清理构建依赖，镜像精简 |
| HTTPS 代理 | `https_port 3128`，使用 `*.yourcompany.com` 正式通配符证书（GlobalSign 签发，含完整链） |
| LDAP 用户认证 | 原生 `basic_ldap_auth`，按 `sAMAccountName` 校验凭据（默认明文 389；可选 ldaps://636） |
| AD 组授权 | `ldap_group_check.sh` 外部 ACL 独立校验 `memberOf`，认证与授权分离，不回退绑定 |
| Swarm Secret 密码 | 绑定账号密码存于 Swarm Secret，容器内挂 `/run/secrets/ldap_bind`，`-W` 读取 |
| 审计日志 | `access_log` 含域账号、客户端 IP、URL、耗时、UA 的审计格式 |
| `/data` 持久化 | 缓存/日志/证书/运行时配置全部 bind mount 到 `/data`，重建不丢 |
| 600 并发调优 | 已默认抬高 fd 上限、认证子进程数、缓存与超时 |

---

## 2. AD 侧准备（部署前必做）

### 2.1 只读绑定账号 `BIND_ACCOUNT`
- 在 AD 中创建/确认服务账号 `BIND_ACCOUNT`（UPN：`BIND_ACCOUNT@yourcompany.com`）。
- **权限**：普通域用户即具备对域内对象（含组 `member` 属性）的**读取**权限，满足"只读"要求；
  无需授予任何写权限。该账号**仅用于绑定与搜索**，Squid 不会用其修改 AD。
- **口令策略**：建议设「密码永不过期」「用户不能更改密码」，并把密码**只**写入 Swarm Secret（见第 4 节）。
- ⚠️ 区分：`BIND_ACCOUNT` 是**绑定/服务账号**（Squid 用来查 AD），不一定是终端用户。
  只有 `gppri.ProxyGroup` 组成员才能使用代理（由 `LDAP_GROUP_DN` 的 `memberOf` 控制）。

### 2.2 授权组 `gppri.ProxyGroup`
- 在 AD 中创建/确认**安全组** `gppri.ProxyGroup`（cn 须为 `gppri.ProxyGroup`）。
- 将允许使用代理的域账号加入该组（`member` 属性）。
- **获取组的 DN**（用于 `.env` 的 `LDAP_GROUP_DN` 变量）：
  ```bash
  ldapsearch -x -H ldap://<LDAP_SERVER_IP>:389 \
    -D "BIND_ACCOUNT@yourcompany.com" -W \
    -b "DC=yourcompany,DC=com" "(cn=gppri.ProxyGroup)" dn
  # 返回: dn: CN=gppri.ProxyGroup,OU=Email,OU=energy,OU=Groups,DC=yourcompany,DC=com
  ```
  把这个完整的 DN 填入 `.env` 的 `LDAP_GROUP_DN`。
- 组嵌套（用户→子组→gppri.ProxyGroup）：AD 的 `memberOf` **自动包含嵌套组成员**（`LDAP_MATCHING_RULE_IN_CHAIN`），无需特殊处理。

### 2.3 （仅 LDAPS 模式需要）企业根 CA
- 若切到 `LDAP_TLS_MODE=ldaps`（636），要对 AD 服务器证书做正规校验，把 `yourcompany` 企业根 CA 放到
  `/data/squid/ssl/yourcompany-root-ca.crt`，并在 `.env` 取消注释 `LDAP_CA_CERT=...`。
- 本环境当前**无根证书**；明文 389 模式不涉及服务器证书校验，故无需此项。
- 若用 ldaps 又无 CA，可临时 `LDAP_TLS_INSECURE=true`（`TLS_REQCERT allow`，跳过校验，仅排障用）。

---

## 3. 服务器与目录结构

### 3.1 运行环境
- 一台 **Amazon Linux 2023**（或任意装了 Docker 的 Linux 主机）。
- **Docker Engine + Docker Compose v2**（`docker compose version` 可用）。
- **Docker Swarm 模式已初始化**（`docker secret create` 的前置条件）。
- 网络可达 AD 域控 `<LDAP_SERVER_IP>:389`（容器内 TCP 389 通；若用 ldaps 则需 636）。
- 域名 `proxy.yourcompany.com` 已解析（A 记录）到该主机 IP；安全组/防火墙开放 `3128/TCP`。

### 3.2 项目目录
```
squid-ldap-proxy/
├── squid.conf                # 主配置 (ACL/组控制/缓存/审计日志/fd调优)
├── conf.d/
│   └── 20-acl.conf           # 用户自定义 ACL 模板 (持久化于 /data/squid/config)
├── docker/
│   ├── Dockerfile            # 源码编译 Squid 7.6 (ubuntu:24.04, 含 LDAP 认证 + SECLEVEL+1)
│   └── entrypoint.sh         # 按 env 生成 10-tls/10-ldap-auth(含memberOf+ BH wrapper)/30-access 并启动
├── scripts/                  # 本地测试辅助 (gen-cert.sh 生成自签证书供测试)
├── deploy/                   # 部署辅助 (logrotate.d/squid-ldap 日志轮转配置)
├── src/
│   └── squid-7.6.tar.xz      # 源码包 (编译用, gitignore)
├── certs/                    # 历史/测试证书目录 (gitignore, 私钥勿入库)
├── docker-compose.yml        # 构建 + 3128 映射 + /data 持久化 + Swarm Secret
├── .env.example              # 环境变量模板 (无密码)
├── .env                      # 本地实际环境变量 (gitignore, 仅含路径)
└── .gitignore
```

### 3.3 运行时生成/挂载的 conf.d 文件
| 文件 | 生成方 | 作用 |
|---|---|---|
| `10-tls.conf` | entrypoint | `https_port 3128` TLS 监听（客户端侧 HTTPS） |
| `10-ldap-auth.conf` | entrypoint | `auth_param basic` 用户认证（**含 memberOf 组校验**，由 `LDAP_GROUP_DN` 驱动） |
| `20-acl.conf` | 持久化模板 | 用户自定义 ACL/规则（黑名单/白名单/限速/时间段） |
| `30-access.conf` | entrypoint | 访问控制主链：`allow authenticated` / `deny all`（组校验已内嵌于认证过滤器） |

---

## 4. 部署步骤

在目标主机上执行：

```bash
# 0) 初始化 Swarm (docker secret create 必须; 单节点也可 init)
docker swarm init

# 1) 进入项目目录
cd squid-ldap-proxy

# 2) 建持久化目录
mkdir -p /data/squid/{cache,logs,ssl,config}

# 3) 放入正式证书 (覆盖 *.yourcompany.com, 含完整链, 客户端原生信任)
cp STAR_yourcompany_com.crt STAR_yourcompany_com.key /data/squid/ssl/

# 4) 把绑定账号密码创建为 Swarm Secret  ★ 必须用 printf, 勿用 echo ★
printf '%s' 'BIND_ACCOUNT的真实密码' | docker secret create proxy_passwd -
#   验证: docker secret ls  应看到 proxy_passwd

# 5) 准备运行环境变量
cp .env.example .env
#   按需编辑 .env:
#     - 确认 LDAP_TLS_MODE=none (明文 389)
#     - 确认 LDAP_GROUP_DN=CN=gppri.ProxyGroup,OU=Email,OU=energy,OU=Groups,DC=yourcompany,DC=com
#   (切加密 ldaps 时再改 LDAP_TLS_MODE=ldaps 并准备企业 CA)

# 6) 设置版本号并构建镜像 (每次发版 bump 版本号即可)
export VERSION=1.0.5          # 首次部署建议从 1.0.0 开始; 后续每次发版 +1
#   注意: 变量名必须是 VERSION (compose 同时用它驱动 build arg 和 image 标签);
#         不要写成 IMAGE_VERSION, 否则 image 标签回落 latest, Swarm 不会更新。
docker compose build

# 7) 用 Swarm stack 部署 (external secret 仅 Swarm 支持, 不能用 docker compose up)
#   版本号变了 → stack deploy 自动识别镜像标签变化 → 自动滚动更新容器
docker stack deploy -c docker-compose.yml squid-ldap

docker stack deploy \
-c docker-compose.yml \
--with-registry-auth \
--resolve-image always \
squid-ldap
# 8) 观察日志, 应看到:
#   [entrypoint] 代理以 HTTPS 监听: https://0.0.0.0:3128 (证书: ...)
#   [entrypoint] 已生成 LDAP 认证配置:  (密码已遮蔽 ******)
#   [entrypoint] 已启用 AD 组校验 (memberOf -> CN=gppri.ProxyGroup,...)
#   [entrypoint] 已生成 /etc/squid/conf.d/30-access.conf (组校验: ..., 内嵌于认证过滤器)
docker service logs -f squid-ldap_squid-ldap
```

> ✅ **版本标签部署（推荐）**：镜像标签 = 版本号（如 `squid-ldap-proxy:1.0.5`）。
> `docker stack deploy` 发现镜像标签变化 → **自动识别为新 spec 并滚动更新容器**，
> 不再依赖 `--force`。每次发版只需三步：
> ```bash
> export VERSION=1.0.5          # bump 版本号 (变量名必须是 VERSION, 不是 IMAGE_VERSION)
> docker compose build          # 改了 Dockerfile/squid.conf/entrypoint 才需要 build
> docker stack deploy -c docker-compose.yml squid-ldap       # 自动滚动更新, 无需 --force
> ```
> **改 `.env` / `/data/squid/config` 无需 build**：只需 `docker service update --force` 或 `stack rm + deploy`。
> 组校验由 `.env` 的 `LDAP_GROUP_DN` 驱动，改 DN 值重启即生效，无需重新编译。

---

## 5. 配置说明

### 5.1 环境变量（`.env` / `.env.example`）

| 变量 | 默认 / 示例 | 说明 |
|---|---|---|
| `LDAP_SERVERS` | `<LDAP_SERVER_IP>:389` | LDAP 服务器 `host:port`（明文 389）；切加密时改 `<LDAP_SERVER_IP>:636` |
| `LDAP_BASE_DN` | `OU=your-ou,OU=systemaccounts,DC=yourcompany,DC=com` | 用户搜索基准 OU（限定可认证账号范围） |
| `LDAP_BIND_DN` | `BIND_ACCOUNT@yourcompany.com` | 只读绑定账号（UPN 格式） |
| `LDAP_BIND_PW_FILE` | `/run/secrets/ldap_bind` | Swarm Secret 容器内挂载路径（无明文） |
| `LDAP_USER_FILTER` | `(&(sAMAccountName=%s)(objectClass=user))` | 用户过滤器（`%s`=登录名；设 `LDAP_GROUP_DN` 后会被自动扩展为含 `memberOf` 的版本） |
| `LDAP_GROUP_DN` | `CN=gppri.ProxyGroup,OU=Email,OU=energy,OU=Groups,DC=yourcompany,DC=com` | **AD 组完整 DN**；设定后自动嵌入 `basic_ldap_auth` 过滤器的 `memberOf` 条件实现组校验；留空 = 无组限制 |
| `LDAP_TLS_MODE` | `none` | `none`=明文 389（生产默认） / `ldaps`=636 全程加密 / `starttls`=389 升级加密 |
| `LDAP_REALM` | `yourcompany-energy AD 代理 - 请输入域账号` | 浏览器弹窗标题 |
| `LDAP_CHILDREN` | `100` | 认证子进程数（600 并发建议 100；startup=10 缩短预热） |
| `LDAP_CRED_TTL` | `1 hour` | 凭据缓存时长 |
| `LDAP_CA_CERT` | 留空 | 企业根 CA 路径（仅 `ldaps` 模式、挂载后填，使 LDAPS 校验域控证书） |
| `LDAP_TLS_INSECURE` | 留空（`none` 模式不需要） | 仅 `ldaps`/`starttls` 模式：`true` = `TLS_REQCERT allow` 跳过证书校验（排障/无 CA 时用） |
| `SQUID_ENABLE_HTTPS` | `true` | `true`=HTTPS 监听 |
| `SQUID_TLS_CERT` | `/etc/squid/ssl/STAR_yourcompany_com.crt` | 代理证书 |
| `SQUID_TLS_KEY` | `/etc/squid/ssl/STAR_yourcompany_com.key` | 代理私钥 |

### 5.2 AD 组控制（认证 / 授权分离）★ 核心 ★

本方案采用 **认证与授权分离**：认证用 `basic_ldap_auth` 校验用户名 + 密码（**过滤器不含 memberOf**），授权用 `ldap_group_check.sh`（external ACL 脚本，用 `ldapsearch` 查 `memberOf`）独立校验用户是否属于指定 AD 组。

> ⚠️ **为什么不用 memberOf 内嵌过滤器？**
> 早期版本曾在 `basic_ldap_auth` 的 `-f` 里内嵌 `memberOf=<组DN>`，试图一步完成认证 + 授权。但 `basic_ldap_auth` 在「搜索不到用户」时会**回退到直接绑定**，从而绕过 memberOf 限制——不在组的用户也能通过认证。故改为独立的 external ACL 脚本做授权，授权阶段不回退绑定，限制可靠。

**工作原理：**

1. **认证**（`basic_ldap_auth`）：用户输入账号密码 → Squid 用绑定账号搜索并校验凭据。过滤器仅 `(&(sAMAccountName=%s)(objectClass=user))`，**不查组**。
2. **授权**（`ldap_group_check.sh`，external ACL）：认证通过后，Squid 把用户名交给该脚本；脚本用绑定账号搜索用户条目、查其 `memberOf` 属性是否包含 `LDAP_GROUP_DN`。
   - 用户在组内 → 返回 `OK` → 放行 ✅
   - 用户不在组内 → 返回 `ERR` → **拒绝（403 Forbidden）**
3. 二者必须同时满足（`http_access allow authenticated aiproxy_group`）才放行。

**entrypoint 生成的 `10-ldap-auth.conf`（精简示例）：**
```conf
# 认证
auth_param basic program /usr/local/squid/libexec/basic_ldap_auth_wrapper.sh \
    /usr/local/squid/libexec/basic_ldap_auth \
    -v 3 -b "DC=yourcompany,DC=com" \
    -D "BIND_ACCOUNT@yourcompany.com" -W /run/secrets/ldap_bind \
    -f "(&(sAMAccountName=%s)(objectClass=user))" \
    <LDAP_SERVER_IP>:389
# 授权（external ACL）
external_acl_type ldap_group children=10 ttl=300 %LOGIN \
    /usr/local/squid/libexec/ldap_group_check.sh \
    -v 3 -b "DC=yourcompany,DC=com" \
    -D "BIND_ACCOUNT@yourcompany.com" -W /run/secrets/ldap_bind \
    -h <LDAP_SERVER_IP> -p 389 \
    -g "CN=gppri.ProxyGroup,OU=Email,OU=energy,OU=Groups,DC=yourcompany,DC=com"
acl aiproxy_group external ldap_group "gppri.ProxyGroup"
http_access allow authenticated aiproxy_group
```

**三种方案对比：**

| | 废弃：memberOf 内嵌 | 编译版 ext_ldap_group_acl | 采用：ldap_group_check.sh 脚本 |
|---|---|---|---|
| 实现 | basic_ldap_auth 过滤器内嵌 memberOf | Squid 原生 C helper | bash + ldapsearch |
| 可靠性 | ❌ 回退绑定可绕过 | ⚠️ AD 下易 Operations error | ✅ 搜 user 查 memberOf，稳定 |
| 配置 | 仅改 `.env` | external_acl_type + acl | external_acl_type + acl |
| 失败行为 | 407 伪装 | 403 | 403 |

**获取组 DN 的方法：**
```bash
ldapsearch -x -H ldap://<LDAP_SERVER_IP>:389 \
  -D "BIND_ACCOUNT@yourcompany.com" -W \
  -b "DC=yourcompany,DC=com" "(cn=gppri.ProxyGroup)" dn
# 输出: dn: CN=gppri.ProxyGroup,OU=Email,OU=energy,OU=Groups,DC=yourcompany,DC=com
```
把这个完整 DN 填入 `.env` 的 `LDAP_GROUP_DN` 即可（脚本通过 `-g` 参数读取）。

### 5.3 Docker Swarm Secret（绑定账号密码）★ 核心 ★

密码**不落 `.env` / 镜像 / 代码库 / 进程参数**，只存于 Swarm Secret 存储。

**创建（必须 Swarm 模式）**：
```bash
# 正确做法 (不要结尾换行):
printf '%s' 'BIND_ACCOUNT的真实密码' | docker secret create proxy_passwd -
```

**引用**（`docker-compose.yml` 顶层）：
```yaml
secrets:
  ldap_bind:
    external: true        # 引用已存在的 secret, 不由 compose 创建
    name: proxy_passwd     # 必须等于 docker secret create 的名字
```
容器内挂 `/run/secrets/ldap_bind`，entrypoint 检测到 `LDAP_BIND_PW_FILE` 存在 → 生成 `-W "/run/secrets/ldap_bind"`，Squid 以 `-W` 读文件。

**🚨 坑：echo 带来的结尾换行**
```bash
echo "your_password_here" | docker secret create proxy_passwd -
```
`echo` 自动追加换行，密码变成 `your_password_here\n`，`-W` 读入后 AD 绑定**恒定失败**。
若已用 `echo` 创建，用 `printf '%s'` 重建：
```bash
docker secret rm proxy_passwd
printf '%s' 'BIND_ACCOUNT的真实密码' | docker secret create proxy_passwd -
docker stack rm squid-ldap && docker stack deploy -c docker-compose.yml squid-ldap
```

**轮换密码**：`docker secret rm proxy_passwd` → 重新 `create` → `docker stack rm` + `docker stack deploy`（Swarm Secret 不支持原地热更新）。

### 5.4 证书
生产证书 `STAR_yourcompany_com.crt/.key`（GlobalSign 签发，含完整链）放 `/data/squid/ssl`，客户端原生信任。
链顺序正确（leaf → 中间 `GlobalSign RSA OV SSL CA 2018` → 根 `GlobalSign Root CA - R3`），Squid 用 `tls-cert=` 发整条链。

### 5.5 性能调优（600 并发）

| 项 | 值 | 作用 |
|---|---|---|
| `max_filedescriptors` | `131072` | 必须，配合 compose `ulimits.nofile`（Docker 默认 nofile 1048576，余量充足） |
| compose `ulimits.nofile` | `131072` | 抬高容器 fd 硬上限（Swarm 路径可能不生效，但 squid.conf 已兜底） |
| `LDAP_CHILDREN` | `30` | basic auth 子进程（串行，太少登录洪峰排队；startup=10 缩短预热；**组校验已内嵌，无需额外子进程**） |
| `cache_mem` | `4 GB` | 内存缓存（HTTPS 隧道不进缓存，命中有限；8G 容器上限内留余量） |
| `cache_dir` | `10000 MB` | 磁盘缓存上限（ufs 同步 IO，HTTPS 主导场景压力低） |
| `buffered_logs on` | — | 日志批量写，降 IO |
| `connect/read/request/forward_timeout` | 30s/5m/2m/30s | 防慢连接占 fd |
| `deploy.resources` | `8G` / `6.0` | 资源护栏（8核32G 专用机：内存常态 4.5~5.5G；CPU 留 2 核给系统，专机可上调 8.0） |

**600 并发下的两点补充建议：**

1. **访问日志轮转**：以 `logfile_rotate 10` 为准，Squid **内部负责编号轮转**（`access.log → .0 → .9` 保留 10 份），但 Squid 自身**不会自动触发轮转**（需外部定时 `squid -k rotate`）。请按「8.1 日志轮转」部署宿主机 logrotate，由宿主机定时触发 Squid 轮转并统一压缩与清理，避免 access.log 无限增长撑满 `/data` 分区。

2. **磁盘缓存 IO（可选）**：当前 `cache_dir ufs` 为同步写。若未来以 **HTTP 缓存**为主、磁盘 IO 成为瓶颈，可改用 `aufs`（异步 IO）——需在 `Dockerfile` 的 `./configure` 增加 `--enable-async-io` 重新编译。当前 HTTPS CONNECT 隧道为主、磁盘压力低，**ufs 暂无需改动**。

### 5.6 审计日志

`squid.conf` 自定义审计格式（含域账号 `%un`）：
```conf
logformat audit %ts.%03tu %6tr %>a %un %Ss/%03>Hs %<st %rm %ru %{Referer}>h %{User-Agent}>h
access_log /var/log/squid/access.log audit
```
字段含义（按序）：`时间戳.毫秒 | 耗时ms | 客户端IP | 域账号 | 结果/HTTP码 | 响应字节 | 方法 | URL | Referer | User-Agent`。

日志落地 `/data/squid/logs/access.log`（Squid 内部 `logfile_rotate 10` 负责编号轮转，需配合宿主机 logrotate 定时触发 `squid -k rotate` 并做压缩与清理，详见「8.1 日志轮转」）。审计示例行：
```
1719999999.123   1234 10.81.2.50 - zhangsan TCP_TUNNEL/200 54321 CONNECT www.google.com:443 - Mozilla/5.0...
```

### 5.7 自定义 ACL（黑白名单 / 限速 / 时间段）

编辑持久化文件 `/data/squid/config/20-acl.conf`（首次启动自动植入模板），例如：
```conf
acl blocked_domains dstdomain .blocked-example.com
http_access deny blocked_domains          # 对任何已认证用户也拒绝这些域名
```
改完 `docker service update --force squid-ldap_squid-ldap`（或 reload）生效。注意：该文件在「认证放行」**之前**生效，可用于加黑名单。

---

## 6. 客户端配置

代理地址：
```
https://proxy.yourcompany.com:3128
```
浏览器/应用弹认证框，输入 **域账号（`sAMAccountName`，无需加域前缀，如 `zhangsan`）** + 密码。

```bash
# curl 示例 (组外账号会一直收到 407 认证挑战)
curl -x https://proxy.yourcompany.com:3128 -U <TEST_USER>:密码 https://www.example.com

# 自签/不受信证书调试 (仅测试): curl -x https://... --proxy-insecure ...
```

---

## 7. 验证与测试

### 7.1 用户认证（走真实 helper 路径，明文 389）
```bash
CID=$(docker ps -q -f name=squid-ldap)
docker exec -it $CID bash -c '
echo "<TEST_USER> 密码" | /usr/local/squid/libexec/basic_ldap_auth \
  -v 3 -b "DC=yourcompany,DC=com" \
  -D "BIND_ACCOUNT@yourcompany.com" -W /run/secrets/ldap_bind \
  -f "(&(sAMAccountName=%s)(objectClass=user))" \
  <LDAP_SERVER_IP>:389
'
# 返回 OK = 凭据正确（仅认证, 不含组判断; 组校验见 7.2）
```

### 7.2 认证与组校验验证（认证 / 授权分离）

分别验证「认证」与「授权」两条路径：

```bash
CID=$(docker ps -q -f name=squid-ldap)

# 1) 认证路径：basic_ldap_auth 仅校验用户名 + 密码（过滤器不含 memberOf）
#    ✅ 组内 / 组外账号，只要密码正确都返回 OK
docker exec -it $CID bash -c '
echo "<TEST_USER> 密码" | /usr/local/squid/libexec/basic_ldap_auth \
  -v 3 -b "DC=yourcompany,DC=com" \
  -D "BIND_ACCOUNT@yourcompany.com" -W /run/secrets/ldap_bind \
  -f "(&(sAMAccountName=%s)(objectClass=user))" \
  <LDAP_SERVER_IP>:389
'

# 2) 授权路径：ldap_group_check.sh 查 memberOf（组 DN 通过 -g 传入）
#    ✅ 组内账号 -> OK    ❌ 组外账号 -> ERR
docker exec -i $CID /usr/local/squid/libexec/ldap_group_check.sh \
  -v 3 -b "DC=yourcompany,DC=com" \
  -D "BIND_ACCOUNT@yourcompany.com" -W /run/secrets/ldap_bind \
  -h <LDAP_SERVER_IP> -p 389 \
  -g "CN=gppri.ProxyGroup,OU=Email,OU=energy,OU=Groups,DC=yourcompany,DC=com" \
  <<< "<TEST_USER>"
```

> **注意**：认证与授权是两步。密码正确 **且** 用户在 `gppri.ProxyGroup` 组内，Squid 才放行；
> 用户不在组时 `ldap_group_check.sh` 返回 **ERR**，Squid 返回 **403 Forbidden**（而非 407）。

### 7.3 端到端（客户端视角）
```bash
# 组内账号 (gppri.ProxyGroup 成员) -> 成功
curl -x https://proxy.yourcompany.com:3128 -U <TEST_USER>:密码 https://www.example.com

# 组外账号 -> 403 Forbidden（授权被拒, 不泄露"不在组"）
curl -x https://proxy.yourcompany.com:3128 -U outsider:密码 https://www.example.com
```

### 7.4 审计日志核对
```bash
tail -f /data/squid/logs/access.log
# 应能看到 %un 字段为实际域账号, 确认审计生效
```

### 7.5 配置语法校验（容器内）
```bash
CID=$(docker ps -q -f name=squid-ldap)
docker exec $CID squid -k parse
```

---

## 8. 运维

```bash
# 查看日志
docker service logs -f squid-ldap_squid-ldap
tail -f /data/squid/logs/access.log

# 重启服务
docker service update --force squid-ldap_squid-ldap

# 停止/启动 stack
docker stack rm squid-ldap
docker stack deploy -c docker-compose.yml squid-ldap

# 进入容器排障 (已带 ldapsearch / openssl)
CID=$(docker ps -q -f name=squid-ldap)
docker exec -it $CID bash
```

### 8.1 日志轮转（access.log / cache.log / store.log）

> ⚠️ **默认不会自动轮转**：以 `squid.conf` 中 `logfile_rotate 10` 为准，Squid **内部负责编号轮转**（`access.log → .0 → .1 … → .9`，保留 10 份）。但 Squid 自身**不会定时触发轮转**，必须外部定时执行 `squid -k rotate` 才生效。若不在宿主机部署轮转机制，access.log 会一直追加写、无上限，可能撑满 `/data` 分区。

项目提供 logrotate 配置 `deploy/logrotate.d/squid-ldap`，部署到宿主机即实现 **每天触发 Squid 内部编号轮转 + 近 3 天明文 / 3 天前压缩 + 保留 14 天**。

> **设计要点**：由于 Squid 用 `logfile_rotate 10` 内部编号轮转（`.0→.9`），而 logrotate 也会 rename 活动日志（`access.log → access.log.1`），两者**不能同时 rename 同一文件**。因此本配置引入隐藏锚点文件 `.logrotate-marker` 作为轮转触发目标——logrotate 轮转这个标记文件来驱动 `postrotate` 脚本，**不接触 Squid 的活动日志**，避免双重轮转冲突。

**部署（在 AL2023 宿主机）：**
```bash
# 拷贝配置
sudo cp deploy/logrotate.d/squid-ldap /etc/logrotate.d/squid-ldap
sudo chmod 644 /etc/logrotate.d/squid-ldap

# ⚠️ 首次部署必须手动创建锚点文件 (logrotate 不会自动创建)
#   没有这个文件, logrotate 会跳过整个块, postrotate 永不执行
sudo touch /data/squid/logs/.logrotate-marker
sudo chown root:root /data/squid/logs/.logrotate-marker

# 校验语法 (dry run, 不实际轮转)
sudo logrotate -d /etc/logrotate.d/squid-ldap

# 立即强制执行一次验证效果
sudo logrotate -fv /etc/logrotate.d/squid-ldap
ls -lh /data/squid/logs/
```

**配置要点：**
- `daily` + `rotate 7`：每天执行一次触发脚本；锚点轮转残留仅保留 7 份（隐藏文件，不影响日志目录）
- 压缩策略：近 3 天保留明文编号文件（便于实时排查），3 天前及更旧的编号文件由 `postrotate` 里脚本**先用 mtime 重命名为日期后缀**（`access.log.2026-07-13`），再压缩为 `.gz`；14 天前的 `.gz` 自动删除释放空间
- `postrotate ... squid -k rotate`：触发 Squid **内部编号轮转**（关键，否则 Squid 不会自己轮转，access.log 无限增长）

**手动轮转（不依赖 logrotate 时）：**
```bash
docker exec $(docker ps -q -f name=squid-ldap) squid -k rotate
```
```

> 注：本方案以 `squid.conf` 中 `logfile_rotate 10` 为准（Squid 内部编号轮转）。修改此项后需重新构建并部署镜像（`VERSION` bump 后 `docker compose build && docker stack deploy ...`）。宿主机 logrotate 配置与容器镜像需同步更新。

**持久化数据位置**：

| 宿主机路径 | 容器内 | 内容 |
|---|---|---|
| `/data/squid/cache` | `/var/spool/squid` | Web 缓存 |
| `/data/squid/logs` | `/var/log/squid` | 访问 / 缓存日志（含审计 access.log） |
| `/data/squid/ssl` | `/etc/squid/ssl` | 证书 / 私钥 |
| `/data/squid/config` | `/etc/squid/conf.d` | 生成的 LDAP/组/访问配置 + 自定义 ACL |

---

## 9. 安全要点

- **密码零落地**：仅存于 Swarm Secret（`docker secret ls` 可见，Raft 加密存于 manager 节点，非明文落盘）；
  容器内 `/run/secrets/ldap_bind`（`0444`）由 Squid `-W` 读取，不进 `.env`/镜像/`ps`/`squid.conf`。
- **绑定账号只读**：`BIND_ACCOUNT` 只做 LDAP 绑定/搜索（读），Squid 从不修改 AD 对象。
- **组授权最小化**：`LDAP_GROUP_DN` 限定只有 `gppri.ProxyGroup` 组成员才能通过认证使用代理。
  组外账号收到 407（与密码错误行为一致），**不泄露组成员信息**，安全性优于旧 `ext_ldap_group_acl` 方案的 403。
- **传输加密**：
  - 代理**对外**始终是 **HTTPS**（客户端 ↔ 代理），证书为正式通配符证书。
  - 代理**对内**（代理 ↔ AD）生产默认 **明文 LDAP 389**，与内部其他 AD 系统一致，**仅适合可信内网**。
    若需跨不可信网络，将 `.env` 改为 `LDAP_TLS_MODE=ldaps`（636）即可启用加密（镜像已内置 `SECLEVEL=1` 兼容老 AD）。
- **私钥保护**：`.gitignore` 忽略 `certs/` 与 `*.pass`；`/data/squid/ssl` 目录访问受控。
- **审计可追溯**：access.log 记录域账号 + 客户端 IP + URL，满足合规审计。
- **Swarm Secret 注意**：确保 manager 节点受控且 `docker secret` 权限受限。

---

## 10. 常见问题

| 现象 | 排查 |
|---|---|
| 全员认证失败 | ① `docker secret ls` 含 `proxy_passwd`？② 是否用 `echo` 创建（带回车）→ `printf '%s'` 重建；③ `/run/secrets/ldap_bind` 可读？④ 密码本身正确？⑤ 端口 389 是否通（非 636） |
| **组内账号一直 407** | ① 确认 `LDAP_GROUP_DN` 值正确（用 ldapsearch `(cn=gppri.ProxyGroup)` 获取完整 DN）；② 用 7.2 的命令直接测 basic_ldap_auth + memberOf 过滤器；③ 确认用户确实在组的 `member` 属性中 |
| 切换 ldaps 后握手 `errno=104` / `read 0 bytes` | 确认镜像已含 `/etc/ssl/openssl.cnf` 的 `SECLEVEL=1`（Dockerfile step 4.5）；用 IP 连 ldaps 还可能 `hostname does not match` → 换 FQDN 或 `LDAP_TLS_INSECURE=true` |
| `hostname does not match` | 用 IP 连 LDAPS 时证书 SAN 不含 IP；改 FQDN + 企业 CA，或临时 `LDAP_TLS_INSECURE=true` |
| 客户端证书不信任 | 确认 `STAR_yourcompany_com.crt` 含完整链；DNS 指向正确主机 |
| `unsupported external secret` | `external: true` 仅 Swarm 支持；改用 `docker stack deploy`（非 `docker compose up`） |
| 改配置后不生效 | 版本标签部署: bump VERSION → build → deploy (自动更新); 或临时 `docker service update --force` |
| `running out of filedescriptors` | `max_filedescriptors` 与 compose `ulimits.nofile` 均设为 131072 |
| 找不到 `ext_ldap_group_acl` | **预期行为**——本项目已改用 `memberOf` 嵌入式组校验，不再需要此 helper。组控制通过 `.env` 的 `LDAP_GROUP_DN` 驱动，改 DN 即可调整授权组 |
| access.log 反复 `BH` / `attempt #N` | Squid 7.x 的 `basic_ldap_auth` 编译后存在**已知协议兼容问题**：始终返回 `BH` 而非标准的 `OK`/`ERR`。entrypoint 已自动生成 **wrapper 脚本** (`basic_ldap_auth_wrapper.sh`) 拦截并转换为正确状态码。若仍出现，检查容器内 wrapper 是否存在且可执行：`ls -la /usr/local/squid/libexec/basic_ldap_auth_wrapper.sh` |

---

## 11. 备注

- 认证为**基础 LDAP 账号密码**，不含 MFA；若 AD 强制 MFA 需另接 MFA 门户方案。
- 源码包 `src/squid-7.6.tar.xz` 已 `gitignore`（用于就地编译），复现构建请保留。
- 主机为 Amazon Linux 2023，但运行 `ubuntu:24.04` 容器，二者解耦；编译与运行均在容器内完成。
- **基础镜像内部源**：Dockerfile 已将 apt 源改为某内部镜像 `mirrors.yourcompany-mirror.com/repository/ubuntu-aws`
  （`noble` 仓库）。
- **OpenSSL 兼容**：Dockerfile step 4.5 已向 `/etc/ssl/openssl.cnf` 写入 `CipherString=DEFAULT:@SECLEVEL=1`
  （仅当使用 `ldaps`/`starttls` 时生效；明文 389 不涉及 TLS）。
- 切 24.04 基础镜像 / 改 `configure` 后首次 `docker compose build` 会**重新编译 Squid**（数分钟），之后改 entrypoint/配置命中缓存。
- **传输模式选择**：默认 `LDAP_TLS_MODE=none`（明文 389，内网）；跨不可信网络改用 `ldaps`（636，需企业 CA 或临时 `LDAP_TLS_INSECURE=true`）。
