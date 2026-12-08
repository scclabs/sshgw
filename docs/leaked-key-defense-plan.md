# 用户密钥泄露直连入侵纵深防御与异地登录检测落地执行方案

本文档针对**「用户客户端 SSH 私钥已泄露，攻击者持有真实合法私钥直接通过网关认证（`authSuccess`）入侵后端环境」**的高危威胁场景，结合 `sshgw` 现有架构能力与 [`AGENTS.md`](../AGENTS.md) 全部硬性红线，给出**分阶段、可直接落地执行**的配置基线、应急断流剧本（SOP）、仓库增量代码改造方案及旁路异地/异常登录检测闭环体系。

---

## 一、威胁建模、红线边界与能力盘点

### 1.1 威胁特征（为什么常规防扫描机制会失效）

在常规公网扫描或暴力破解场景中，攻击者不持有合法私钥，会被 `SSHGateway` 的 `spec.rateLimit`（单 IP 建连限流）与 `spec.failToBan`（认证连续失败封禁）拦截。但当**用户私钥已因终端木马、代码仓误提交、云盘备份泄露或多人共享而失陷**时：

1. **首次握手即认证通过**：攻击者第 1 次认证即返回 `authSuccess`，不会触发任何 `failToBan` 失败计数（`sshgw` 认证成功后还会清零该 IP 的历史连续失败计数）。
2. **合法权限复用**：攻击者获得该 `SSHRoute` 规则映射的目标后端 `Service` 与 `backendUser` 完整交互式/非交互式（`shell` / `exec` / `subsystem`）会话权限。
3. **多钥归因盲区**：若一条 `SSHRoute` 规则内配置了多把公钥（同一用户的多台设备，或团队共用维护账号），缺少密钥级指纹日志将无法区分具体是哪把私钥泄露。

### 1.2 不可违背的架构红线约束

本方案所有防护与检测措施严格遵守 [`AGENTS.md`](../AGENTS.md) 六大红线：

| 红线约束 | 对本方案的架构要求 |
| --- | --- |
| **只支持纯公钥认证（红线 3）** | 严禁在网关引入二次密码、`keyboard-interactive`（OTP 交互弹窗）、SSH 证书（CA）或 `authorized_keys` options（如 `from=`、`command=`、`no-touch-required`）。多因素与临时授权一律在控制面下发路由/白名单前（SSO + JIT）或通过 FIDO2 硬件驻留公钥（`sk-*`）完成。 |
| **网关强化与零集群权限不可关闭（红线 4）** | `sshgw-proxy` 数据面保持 UID/GID `65532`、只读根文件系统、零 Capability、不挂载 Kubernetes ServiceAccount Token、严格 `session`-only 通道白名单。**严禁把 GeoIP 数据库、Redis/SQL 状态基线或 K8s API 调用塞进 `sshgw-proxy` 数据面**。 |
| **契约与生成物同步（红线 1、2）** | 任何 CRD 字段新增必须仅修改 `api/v1alpha1/*_types.go`，通过 `make manifests generate` 生成并同步 `charts/sshgw/templates/crd/`、`pkg/sshgateway`、`internal/naming`、`config/samples` 与文档。 |
| **三层 CIDR 交集 fail-closed（红线 6）** | 来源 IP 管控始终依托「`SSHGateway` ∧ 目标命名空间 `SSHAccessPolicy` ∧ `SSHRoute`」三层交集，且认证前后与快照热切换时均实时强制执行。 |

### 1.3 纵深防御全景图与现状差距

```mermaid
flowchart TD
    subgraph L1["第一道防线：事前防盗与暴露面收敛 (让泄露密钥无法建连)"]
        A1["FIDO2 硬件驻留密钥 (sk-*) 强制物理触摸"]
        A2["SSHAccessPolicy 默认 AllowList + JIT 限时 IP 放行"]
        A3["上层 SSO + MFA 签发一次性短效公钥 (expiresAt)"]
    end

    subgraph L2["第二道防线：事中隔离与精准归因 (限制失陷爆炸半径)"]
        B1["网关 session-only 禁端口/Agent/X11 转发"]
        B2["后端 Pod 禁挂 SA Token + Egress NetworkPolicy"]
        B3["数据面日志与 asciicast 审计头记录 keyFingerprint"]
        B4["会话最长存活期与单用户并发上限"]
    end

    subgraph L3["第三道防线：旁路异常检测与秒级自动止损"]
        C1["旁路日志流 + GeoIP / ASN 类型富化 (ISP vs IDC)"]
        C2["同钥异地并发 / IDC 机房跳板 / 威胁情报检测"]
        C3["中风险：IM 卡片通知本人一键确认或冻结"]
        C4["高风险：Patch SSHAccessPolicy / SSHRoute 秒级踢掉存量会话"]
    end

    L1 --> L2 --> L3
```

| 防护能力 | 当前 `sshgw` 状态 | 落地阶段 |
| --- | --- | --- |
| 三层 CIDR 交集 + `SSHAccessPolicy` `AllowList` / `expiresAt` | **已就绪** | 阶段一（零改代码，直接配置上线） |
| `SSHRoute.spec.disabled` / `expiresAt` 与存量会话实时吊销踢人 | **已就绪**（`reconcileActiveSessions`） | 阶段一（零改代码，纳入应急 SOP） |
| `session`-only 禁隧道跳板 + `os.Root` 沙箱化 `asciicast` 录屏审计 | **已就绪** | 阶段一（零改代码，强制挂载持久化 PVC） |
| FIDO2 `sk-*` 算法支持与默认 `flagUserPresence (0x01)` 物理触摸校验 | **已就绪**（`golang.org/x/crypto v0.54.0` 原生强制） | 阶段一推广使用；阶段二增加路由级硬约束 |
| 会话日志与审计录屏头记录命中公钥 `keyFingerprint` / `keyType` | **待补齐**（内存中已有 `keyDigest`，未打印） | 阶段二（仓库极简增量改造） |
| 高敏路由强制仅允许硬件密钥（`requireHardwareKey`）与硬性最大会话时长 | **待补齐** | 阶段二（仓库极简增量改造） |
| 异地登录、IDC 跳板 ASN 突变、同钥并发检测与 IM/API 闭环止损 | **待建设**（位于旁路可观测与风控层） | 阶段三（旁路检测与自动响应） |

---

## 二、阶段一：零代码改动即可立即执行的基线加固与止损 SOP（Day 1）

本阶段**无需修改任何 `sshgw` 代码**，直接基于当前版本 CRD 与集群策略即可在生产环境落地。

### 2.1 收敛公网裸露面：后端命名空间默认 `AllowList` + JIT 限时授权

杜绝业务命名空间对 `0.0.0.0/0` 常开。在所有生产/核心后端命名空间部署默认 `SSHAccessPolicy`（`mode: AllowList`）：

```yaml
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHAccessPolicy
metadata:
  name: prod-baseline-acl
  namespace: prod-workloads
spec:
  mode: AllowList
  allowedCIDRs:
    # 1. 常驻仅放行企业办公网/VPN 固定出口
    - cidr: 203.0.113.0/24
      comment: "corporate-vpn-egress"
    # 2. 居家/出差应急直连通过平台 JIT 按需追加单 IP，并强制带 expiresAt 自动失效
    - cidr: 198.51.100.42/32
      comment: "jit:alice:ticket-20261208-01"
      expiresAt: "2026-12-08T16:00:00Z"
  deniedCIDRs: []
```

**执行要点**：
1. 当所有临时 `allowedCIDRs` 过期且无常驻办公网 CIDR 时，`AllowList` 模式会**严格 fail-closed 拒绝所有连接**，绝不会退化为全放行。
2. 即使开发者笔记本私钥被盗，攻击者不在企业 VPN 内、也不在临时申请的 `/32` IP 与时间窗内，握手在网关前置检查点直接被拒。
3. **前置网络要求**：网关 Service **必须**保持 `externalTrafficPolicy: Local`（默认），或在 L4 负载均衡后启用 `SSHGateway.spec.proxyProtocol` 并配置可信代理源 `allowedAddresses`，严禁因 kube-proxy SNAT 丢失真实客户端源 IP。

### 2.2 消除长期静态私钥：推行两类安全密钥接入形态

1. **生产高敏账号全面切换 FIDO2 硬件驻留密钥**：
   要求运维与核心开发人员使用硬件安全密钥（YubiKey 5+）或平台硬件安全模块生成 `sk-*` 密钥：
   ```bash
   # 生成私钥驻留硬件、每次连接必须物理触摸确认的 Ed25519-SK 密钥
   ssh-keygen -t ed25519-sk -O resident -O application=ssh:prod-sshgw -C "alice@yubikey-5c"
   ```
   > **安全原理**：`sshgw` 严禁 `authorized_keys` 携带 `no-touch-required` 选项，且底层 `golang.org/x/crypto/ssh` 在校验 `sk-ssh-ed25519@openssh.com` 与 `sk-ecdsa-sha2-nistp256@openssh.com` 签名时默认强制检查 `flagUserPresence (0x01)`。私钥无法从硬件拷出；即便攻击者远程控制了插着 YubiKey 的电脑，没有真人手指物理触摸硬件也无法完成签名登录。

2. **普通开发/临时排障路由推行「SSO + 一次性短效公钥」**：
   上层管控台不再保存用户的长期静态公钥，而是每次用户通过企业 SSO + MFA 发起连接申请时：
   - 客户端本地在内存中生成临时 Ed25519 密钥对（会后即焚）；
   - 平台创建或更新 `SSHRoute` 并设置 `spec.expiresAt`（例如 `+8h`）：
   ```yaml
   apiVersion: sshgw.scclabs.dev/v1alpha1
   kind: SSHRoute
   metadata:
     name: jit-alice-debug
     namespace: prod-workloads
   spec:
     expiresAt: "2026-12-09T04:00:00Z"
     parentRefs:
       - name: main
     rules:
       - matches:
           - username: alice-debug
         authorizedKeys:
           - "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI... ephemeral-session-20261208"
         backendRefs:
           - name: app-debug-sshd
             port: 22
             username: app
   ```
   到期后控制器自动将该路由从分片摘除，`sshgw-proxy` 同步踢掉到期仍未退出的会话。

### 2.3 生产网关强制审计持久化与空闲超时基线

对承载生产/敏感环境的 `SSHGateway` 强制开启以下配置，确保黑客入侵后「空闲不长驻、操作全留痕、审计写满即熔断」：

```yaml
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHGateway
metadata:
  name: main
  namespace: sshgw-system
spec:
  gatewayClassName: sshgw
  replicas: 2
  externalTrafficPolicy: Local
  loginGraceTime: 15s
  # 15 分钟无实际终端 I/O 自动回收，压缩被盗会话后台挂机窗口（纯 keepalive 不续期）
  idleTimeout: 15m
  bannerText: "Authorized access only.\n"
  networkPolicy:
    enabled: true
  rateLimit:
    maxConnections: 20
    window: 1m
    maxTrackedIPs: 16384
  failToBan:
    maxRetries: 5
    findTime: 5m
    banTime: 30m
  # 强制开启 fail-closed 会话录屏审计并挂载专用 RWX PVC（严禁生产用 emptyDir）
  audit:
    enabled: true
    format: asciicast
    usernameAsSubdir: true
    maxSessionSize: 64Mi
    persistentVolumeClaimName: sshgw-audit-rwx-pvc
```

> **审计防篡改转存建议**：在审计存储卷旁部署只读归档采集 Sidecar 或定时归档 Job，将已关闭（无写入句柄）的 `.cast` 文件准实时流式上传至开启了 **Object Lock（WORM 不可篡改保留期）** 的对象存储（S3/OSS/MinIO），防止极端情况下集群存储受损导致取证链断裂。

### 2.4 后端 `sshd` 工作负载最小权限加固（阻断横向移动）

假设攻击者已利用泄露密钥进入目标后端 `sshd` 容器，必须确保其被困在单个业务容器沙箱内，无法横向打穿 Kubernetes 集群：

1. **禁止自动挂载 K8s 凭据**：后端 Pod 显式配置 `automountServiceAccountToken: false`（除非业务强依赖 K8s API，此时应将 `sshd` 与高权限业务容器隔离或限制最小 RBAC）。
2. **后端默认拒绝出向 `NetworkPolicy`**：为后端工作负载绑定 Egress `NetworkPolicy`，禁止后端容器主动访问 `kube-apiserver`（`443`/`6443`）、云厂商 Instance Metadata IP（`169.254.169.254`、`100.100.100.200`）及其他租户命名空间。
3. **容器运行时加固**：后端容器禁止 `privileged: true`、禁止挂载宿主机 `hostPath` / Docker Socket、禁止 `hostNetwork: true`。

### 2.5 应急断流止损剧本（Incident Response Playbook）

`sshgw-proxy` 已内置存量会话实时重校验引擎（`reconcileActiveSessions`）：任何路由公钥删除、路由停用或黑客 IP 封禁通过 `inotify`/`kqueue` 热加载生效的瞬间，**不仅拦截新连接，还会主动断开黑客正在交互的存量 SSH 会话**。

发现疑似密钥泄露入侵时，按以下 4 步在 **30 秒内**完成止损：

```bash
# 步骤 1：【全局秒级封禁攻击者源 IP】（立即切断该 IP 在该网关上的全部存量与新增会话）
kubectl -n sshgw-system patch sshgateway main --type=merge \
  -p '{"spec":{"deniedCIDRs":["198.51.100.99/32"]}}'

# 或在受害后端命名空间级精确封禁（支持自动带备注留痕）：
kubectl -n prod-workloads patch sshaccesspolicy prod-baseline-acl --type=json \
  -p '[{"op":"add","path":"/spec/deniedCIDRs/-","value":{"cidr":"198.51.100.99/32","comment":"incident-20261208: leaked key attacker"}}]'

# 步骤 2：【冻结失陷账号路由】（防止攻击者立即切换跳板代理 IP 二次连入）
kubectl -n prod-workloads patch sshroute <compromised-route> --type=merge \
  -p '{"spec":{"disabled":true}}'

# 步骤 3：【确认存量黑客会话已被踢出】
# 检查 proxy 日志是否出现主动踢人记录，以及 sshgw_proxy_revoked_sessions_total 指标递增
kubectl -n sshgw-system logs -l sshgw.scclabs.dev/ssh-gateway=main --since=5m \
  | grep "Closing active SSH connection after authorization or route change"

# 步骤 4：【提取 asciicast 会话录屏回放定损】
# 录屏路径位于 /var/log/sshgw/recordings/<gateway>/<username>/<timestamp>-<rand>.cast
# 回放攻击者执行的全部命令与输出；若后端存在持久化风险，直接销毁重建后端 Pod 并轮换用户新密钥后解封路由
asciinema play <downloaded-session>.cast
```

---

## 三、阶段二：`sshgw` 仓库内极简增量代码改造方案

为了彻底解决「一条路由多把公钥无法精准定位哪把密钥泄露」、「高敏路由无法强制要求硬件密钥」以及「攻击者利用后台脚本绕过 `idleTimeout` 无限期驻留」三大技术缺口，在 `sshgw` 仓库内实施以下三项极简、零外部耦合的增量改造。

### 3.1 改造一：全链路会话日志与审计头补齐 `keyFingerprint` 与 `keyType`

#### 设计要点（零额外 SHA-256 开销）
- `internal/proxy/server.go` 在公钥认证回调阶段已计算了原始 wire 公钥的 SHA-256 摘要 `keyDigest [32]byte` 与 `keyWire []byte`。
- OpenSSH 标准 `SHA256:...` 指纹正是 `wireKey` 的无填充标准 Base64 SHA-256 值，因此直接格式化 `"SHA256:" + base64.RawStdEncoding.EncodeToString(keyDigest[:])` 即可得到与 `ssh-keygen -lf` 完全一致的指纹，**0 次额外哈希计算、0 次公钥重解析**。
- 从 `keyWire` 头部 4 字节大端 `uint32` 长度前缀可直接切片读取算法名 `keyType`（如 `ssh-ed25519`、`sk-ssh-ed25519@openssh.com`）。

#### 具体文件改动清单

1. **`internal/proxy/server.go`**：
   - 新增辅助函数 `formatKeyFingerprint(digest [32]byte) string` 与 `extractWireKeyType(wireKey []byte) string`（带边界检查）。
   - 在 `activeSession` 与 `sessionAuthContext` 中缓存 `keyFingerprint string` 与 `keyType string`。
   - 在以下关键生命周期日志中统一输出平衡键值对（遵守 Kubernetes 日志规范：首字母大写、无句号结尾）：
     - `Established proxied SSH session`：追加 `"keyFingerprint", authCtx.keyFingerprint, "keyType", authCtx.keyType`
     - `Closing active SSH connection after authorization or route change`：追加 `"keyFingerprint", sess.keyFingerprint, "keyType", sess.keyType`
     - `Closing idle SSH connection`：追加 `"keyFingerprint", sess.keyFingerprint`
   - 构造 `SessionMetadata` 传给 `s.audit.OpenSessionWithMeta` 时填入 `KeyFingerprint` 与 `KeyType`。

2. **`internal/proxy/audit.go`**：
   - 扩展 `SessionMetadata` 结构体：
     ```go
     type SessionMetadata struct {
         User           string
         ClientIP       string
         Backend        string
         BackendUser    string
         KeyFingerprint string
         KeyType        string
     }
     ```
   - `writeAsciicastHeaderLocked()`：在 `asciicast` v2 头部 `env` JSON 对象中追加 `"SSHGW_KEY_FINGERPRINT"` 与 `"SSHGW_KEY_TYPE"`。
   - `newSessionRecorderWithMeta()`：在 `typescript` 首部元数据行追加 `key_fp=<KeyFingerprint> key_type=<KeyType>`。

3. **单元测试（`internal/proxy/proxy_test.go` & `internal/proxy/hardening_test.go`）**：
   - 断言一条路由配置 2 把不同公钥时，分别用密钥 A 和密钥 B 登录，结构化日志和生成的 `.cast` / `.typescript` 头部精确记录各自对应的 `SHA256:...` 指纹与算法类型。

### 3.2 改造二：路由与网关级强制 FIDO2 硬件密钥约束（`requireHardwareKey`）

#### 设计要点
允许平台管理员在 `SSHGateway`（整个高敏网关）或 `SSHRouteRule`（单条核心生产路由）上声明**仅接受不可导出的 FIDO2 硬件安全密钥（`sk-ssh-ed25519@openssh.com`、`sk-ecdsa-sha2-nistp256@openssh.com`）**，从机制上封死普通软件私钥上线高敏路由的可能。

#### 具体文件改动清单（严格执行红线 1、2 三处同步）

1. **API 定义（`api/v1alpha1/sshroute_types.go` & `api/v1alpha1/sshgateway_types.go`）**：
   - 在 `SSHRouteRule` 与 `SSHGatewaySpec` 中新增可选字段：
     ```go
     // requireHardwareKey restricts public-key authentication to FIDO2/U2F
     // hardware-backed key types (sk-ssh-ed25519@openssh.com and
     // sk-ecdsa-sha2-nistp256@openssh.com) with mandatory user-presence touch.
     // +optional
     RequireHardwareKey bool `json:"requireHardwareKey,omitempty"`
     ```
   - 执行 `make manifests generate` 重新生成 `config/crd/bases/*` 与 `zz_generated.deepcopy.go`，并同步至 `charts/sshgw/templates/crd/`。

2. **契约与规划层（`pkg/sshgateway/keys.go`、`pkg/sshgateway/config.go`、`internal/controller/sshgateway_plan.go`）**：
   - 在 `pkg/sshgateway/keys.go` 提供 `IsHardwareKeyType(keyType string) bool`（仅 `sk-ssh-ed25519@openssh.com` 与 `sk-ecdsa-sha2-nistp256@openssh.com` 返回 `true`）。
   - 控制面规划路由时，若网关或规则启用了 `requireHardwareKey: true`：
     - 若规则包含非 `sk-*` 公钥（无论来自内联 `authorizedKeys` 还是 `authorizedKeysFrom` `ConfigMap`/`Secret`），直接拒绝该规则并将 `SSHRoute` 对应父网关状态置为 `ResolvedRefs=False`（`Reason: InvalidAuthorizedKeys`，消息指明要求硬件驻留密钥 `sk-*`），绝不下发软密钥到分片。
   - 在 `SSHGWBIN v1` 路由标志位（`routeFlags`）预留位中编码 `flagRequireHardwareKey`，使数据面在认证前后双重校验 `IsHardwareKeyType(extractWireKeyType(wireKey))`，实现控制面 + 数据面双重 fail-closed。

3. **Chart、样例与文档同步**：
   - 同步更新 `charts/sshgw`、`config/samples` 与 [`docs/crd.md`](crd.md) 字段参考表，通过 `make verify-crd-sync && make helm-lint` 校验。

### 3.3 改造三：会话硬性最长存活时间（`maxSessionDuration`）与单用户并发会话配额

#### 设计要点
- 现有 `spec.idleTimeout` 仅回收无 I/O 空闲会话；一旦攻击者通过泄露私钥建立会话并在后台运行持续输出脚本（如 `while sleep 60; do date; done`），会话可长期绕过空闲回收。
- 在 `SSHGatewaySpec` 增加可选 `maxSessionDuration`（例如 `8h` 或 `12h`，范围 `1m`–`168h`）与 `maxConcurrentSessionsPerUser`（例如单路由用户名同时最多 `8` 个活跃连接）：
  - `internal/proxy/wheel.go`：复用现有全局时间轮，将会话绝对截止时间取 `min(route.expiresAt, sessionStart + maxSessionDuration)`，到期触发 `Closing expired SSH connection` 并递增指标。
  - `internal/proxy/server.go`：`activeSessions` 按 `user` 维护原子/分片活跃计数，超出 `maxConcurrentSessionsPerUser` 时拒绝新建会话并输出告警日志，阻断自动化僵尸工具批量并发建连。

---

## 四、阶段三：旁路异地与异常登录检测闭环体系

### 4.1 架构边界原则：为什么坚持「旁路检测 + K8s API 联动熔断」

1. **数据面零状态、零膨胀**：`sshgw-proxy` 支持 1–4096 副本无状态水平扩展，不携带几十兆且每周变化的 `.mmdb` GeoIP/ASN 库，也不维护跨副本用户历史登录画像。
2. **高弹性防误杀**：开发者切换 VPN、手机热点基站漫游、双栈 IPv4/IPv6 漂移在同步握手阶段极易误判；旁路引擎可综合「时间差 + 物理距离 + 运营商 ASN 属性 + 历史 30 天基线」分级处置（低危静默学习、中危 IM 找本人确认、高危自动调 K8s API 秒级踢人）。

```mermaid
sequenceDiagram
    participant Attacker as 持泄露私钥连接方
    participant Proxy as sshgw-proxy (数据面)
    participant Collector as Vector / FluentBit (GeoIP+ASN 富化)
    participant Engine as 异常检测引擎 (ClickHouse / Loki)
    participant IM as 企业 IM (本人交互卡片)
    participant Responder as 最小权限风控联动器
    participant K8s as kube-apiserver

    Attacker->>Proxy: SSH 公钥握手认证成功
    Proxy-->>Collector: JSON 日志 (user, keyFingerprint, keyType, clientIP, backend)
    Collector->>Engine: 注入 geo_country, geo_city, lat/lon, asn, asn_org, asn_type
    alt 高风险 (R1 同钥异地并发 / R2 高敏路由突现海外 IDC ASN / R3 威胁情报命中)
        Engine->>Responder: 触发 P0 自动阻断告警
        Responder->>K8s: Patch SSHAccessPolicy.deniedCIDRs 或 SSHRoute.disabled=true
        K8s-->>Proxy: 分片热更新推送 (inotify/kqueue)
        Proxy->>Attacker: reconcileActiveSessions 秒级强制断开存量会话
        Responder->>IM: 通知安全团队与密钥归属人已自动熔断
    else 中风险 (R4 首次出现的新城市 / 新家庭宽带 ISP)
        Engine->>IM: 向密钥归属人推送登录核实卡片
        IM-->>Responder: 用户点击「非本人操作：立即冻结」
        Responder->>K8s: Patch 禁用该公钥/路由并封禁源 IP
        K8s-->>Proxy: 秒级踢出存量会话
    end
```

### 4.2 数据采集与 GeoIP / ASN 富化标准字段

开启 `sshgw-proxy` JSON 结构化日志（`--log-format=json`），由节点日志采集器（如 Vector 内置 `remap` + `enrichment_tables` 加载 MaxMind `GeoLite2-City.mmdb`、`GeoLite2-ASN.mmdb` 及云厂商 IDC ASN 清单）统一富化为以下标准事件结构写入 ClickHouse / Elasticsearch / Loki：

| 字段名 | 来源 | 示例值 | 用途 |
| --- | --- | --- | --- |
| `timestamp` | `sshgw-proxy` | `2026-12-08T12:35:10.124Z` | 精确计算不可能旅行时间差 |
| `event` | `sshgw-proxy` | `Established proxied SSH session` | 区分登录成功、认证失败、会话吊销 |
| `gateway` | K8s Pod 标签 | `main` | 定位所属 `SSHGateway` |
| `user` | `sshgw-proxy` | `alice` | 登录匹配路由用户名 |
| `keyFingerprint` | `sshgw-proxy`（阶段二） | `SHA256:nThbg6kXUpJWGl7E1IGOCspRomTxdCARLviKw6E5SY8` | **核心归因主键**：精确到单把公钥 |
| `keyType` | `sshgw-proxy`（阶段二） | `ssh-ed25519` / `sk-ssh-ed25519@openssh.com` | 区分软密钥与 FIDO2 硬件密钥 |
| `clientIP` | `sshgw-proxy` | `198.51.100.99` | 真实客户端源 IP（去除了代理头） |
| `backend` | `sshgw-proxy` | `app-sshd.prod-workloads.svc.cluster.local:22` | 评估目标资产敏感等级 |
| `geo_country` / `geo_city` | GeoIP 富化 | `DE` / `Frankfurt` | 国家与城市基线比对 |
| `geo_lat` / `geo_lon` | GeoIP 富化 | `50.1109` / `8.6821` | Haversine 球面距离与位移速度计算 |
| `asn` / `asn_org` | ASN 富化 | `24940` / `Hetzner Online GmbH` | 识别运营商与云机房归属 |
| `asn_type` | ASN 分类表 | `hosting`（对比 `isp` / `mobile` / `corporate`） | **高信噪比特征**：识别 VPS 跳板机 |

### 4.3 四条高信噪比检测规则与处置矩阵

相比传统单纯依赖「城市变化」的高误报异地告警，按以下 4 条规则分级建设，可将有效检出率最大化并将误报干扰降至最低：

| 规则编号 | 规则名称 | 判定逻辑（精确定义） | 风险等级与默认动作 |
| --- | --- | --- | --- |
| **R1** | **同一公钥异地并发 / 不可能旅行（铁证）** | 同一 `keyFingerprint` 在 **30 分钟滑窗**内出现 $\ge 2$ 个不同 `clientIP`，且满足以下任一条件：<br>1. 两个会话在时间上**重叠同时在线**，且属于不同国家或不同省级行政区且不同 ASN；<br>2. 先后登录的两地大圆距离 $> 500\text{ km}$ 且等效移动速度 $> 900\text{ km/h}$（排除双方均为企业已登记办公 VPN/代理出口 ASN）。 | **P0（极高危）**：<br>自动封禁后登录的异常 IP + 冻结路由（或对生产网关立即熔断）+ 电话/IM 告警安全团队与用户 |
| **R2** | **ASN 类型突变为云主机/IDC 机房（`isp` → `hosting`）** | 该 `keyFingerprint` 过去 30 天历史基线均为家庭宽带/移动蜂窝/企业专线（`asn_type IN ('isp','mobile','corporate')`），突然首次从**云厂商 / VPS 托管机房 ASN**（如 DigitalOcean、Hetzner、Vultr、Linode、Choopa、AWS/GCP 公网弹性 IP 等 `asn_type = 'hosting'`）发起登录。 | **P1（高危）**：<br>• `sk-*` 硬件密钥：降级为 P2 本人卡片确认<br>• 普通软密钥访问生产命名空间：**自动冻结/限流**并推本人确认卡片（黑客 95%+ 从 VPS 跳板连入） |
| **R3** | **威胁情报命中或持钥横向枚举用户名** | 1. 登录成功的 `clientIP` 命中恶意威胁情报库（Tor Exit Node、已知僵尸网络/C2、恶意扫描器）；或<br>2. 同一 `clientIP` 在成功登录前后 10 分钟内，还触发过针对其他路由用户名的 `user_not_found` / `key_mismatch` 探测。 | **P0（极高危）**：<br>立即将该 `clientIP` 写入 `SSHGateway.spec.deniedCIDRs` 全局封禁，并冻结刚刚被其成功登录的 `keyFingerprint` 所属路由 |
| **R4** | **首次新国家 / 新城市 / 凌晨非常规时段登录** | 同一 `keyFingerprint` 首次从过去 30 天未出现过的 `geo_country` 或 `geo_city` 登录（`asn_type` 仍为普通 `isp`/`mobile`），或在当地时间 `01:00–05:30` 非值班窗口首次访问生产后端。 | **P2（中危）**：<br>**不直接阻断连接**，5 秒内向密钥绑定的用户本人发送企业 IM 交互式确认卡片（见 4.4 节）；超时 15 分钟未响应升级通知团队负责人 |

#### 参考检测 SQL 模型（以 ClickHouse 流式巡检每分钟执行为例）

```sql
-- R1：检测过去 30 分钟内同一把公钥 (keyFingerprint) 跨国家或远距离不可能旅行登录
SELECT
    keyFingerprint,
    user,
    groupArray(DISTINCT clientIP) AS client_ips,
    groupArray(DISTINCT concat(geo_country, ':', geo_city, ':AS', toString(asn))) AS locations,
    max(geoDistance(geo_lon, geo_lat, prev_lon, prev_lat)) / 1000.0 AS max_dist_km
FROM (
    SELECT
        timestamp,
        user,
        keyFingerprint,
        clientIP,
        geo_country,
        geo_city,
        asn,
        geo_lat,
        geo_lon,
        any(geo_lat) OVER (PARTITION BY keyFingerprint ORDER BY timestamp ROWS BETWEEN 1 PRECEDING AND 1 PRECEDING) AS prev_lat,
        any(geo_lon) OVER (PARTITION BY keyFingerprint ORDER BY timestamp ROWS BETWEEN 1 PRECEDING AND 1 PRECEDING) AS prev_lon
    FROM sshgw_audit_logs
    WHERE event = 'Established proxied SSH session'
      AND timestamp >= now() - INTERVAL 30 MINUTE
      AND asn NOT IN (SELECT asn FROM trusted_corporate_proxy_asns)
)
GROUP BY keyFingerprint, user
HAVING uniqExact(geo_country) >= 2 OR max_dist_km > 500;
```

### 4.4 用户本人交互式 IM 核实卡片设计（解决 VPN/出差误报的核心手段）

当触发 R2/R4 时，向用户本人的企业微信 / 飞书 / 钉钉 / Slack 发送实时卡片：

> **【SSH 登录安全核实】检测到您的密钥从新网络位置登录**
> - **登录账号**：`alice` → `prod-workloads/app-sshd`
> - **命中公钥**：`SHA256:nThbg6kX...`（备注：`macbook-pro-2025`，类型：`ssh-ed25519`）
> - **来源地址**：`198.51.100.99`（德国·法兰克福 / `AS24940 Hetzner Online`）
> - **登录时间**：`2026-12-08 20:35:10 +08:00`
>
> 操作按钮：
> 1. `[是我本人操作（信任该 IP 24 小时）]`
> 2. `[非本人操作！立即冻结密钥并踢出会话]`（点击后直接触发 4.5 节联动器 API，1~3 秒内掐断黑客连接并告警安全值班群）

### 4.5 旁路自动熔断联动器（Responder）的最小权限 RBAC

自动响应服务调用 Kubernetes API 执行封禁时，**必须遵循最小权限原则**，仅授予修改 `SSHAccessPolicy` 与 `SSHRoute` 的权限，严禁赋予 `cluster-admin` 或任何 `Secret`/`Pod` 读写权限：

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: sshgw-security-responder
rules:
  - apiGroups: ["sshgw.scclabs.dev"]
    resources: ["sshaccesspolicies", "sshroutes"]
    verbs: ["get", "list", "patch"]
---
# 如需允许联动器直接向网关全局黑名单追加恶意 IP，仅在网关命名空间单独绑定 Role：
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: sshgw-gateway-denylist-responder
  namespace: sshgw-system
rules:
  - apiGroups: ["sshgw.scclabs.dev"]
    resources: ["sshgateways"]
    resourceNames: ["main"]
    verbs: ["get", "patch"]
```

---

## 五、分阶段落地执行路线图与验收演练清单

### 5.1 里程碑计划

| 阶段 | 周期建议 | 交付物 | 成功衡量指标（DoD） |
| --- | --- | --- | --- |
| **M1：存量配置收敛与应急剧本落地** | 第 1 周 | 1. 生产后端命名空间全量铺开 `SSHAccessPolicy`（`mode: AllowList`）<br>2. 生产网关开启 `idleTimeout: 15m` 与持久化 PVC `asciicast` 审计<br>3. 后端 Pod 巡检关闭不必要 SA Token 挂载与补齐 Egress `NetworkPolicy`<br>4. 值班团队完成 2.5 节 30 秒断流剧本演练 | • 生产路由对 `0.0.0.0/0` 裸露率降至 **0%**<br>• 网关 `externalTrafficPolicy: Local` 或 `proxyProtocol` 真实源 IP 透传率 **100%**<br>• 应急 Patch 后存量 SSH 会话在 **$\le 3\text{ s}$** 内被强制断开 |
| **M2：`sshgw` 可观测归因与硬件密钥改造** | 第 2 周 | 1. 完成 `keyFingerprint` + `keyType` 日志与录屏头改造（3.1 节）<br>2. 完成 `requireHardwareKey` 与 `maxSessionDuration` 改造及 CRD/Chart 同步（3.2、3.3 节）<br>3. 核心生产管理员全面配发并切换至 `sk-*` 硬件密钥 | • `make fmt vet && make test && make lint` 全绿<br>• `make verify-crd-sync && make helm-lint` 全绿<br>• 核心生产特权路由 `requireHardwareKey: true` 覆盖率 **100%** |
| **M3：旁路异地/异常登录检测与自动熔断** | 第 3–4 周 | 1. 上线日志采集端 GeoIP + ASN 类型（`isp`/`hosting`）富化管道<br>2. 上线 R1–R4 检测规则（第 3 周全量观察模式调优企业出口白名单，第 4 周开启 R1/R3 自动熔断与 R2/R4 IM 确认卡片） | • 日志 `keyFingerprint` 与 GeoIP/ASN 富化覆盖率 **100%**<br>• R1/R3 告警触发到存量会话被踢出的端到端 MTTR **$\le 10\text{ s}$**<br>• 日常办公/VPN 用户误封率 **0%** |

### 5.2 红蓝对抗验收测试用例（GameDay Checklist）

上线完成后，在隔离测试命名空间按以下 4 个用例逐项实测验收：

1. **用例 1（密钥泄露 + 非白名单 IP 直连拦截）**：
   - **操作**：复制合法测试私钥到非 `SSHAccessPolicy.spec.allowedCIDRs` 的外部测试机直连网关。
   - **预期**：SSH 握手失败；数据面指标 `sshgw_proxy_connections_rejected_total` / CIDR 拒绝指标递增；无任何后端 TCP 建连产生。
2. **用例 2（多公钥归因与存量会话秒级踢出）**：
   - **操作**：在同一条 `SSHRoute` 配置密钥 A 与密钥 B，用密钥 B 建立交互式 `top` 会话保持在线；从路由中仅删除密钥 B（保留密钥 A）。
   - **预期**：日志与 `.cast` 头部准确记录密钥 B 的 `SHA256:...` 指纹；删除密钥 B 后 **3 秒内**，密钥 B 的在线 `top` 会话立即断开，`sshgw_proxy_revoked_sessions_total` `+1`，而使用密钥 A 的会话不受影响。
3. **用例 3（软密钥尝试挂载 `requireHardwareKey: true` 高敏路由）**：
   - **操作**：在开启 `requireHardwareKey: true` 的路由规则中填入普通 `ssh-ed25519` 公钥。
   - **预期**：控制器拒绝下发该公钥，`SSHRoute` 状态报告 `ResolvedRefs=False`（`Reason: InvalidAuthorizedKeys`），普通软私钥无法登录，仅 `sk-ssh-ed25519@openssh.com` 物理触摸后可登录。
4. **用例 4（同钥异地/IDC 跳板并发模拟与闭环熔断）**：
   - **操作**：同一把测试软私钥先从办公网 IP 建立会话，5 分钟内再从一台海外云主机（Hosting ASN）使用同一私钥登录。
   - **预期**：旁路引擎命中 R1（同钥跨国并发）与 R2（突现 Hosting ASN），Responder 自动 Patch `SSHAccessPolicy.spec.deniedCIDRs` 封禁云主机 IP，云主机上的在线 SSH 会话在 10 秒内被网关自动掐断，归属人收到 IM 告警卡片，且 `.cast` 审计文件完整录下云主机断开前执行的命令。
