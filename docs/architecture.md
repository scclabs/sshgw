# 架构与路由规划

## 架构总览

```text
客户端 ssh (+ 可选 PROXY protocol v1/v2)
  │
  ▼
Service sshgw-<gateway> (LoadBalancer/NodePort/ClusterIP)
  │
  ▼
Deployment sshgw-<gateway>  (sshgw-proxy: 原生 Go SSH 代理引擎, 纯公钥无锁 O(1) 路由 + 三层 CIDR ACL + 限流/防爆破)
  │  ├─ ConfigMap sshgw-<gateway> (routes-00.dat)
  │  │  + 预投影可选分片 ConfigMap sshgw-<gateway>-shard-1..31 (Projected Volume, routes-01..31.dat)
  │  ├─ Secret sshgw-<gateway>-hostkey [+ 可选 extraHostKeySecretName] (网关主机密钥, /etc/sshgw/hostkeys)
  │  ├─ Secret sshgw-identity (网关后端登录私钥, /etc/sshgw/identity/ssh-privatekey, 三阶段可控轮换 + 零重启热重载)
  │  ├─ 专用 HTTP 健康探针端口 (默认 18081: /healthz, /readyz; 零 HOST_IP 注入, SIGTERM 立即摘流)
  │  ├─ 可选录屏卷 /var/log/sshgw/recordings (PVC 或 emptyDir, os.Root 沙箱隔离)
  │  ├─ 可选 Service sshgw-<gateway>-metrics (内部 ClusterIP, 仅暴露低基数 /metrics)
  │  └─ 可选 PodDisruptionBudget & NetworkPolicy (sshgw-<gateway>)
  ▼
同命名空间或经 SSHReferenceGrant 授权的后端 Service <backend> (sshd)
  主机公钥来自 SSHRoute.hostKey 或目标命名空间 Secret <backend>-hostkey (自动锁定 HostKeyAlgorithms)
```

## 对象模型

| 资源 | 作用域 | 简称 | 作用 |
| --- | --- | --- | --- |
| `SSHGatewayClass` | 集群级 | `sgc` | 声明由哪个控制器处理；`controllerName` 必须为 `sshgw.scclabs.dev/ssh-gateway`，其他值被忽略。 |
| `SSHGateway` | 命名空间级 | `sgw` | 一个独立的原生 `sshgw proxy` 数据面实例（名称须为 ≤49 字符的 DNS 标签）。位于 `--gateway-namespace` 且归属本控制器的**所有 `SSHGateway` 均可并行独立服务**，互不共享主机密钥与路由表；不在网关命名空间的网关置为 `Accepted=False`（`NotGatewayNamespace`）。已在服网关若被拒（`Accepted=False`）且处于网关命名空间时，控制器会把其数据面 `Deployment` 缩容到 0（fail-closed 停止使用旧路由表），同时保留 `Service`、分片 `ConfigMap` 与主机密钥，恢复 `Accepted=True` 后自动扩回；位于其他命名空间的遗留网关在显式启用 `rbac.allowOutOfNamespaceSuspend=true` 时通过 `deployments/scale` 缩容，未授权时记录 Warning 日志并洁净标记 `Accepted=False`。 |
| `SSHRoute` | 命名空间级 | `sroute` | 一条或多条 用户名 → 后端 `sshd` 转发规则，可挂载到 1–8 个父网关，支持外部公钥源、来源 CIDR ACL、临时停用与定时过期。 |
| `SSHReferenceGrant` | 命名空间级 | `srg` | 置于目标后端 `Service` 所在命名空间，显式授权指定来源命名空间的 `SSHRoute` 跨命名空间引用特定或全部 `Service`，并可选限定允许的后端 `usernames` 与 `ports`。 |
| `SSHAccessPolicy` | 命名空间级 | `sap` | 置于目标后端 `Service` 所在命名空间，对访问本命名空间全部或指定 `Service` 的连接（含跨命名空间路由）强制叠加来源 IP 白/黑名单，支持单条 CIDR `expiresAt` 自动回收与 `AllowList` 空表/异常 fail-closed。 |

所有被服务的 `SSHGateway` 与共享后端身份密钥 `sshgw-identity` 均位于 `--gateway-namespace`（Chart 中为 `gateway.namespace`，留空则跟随 Release 命名空间；不可为空）。控制器针对每个网关按 `parentRefs` 增量规划路由表，网关与路由分别支持独立并发调谐（`--gateway-max-concurrent-reconciles` 默认 `4`，`--max-concurrent-reconciles` 默认 `8`）；在单命名空间隔离模式（`--watch-namespace` / Chart `rbac.namespaced=true`）下，所有缓存限定在 `--watch-namespace` 与 `--gateway-namespace`，跳过集群级 `SSHGatewayClass` 与 `Namespace` Watch，仅接管**未设置 `spec.gatewayClassName`** 的网关，且不支持 `allowedRoutes.namespaces.from: Selector`。

## 控制器产出

对每个被服务的 `SSHGateway`（名称记为 `<gateway>`），控制器在网关命名空间中以 ownerReference 创建并持续收敛（通过 `sshgw.scclabs.dev/spec-hash` 跳过无变化的重复 Apply，同时校验安全不变量防止直接篡改）：

| 对象 | 名称 | 创建条件 | 内容 |
| --- | --- | --- | --- |
| `Deployment` | `sshgw-<gateway>` | 始终 | 运行容器 `sshgw-proxy`（同一 `sshgw` 二进制的 `proxy` 子命令，默认 1 副本，支持 1–128 副本、调度与资源配置，内置专用 HTTP `/healthz` 与 `/readyz` 探针，默认端口 `18081`，与 SSH/指标端口冲突时自动避让）。默认 `terminationGracePeriodSeconds: 300`，支持真正 `SIGTERM` 优雅排水（停接新连接 + `/readyz` 立即 503 + 等待存量会话结束）；Pod 模板写入 `sshgw.scclabs.dev/hostkey-hash`，主机密钥轮换时同步触发滚动更新；升级策略在 `replicas > 1` 时采用 `maxUnavailable: 0, maxSurge: 1` 零中断滚动更新，单副本挂载审计 PVC 时采用 `Recreate`，其余采用 `25%/25%`。 |
| `Service` | `sshgw-<gateway>` | 始终 | 暴露 SSH 监听端口（默认 `2222`），默认 `LoadBalancer`，支持 `nodePort`、`loadBalancerClass`、`loadBalancerIP`、`ipFamilyPolicy`、`ipFamilies`、`externalTrafficPolicy`、`loadBalancerSourceRanges` 与托管 `serviceAnnotations`（基于 Server-Side Apply 字段归属，不覆盖 MetalLB/云控制器写入的外部注解）。 |
| `Service` | `sshgw-<gateway>-metrics` | `metrics.enabled=true` | 内部 `ClusterIP` Service（绝不走公网 LB），带标签 `app.kubernetes.io/component: ssh-gateway-metrics`，暴露 `metrics` 端口（默认 `9000`）。 |
| `ConfigMap` | `sshgw-<gateway>` 及 `sshgw-<gateway>-shard-1..N-1` | 始终（按需 2 的幂次分片） | 分片 0 存放主路由分片 `routes-00.dat`（含网关级元数据、限流参数及分片 0 路由）；后续分片存放 `routes-01.dat..routes-31.dat`。单分片阈值 `768 KiB`，最多 `32` 分片（总容量 ~24 MiB），带标签 `sshgw.scclabs.dev/config-shard` 与摘要注解 `sshgw.scclabs.dev/config-hash`。 |
| `Secret` | `sshgw-<gateway>-hostkey` | 始终 | 键 `ssh_host_ed25519_key`，网关自身的 ed25519 主机密钥，带 `sshgw.scclabs.dev/ssh-gateway: <gateway>` 标签，**仅在首次创建时生成**（绝不自动覆盖已有密钥，保留原有 Finalizers 与扩展键）；挂载至 `/etc/sshgw/hostkeys`，配置 `extraHostKeySecretName` 时自动加载全部 `ssh_host_*` 多算法主机密钥。 |
| `PodDisruptionBudget` | `sshgw-<gateway>` | `podDisruptionBudget.enabled=true`，或未配置 `podDisruptionBudget` 且 `replicas > 1` | 保护多副本网关免受非预期驱逐；未指定阈值时默认 `minAvailable: 1`。单副本（`replicas <= 1`）未显式启用时不自动创建，避免阻塞节点 `kubectl drain`。 |
| `NetworkPolicy` | `sshgw-<gateway>` | `networkPolicy.enabled=true` | 入站放行 SSH 监听端口、专用 HTTP 探针端口（默认 `18081`）及启用 `metrics` 时的指标端口（空 `metricsIngressFrom` 默认仅放行网关命名空间）；出站始终放行 DNS（TCP/UDP `53` 与 `5353`，兼容 CoreDNS 与 NodeLocal DNSCache），未配置 `egressTo` 时仅放行当前已规划的后端命名空间（不按 Service 端口过滤以兼容 post-DNAT CNI 的 Pod `targetPort`，绝不生成全集群通配出站），配置 `egressTo` 时以自定义目标替换默认后端出站规则。 |

### 安全加固与自研原生 Go SSH 代理引擎（`internal/proxy`）

网关 Pod 强制保持以下加固策略且不可关闭（控制器同时校验 `SecurityContext`、`Args`、`Command`、`Env`/`EnvFrom`、`Volumes`/`VolumeMounts` 与 `ReadinessProbe`/`LivenessProbe`，带外篡改会自动自愈）：

- UID `65532` / GID `65532` / FSGroup `65532` 非 root 运行、`seccompProfile: RuntimeDefault`、只读根文件系统（仅 `/tmp` 使用 `16Mi` 内存 `emptyDir`）、丢弃全部 Linux capability、禁止提权、`automountServiceAccountToken: false`、`enableServiceLinks: false`、零环境变量注入（无需 `HOST_IP` Downward API）。
- `bannerText` 中的 `$` 自动转义为 `$$`，防止 kubelet 展开环境变量（建议保持中性提示文本，避免泄露集群或网关名称）；并发保护默认限制 `MaxConnections=4096`、`MaxUnauthConnections=512`（含单 IP 未认证并发上限）、`MaxSessionsPerConn=16` 与 `MaxAuthTries=6`（前四项可通过 `spec.connectionLimits` 调整），防范慢速握手、单 IP 槽位占满与连接耗尽攻击；配置 `spec.idleTimeout`（`10s`–`24h`）时对已认证连接启用空闲监控。
- **自研纯公钥原生 Go SSH 引擎（`internal/proxy`）**：基于官方 `golang.org/x/crypto/ssh` 直接实现，彻底去除外部代理镜像、Lua VM 与插件进程间开销，严格执行以下安全边界：
  - **连接准入层（TCP / PROXY protocol）**：启用 `proxyProtocol` 时严格 fail-closed 解析 HAProxy PROXY protocol v1/v2（仅接受来自 `allowedAddresses` 的头，强制拒绝 v1 `UNKNOWN`、v2 `LOCAL`/`AF_UNSPEC` 与非 `STREAM` 传输类型，超时或畸形头立即断连；负载均衡器健康检查请使用独立 HTTP `/healthz`）；随后在 SSH 握手前强制执行编译为无指针有序不交区间集（`CIDRSet`，≤4 条内联快路径、大表 O(log N) 二分）的网关级 `gw_deny`/`gw_allow` IPv4/IPv6/IPv4-mapped IPv6 CIDR 规则，以及采用 64 分片无 GC 指针结构与 O(K) 有界驱逐的单 IP（IPv6 `/64` 聚合）建连限流（`RateLimiter`）与防爆破（`FailToBan`，仅自动豁免 `127.0.0.1/32`、`::1/128` 与显式 `ignoreIPs`，认证成功自动清零连续失败计数且不将网关侧 `config_not_ready`/优雅退出计为客户端失败）。
  - **加固密码学套件与纯公钥认证层**：上下游握手强制显式白名单，杜绝 DHEat 与弱密码算法：
    - 密钥交换（`KeyExchanges`）：`mlkem768x25519-sha256`、`curve25519-sha256`、`curve25519-sha256@libssh.org`（移除 `diffie-hellman-group14-sha1`、`ecdh-sha2-nistp*` 及传统 MODP DH）。
    - 对称加密（`Ciphers`，仅 AEAD）：`chacha20-poly1305@openssh.com`、`aes256-gcm@openssh.com`、`aes128-gcm@openssh.com`（移除 CTR/CBC 等非 AEAD 算法）。
    - 消息认证（`MACs`，仅 EtM SHA-2）：`hmac-sha2-256-etm@openssh.com`、`hmac-sha2-512-etm@openssh.com`（移除 `hmac-sha1`、`hmac-sha1-96` 及非 EtM MAC）。
    - 入站公钥认证算法（`PublicKeyAuthAlgorithms`）：`ssh-ed25519`、`sk-ssh-ed25519@openssh.com`、`rsa-sha2-512`、`rsa-sha2-256`、`ecdsa-sha2-nistp256`、`ecdsa-sha2-nistp384`、`ecdsa-sha2-nistp521`、`sk-ecdsa-sha2-nistp256@openssh.com`（移除 SHA-1 `ssh-rsa` 与 `ssh-dss`）。
    - `ssh.ServerConfig` **仅注册 `PublicKeyCallback`**（不注册 `PasswordCallback`、`KeyboardInteractiveCallback`、`NoClientAuth`），并显式拒绝 `*ssh.Certificate`；按 **网关级 CIDR ∧ 目标后端命名空间 `SSHAccessPolicy`（支持 `NONE` fail-closed 哨兵） ∧ 路由级 CIDR** 执行严格交集校验（拒绝优先于允许），在无锁 `atomic.Pointer` 内存快照中完成 **O(1)** 用户名查找与紧凑无指针 SHA-256 `KeySet` 精确比对，并在认证完成后再次针对最新快照复核 `(user, keyHash, 三层 CIDR)` 以杜绝探测缓存混淆及握手期间吊销生效延迟。
  - **后端握手、空闲超时与严格通道白名单**：向后端 `sshd` 拨号时同样强制上述加固 KEX / AEAD Cipher / EtM MAC 套件，并按目标路由固定公钥自动锁定 `HostKeyAlgorithms`（如 `ssh-ed25519` 或 `rsa-sha2-512,rsa-sha2-256`，已移除 SHA-1 `ssh-rsa`），彻底消除多主机密钥后端的算法协商错配；会话阶段实行 **严格 `session`-only 通道白名单**（拒绝非空 `ExtraData` 及 `direct-tcpip`、`forwarded-tcpip`、`x11`、`auth-agent@openssh.com`、`tcpip-forward`、`cancel-tcpip-forward` 等一切端口/Agent/X11 转发通道与全局请求，并在本地直接执行 `no-more-sessions@openssh.com`），主动丢弃上游 OpenSSH `hostkeys-00@openssh.com` 与 `hostkeys-prove-00@openssh.com` 全局请求防止后端主机密钥泄漏给客户端；完整转发 `pty-req`/`shell`/`exec`/`subsystem`/`env`/`window-change`/`signal`/`break`/`xon-xoff`/`exit-status`/`exit-signal`/`eow@openssh.com`、`stderr` 与 `CloseWrite()` 半关闭语义，并对快退出命令严格串行化回复时序避免 `exit-status` 竞态丢失；配置 `spec.idleTimeout`（`--idle-timeout`）时，仅基于会话开启、会话通道请求及实际载荷 I/O（`stdin`/`stdout`/`stderr`）刷新活跃时间（忽略被动 `keepalive@openssh.com` 心跳），超时自动关闭上下游连接并递增 `sshgw_proxy_idle_timeouts_total`；开启会话录屏审计时同时采集 `stdout` 与 `stderr`，文件打开/写入失败（如 `ENOSPC`）或单会话录屏超过 `spec.audit.maxSessionSize`（默认 `64Mi`，`--audit-max-session-bytes`）时严格 **fail-closed** 拒绝/中止会话。
  - **真正优雅退出与专用探针**：独立 HTTP 服务监听 `--probe-addr`（`/healthz` 与 `/readyz`），不再借用 SSH TCP 端口探活；收到 `SIGTERM`/`SIGINT` 后立即关闭监听器并将 `/readyz` 返回 `503`，存量 SSH 会话继续运行直至自然结束或达到 `--shutdown-drain-timeout`（`terminationGracePeriodSeconds > 15` 时为 `gracePeriod - 10s`，`2..15` 时为 `gracePeriod - 1s`，`<= 1` 时为 `1s`）。

### 紧凑哈希分片与无锁零重启热更新

- **紧凑分片编码（`routes-00..31.dat`）**：第 1 行为正文 64 位小写 SHA-256 修订哈希；分片 0 第 2 行为网关元数据 `G\t<shardCount>\t<gwAllowCSV>\t<gwDenyCSV>`，分片 `1..N-1` 第 2 行为分片校验头 `S\t<shardCount>\t<shardIndex>`；启用 `rateLimit` 时分片 0 紧随可选限流行 `L\t<maxConn>\t<windowSec>\t<maxTrackedIPs>\t<ignoreCSV>`；其后为分片内去重的 Base64 wire 公钥集表 `K\t<id>\t<b64WireKey1>,...`、规范主机公钥表 `H\t<id>\t<hostKeyLine>`、去重访问策略表 `P\t<id>\t<allowCSV|NONE>\t<denyCSV>`（以及可选后端/CIDR 去重表）与路由记录 `R\t<users>\t<host:port>\t<backendUser>\t<keysetID>\t<hostKeyID>\t<allowCIDRs>\t<denyCIDRs>[\t<policyIDsCSV>]`。
- **确定性 2 的幂次哈希分片**：路由按每条规则的首个用户名计算 FNV-1a 哈希，分配到 `1, 2, 4, 8, 16, 32` 个桶之一（单分片上限 `768 KiB`，最多 32 分片）。编辑单条路由仅改写其所属的 1 个分片 `ConfigMap`，避免全量分片漂移与 32x etcd 写放大；数据面也仅增量重解析发生变化的单个分片。
- **无锁热重载与 90s 多分片同步宽限窗**：Deployment 将分片 0（必选，映射 `routes-00.dat`）与分片 `1..31`（`optional: true`，映射 `routes-01.dat..routes-31.dat`）预先声明在 Projected Volume 中，挂载至 `/etc/sshgw/config`；分片数在 `1..32` 间增减时 **Deployment 模板完全不变，不会触发 Pod 重启**。代理进程**每 1 秒**仅读取各分片前 65 字节 SHA-256 修订哈希（空转零全量读盘，仅在哈希变化时增量重解析受影响的单个分片并以 O(N/S) 无锁切换快照），并**每 2 秒**检查 `/etc/sshgw/hostkeys`（自动跳过 `.pub` 等非私钥文件）与 `/etc/sshgw/identity/ssh-privatekey`，通过 `atomic.Pointer` 无锁原子切换完整路由与密钥快照；当 kubelet 异步同步多个分片 ConfigMap 导致瞬时分片数不一致（sync skew）时，数据面保留最后一份完好快照（LKG）最长 90 秒等待同步对齐，超时仍不完整则 fail-closed 并标记 `/readyz` 为未就绪。
- **路由秒级生效**：分片 `ConfigMap` 内容变化（新增、更新或删除分片）后，控制器向该网关正在运行的 Pod 合并补丁注解 `sshgw.scclabs.dev/config-revision`（只改 Pod 本身，不改 Pod 模板，不会触发滚动更新）。Pod 更新会让 kubelet 立即重新同步 Projected ConfigMap 卷，而不是等待其周期同步（通常最长约 60 秒）；数据面仍然不挂载 ServiceAccount token、不访问 apiserver。补丁失败只记录日志，kubelet 周期同步作为兜底。控制器为此仅在网关命名空间获得 `pods` 的 `list`/`patch` 权限。
- **单租户防 DoS 隔离**：单条规则设有 `64 KiB` 序列化上限（`MaxRuleBytes`），超限路由在规划阶段被单独拒绝为 `ConfigTooLarge`，不会拖垮共享网关；规划阶段还会按 32 分片逐桶精确校验（预留 16 KiB 给分片 0 的网关头），某个哈希桶溢出时（用户名哈希倾斜或跨桶重复的大公钥集）仅拒绝该桶内**最新创建**的路由（`ConfigTooLarge`，用户名仍保留占用），网关其余路由、路由删除与公钥吊销照常下发。仅当分片编码仍意外失败时，网关才保持 `Accepted=True` 以及当前在服的 `Ready`/`Addresses`/指纹，并将 `Programmed` 置为 `False`（`ConfigTooLarge`）。

### 网关身份密钥 `sshgw-identity` 与信任边界

网关命名空间内共享的身份 Secret `sshgw-identity`（不属于任何单个 `SSHGateway`）用于网关登录所有后端 `sshd`，**正常调谐绝不会重新生成已有密钥**（保留外部 Finalizers 与自定义键；若旧版 Secret 缺少 `authorized-publickeys` 会在不动私钥的前提下自动补齐；若现有私钥损坏则显式报错并置 `Programmed=False`）：

| 键 / 注解 | 说明 |
| --- | --- |
| `ssh-privatekey` / `ssh-publickey` | 当前活跃的 ed25519 私钥与公钥。 |
| `authorized-publickeys` | 供后端 `sshd` 同步的聚合公钥列表（常规为当前公钥；轮换期间同时包含新旧公钥）。 |
| `ssh-privatekey-next` / `ssh-publickey-next` | 轮换 `prepare` 阶段预生成的下一代密钥。 |
| `ssh-privatekey-previous` / `ssh-publickey-previous` | 轮换 `promote` 阶段保留的上一代密钥，`finalize` 时清理。 |
| `sshgw.scclabs.dev/rotate-identity` | 运维显式触发注解：`prepare` → `promote` → `finalize`（处理完成后自动清除）。 |
| `sshgw.scclabs.dev/identity-rotation-phase` | 控制器写入的当前轮换阶段：`prepared` / `promoted`。 |

> **信任边界提示**：同一网关命名空间内的网关共用 `sshgw-identity` 登录后端。请避免在后端 `sshd` 将 `sshgw-identity` 公钥授予 `root` 等高权限账号，并在跨命名空间授权时使用 `SSHReferenceGrant.spec.to[].usernames` 与 `ports` 限定允许的后端登录账号与端口。

详细三阶段无损轮换操作见 [`docs/operations.md`](./operations.md)。

## 路由规划、防抢占、过期与冲突规则

挂到同一网关的所有 `SSHRoute` 按 `creationTimestamp`（相同时刻按 `namespace`、`name`）排序后逐条规划。同一路由内任一启用规则不满足条件，则整条路由不进入该网关的路由表（但 `ResolvedRefs` 会独立检查全部启用规则，避免漏报后端解析错误）：

| 检查项 | 状态条件与 Reason |
| --- | --- |
| 目标父网关处于 `Accepted=False` | `Accepted=False`，`ParentNotAccepted` |
| `spec.disabled=true` 或所有规则均 `disabled=true` | `Accepted=False`，`Disabled`（保留用户名占用） |
| `spec.expiresAt` 已到达 | `Accepted=False`（`Expired`），且 `Expired=True`（`Expired`）（释放用户名） |
| 跨命名空间 `backendRefs[]`（命名空间、`Service` 名、后端 `username` 或 `port`）未被目标命名空间 `SSHReferenceGrant` 授权 | `ResolvedRefs=False`，`RefNotPermitted`（不探测目标 `Service`/`Secret`，防止存在性泄漏） |
| 后端 `Service` 不存在、类型为 `ExternalName` 或无非空 `spec.selector` | `ResolvedRefs=False`，`BackendNotFound`（`ExternalName` 与无 selector Service 均禁止保留用户名占用） |
| 未提供内联 `hostKey` 且 `<service>-hostkey` 缺失或无有效主机密钥 | `ResolvedRefs=False`，`HostKeyNotFound` |
| `authorizedKeysFrom` 引用的同命名空间 `ConfigMap`/`Secret` 或指定 key 缺失、`secretRef` 指向受保护网关密钥或缺少 `sshgw.scclabs.dev/authorized-keys: "true"` | `ResolvedRefs=False`，`AuthorizedKeysSourceNotFound`（统一报错以防存在性探测 Oracle） |
| 公钥内容非法（含 options、证书、DSA、RSA 不在 2048–8192 位、解析为空或单规则去重后超过 256 把） | `Accepted=False`，`InvalidAuthorizedKeys` |
| `allowedCIDRs`/`deniedCIDRs` 非法 | `Accepted=False`，`InvalidCIDR` |
| 单条规则序列化超过 `64 KiB`（`MaxRuleBytes`），或所在分片桶/网关总容量已满（拒绝最新路由） | `Accepted=False`，`ConfigTooLarge` |
| 后端地址/用户名语法非法，或所在命名空间超过网关 `spec.maxUsernamesPerNamespace` 配额 | `Accepted=False`，`Invalid`（超配额路由不保留用户名） |
| 用户名已被同网关内更早创建的路由占用，或同一路由跨规则重复声明 | `Accepted=False`，`UsernameConflict` |

说明：
- **防用户名抢占**：较早创建但处于 `disabled` 或瞬时引用未解析（`BackendNotFound`/`HostKeyNotFound`/`AuthorizedKeysSourceNotFound`）的路由，在本地字段合法且跨命名空间引用已获 `SSHReferenceGrant` 授权的前提下，仍会**保留其合法用户名占用权**（不下发路由条目），防止较晚创建的恶意或冲突路由在后端瞬断或停用维护期间劫持用户名。本地校验失败或未经 `SSHReferenceGrant` 授权的路由（`RefNotPermitted`）不保留用户名，避免恶意停用/无效路由抢占；正常路由在删除、修改用户名或达到 `expiresAt` 过期时间后释放用户名。
- 配置 `spec.expiresAt` 且未过期时，父状态会写入 `Expired=False`（`NotExpired`）；控制器自动按最近未来过期时间设置 `RequeueAfter`（带 `int64` 溢出保护），到期后自动撤下路由并释放用户名。
- 网关监听器的 `status.listeners[].attachedRoutes` 仅统计**已接受并生效**的路由数量。

## 控制面高性能缓存与增量索引

为在大规模集群（万级路由、海量无关 Secret/ConfigMap）中保持低内存与亚毫秒级调谐：

- **作用域隔离**：`Deployment`、`PodDisruptionBudget`、`NetworkPolicy` 仅缓存 `--gateway-namespace`；启用 `--watch-namespace`（单命名空间模式）时所有资源限定在 `--watch-namespace` 与 `--gateway-namespace`，并关闭集群级 `SSHGatewayClass`/`Namespace` 缓存（仅接管未指定 `spec.gatewayClassName` 的网关且不支持 `from: Selector`）。
- **ConfigMap Hash-in-Transform**：受管的网关分片 `ConfigMap`（`sshgw-*` 且带 `app.kubernetes.io/managed-by: sshgw` 与 `sshgw.scclabs.dev/ssh-gateway` 标签；不干扰用户 `authorizedKeysFrom` ConfigMap）在 Informer `Transform` 阶段将数据值替换为 71 字节 `sha256:<hex>` 摘要，将控制面内存中的路由表占用从 24 MiB/网关压缩至 ~6 KiB/网关；写入分片时绕过 SSA 反射直接 upsert，并拒绝覆写非本网关归属的外部 `ConfigMap`。
- **增量状态缓存（`GatewayStateCache`）与零驻留分片缓存**：按 `(UID, Generation)`（不受状态子资源回写影响）与 Watch 驱动的依赖纪元（含目标后端命名空间的 `SSHAccessPolicy` 集合与最近 `expiresAt` 到期时间）缓存已解析的 `sshgateway.Route`；分片缓存仅保留输入哈希、配置哈希、数据摘要与字节大小（零 24 MiB 原始分片字节驻留，仅 ~3 KiB/网关），单条路由变更仅重新序列化受影响的 1 个分片（O(N/S)）并直接按预计算摘要比对跳过未变分片写入；临时 CIDR 到期时自动失效缓存并触发重规划。
- **增量路由规划器（`sshgateway.Builder`）与脏分片掩码**：按 `(routeKey, version)` 增量评估路由冲突裁决并产出确定性排序与 `RouteKey`，配合 `planShardsHinted` 基于 `ChangedShardMaskSince` 的 32 位分片脏掩码跳过未变分片的重估算与重序列化；当总字节或单分片桶字节逼近 `builderIncrementalBudget` / `builderBucketBudget` 上限时自动回退到完整 `Build` + `fitShardBuckets` 裁剪以保持输出完全一致。
- **64 分片 SHA-256 密钥缓存**：`pkg/sshgateway` 使用 64 分片有界缓存（按规范 `<type> <b64>` 摘要索引，避免重复注释占用与 16 KiB 原始公钥字符串留存），满槽重建小 map 以释放 Go map 桶内存。
- **对象裁剪与 `UnsafeDisableDeepCopy`**：集群范围仅缓存 `type=Opaque` 的 `Secret`，完整保留网关命名空间 Secret 的 Finalizers/数据键；跨命名空间后端 `*-hostkey` Secret 受 `64 KiB` 上限约束并在 `Transform` 阶段即提取为 ~70B 公钥行（控制面堆中不驻留任何后端私钥 PEM）；网关命名空间外的 `Secret` 仅在标注 `sshgw.scclabs.dev/authorized-keys: "true"` 时保留非 `ssh_host_ed25519_key` 键，未标注 `Secret` 的全部非主机密钥均在 `Transform` 阶段直接丢弃；`authorizedKeysFrom` ConfigMap 标注 `sshgw.scclabs.dev/authorized-keys: "true"` 时完整保留合法/报错上下文。只读缓存类型（含 `Secret`、`SSHGateway`、`SSHRoute`、`SSHAccessPolicy`）启用 `UnsafeDisableDeepCopy`，并以单一合并 `Secret` Watch 降低事件分发开销。
- **O(1) 冲突解析与精准索引**：在 `SSHRoute` 上维护 `backend`、`parent`、`username`、`backendNamespace`、`allBackendNamespaces`、`authKeysConfigMap`、`authKeysSecret` 七项 FieldIndex；`SSHRouteReconciler` 仅按 `username` 索引查询竞争路由完成 O(1) 冲突裁决，并在任意依赖变更时通过全量 BFS 同步入队多跳冲突兄弟路由以消除状态陈旧；`SSHAccessPolicy` 变更通过 `allBackendNamespaces` 索引 O(1) 精准唤醒受影响网关。
