# 架构与路由规划

## 架构总览

```text
客户端 ssh (+ 可选 PROXY protocol v1/v2)
  │
  ▼
Service sshgw-<gateway> (LoadBalancer/NodePort/ClusterIP)
  │
  ▼
Deployment sshgw-<gateway>  (sshgw-proxy: 零 k8s 依赖独立原生 Go SSH 代理引擎, 零拷贝 SSHGWBIN v1 路由 + 三层 CIDR ACL + 限流/防爆破)
  │  ├─ Standard 模式: ConfigMap sshgw-<gateway> [+ shard-1..31] (SSHGWBIN v1 / SSHGWLZ4 压缩二进制分片, inotify 零轮询热加载)
  │  ├─ Hyperscale 模式: Ed25519 签名二进制增量快照流 + spec.partition 分区裁剪 (tmpfs 原子缓存, 零 SA Token)
  │  ├─ Secret sshgw-<gateway>-hostkey [+ 可选 extraHostKeySecretName] (网关主机密钥, /etc/sshgw/hostkeys)
  │  ├─ Secret sshgw-identity (网关后端登录私钥, /etc/sshgw/identity/ssh-privatekey, 三阶段可控轮换 + 零重启热重载)
  │  ├─ 专用 HTTP 健康探针端口 (默认 18081: /healthz, /readyz; 零 HOST_IP 注入, SIGTERM 立即摘流)
  │  ├─ 可选录屏卷 /var/log/sshgw/recordings (PVC 或 emptyDir, os.Root 沙箱隔离)
  │  ├─ 可选 Service sshgw-<gateway>-metrics (内部 ClusterIP, 原生 OpenMetrics 低基数 /metrics)
  │  └─ 可选 PodDisruptionBudget & NetworkPolicy (sshgw-<gateway>)
  ▼
同命名空间或经 SSHReferenceGrant 授权的后端 Service <backend> (sshd)
  后端主机公钥来自 SSHRoute.hostKey 或目标命名空间带标签 ConfigMap / <backend>-hostkey（仅限 OpenSSH 公钥，严禁私钥 PEM；自动锁定 HostKeyAlgorithms）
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
| `Deployment` | `sshgw-<gateway>` | 始终 | 运行独立零耦合 `/sshgw-proxy` 二进制（或兼容 `/manager proxy` 入口，默认 1 副本，支持 `1–4096` 副本、`spec.scaleProfile`/`spec.partition`、`spec.upstreamDialTimeout`（`1s..60s`，默认 `10s`）、调度与资源配置，内置专用 HTTP `/healthz` 与 `/readyz` 探针，默认端口 `18081`，与 SSH/指标端口冲突时自动避让）。默认 `terminationGracePeriodSeconds: 300`，支持真正 `SIGTERM` 优雅排水（停接新连接 + `/readyz` 立即 503 + 等待存量会话结束）；Pod 模板写入 `sshgw.scclabs.dev/hostkey-hash`，主机密钥轮换时同步触发滚动更新；升级策略在 `replicas > 1` 时采用 `maxUnavailable: 0, maxSurge: 1` 零中断滚动更新，单副本挂载审计 PVC 时采用 `Recreate`，其余采用 `25%/25%`。 |
| `Service` | `sshgw-<gateway>` | 始终 | 暴露 SSH 监听端口（默认 `2222`），默认 `LoadBalancer`，支持 `nodePort`、`loadBalancerClass`、`loadBalancerIP`、`ipFamilyPolicy`、`ipFamilies`、`externalTrafficPolicy`、`loadBalancerSourceRanges` 与托管 `serviceAnnotations`（基于 Server-Side Apply 字段归属，不覆盖 MetalLB/云控制器写入的外部注解）。 |
| `Service` | `sshgw-<gateway>-metrics` | `metrics.enabled=true` | 内部 `ClusterIP` Service（绝不走公网 LB），带标签 `app.kubernetes.io/component: ssh-gateway-metrics`，暴露 `metrics` 端口（默认 `9000`）。 |
| `ConfigMap` | `sshgw-<gateway>` 及 `sshgw-<gateway>-shard-1..N-1` | `Standard` 模式（按需 2 的幂次分片） | 承载 `SSHGWBIN v1`（`SSHGWLZ4` 压缩）零拷贝二进制分片或紧凑路由分片（分片 0 含网关级元数据、限流参数及分片 0 路由），单分片上限 `768 KiB`，最多 `32` 分片，带标签 `sshgw.scclabs.dev/config-shard` 与摘要注解 `sshgw.scclabs.dev/config-hash`。`Hyperscale` 模式由控制器提供 Ed25519 签名二进制增量快照流并配合 `spec.partition` 分区裁剪。 |
| `Secret` | `sshgw-<gateway>-hostkey` | 始终 | 键 `ssh_host_ed25519_key`，网关自身的 ed25519 主机密钥，带 `sshgw.scclabs.dev/ssh-gateway: <gateway>` 标签，**仅在首次创建时生成**（绝不自动覆盖已有密钥，保留原有 Finalizers 与扩展键）；挂载至 `/etc/sshgw/hostkeys`，配置 `extraHostKeySecretName` 时自动加载全部 `ssh_host_*` 多算法主机密钥。 |
| `ConfigMap` | `sshgw-trusted-keys` | 始终（共享） | 同步发布 `sshgw-identity` 的 `ssh-publickey` 与 `authorized-publickeys`（纯公钥），便于工作负载控制器在不读取 `Secret` 的前提下向后端注入网关信任公钥。 |
| `PodDisruptionBudget` | `sshgw-<gateway>` | `podDisruptionBudget.enabled=true`，或未配置 `podDisruptionBudget` 且 `replicas > 1` | 保护多副本网关免受非预期驱逐；未指定阈值时默认 `minAvailable: 1`。单副本（`replicas <= 1`）未显式启用时不自动创建，避免阻塞节点 `kubectl drain`。 |
| `NetworkPolicy` | `sshgw-<gateway>` | `networkPolicy.enabled=true` | 入站放行 SSH 监听端口、专用 HTTP 探针端口（默认 `18081`）及启用 `metrics` 时的指标端口（空 `metricsIngressFrom` 默认仅放行网关命名空间）；出站始终放行 DNS（TCP/UDP `53` 与 `5353`，兼容 CoreDNS 与 NodeLocal DNSCache），未配置 `egressTo` 时仅放行当前已规划的后端命名空间以及可选 `Hyperscale` 快照端点与 `spec.autoWake.url` 服务命名空间/端口（后端不按 Service 端口过滤以兼容 post-DNAT CNI 的 Pod `targetPort`，绝不生成全集群通配出站），配置 `egressTo` 时以自定义目标替换默认后端出站规则。 |

### 安全加固与自研原生 Go SSH 代理引擎（`internal/proxy`）

网关 Pod 强制保持以下加固策略且不可关闭（控制器同时校验 `SecurityContext`、`Args`、`Command`、`Env`/`EnvFrom`、`Volumes`/`VolumeMounts` 与 `ReadinessProbe`/`LivenessProbe`，带外篡改会自动自愈）：

- UID `65532` / GID `65532` / FSGroup `65532` 非 root 运行、`seccompProfile: RuntimeDefault`、只读根文件系统（仅 `/tmp` 使用 `16Mi` 内存 `emptyDir`）、丢弃全部 Linux capability、禁止提权、`automountServiceAccountToken: false`、`enableServiceLinks: false`、零环境变量注入（无需 `HOST_IP` Downward API）。
- `bannerText` 中的 `$` 自动转义为 `$$`，防止 kubelet 展开环境变量（建议保持中性提示文本，避免泄露集群或网关名称）；并发保护默认限制 `MaxConnections=4096`、`MaxUnauthConnections=512`（含单 IP 未认证并发上限）、`MaxSessionsPerConn=16` 与 `MaxAuthTries=6`（前四项可通过 `spec.connectionLimits` 调整），防范慢速握手、单 IP 槽位占满与连接耗尽攻击；配置 `spec.idleTimeout`（`10s`–`24h`）时对已认证连接启用空闲监控。
- **自研纯公钥原生 Go SSH 引擎（`internal/proxy`）**：基于官方 `golang.org/x/crypto/ssh` 直接实现，彻底去除外部代理镜像、Lua VM 与插件进程间开销，严格执行以下安全边界：
  - **连接准入层（TCP / PROXY protocol）**：启用 `proxyProtocol` 时严格 fail-closed 解析 HAProxy PROXY protocol v1/v2（仅接受来自 `allowedAddresses` 的头，强制拒绝 v1 `UNKNOWN`、v2 `LOCAL`/`AF_UNSPEC` 与非 `STREAM` 传输类型，超时或畸形头立即断连；负载均衡器健康检查请使用独立 HTTP `/healthz`）；随后在 SSH 握手前强制执行编译为无指针有序不交区间集（`CIDRSet`，≤4 条内联快路径、大表 O(log N) 二分）的网关级 `gw_deny`/`gw_allow` IPv4/IPv6/IPv4-mapped IPv6 CIDR 规则，以及采用 64 分片无 GC 指针结构与 O(K) 有界驱逐的单 IP（IPv6 `/64` 聚合）建连限流（`RateLimiter`）与防爆破（`FailToBan`，**不会自动豁免回环地址 `127.0.0.1/32` 与 `::1/128`**——如需豁免请显式加入 `ignoreIPs`；内置 `/healthz` 与 `/readyz` 使用独立管理端口，不受 SSH 限流影响；认证成功自动清零连续失败计数且不将网关侧 `config_not_ready`/优雅退出计为客户端失败）。
  - **加固密码学套件与纯公钥认证层**：上下游握手强制显式白名单，杜绝 DHEat 与弱密码算法：
    - 密钥交换（`KeyExchanges`）：`mlkem768x25519-sha256`、`curve25519-sha256`、`curve25519-sha256@libssh.org`（移除 `diffie-hellman-group14-sha1`、`ecdh-sha2-nistp*` 及传统 MODP DH）。
    - 对称加密（`Ciphers`，仅 AEAD）：`chacha20-poly1305@openssh.com`、`aes256-gcm@openssh.com`、`aes128-gcm@openssh.com`（移除 CTR/CBC 等非 AEAD 算法）。
    - 消息认证（`MACs`，仅 EtM SHA-2）：`hmac-sha2-256-etm@openssh.com`、`hmac-sha2-512-etm@openssh.com`（移除 `hmac-sha1`、`hmac-sha1-96` 及非 EtM MAC）。
    - 入站公钥认证算法（`PublicKeyAuthAlgorithms`）：`ssh-ed25519`、`sk-ssh-ed25519@openssh.com`、`rsa-sha2-512`、`rsa-sha2-256`、`ecdsa-sha2-nistp256`、`ecdsa-sha2-nistp384`、`ecdsa-sha2-nistp521`、`sk-ecdsa-sha2-nistp256@openssh.com`（移除 SHA-1 `ssh-rsa` 与 `ssh-dss`）。
    - `ssh.ServerConfig` **仅注册 `PublicKeyCallback`**（不注册 `PasswordCallback`、`KeyboardInteractiveCallback`、`NoClientAuth`），并显式拒绝 `*ssh.Certificate`；按 **网关级 CIDR ∧ 目标后端命名空间 `SSHAccessPolicy`（支持 `NONE` fail-closed 哨兵） ∧ 路由级 CIDR** 执行严格交集校验（拒绝优先于允许），在无锁 `atomic.Pointer` 内存快照中完成 **O(1)** 用户名查找与紧凑无指针 SHA-256 `KeySet` 精确比对，并在认证完成后再次针对最新快照复核 `(user, keyHash, 三层 CIDR)` 以杜绝探测缓存混淆及握手期间吊销生效延迟。
  - **后端握手、空闲超时与严格通道白名单**：向后端 `sshd` 拨号时同样强制上述加固 KEX / AEAD Cipher / EtM MAC 套件，并按目标路由固定公钥自动锁定 `HostKeyAlgorithms`（如 `ssh-ed25519` 或 `rsa-sha2-512,rsa-sha2-256`，已移除 SHA-1 `ssh-rsa`），彻底消除多主机密钥后端的算法协商错配；会话阶段默认实行 **fail-closed `session`-only 通道白名单**（拒绝非空 `ExtraData` 及 `direct-tcpip`、`forwarded-tcpip`、`x11`、`auth-agent@openssh.com`、`tcpip-forward`、`cancel-tcpip-forward` 等一切端口/Agent/X11 转发通道与全局请求，并在本地直接执行 `no-more-sessions@openssh.com` 仅限制后续 `session` 通道）；仅当父 `SSHGateway.spec.forwarding` 与路由规则 `SSHRoute.spec.rules[].forwarding` 双向显式开启时按交集放行严格 loopback-only 的本地/远程端口转发或 Agent 转发（严格拒绝非回环目标与 X11，受每连接转发并发上限约束，开启反向/Agent 转发的路由自动独占上游连接，绕过终端录屏审计并保持独立结构化日志，热更新收紧权限时主动吊销受影响连接），主动丢弃上游 OpenSSH `hostkeys-00@openssh.com` 与 `hostkeys-prove-00@openssh.com` 全局请求防止后端主机密钥泄漏给客户端；完整转发 `pty-req`/`shell`/`exec`/`subsystem`/`env`/`window-change`/`signal`/`break`/`xon-xoff`/`exit-status`/`exit-signal`/`eow@openssh.com`、`stderr` 与 `CloseWrite()` 半关闭语义，并对快退出命令严格串行化回复时序避免 `exit-status` 竞态丢失；配置 `spec.idleTimeout`（`--idle-timeout`）时，仅基于会话开启、会话通道请求及实际载荷 I/O（`stdin`/`stdout`/`stderr`）刷新活跃时间（忽略被动 `keepalive@openssh.com` 心跳），超时自动关闭上下游连接并递增 `sshgw_proxy_idle_timeouts_total`；开启会话录屏审计时同时采集 `stdout` 与 `stderr`，文件打开/写入失败（如 `ENOSPC`）或单会话录屏超过 `spec.audit.maxSessionSize`（默认 `64Mi`，`--audit-max-session-bytes`）时严格 **fail-closed** 拒绝/中止会话。
  - **真正优雅退出与专用探针**：独立 HTTP 服务监听 `--probe-addr`（`/healthz` 与 `/readyz`），不再借用 SSH TCP 端口探活；收到 `SIGTERM`/`SIGINT` 后立即关闭监听器并将 `/readyz` 返回 `503`，存量 SSH 会话继续运行直至自然结束或达到 `--shutdown-drain-timeout`（`terminationGracePeriodSeconds > 15` 时为 `gracePeriod - 10s`，`2..15` 时为 `gracePeriod - 1s`，`<= 1` 时为 `1s`）。

### 零拷贝二进制分片（`SSHGWBIN v1`）与事件驱动热更新

- **独立零耦合数据面二进制（`cmd/sshgw-proxy`）**：`sshgw-proxy` 仅依赖 Go 标准库、`golang.org/x/crypto/ssh` 与 `golang.org/x/sys/unix`，零 `k8s.io/*`、零 `prometheus/client_golang`（原生 OpenMetrics 文本输出）、零 `zap`（统一 `log/slog`）。
- **`SSHGWBIN v1` 零拷贝二进制分片与 `SSHGWLZ4` 压缩封装**：
  - 64 字节缓存行对齐头（Magic `"SSHGWB01"`、版本、分片索引/总数、路由数、HashMask、各段偏移与尾部 SHA-256 校验），配合开放寻址 64 位哈希表、定长路由记录（支持预解析 ClusterIP 字面量与 `ExpiresAtUnix`）、去重原始 SSH wire 公钥池/主机公钥池、预排序 128 位 IP 区间策略池及 `SSHGWLZ4` 纯 Go 无依赖块压缩封装。
  - 数据面打开分片仅持有扁平只读字节切片（0 个内部 Go 堆指针），Go GC 扫描为 O(1) 常数；认证查找、常数工作量伪公钥比对、三层 CIDR 检查与主机公钥匹配均零堆分配完成。
- **双模分发与分区水平扩展**：
  - **`spec.scaleProfile: Standard`（默认）**：控制面通过 O(1) 事件驱动 `DeltaBuilder` 仅重算并编码受影响的脏分片，写入 `1..32` 个 `ConfigMap`（`binaryData` / Projected Volume 预投影到 `/etc/sshgw/config`），分片数增减不重启 Pod。
  - **`spec.scaleProfile: Hyperscale`**：支持 Ed25519 签名二进制增量快照清单（`SnapshotManifest`）流式拉取（校验控制器签名后在 tmpfs 原子落盘，严格零 SA Token），配合 `spec.partition`（`index`/`count`）将亿级路由按一致性哈希切片分摊到多组网关集群。
- **`inotify`/`kqueue` 零轮询事件驱动热加载（90s 同步宽限窗）**：数据面通过原生 `inotify`（监听挂载目录 `..data` 原子符号链接切换事件）与长周期兜底校验替代每秒轮询读盘，空闲态 CPU 与系统调用开销趋近于 `0`，同时消除控制面串行 `nudgeGatewayPods` 与 `pods` `list;patch` 权限需求；面对 kubelet 异步同步多 `ConfigMap` 的瞬时分片漂移，保留最近完好快照（LKG）最长 90s 等待对齐，超时 fail-closed 并标记 `/readyz` 为 503。
- **单租户防 DoS 隔离**：单条规则设有 `64 KiB` 序列化上限（`MaxRuleBytes`），校验统一收敛至 `pkg/sshgateway.ValidateRouteRule` 单一真源，超限路由在规划阶段被单独拒绝为 `ConfigTooLarge`，不会拖垮共享网关；哈希桶溢出时仅拒绝该桶内**最新创建**的路由（`ConfigTooLarge`，用户名仍保留占用），网关其余路由、路由删除与公钥吊销照常下发。仅当分片编码仍意外失败时，网关才保持 `Accepted=True` 以及当前在服的 `Ready`/`Addresses`/指纹，并将 `Programmed` 置为 `False`（`ConfigTooLarge`）。

### 网关身份密钥 `sshgw-identity` 与信任边界

网关命名空间内共享的身份 Secret `sshgw-identity`（不属于任何单个 `SSHGateway`）用于网关登录所有后端 `sshd`，控制器同时将其纯公钥镜像同步到同命名空间只读 `ConfigMap` `sshgw-trusted-keys`（含 `ssh-publickey` 与 `authorized-publickeys`，带外修改或误删自动自愈），**正常调谐绝不会重新生成已有密钥**（保留外部 Finalizers 与自定义键；若旧版 Secret 缺少 `authorized-publickeys` 会在不动私钥的前提下自动补齐；若现有私钥损坏则显式报错并置 `Programmed=False`）：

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
| 未提供内联 `hostKey` 且带标签主机公钥 `ConfigMap`/`<service>-hostkey` 缺失、格式非法或传入私钥 PEM | `ResolvedRefs=False`，`HostKeyNotFound`（`ParseHostKey` 严格拒绝私钥 PEM，仅接受 OpenSSH 公钥） |
| `authorizedKeysFrom` 引用的同命名空间 `ConfigMap`（推荐，需 `sshgw.scclabs.dev/authorized-keys: "true"`）缺失或缺少指定 key；或未开启 `rbac.legacyClusterSecretRead`（`--legacy-cluster-secret-read`）时使用 `secretRef` / 引用受保护网关密钥 | `ResolvedRefs=False`，`AuthorizedKeysSourceNotFound`（默认零集群级 `Secret` 权限；统一报错以防存在性探测 Oracle） |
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
- **零集群级 Secret Watch 与标签强过滤**：默认模式下（`rbac.legacyClusterSecretRead=false`），`ClusterRole` 不授予集群级 `secrets` 权限，`Secret` Informer 严格限定在 `--gateway-namespace`（仅管理 `sshgw-identity`、`sshgw-*-hostkey` 与 `extraHostKeySecretName`）；`ConfigMap` Informer 按 `sshgw.scclabs.dev/authorized-keys=true` / `sshgw.scclabs.dev/host-keys=true` 等托管标签精确过滤。仅当显式启用 `--legacy-cluster-secret-read` 时才开启兼容的集群级带标 `Secret` 缓存。只读缓存类型（含 `Secret`、`SSHGateway`、`SSHRoute`、`SSHAccessPolicy`）启用 `UnsafeDisableDeepCopy`，并以无损合并脏集工作队列（取代定长丢弃式 channel）驱动路由状态重算。
- **增量 `DeltaBuilder` 与 O(1) 冲突解析**：`pkg/sshgateway.DeltaBuilder` 按分片维护状态与脏位图，单路由变更仅在 O(1) 时间原地更新目标分片槽位；在 `SSHRoute` 上维护七项 FieldIndex 完成 O(1) 冲突裁决与精准依赖唤醒。
