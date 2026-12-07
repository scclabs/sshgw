# 架构与路由规划

## 架构总览

```text
客户端 ssh (+ 可选 PROXY protocol)
  │
  ▼
Service sshgw-<gateway> (LoadBalancer/NodePort/ClusterIP)
  │
  ▼
Deployment sshgw-<gateway>  (sshpiper, 插件链: lua(router.lua, 纯公钥 O(1) 路由 + CIDR ACL) [→ metrics] [→ failtoban])
  │  ├─ ConfigMap sshgw-<gateway> (router.lua + routes-00.dat)
  │  │  + 预投影可选分片 ConfigMap sshgw-<gateway>-shard-1..31 (Projected Volume, routes-01..31.dat)
  │  ├─ Secret sshgw-<gateway>-hostkey [+ 可选 extraHostKeySecretName] (网关主机密钥)
  │  ├─ Secret sshgw-identity (网关后端登录私钥，支持三阶段可控轮换与 5s 零重启热重载)
  │  ├─ 可选录屏卷 /var/log/sshpiper/recordings (PVC 或 emptyDir)
  │  ├─ 可选 Service sshgw-<gateway>-metrics (内部 ClusterIP，仅暴露 /metrics)
  │  └─ 可选 PodDisruptionBudget & NetworkPolicy (sshgw-<gateway>)
  ▼
同命名空间或经 SSHReferenceGrant 授权的后端 Service <backend> (sshd)
  主机公钥来自 SSHRoute.hostKey 或目标命名空间 Secret <backend>-hostkey
```

## 对象模型

| 资源 | 作用域 | 简称 | 作用 |
| --- | --- | --- | --- |
| `SSHGatewayClass` | 集群级 | `sgc` | 声明由哪个控制器处理；`controllerName` 必须为 `sshgw.scclabs.dev/ssh-gateway`，其他值被忽略。 |
| `SSHGateway` | 命名空间级 | `sgw` | 一个独立的 sshpiper 数据面实例（名称须为 ≤49 字符的 DNS 标签）。位于 `--gateway-namespace` 且归属本控制器的**所有 `SSHGateway` 均可并行独立服务**，互不共享主机密钥与路由表；不在网关命名空间的网关置为 `Accepted=False`（`NotGatewayNamespace`）。 |
| `SSHRoute` | 命名空间级 | `sroute` | 一条或多条 用户名 → 后端 `sshd` 转发规则，可挂载到 1–8 个父网关，支持外部公钥源、来源 CIDR ACL、临时停用与定时过期。 |
| `SSHReferenceGrant` | 命名空间级 | `srg` | 置于目标后端 `Service` 所在命名空间，显式授权指定来源命名空间的 `SSHRoute` 跨命名空间引用特定或全部 `Service`，并可选限定允许的后端 `usernames` 与 `ports`。 |
| `SSHAccessPolicy` | 命名空间级 | `sap` | 置于目标后端 `Service` 所在命名空间，对访问本命名空间全部或指定 `Service` 的连接（含跨命名空间路由）强制叠加来源 IP 白/黑名单，支持单条 CIDR `expiresAt` 自动回收与 `AllowList` 空表/异常 fail-closed。 |

所有被服务的 `SSHGateway` 与共享后端身份密钥 `sshgw-identity` 均位于 `--gateway-namespace`（Chart 中为 `gateway.namespace`，留空则跟随 Release 命名空间；不可为空）。控制器针对每个网关按 `parentRefs` 增量规划路由表，网关与路由分别支持独立并发调谐（`--gateway-max-concurrent-reconciles` 默认 `4`，`--max-concurrent-reconciles` 默认 `8`）；在单命名空间隔离模式（`--watch-namespace` / Chart `rbac.namespaced=true`）下跳过集群级 `SSHGatewayClass` 与 `Namespace` Watch。

## 控制器产出

对每个被服务的 `SSHGateway`（名称记为 `<gateway>`），控制器在网关命名空间中以 ownerReference 创建并持续收敛（通过 `sshgw.scclabs.dev/spec-hash` 跳过无变化的重复 Apply，同时校验安全不变量防止直接篡改）：

| 对象 | 名称 | 创建条件 | 内容 |
| --- | --- | --- | --- |
| `Deployment` | `sshgw-<gateway>` | 始终 | 运行 `sshpiper`（默认 1 副本，支持 1–32 副本、调度与资源配置，内置监听端口 TCP 就绪/存活探针）。默认 `terminationGracePeriodSeconds: 300`；Pod 模板写入 `sshgw.scclabs.dev/hostkey-hash`，主机密钥轮换后自动触发滚动更新；升级策略在 `replicas > 1` 时采用 `maxUnavailable: 0, maxSurge: 1` 零中断滚动更新，单副本挂载审计 PVC 时采用 `Recreate`，其余采用 `25%/25%`。 |
| `Service` | `sshgw-<gateway>` | 始终 | 暴露 SSH 监听端口（默认 `2222`），默认 `LoadBalancer`，支持 `nodePort`、`loadBalancerClass`、`loadBalancerIP`、`ipFamilyPolicy`、`ipFamilies`、`externalTrafficPolicy`、`loadBalancerSourceRanges` 与托管 `serviceAnnotations`（基于 Server-Side Apply 字段归属，不覆盖 MetalLB/云控制器写入的外部注解）。 |
| `Service` | `sshgw-<gateway>-metrics` | `metrics.enabled=true` | 内部 `ClusterIP` Service（绝不走公网 LB），带标签 `app.kubernetes.io/component: ssh-gateway-metrics`，暴露 `metrics` 端口（默认 `9000`）。 |
| `ConfigMap` | `sshgw-<gateway>` 及 `sshgw-<gateway>-shard-1..N-1` | 始终（按需 2 的幂次分片） | 分片 0 存放纯公钥路由脚本 `router.lua` 与主路由分片 `routes-00.dat`；后续分片存放 `routes-01.dat..routes-31.dat`。单分片阈值 `768 KiB`，最多 `32` 分片（总容量 ~24 MiB），带标签 `sshgw.scclabs.dev/config-shard` 与摘要注解 `sshgw.scclabs.dev/config-hash`。 |
| `Secret` | `sshgw-<gateway>-hostkey` | 始终 | 键 `ssh_host_ed25519_key`，网关自身的 ed25519 主机密钥，带 `sshgw.scclabs.dev/ssh-gateway: <gateway>` 标签，**仅在首次创建时生成**（绝不自动覆盖已有密钥，保留原有 Finalizers 与扩展键）；配置 `extraHostKeySecretName` 时以 `--server-key /etc/sshpiper/ssh_host_*` 同时提供多算法主机密钥。 |
| `PodDisruptionBudget` | `sshgw-<gateway>` | `podDisruptionBudget.enabled=true`，或未配置 `podDisruptionBudget` 且 `replicas > 1` | 保护多副本网关免受非预期驱逐；未指定阈值时默认 `minAvailable: 1`。单副本（`replicas <= 1`）未显式启用时不自动创建，避免阻塞节点 `kubectl drain`。 |
| `NetworkPolicy` | `sshgw-<gateway>` | `networkPolicy.enabled=true` | 入站放行 SSH 监听端口（及启用 `metrics` 时的指标端口，空 `metricsIngressFrom` 默认仅放行网关命名空间）；出站始终放行 DNS（TCP/UDP `53` 与 `5353`，兼容 CoreDNS 与 NodeLocal DNSCache），未配置 `egressTo` 时仅放行当前已规划的后端命名空间（不按 Service 端口过滤以兼容 post-DNAT CNI 的 Pod `targetPort`，绝不生成全集群通配出站），配置 `egressTo` 时以自定义目标替换默认后端出站规则。 |

### 安全加固、插件链顺序与纯公钥 O(1) Lua 路由

网关 Pod 强制保持以下加固策略且不可关闭（控制器同时校验 `SecurityContext`、`Args`、`Command`、`Env`/`EnvFrom` 与 `Volumes`/`VolumeMounts`，带外篡改会自动自愈）：

- UID `65532` / GID `65532` / FSGroup `65532` 非 root 运行、`seccompProfile: RuntimeDefault`、只读根文件系统（仅 `/tmp` 使用 `16Mi` 内存 `emptyDir`）、丢弃全部 Linux capability、禁止提权、`automountServiceAccountToken: false`、`enableServiceLinks: false`。
- 始终传入 `--disable-local-forwarding` 与 `--disable-remote-forwarding`；`bannerText` 中的 `$` 自动转义为 `$$`，防止 kubelet 展开环境变量。
- **插件链顺序**：纯公钥 `/sshpiperd/plugins/lua --script /etc/sshgateway/config/router.lua` **始终位于第一位**，随后按需串联 `/sshpiperd/plugins/metrics` 与 `/sshpiperd/plugins/failtoban`。
- **纯公钥 O(1) Lua 路由引擎（`router.lua` + `routes-00..31.dat`）**：上游 sshpiper `yaml` 插件每次 SSH 登录会重复从磁盘解析全部 `*.yaml` 文件且忽略 OpenSSH `from="..."` 选项；本算子以纯 Lua 5.1 脚本 `router.lua` 作为数据面主路由引擎，**仅注册以下 3 个回调**（严禁定义 `sshpiper_on_password`、`sshpiper_on_noauth` 或 `sshpiper_on_keyboard_interactive`）：
  - `sshpiper_on_new_connection(conn)`：按 `os.time()` 至多每秒检查一次 `routes-00.dat` 首行 SHA-256 修订哈希，强制执行网关级 `gw_deny`/`gw_allow` IPv4/IPv6 CIDR 规则及可选有界内存单 IP 建连限流（`L` 记录，自动豁免 `127.0.0.1/32`、`::1/128`、通过 Downward API 注入的 `HOST_IP` 及 `ignoreIPs`，IPv4-mapped IPv6 与 IPv6 规范化共用同桶，超上限时优先保留已触发限流的 IP 并驱逐低频/过期条目防 OOM）；分片不可读或格式非法时 **fail-closed** 拒绝连接。
  - `sshpiper_on_next_auth_methods(conn)`：恒定返回 `{"publickey"}`，确保只通告公钥认证。
  - `sshpiper_on_publickey(conn, key)`：每秒至多比对一次 `routes-00..31.dat` 各分片首行 SHA-256 修订哈希，**仅增量重解析发生变更的分片**；每 5 秒检查并热重载 `/etc/sshgateway/identity/ssh-privatekey`（实现 `sshgw-identity` 轮换零 Pod 重启）；按 **网关级 CIDR ∧ 目标后端命名空间 `SSHAccessPolicy`（支持 `NONE` fail-closed 哨兵） ∧ 路由级 CIDR** 执行严格交集校验（拒绝优先于允许），通过内存哈希表完成 **O(1)** 用户名查找与原始 SSH wire 格式公钥二进制安全比对（证书永不匹配），并返回 `{ host, username, private_key_data, known_hosts_data }`。
- 启用 `failToBan` 或 `rateLimit` 时，控制器自动通过 Downward API 注入 `HOST_IP`（`status.hostIP`）；`failToBan` 自动将 `127.0.0.1/32`、`::1/128` 与 `$(HOST_IP)` 加入 `--ignore-ip`，`router.lua` 限流亦自动豁免上述地址，防止 kubelet TCP 探针触发封禁或限流。

### 紧凑哈希分片与零重启增量热更新

- **紧凑分片编码（`routes-00..31.dat`）**：第 1 行为正文 64 位小写 SHA-256 修订哈希；分片 0 第 2 行为网关元数据 `G\t<gwAllowCSV>\t<gwDenyCSV>\t<shardCount>`，启用 `rateLimit` 时紧随可选限流行 `L\t<maxConn>\t<windowSec>\t<maxTrackedIPs>\t<ignoreCSV>`；其后为分片内去重的公钥集表 `K\t<id>\t<hexWireKey1>,...`（十六进制编码原始 SSH wire 公钥 `pubKey.Marshal()`，无 YAML 别名上限）、主机密钥表 `H\t<id>\t<knownHostsLine>`、去重访问策略表 `P\t<id>\t<allowCSV|NONE>\t<denyCSV>` 与路由记录 `R\t<users>\t<host:port>\t<backendUser>\t<keysetID>\t<hostKeyID>\t<allowCIDRs>\t<denyCIDRs>[\t<policyIDsCSV>]`。注：`pkg/sshgateway` 仍保留 `Config` YAML 导出接口供外部 Go 调用方使用。
- **确定性 2 的幂次哈希分片**：路由按每条规则的首个用户名计算 FNV-1a 哈希，分配到 `1, 2, 4, 8, 16, 32` 个桶之一（单分片上限 `768 KiB`，最多 32 分片）。编辑单条路由仅改写其所属的 1 个分片 `ConfigMap`，避免全量分片漂移与 32x etcd 写放大；数据面也仅增量重解析发生变化的单个分片。
- **零重启预投影卷**：Deployment 始终使用 `/sshpiperd/plugins/lua --script /etc/sshgateway/config/router.lua`，并将分片 0（必选，含 `router.lua` 与 `routes-00.dat`）与分片 `1..31`（`optional: true`，映射 `routes-01.dat..routes-31.dat`）预先声明在 Projected Volume 中。分片数在 `1..32` 间增减时 **Deployment 模板完全不变，不会触发 Pod 重启或路由黑洞**；受 kubelet 同步周期影响，路由变更与 `sshgw-identity` 轮换均在 1 分钟内自动热生效。
- **单租户防 DoS 隔离**：单条规则设有 `64 KiB` 序列化上限（`MaxPipeBytes`），超限路由在规划阶段被单独拒绝为 `ConfigTooLarge`，不会拖垮共享网关；若整个网关仍超出 32 分片上限，网关保持 `Accepted=True` 以及当前在服的 `Ready`/`Addresses`/指纹，仅将 `Programmed` 置为 `False`（`ConfigTooLarge`）。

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
| 后端 `Service` 不存在或类型为 `ExternalName` | `ResolvedRefs=False`，`BackendNotFound` |
| 未提供内联 `hostKey` 且 `<service>-hostkey` 缺失或无有效主机密钥 | `ResolvedRefs=False`，`HostKeyNotFound` |
| `authorizedKeysFrom` 引用的同命名空间 `ConfigMap`/`Secret` 或指定 key 缺失 | `ResolvedRefs=False`，`AuthorizedKeysSourceNotFound`（`secretRef` 统一报错以防 Secret 存在性探测） |
| 公钥内容非法（含 options、证书、DSA、RSA 不在 2048–8192 位、解析为空或单规则去重后超过 256 把） | `Accepted=False`，`InvalidAuthorizedKeys` |
| `allowedCIDRs`/`deniedCIDRs` 非法 | `Accepted=False`，`InvalidCIDR` |
| 单条规则序列化超过 `64 KiB`（`MaxPipeBytes`） | `Accepted=False`，`ConfigTooLarge` |
| 后端地址或用户名语法非法 | `Accepted=False`，`Invalid` |
| 用户名已被同网关内更早创建的路由占用，或同一路由跨规则重复声明 | `Accepted=False`，`UsernameConflict` |

说明：
- **防用户名抢占**：较早创建但处于 `disabled` 或瞬时引用未解析（`BackendNotFound`/`HostKeyNotFound`/`AuthorizedKeysSourceNotFound`）的路由仍会**保留其合法用户名占用权**（不下发 pipe），防止较晚创建的恶意或冲突路由在后端瞬断或停用维护期间劫持用户名。未经 `SSHReferenceGrant` 授权的跨命名空间路由（`RefNotPermitted`）不保留用户名，避免未授权抢占；正常路由在删除、修改用户名或达到 `expiresAt` 过期时间后释放用户名。
- 配置 `spec.expiresAt` 且未过期时，父状态会写入 `Expired=False`（`NotExpired`）；控制器自动按最近未来过期时间设置 `RequeueAfter`（带 `int64` 溢出保护），到期后自动撤下路由并释放用户名。
- 网关监听器的 `status.listeners[].attachedRoutes` 仅统计**已接受并生效**的路由数量。

## 控制面高性能缓存与增量索引

为在大规模集群（万级路由、海量无关 Secret/ConfigMap）中保持低内存与亚毫秒级调谐：

- **作用域隔离**：`Deployment`、`PodDisruptionBudget`、`NetworkPolicy` 仅缓存 `--gateway-namespace`；启用 `--watch-namespace`（单命名空间模式）时所有资源均限定在该命名空间，并关闭集群级 `SSHGatewayClass`/`Namespace` 缓存。
- **ConfigMap Hash-in-Transform**：受管的网关分片 `ConfigMap`（`sshgw-*` 且带 `app.kubernetes.io/managed-by: sshgw` 标签；不干扰用户 `authorizedKeysFrom` ConfigMap）在 Informer `Transform` 阶段将数据值替换为 71 字节 `sha256:<hex>` 摘要，将控制面内存中的路由表占用从 24 MiB/网关压缩至 ~6 KiB/网关；写入分片时绕过 SSA 反射直接 upsert，并拒绝覆写非本网关归属的外部 `ConfigMap`。
- **增量状态缓存（`GatewayStateCache`）与分片级缓存**：按路由及依赖 ResourceVersion/摘要（含目标后端命名空间的 `SSHAccessPolicy` 集合与最近 `expiresAt` 到期时间）缓存已解析的 `sshgateway.Route` 与 Lua 分片序列化字节（`routes-00..31.dat`），单条路由变更仅重新序列化受影响的 1 个分片（O(N/S)）；临时 CIDR 到期时即使 `ResourceVersion` 未变也会自动失效缓存并触发重规划。
- **64 分片 SHA-256 密钥缓存**：`pkg/sshgateway` 使用 64 分片有界缓存（上限 `65,536` 项，按 `[32]byte` 哈希键索引），避免保存 16 KiB 原始公钥字符串注释导致 OOM，满槽重建小 map 以释放 Go map 桶内存。
- **对象裁剪与 `UnsafeDisableDeepCopy`**：集群范围仅缓存 `type=Opaque` 的 `Secret`，完整保留网关命名空间 Secret 的 Finalizers/数据键；外部 `authorizedKeysFrom` 源标注 `sshgw.scclabs.dev/authorized-keys: "true"` 时保留完整键值（≤256 KiB）确保非法公钥准确报 `InvalidAuthorizedKeys`，未标注对象则按 `BEGIN ... PRIVATE KEY` 与空格/制表符公钥前缀筛选。只读缓存类型（含 `Secret`、`SSHGateway`、`SSHRoute`、`SSHAccessPolicy`）启用 `UnsafeDisableDeepCopy`，并以单一合并 `Secret` Watch 降低事件分发开销。
- **O(1) 冲突解析与精准索引**：在 `SSHRoute` 上维护 `backend`、`parent`、`username`、`backendNamespace`、`allBackendNamespaces`、`authKeysConfigMap`、`authKeysSecret` 七项 FieldIndex；`SSHRouteReconciler` 仅按 `username` 索引查询竞争路由完成 O(1) 冲突裁决，并在任意依赖变更时同步入队冲突兄弟路由以消除状态陈旧；`SSHAccessPolicy` 变更通过 `allBackendNamespaces` 索引 O(1) 精准唤醒受影响网关。
