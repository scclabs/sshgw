# 架构与路由规划

## 架构总览

```text
客户端 ssh (+ 可选 PROXY protocol)
  │
  ▼
Service sshgw-<gateway> (LoadBalancer/NodePort/ClusterIP)
  │
  ▼
Deployment sshgw-<gateway>  (sshpiper, 插件链: yaml [→ metrics] [→ failtoban])
  │  ├─ ConfigMap sshgw-<gateway> [+ sshgw-<gateway>-shard-1..N-1] (Projected Volume 路由表)
  │  ├─ Secret sshgw-<gateway>-hostkey [+ 可选 extraHostKeySecretName] (网关主机密钥)
  │  ├─ Secret sshgw-identity (后端登录私钥，支持三阶段可控轮换)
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
| `SSHGateway` | 命名空间级 | `sgw` | 一个独立的 sshpiper 数据面实例。位于 `--gateway-namespace` 且归属本控制器的**所有 `SSHGateway` 均可并行独立服务**，互不共享主机密钥与路由表；不在网关命名空间的网关置为 `Accepted=False`（`NotGatewayNamespace`）。 |
| `SSHRoute` | 命名空间级 | `sroute` | 一条或多条 用户名 → 后端 `sshd` 转发规则，可挂载到 1–8 个父网关，支持外部公钥源、来源 CIDR ACL、临时停用与定时过期。 |
| `SSHReferenceGrant` | 命名空间级 | `srg` | 置于目标后端 `Service` 所在命名空间，显式授权指定来源命名空间的 `SSHRoute` 跨命名空间引用特定或全部 `Service`。 |

所有被服务的 `SSHGateway` 与共享身份密钥 `sshgw-identity` 均位于 `--gateway-namespace`（Chart 中为 `gateway.namespace`，留空则跟随 Release 命名空间）。控制器针对每个网关按 `parentRefs` 精准计算路由表，并以多并发（默认 `4`）独立调谐。

## 控制器产出

对每个被服务的 `SSHGateway`（名称记为 `<gateway>`），控制器在网关命名空间中以 ownerReference 创建并持续收敛：

| 对象 | 名称 | 创建条件 | 内容 |
| --- | --- | --- | --- |
| `Deployment` | `sshgw-<gateway>` | 始终 | 运行 `sshpiper`（默认 1 副本，支持 1–32 副本、调度与资源配置，内置监听端口 TCP 就绪/存活探针）。默认 `terminationGracePeriodSeconds: 300`；升级策略在 `replicas > 1` 时采用 `maxUnavailable: 0, maxSurge: 1` 零中断滚动更新，单副本挂载审计 PVC 时采用 `Recreate`，其余采用 `25%/25%`。 |
| `Service` | `sshgw-<gateway>` | 始终 | 暴露 SSH 监听端口（默认 `2222`），默认 `LoadBalancer`，支持 `nodePort`、`loadBalancerClass`、`loadBalancerIP`、`ipFamilyPolicy`、`ipFamilies`、`externalTrafficPolicy`、`loadBalancerSourceRanges` 与托管 `serviceAnnotations`（通过 `sshgw.scclabs.dev/service-annotations` 追踪托管键，避免覆盖 MetalLB/云控制器写入的外部注解）。 |
| `Service` | `sshgw-<gateway>-metrics` | `metrics.enabled=true` | 内部 `ClusterIP` Service（绝不走公网 LB），带标签 `app.kubernetes.io/component: ssh-gateway-metrics`，暴露 `metrics` 端口（默认 `9000`）。 |
| `ConfigMap` | `sshgw-<gateway>` 及 `sshgw-<gateway>-shard-1..N-1` | 始终（按需分片） | sshpiper 路由表 YAML。单分片阈值 `768 KiB`，最多 `32` 分片（总容量 ~24 MiB），带标签 `sshgw.scclabs.dev/config-shard`。 |
| `Secret` | `sshgw-<gateway>-hostkey` | 始终 | 键 `ssh_host_ed25519_key`，网关自身的 ed25519 主机密钥，**仅在首次创建时生成**；配置 `extraHostKeySecretName`（需使用与主 ed25519 密钥不同的算法，如 ECDSA 或 RSA；传入 ed25519 会被拒绝以避免覆盖主密钥）时以 `--server-key /etc/sshpiper/ssh_host_*` 同时提供多算法主机密钥。 |
| `PodDisruptionBudget` | `sshgw-<gateway>` | `podDisruptionBudget.enabled=true` | 保护多副本网关免受非预期驱逐；未指定阈值时默认 `minAvailable: 1`。 |
| `NetworkPolicy` | `sshgw-<gateway>` | `networkPolicy.enabled=true` | 仅放行 SSH 监听端口（及启用 `metrics` 时的指标端口）入站；出站始终放行 DNS（TCP/UDP 53），未配置 `egressTo` 时默认放行允许接入及已规划的后端命名空间，配置 `egressTo` 时以自定义目标替换默认后端出站规则。 |

### 安全加固与插件链顺序

网关 Pod 强制保持以下加固策略且不可关闭：

- UID/FSGroup `65532` 非 root 运行、`seccompProfile: RuntimeDefault`、只读根文件系统（仅 `/tmp` 使用 `16Mi` 内存 `emptyDir`）、丢弃全部 Linux capability、禁止提权、`automountServiceAccountToken: false`。
- 始终传入 `--disable-local-forwarding` 与 `--disable-remote-forwarding`。
- **插件链顺序**：`/sshpiperd/plugins/yaml` **始终位于第一位**，确保 `NextAuthMethods` 只向客户端通告 `publickey`；其后按需通过 `--` 串联 `/sshpiperd/plugins/metrics` 与 `/sshpiperd/plugins/failtoban`。
- 启用 `failToBan` 时，控制器自动通过 Downward API 注入 `HOST_IP`（`status.hostIP`）并将 `127.0.0.1/32`、`::1/128` 与 `$(HOST_IP)` 加入 `--ignore-ip`，防止 kubelet TCP 探针触发封禁。

### ConfigMap 分片与热更新

- 单分片时挂载 `sshgw-<gateway>`（`--config /etc/sshgateway/config/sshpiperd.yaml`）；多分片时通过 Projected Volume 将全部分片挂载到 `/etc/sshgateway/config/` 并传入 `--config /etc/sshgateway/config/*.yaml`（分片 `1..N-1` 设为 `optional: true`）。
- 相比引入 sidecar 或 gRPC API，分片 ConfigMap 保持零 ServiceAccount token、零额外容器与控制面重启期间的数据面完全自治；sshpiper 在每个新连接上重读配置，路由变更无需重启 Pod（受 kubelet 同步周期影响，通常在 1 分钟内生效）。
- 超出 32 分片上限或单条 pipe 超过 `768 KiB` 时，网关拒绝下发并置 `Programmed=False`（`ConfigTooLarge`）。

### 平台身份密钥 `sshgw-identity`

网关命名空间内共享的平台身份 Secret `sshgw-identity`（不属于任何单个 `SSHGateway`）用于网关登录所有后端 `sshd`，**正常调谐绝不会重新生成已有密钥**：

| 键 / 注解 | 说明 |
| --- | --- |
| `ssh-privatekey` / `ssh-publickey` | 当前活跃的 ed25519 私钥与公钥。 |
| `authorized-publickeys` | 供后端 `sshd` 同步的聚合公钥列表（常规为当前公钥；轮换期间同时包含新旧公钥）。 |
| `ssh-privatekey-next` / `ssh-publickey-next` | 轮换 `prepare` 阶段预生成的下一代密钥。 |
| `ssh-privatekey-previous` / `ssh-publickey-previous` | 轮换 `promote` 阶段保留的上一代密钥，`finalize` 时清理。 |
| `sshgw.scclabs.dev/rotate-identity` | 运维显式触发注解：`prepare` → `promote` → `finalize`（处理完成后自动清除）。 |
| `sshgw.scclabs.dev/identity-rotation-phase` | 控制器写入的当前轮换阶段：`prepared` / `promoted`。 |

详细三阶段无损轮换操作见 [`docs/operations.md`](./operations.md)。

## 路由规划、过期与冲突规则

挂到同一网关的所有 `SSHRoute` 按 `creationTimestamp`（相同时刻按 `namespace/name`）排序后逐条规划。同一路由内任一启用规则不满足条件，则整条路由不进入该网关的路由表：

| 检查项 | 状态条件与 Reason |
| --- | --- |
| `spec.disabled=true` 或所有规则均 `disabled=true` | `Accepted=False`，`Disabled` |
| `spec.expiresAt` 已到达 | `Accepted=False`（`Expired`），且 `Expired=True`（`Expired`） |
| 跨命名空间 `backendRefs[].namespace` 未被目标命名空间 `SSHReferenceGrant` 授权 | `ResolvedRefs=False`，`RefNotPermitted`（不探测目标 `Service`/`Secret`，防止存在性泄漏） |
| 后端 `Service` 不存在或类型为 `ExternalName` | `ResolvedRefs=False`，`BackendNotFound` |
| 未提供内联 `hostKey` 且 `<service>-hostkey` 缺失或无有效 `ssh_host_ed25519_key` | `ResolvedRefs=False`，`HostKeyNotFound` |
| `authorizedKeysFrom` 引用的同命名空间 `ConfigMap`/`Secret` 或指定 key 缺失 | `ResolvedRefs=False`，`AuthorizedKeysSourceNotFound` |
| 公钥内容非法（含 options、证书、DSA、RSA < 2048 位、解析为空或单规则去重后超过 256 把） | `Accepted=False`，`InvalidAuthorizedKeys` |
| `allowedCIDRs`/`deniedCIDRs` 非法 | `Accepted=False`，`InvalidCIDR` |
| 用户名已被同网关内更早创建的有效路由占用 | `Accepted=False`，`UsernameConflict` |

说明：
- 配置 `spec.expiresAt` 且未过期时，父状态会写入 `Expired=False`（`NotExpired`）；控制器自动按最近未来过期时间设置 `RequeueAfter`，到期后自动撤下路由并释放用户名，使此前因 `UsernameConflict` 阻塞的较晚路由自动生效。
- 网关监听器的 `status.listeners[].attachedRoutes` 仅统计**已接受并生效**的路由数量。

## 缓存裁剪与精准索引

为在大规模集群中保持低内存与低 API 压力，控制器对 Informer 缓存和触发路径做了针对性优化：

- **作用域隔离**：`Deployment`、`PodDisruptionBudget`、`NetworkPolicy` 仅缓存 `--gateway-namespace`。
- **对象裁剪**：集群范围仅缓存 `type=Opaque` 的 `Secret`，且仅保留 `sshgw-identity`、网关 `ssh_host_*`、后端 `*-hostkey` 以及符合 `authorizedKeysFrom` 公钥特征（剔除任何含 `PRIVATE KEY` 的键与超过 256 KiB 的大值）的条目；非网关 `ConfigMap` 同样仅保留不超过 256 KiB 且含公钥特征或带标签 `sshgw.scclabs.dev/authorized-keys: "true"` / 键名 `authorized_keys` 的数据。
- **精准触发与 6 项 FieldIndex**：在 `SSHRoute` 上建立 `backend`、`parent`、`username`、`backendNamespace`、`authKeysConfigMap`、`authKeysSecret` 六项索引，对象变更仅入队受影响的父网关与路由，避免全量广播重算。
