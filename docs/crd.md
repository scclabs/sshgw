# CRD 参考与使用示例

完整的可运行样例见 [`config/samples`](../config/samples)。所有 CRD 均属于 `sshgw.scclabs.dev/v1alpha1` 并归入 `sshgw` 分类（可用 `kubectl get sshgw -A` 统一查看）。

## 最小示例

```yaml
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHGatewayClass
metadata:
  name: sshgateway
spec:
  controllerName: sshgw.scclabs.dev/ssh-gateway
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHGateway
metadata:
  name: main
  namespace: sshgw-system
spec:
  gatewayClassName: sshgateway
  listeners:
    - name: ssh
      port: 2222
      allowedRoutes:
        namespaces:
          from: All
  serviceType: ClusterIP
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: agent-login
  namespace: project-demo
spec:
  parentRefs:
    - name: main
  rules:
    - matches:
        - username: alice
      authorizedKeys:
        - "<OpenSSH 公钥行，如 ssh-ed25519 AAAAC3... alice@example.com>"
      backendRefs:
        - name: agent
          username: agent
```

## SSHGatewayClass

集群作用域，简称 `sgc`。

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `spec.controllerName` | 是 | 必须为 `sshgw.scclabs.dev/ssh-gateway`，最长 253；匹配后控制器将 `status.conditions` 置为 `Accepted=True`。 |
| `spec.description` | 否 | 用途说明，最长 256。 |

## SSHGateway

命名空间作用域（仅在 `--gateway-namespace` 中生效，支持多网关并存），简称 `sgw`。

### 基础与监听器

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `spec.gatewayClassName` | 空（默认归本控制器） | 可选，最长 253；指向本控制器处理的 `SSHGatewayClass`，省略时由本控制器直接服务。 |
| `spec.listeners` | — | 必填，**恰好 1 个**（sshpiper 单端口监听）。 |
| `spec.listeners[].name` | — | 监听器名（DNS 标签，≤63），供 `SSHRoute.spec.parentRefs[].sectionName` 选择。 |
| `spec.listeners[].port` | `2222` | 监听端口（1–65535），Service 与 sshpiper 使用同一端口。 |
| `spec.listeners[].protocol` | `SSH` | 仅 `SSH`；仅接受公钥认证。 |
| `spec.listeners[].allowedRoutes.namespaces.from` | `Same` | `Same`（仅网关命名空间）、`All`（全部命名空间）、`Selector`（按命名空间标签匹配）。 |
| `spec.listeners[].allowedRoutes.namespaces.selector` | — | 命名空间标签选择器；**CEL 校验**：仅当且必须当 `from: Selector` 时设置。 |

### 高可用与调度

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `spec.replicas` | `1` | sshpiper 副本数（1–32）。`replicas > 1` 时自动采用 `maxUnavailable: 0, maxSurge: 1` 零中断滚动更新。 |
| `spec.resources` | `10m/32Mi` → `500m/128Mi` | sshpiper 容器资源请求与限制。 |
| `spec.podDisruptionBudget.enabled` | `false` | 是否创建 `PodDisruptionBudget`（`sshgw-<gateway>`）。 |
| `spec.podDisruptionBudget.minAvailable` | 启用且两者未设时为 `1` | 整数或百分比；与 `maxUnavailable` 互斥（CEL 校验）。 |
| `spec.podDisruptionBudget.maxUnavailable` | 空 | 整数或百分比；与 `minAvailable` 互斥（CEL 校验）。 |
| `spec.terminationGracePeriodSeconds` | `300` | Pod 优雅退出宽限期（秒，0–86400），用于让存量 SSH 会话平稳结束。 |
| `spec.imagePullSecrets` | 空 | 镜像拉取 Secret 列表（≤16）。 |
| `spec.nodeSelector` | 空 | 节点标签选择器。 |
| `spec.tolerations` | 空 | 容忍度列表（≤32）。 |
| `spec.affinity` | 空 | 节点/Pod 亲和性与反亲和性。 |
| `spec.topologySpreadConstraints` | 空 | 拓扑分布约束（≤16）。 |
| `spec.priorityClassName` | 空 | Pod 优先级类名（≤253）。 |
| `spec.podLabels` | 空 | 附加到网关 Pod 的自定义标签（不覆盖控制器核心选择器标签）。 |
| `spec.podAnnotations` | 空 | 附加到网关 Pod 的自定义注解（启用 `metrics` 时与 `prometheus.io/*` 合并，用户键值优先）。 |

### 网络与 Service 扩展

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `spec.serviceType` | `LoadBalancer` | `LoadBalancer` / `NodePort` / `ClusterIP`。 |
| `spec.nodePort` | 自动分配 | 指定 NodePort（30000–32767）；**CEL 校验**：`ClusterIP` 时禁止设置。 |
| `spec.externalTrafficPolicy` | `Local`（LB/NodePort） | `Local` / `Cluster`；**CEL 校验**：`ClusterIP` 时禁止设置。 |
| `spec.loadBalancerSourceRanges` | 空 | 限制客户端 CIDR（≤64）；**CEL 校验**：仅 `LoadBalancer` 允许。 |
| `spec.loadBalancerClass` | 空 | 指定负载均衡器实现类（1–253）；**CEL 校验**：仅 `LoadBalancer` 允许。 |
| `spec.loadBalancerIP` | 空 | 静态 LB IP（≤64）；**CEL 校验**：仅 `LoadBalancer` 允许。 |
| `spec.ipFamilyPolicy` | 空 | `SingleStack` / `PreferDualStack` / `RequireDualStack`。 |
| `spec.ipFamilies` | 空 | IP 协议栈列表（≤2，取值 `IPv4`/`IPv6`，不可重复）；**CEL 校验**：配置双栈（2 项）时 `ipFamilyPolicy` 必须为非 `SingleStack`。 |
| `spec.serviceAnnotations` | 空 | 附加到网关 Service 的托管注解（如云厂商 LB 参数），不影响外部控制器写入的注解。 |
| `spec.externalHost` | 空 | 客户端实际使用的公网 `host` 或 `host:port`（优先写入 `status.addresses` 并生成路由 `status.endpoint`）；**CEL 校验**禁止空白、`@`、`/`、`?`、`#`。 |
| `spec.proxyProtocol.enabled` | `false` | 是否启用上游 L4 代理 PROXY protocol 解析（透传客户端真实 IP）。 |
| `spec.proxyProtocol.allowedAddresses` | 空 | 允许发送 PROXY 头的可信上游 IP/CIDR 列表（≤64）；**CEL 校验**：启用时非空。 |
| `spec.proxyProtocol.readHeaderTimeout` | sshpiper 默认 `200ms` | 读取 PROXY 头的超时时长（需 `> 0` 且 `<= 30s`）。 |
| `spec.networkPolicy.enabled` | `false` | 是否创建数据面 `NetworkPolicy`（`sshgw-<gateway>`）。 |
| `spec.networkPolicy.ingressFrom` | 空（放行全部来源到 SSH 端口） | SSH 监听端口入站来源 `NetworkPolicyPeer` 列表（≤32）。 |
| `spec.networkPolicy.metricsIngressFrom` | 空（启用 `metrics` 时放行集群内来源） | 指标端口入站来源 `NetworkPolicyPeer` 列表（≤32）。 |
| `spec.networkPolicy.egressTo` | 空（默认放行允许接入及已规划的后端命名空间） | 自定义后端出站目标 `NetworkPolicyPeer` 列表（≤32）；非空时**替换**默认后端出站规则（DNS TCP/UDP 53 始终保持放行）。 |

### 安全、调优、可观测、密钥轮换与会话审计

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `spec.logLevel` | `info` | sshpiper 日志级别：`debug` / `info` / `warn` / `error`。 |
| `spec.loginGraceTime` | sshpiper 默认 `30s` | SSH 登录握手宽限时长（`1s`–`10m`）。 |
| `spec.bannerText` | 空 | 连接认证前展示的 SSH Banner 文本（≤4096 字节，禁止 NUL 字节）。 |
| `spec.metrics.enabled` | `false` | 是否启用 sshpiper `metrics` 插件并创建内部 `ClusterIP` Service `sshgw-<gateway>-metrics`。 |
| `spec.metrics.port` | `9000` | 指标监听端口（1–65535）；**CEL 校验**：启用时不得与 `listeners[0].port` 相同。 |
| `spec.metrics.collectPipeCreateErrors` | `false` | 是否采集 `sshpiper_pipe_create_errors`。 |
| `spec.metrics.collectUpstreamAuthFailures` | `false` | 是否采集 `sshpiper_upstream_auth_failures`。 |
| `spec.failToBan.enabled` | `false` | 是否启用 sshpiper `failtoban` 防爆破插件（自动忽略 `127.0.0.1/32`、`::1/128` 与节点 `HOST_IP`）。 |
| `spec.failToBan.maxFailures` | `5` | 触发封禁的连续失败阈值（1–1000）。 |
| `spec.failToBan.banDuration` | `60m` | 封禁时长（需 `> 0`）。 |
| `spec.failToBan.logOnly` | `false` | 仅记录告警日志不实际阻断（建议上线前先观察）。 |
| `spec.failToBan.ignoreIPs` | 空 | 额外白名单 IP/CIDR（≤64）。 |
| `spec.extraHostKeySecretName` | 空 | 网关命名空间内附加主机密钥 `type: Opaque` Secret 名（≤253，不得为 `sshgw-identity` 或主主机密钥 Secret，需含合法私钥键 `ssh_host_ed25519_key`）。因 OpenSSH/Go `AddHostKey` 每种算法仅保留一把主机密钥，**必须使用与主 ed25519 密钥不同的算法（如 ECDSA 或 RSA）**；传入 ed25519 会被拒绝以防止覆盖主密钥。 |
| `spec.audit.enabled` | `false` | 是否启用会话录屏审计（写入容器 `/var/log/sshpiper/recordings`）。 |
| `spec.audit.format` | `asciicast` | 录屏格式：`asciicast` 或 `typescript`。 |
| `spec.audit.usernameAsSubdir` | `true` | 是否按客户端登录用户名创建子目录。 |
| `spec.audit.persistentVolumeClaimName` | 空 | 持久化录屏的 PVC 名（≤253）；多副本需 `ReadWriteMany` PVC。**CEL 校验**：启用时与 `emptyDir` 必须二选一。 |
| `spec.audit.emptyDir` | `false` | 使用节点磁盘 `emptyDir` 暂存录屏（适合配合日志采集或测试）。**CEL 校验**：启用时与 `persistentVolumeClaimName` 必须二选一。 |
| `spec.audit.emptyDirSizeLimit` | `256Mi` | `emptyDir: true` 时的容量上限（`Quantity`）。 |

## SSHRoute

命名空间作用域，简称 `sroute`。

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `spec.parentRefs` | 是（1–8） | `name` 为网关名；`namespace` 省略时**默认取网关命名空间**；`sectionName` 省略时匹配全部监听器。 |
| `spec.disabled` | 否（默认 `false`） | 为 `true` 时停用整条路由（`Accepted=False`，`Disabled`），从网关路由表中移除。 |
| `spec.expiresAt` | 否 | RFC3339 绝对过期时间（如 `2026-12-31T23:59:59Z`）。到期后自动失效（`Expired=True`、`Accepted=False/Expired`）并释放用户名。 |
| `spec.rules` | 是（1–16） | 一条启用规则对应 sshpiper 的一条 pipe。 |
| `spec.rules[].matches` | 是（1–16） | `username` 为客户端登录名，匹配 `^[a-z_][a-z0-9_-]{0,31}$`，在同一网关内全局唯一。 |
| `spec.rules[].disabled` | 否（默认 `false`） | 停用单条规则；若所有规则均停用则整条路由报 `Disabled`。 |
| `spec.rules[].authorizedKeys` | 条件必填（≤64） | 内联 OpenSSH 公钥行（OpenAPI 模式校验每条不含 `\n`/`\r`；CEL 校验与 `authorizedKeysFrom` 至少设置一项）。禁止 options、证书、DSA 与 < 2048 位 RSA。 |
| `spec.rules[].authorizedKeysFrom` | 条件必填（≤16） | 从**同命名空间** `ConfigMap` 或 `type: Opaque` `Secret` 加载公钥（每项通过 `configMapRef` 或 `secretRef` **二选一**指定 `name` 与可选 `key`，默认 `key: authorized_keys`；单键大小上限 `256 KiB`）。支持多行、`#` 注释与空行，同样严格校验公钥；单规则内联与外部去重后上限 `256` 把。建议为外部源对象添加标签 `sshgw.scclabs.dev/authorized-keys: "true"`。 |
| `spec.rules[].allowedCIDRs` | 否（≤64） | 允许的客户端源地址（编译为 `from="..."`）；为空表示不限制（受 `deniedCIDRs` 约束）。 |
| `spec.rules[].deniedCIDRs` | 否（≤64） | 拒绝的客户端源地址（编译为取反 `from` 模式，**优先于** `allowedCIDRs`；仅设 deny 时自动追加 `*`）。 |
| `spec.rules[].backendRefs` | 是（恰好 1 个） | `name`（≤63）为后端 `Service` 名；`namespace`（可选，DNS 标签 ≤63，默认同命名空间；**跨命名空间时需目标命名空间存在匹配的 `SSHReferenceGrant`**）；`port` 默认 `22`；`username` 为网关登录后端的账号（`^[a-z_][a-z0-9_-]{0,31}$`）；`hostKey` 为可选内联 OpenSSH 主机公钥行（≤16384）。 |

客户端以 `username` 登录网关，网关再以 `backendRefs[].username` 登录后端，两个账号可以不同。

## SSHReferenceGrant

命名空间作用域，简称 `srg`。放置于**目标后端 `Service` 所在命名空间**，用于显式授权其他命名空间的 `SSHRoute` 跨命名空间引用后端：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `spec.from` | 是（1–16） | 来源列表：`group`（必须为 `sshgw.scclabs.dev`）、`kind`（必须为 `SSHRoute`）、`namespace`（允许的来源命名空间，DNS 标签 1–63）。 |
| `spec.to` | 是（1–16） | 允许访问的目标列表：`group`（可选，必须为 `""`）、`kind`（必须为 `Service`）、`name`（可选，≤63；省略或留空表示允许本命名空间内全部 `Service`）。 |

示例：

```yaml
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHReferenceGrant
metadata:
  name: allow-project-demo-routes
  namespace: shared-backends
spec:
  from:
    - group: sshgw.scclabs.dev
      kind: SSHRoute
      namespace: project-demo
  to:
    - group: ""
      kind: Service
      name: agent
```

## 后端主机公钥（`hostKey` 与 `<service>-hostkey` Secret）

网关对后端执行严格主机密钥校验，支持两种方式：

1. **内联公钥（推荐，无需暴露后端私钥）**：直接在 `SSHRoute.spec.rules[].backendRefs[].hostKey` 填写单行 OpenSSH 主机公钥（如 `ssh-ed25519 AAAAC3...`）。
2. **`<service>-hostkey` Secret（默认回落）**：未填写 `hostKey` 时，控制器读取**后端 Service 所在命名空间**的 Secret `<name>-hostkey`（跨命名空间时仅在 `SSHReferenceGrant` 放行后读取）：

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: agent-hostkey
type: Opaque
stringData:
  ssh_host_ed25519_key: |
    <OpenSSH 主机公钥行，或兼容旧格式的 OpenSSH ed25519 私钥 PEM>
```

Secret 缺失、键名不是 `ssh_host_ed25519_key` 或密钥格式非法时，路由报 `HostKeyNotFound`（`ResolvedRefs=False`）。

## 状态、指纹与条件

### `SSHGateway.status`

| 字段 | 说明 |
| --- | --- |
| `addresses` | `host:port` 列表；`spec.externalHost` 在首位，其后是 `LoadBalancer` 入口地址。网关被拒时清空。 |
| `listeners[].attachedRoutes` | 该监听器上**已接受并生效**的路由数。 |
| `hostKeyFingerprint` | 网关主密钥 `sshgw-<gateway>-hostkey` 的 `SHA256:...` 指纹。 |
| `extraHostKeyFingerprint` | 附加主机密钥（`spec.extraHostKeySecretName`）的 `SHA256:...` 指纹。 |
| `identityPublicKeyFingerprint` | 当前活跃 `sshgw-identity` 公钥的 `SHA256:...` 指纹。 |
| `nextIdentityPublicKeyFingerprint` | 身份密钥轮换 `prepare` 阶段预生成公钥的 `SHA256:...` 指纹。 |
| `configShards` | 当前写入的路由表 `ConfigMap` 分片数。 |
| `configSizeBytes` | 路由表配置总字节数。 |
| `conditions` | `Accepted`、`Programmed`、`Ready`（`Ready=True` 表示至少 1 个可用副本）。 |

`SSHGateway` 常见异常 reason：`NotGatewayNamespace`（不在网关命名空间）、`Invalid`（配置项非法，如 `selector`、`externalHost`、`loginGraceTime`、`bannerText`、`proxyProtocol`、`failToBan`、`extraHostKeySecretName` 等）、`InvalidCIDR`、`ConfigTooLarge`（超出 32 × 768 KiB 分片上限）。

### `SSHRoute.status`

| 字段 | 说明 |
| --- | --- |
| `endpoint` | 首个可用父网关生成的 SSH URI（仅在 `Accepted=True` 且 `ResolvedRefs=True` 时生成），如 `ssh://alice@ssh.example.com:2222`。 |
| `parents[]` | 每个父网关一条状态，含 `parentRef`、`controllerName`、`endpoint` 及条件列表（`Accepted`、`ResolvedRefs`，配置 `expiresAt` 时另含 `Expired`）。 |

`SSHRoute` 常见 reason：`Accepted`、`NoMatchingParent`、`NotAllowedByListeners`、`Disabled`、`Expired`、`NotExpired`、`InvalidAuthorizedKeys`、`InvalidCIDR`、`UsernameConflict`、`ResolvedRefs`、`RefNotPermitted`、`BackendNotFound`、`HostKeyNotFound`、`AuthorizedKeysSourceNotFound`。

常用查询：

```bash
kubectl -n sshgw-system get sshgateway main -o wide
kubectl -n sshgw-system get sshgateway main -o jsonpath='{.status.hostKeyFingerprint}{"\n"}'
kubectl -n project-demo get sshroute agent-login -o jsonpath='{.status.endpoint}{"\n"}'
kubectl -n project-demo describe sshroute agent-login
```
