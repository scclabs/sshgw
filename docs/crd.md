# CRD 参考与使用示例

完整的可运行样例见 [`config/samples`](../config/samples)。所有 CRD 均属于 `sshgw.scclabs.dev/v1alpha1` 并归入 `sshgw` 分类（可用 `kubectl get sshgw -A` 统一查看）。

## 最小示例

```yaml
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHGatewayClass
metadata:
  name: sshgw
spec:
  controllerName: sshgw.scclabs.dev/ssh-gateway
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHGateway
metadata:
  name: main
  namespace: sshgw-system
spec:
  gatewayClassName: sshgw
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
  name: app-ssh
  namespace: demo
spec:
  parentRefs:
    - name: main
  rules:
    - matches:
        - username: alice
      authorizedKeys:
        - "<OpenSSH 公钥行，如 ssh-ed25519 AAAAC3... alice@example.com>"
      backendRefs:
        - name: app
          username: app
```

## SSHGatewayClass

集群作用域，简称 `sgc`。`kubectl get sshgatewayclass` 展示 `Controller`、`Accepted`、`Age` 列。

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `spec.controllerName` | 是 | 必须为 `sshgw.scclabs.dev/ssh-gateway`，最长 253；匹配后控制器将 `status.conditions` 置为 `Accepted=True`。 |
| `spec.description` | 否 | 用途说明，最长 256。 |

## SSHGateway

命名空间作用域（仅在 `--gateway-namespace` 中生效，支持多网关并存），简称 `sgw`。`kubectl get sshgateway` 默认展示 `Class`、`Address`、`Ready`、`Age` 列，`-o wide` 额外展示 `Programmed`、`Shards` 列。

- **名称校验（CEL + 控制器）**：`metadata.name` 须为合法小写 DNS 标签（`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`，允许数字 `0-9` 开头，长度 **≤ 49 字符**；因派生 Service 均带 `sshgw-` 前缀，`sshgw-<name>` 与 `sshgw-<name>-metrics` 始终满足 63 字符内 DNS-1035 规范）。

### 基础与监听器

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `spec.gatewayClassName` | 空（默认归本控制器） | 可选，最长 253；指向本控制器处理的 `SSHGatewayClass`，省略时由本控制器直接服务。**单命名空间模式（`--watch-namespace` / `rbac.namespaced=true`）下必须省略**（指定非空类名时该网关会被忽略）。 |
| `spec.listeners` | — | 必填，**恰好 1 个**。 |
| `spec.listeners[].name` | — | 监听器名（DNS 标签，≤63），供 `SSHRoute.spec.parentRefs[].sectionName` 选择。 |
| `spec.listeners[].port` | `2222` | 可选，监听端口（1–65535），CRD 默认 `2222`；Service 与 `sshgw-proxy` 使用同一端口。 |
| `spec.listeners[].protocol` | `SSH` | 仅 `SSH`；仅接受公钥认证。 |
| `spec.listeners[].allowedRoutes.namespaces.from` | `Same` | `Same`（仅网关命名空间）、`All`（全部命名空间）、`Selector`（按命名空间标签匹配；单命名空间模式 `--watch-namespace` 下不支持 `Selector`）。 |
| `spec.listeners[].allowedRoutes.namespaces.selector` | — | 命名空间标签选择器；**CEL 校验**：仅当且必须当 `from: Selector` 时设置。 |

### 高可用与调度

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `spec.replicas` | `1` | `sshgw-proxy` 副本数（`1–4096`）。`replicas > 1` 时自动采用 `maxUnavailable: 0, maxSurge: 1` 零中断滚动更新。 |
| `spec.resources` | `10m/32Mi` → `500m/128Mi` | `sshgw-proxy` 容器资源请求与限制。 |
| `spec.podDisruptionBudget.enabled` | 见说明 | 显式设置 `enabled: true` 时创建 `PodDisruptionBudget`（`sshgw-<gateway>`）；当 `podDisruptionBudget` 整体省略且 `replicas > 1` 时，控制器也会自动创建默认 `minAvailable: 1` 的 PDB（`replicas <= 1` 时不自动创建，避免阻塞 `kubectl drain`）。 |
| `spec.podDisruptionBudget.minAvailable` | 启用且两者未设时为 `1` | 整数或百分比；与 `maxUnavailable` 互斥（CEL 校验）。 |
| `spec.podDisruptionBudget.maxUnavailable` | 空 | 整数或百分比；与 `minAvailable` 互斥（CEL 校验）。 |
| `spec.terminationGracePeriodSeconds` | `300` | Pod 优雅退出宽限期（秒，0–86400，CRD 默认 `300`），用于让存量 SSH 会话平稳结束。 |
| `spec.imagePullSecrets` | 空 | 镜像拉取 Secret 列表（≤16）。 |
| `spec.nodeSelector` | 空 | 节点标签选择器（受 CRD 条目数上限校验）。 |
| `spec.tolerations` | 空 | 容忍度列表（≤32）。 |
| `spec.affinity` | 空 | 节点/Pod 亲和性与反亲和性。 |
| `spec.topologySpreadConstraints` | 空 | 拓扑分布约束（≤16）。 |
| `spec.priorityClassName` | 空 | Pod 优先级类名（≤253）。 |
| `spec.podLabels` | 空 | 附加到网关 Pod 的自定义标签（受 CRD 条目数上限校验；禁止 `control-plane` 及 `app.kubernetes.io/`、`sshgw.scclabs.dev/`、`kubernetes.io/`、`k8s.io/` 前缀并执行防御性剥离）。 |
| `spec.podAnnotations` | 空 | 附加到网关 Pod 的自定义注解（启用 `metrics` 时与 `prometheus.io/*` 合并，用户键值优先；禁止保留及安全敏感前缀 `sshgw.scclabs.dev/`、`kubectl.kubernetes.io/`、`kubernetes.io/`、`k8s.io/`、`container.apparmor.security.beta.kubernetes.io/`、`seccomp.security.alpha.kubernetes.io/` 并执行防御性剥离）。 |

### 网络与 Service 扩展

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `spec.serviceType` | `LoadBalancer` | `LoadBalancer` / `NodePort` / `ClusterIP`。 |
| `spec.nodePort` | 自动分配 | 指定 NodePort（30000–32767）；**CEL 校验**：`ClusterIP` 时禁止设置。 |
| `spec.externalTrafficPolicy` | `Local`（LB/NodePort） | `Local` / `Cluster`；**CEL 校验**：`ClusterIP` 时禁止设置。使用 CIDR ACL 或 `failToBan` 时需保持 `Local`（或配合 `proxyProtocol`）以保留真实客户端 IP。 |
| `spec.loadBalancerSourceRanges` | 空 | 限制客户端 CIDR（≤64，单项 ≤64 字符）；**CEL 校验**：仅 `LoadBalancer` 允许。 |
| `spec.loadBalancerClass` | 空 | 指定负载均衡器实现类（1–253）；**CEL 校验**：仅 `LoadBalancer` 允许。 |
| `spec.loadBalancerIP` | 空 | 静态 LB IP（≤64）；**CEL 校验**：须为合法 IPv4/IPv6（`isIP(self)`）且仅 `LoadBalancer` 允许。 |
| `spec.ipFamilyPolicy` | 空 | `SingleStack` / `PreferDualStack` / `RequireDualStack`。 |
| `spec.ipFamilies` | 空 | IP 协议栈列表（≤2，取值 `IPv4`/`IPv6`，不可重复）；**CEL 校验**：配置双栈（2 项）时 `ipFamilyPolicy` 必须为非 `SingleStack`。 |
| `spec.serviceAnnotations` | 空 | 附加到网关 Service 的托管注解（保留 `metallb.universe.tf/*` 与云厂商 LB 注解，禁止 `sshgw.scclabs.dev/`、`kubectl.kubernetes.io/`、`kubernetes.io/`、`k8s.io/` 前缀并执行防御性剥离），不影响外部控制器写入的注解。 |
| `spec.externalHost` | 空 | 客户端实际使用的公网 `host`、IP、`[ipv6]` 或 `host:port`（优先写入 `status.addresses` 并生成路由 `status.endpoint`）；**CEL + 控制器校验**须为合法主机/IP，禁止空白、控制字符、`\`、URI 分隔符（`@`/`/`/`?`/`#`）、Shell 元字符（`;`/`$`/引号）与不匹配方括号。 |
| `spec.proxyProtocol.enabled` | `false` | 是否启用上游 L4 代理 PROXY protocol v1/v2 解析（透传客户端真实 IP）；强制 fail-closed 拒绝 v1 `UNKNOWN`、v2 `LOCAL`/`AF_UNSPEC` 与非 `STREAM` 传输类型（LB 健康检查请使用专用 HTTP `/healthz` 探针端口）。 |
| `spec.proxyProtocol.allowedAddresses` | 空 | 允许发送 PROXY 头的可信上游 IP/CIDR 列表（≤64，单项 ≤64 字符；拒绝 `/0` 通配前缀如 `0.0.0.0/0`、`::/0`，报 `InvalidCIDR`）；**CEL 校验**：启用时非空。 |
| `spec.proxyProtocol.readHeaderTimeout` | 默认 `200ms` | 读取 PROXY 头的超时时长（需 `> 0` 且 `<= 30s`）。 |
| `spec.networkPolicy.enabled` | `false` | 是否创建数据面 `NetworkPolicy`（`sshgw-<gateway>`）。 |
| `spec.networkPolicy.ingressFrom` | 空（放行全部来源到 SSH 端口） | SSH 监听端口入站来源 `NetworkPolicyPeer` 列表（≤32）。 |
| `spec.networkPolicy.metricsIngressFrom` | 空（默认仅放行网关命名空间） | 指标端口入站来源 `NetworkPolicyPeer` 列表（≤32）；留空时默认仅允许网关自身命名空间（`kubernetes.io/metadata.name: <gateway-namespace>`）抓取，绝不对全网开放。 |
| `spec.networkPolicy.egressTo` | 空（默认仅放行已规划的后端命名空间） | 自定义后端出站目标 `NetworkPolicyPeer` 列表（≤32）；非空时**替换**默认后端出站规则（默认规则仅限定已规划的后端命名空间、不按 Service 端口过滤，以兼容 Cilium/Calico 等 post-DNAT CNI 下非 22 的 Pod `targetPort`）。出站始终额外放行 DNS（TCP/UDP 端口 `53` 与 `5353`，兼容 CoreDNS 与 NodeLocal DNSCache）。 |

### 安全、调优、可观测、密钥轮换与会话审计

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `spec.logLevel` | `info` | `sshgw-proxy` 日志级别：`debug` / `info` / `warn` / `error`。 |
| `spec.loginGraceTime` | 默认 `30s` | SSH 登录握手宽限时长（`1s`–`10m`）。 |
| `spec.idleTimeout` | 空（不超时） | 认证后连接空闲超时时长（`10s`–`24h`）。基于会话开启、通道请求及实际载荷 I/O（`stdin`/`stdout`/`stderr`）刷新活跃时间，忽略被动 `keepalive@openssh.com` 心跳；超时自动断连并递增 `sshgw_proxy_idle_timeouts_total`。 |
| `spec.maxSessionDuration` | 空（不限制） | 已认证 SSH 连接硬性最长存活时长（`1m`–`168h`），无论是否有持续终端 I/O，到达上限后均强制断连并递增 `sshgw_proxy_max_session_duration_timeouts_total` 与 `sshgw_proxy_revoked_sessions_total`。 |
| `spec.maxConcurrentSessionsPerUser` | 空（不限制） | 单网关 Pod 上每个登录用户名的并发活跃 SSH 连接上限（`1`–`4096`）；超限时拒绝新建连接、记录含 `keyFingerprint` 的告警日志并递增 `sshgw_proxy_user_session_limit_rejects_total`。 |
| `spec.requireHardwareKey` | `false` | 为 `true` 时，挂载到本网关的所有路由均仅允许 FIDO2/U2F 硬件驻留公钥（`sk-ssh-ed25519@openssh.com`、`sk-ecdsa-sha2-nistp256@openssh.com`），包含普通软件公钥的路由将被控制面与数据面双重 fail-closed 拒绝（`InvalidAuthorizedKeys`）。 |
| `spec.forwarding.local` | `Disabled` | 网关级本地端口转发（`direct-tcpip`、`ssh -L`）策略上限：`Disabled` 或 `LoopbackOnly`（仅允许 `localhost`、`127.0.0.0/8`、`::1`，严格拒绝任意非回环 IP/域名，防 SSRF）。最终生效策略取**网关上限 ∧ 路由规则 `forwarding`** 交集。 |
| `spec.forwarding.remote` | `Disabled` | 网关级反向端口转发（`tcpip-forward` / `forwarded-tcpip`、`ssh -R`）策略上限：`Disabled` 或 `LoopbackOnly`（仅允许回环绑定，拒绝 `0.0.0.0`/`::`/非回环地址，上游统一规范化为 `127.0.0.1` 或 `::1`）。开启的路由自动使用独立上游连接（不共享 `upstreamMultiplexing`）。 |
| `spec.forwarding.agent` | `false` | 网关级 SSH Agent 转发（`auth-agent-req@openssh.com` / `auth-agent@openssh.com`、`ssh -A`）上限开关；与路由规则取交集生效，开启的路由自动使用独立上游连接。X11 转发始终禁用。 |
| `spec.upstreamDialTimeout` | `10s` | 拨号并与上游后端 `sshd` 完成 SSH 握手的超时上限（`1s`–`60s`，CEL 校验），渲染为数据面 `--upstream-dial-timeout`。 |
| `spec.autoWake.enabled` | `false` | 是否启用按需自动唤醒：当带有注解 `sshgw.scclabs.dev/auto-wake: "true"`（或兼容 `devbox.scclabs.dev/auto-wake: "true"`）的 `SSHRoute` 上游后端处于缩容挂起（首次 TCP 拨号失败）时，由 `sshgw-proxy` 调用 `spec.autoWake.url`（`POST /v1/wake/{namespace}/{name}`）唤醒工作负载并在就绪后无感完成 SSH 建连（唤醒期间通过会话 `stderr` 输出状态提示并响应客户端 `keepalive@openssh.com` 保活，同目标并发连接自动单飞合并）。 |
| `spec.autoWake.url` | 空 | 自动唤醒服务基础 URL（`http://` 或 `https://`，最长 512 字符，禁止 userinfo/query/fragment 及回环、链路本地、元数据 IP、`kubernetes.default` 等 SSRF 目标；**CEL 校验**：启用时必填）。开启 `spec.networkPolicy.enabled=true` 且未自定义 `egressTo` 时自动放行对目标服务命名空间与端口的 TCP 出站。 |
| `spec.autoWake.authTokenSecretName` | 空 | 网关命名空间内承载唤醒服务 Bearer Token 的 `type: Opaque` Secret 名（DNS 子域名，≤253，不得为 `sshgw-identity`、`sshgw-*-hostkey` 或受管 Secret，且不得包含私钥 PEM 或换行符）；以只读卷投影至 `/etc/sshgw/autowake/token`（`--auto-wake-token-file`，不注入 Pod `env`，支持零重启轮换）。 |
| `spec.autoWake.authTokenSecretKey` | `token` | `authTokenSecretName` 中存放 Bearer Token 的数据键名（1–253）。 |
| `spec.autoWake.timeout` | `150s` | 单次自动唤醒请求及等待后端 `sshd` 就绪的总超时时长（`1s`–`300s`，CEL 校验），渲染为数据面 `--auto-wake-timeout`。 |
| `spec.bannerText` | 空 | 连接认证前展示的 SSH Banner 文本（≤4096 字节，禁止 NUL 字节；`$` 自动转义为 `$$` 防止 kubelet 环境变量展开）。**安全建议**：保持中性提示（如 `"Authorized access only.\n"`），避免泄露集群名、网关名或环境信息。 |
| `spec.metrics.enabled` | `false` | 是否启用 `sshgw-proxy` 低基数 Prometheus 指标端点并创建内部 `ClusterIP` Service `sshgw-<gateway>-metrics`。 |
| `spec.metrics.port` | `9000` | 指标监听端口（1–65535）；**CEL 校验**：启用时不得与 `listeners[0].port`（默认 `2222`）相同。 |
| `spec.failToBan.enabled` | `false` | 是否启用内置 64 分片有界内存防爆破（按 IPv4 `/32`、IPv6 `/64` 聚合计数；**不会自动豁免 `127.0.0.1/32` 或 `::1/128`**，如需豁免回环流量请显式加入 `ignoreIPs`；内置 `/healthz` 与 `/readyz` 使用独立管理端口，不受影响；认证成功自动重置失败计数，且不将网关侧 `config_not_ready`/优雅退出计入失败）。 |
| `spec.failToBan.maxFailures` | `5` | 触发封禁的连续失败阈值（1–1000）。 |
| `spec.failToBan.banDuration` | `60m` | 封禁时长（CRD 默认 `60m`，需 `> 0`）。 |
| `spec.failToBan.logOnly` | `false` | 仅记录告警日志不实际阻断（建议上线前先观察）。 |
| `spec.failToBan.ignoreIPs` | 空 | 豁免封禁的 IP/CIDR 列表（≤64，单项 ≤64 字符；不会自动豁免回环地址 `127.0.0.1/32`、`::1/128`，如需豁免请显式添加）。 |
| `spec.allowedCIDRs` | 空 | 网关级允许的客户端源 IPv4/IPv6 CIDR（≤64，单项 ≤64 字符），由 `sshgw-proxy` 在认证前 fail-closed 强制执行（适用于 `LoadBalancer`、`NodePort` 及 `ClusterIP + proxyProtocol`）；为空表示不限制（受 `deniedCIDRs` 约束）。 |
| `spec.deniedCIDRs` | 空 | 网关级拒绝的客户端源 IPv4/IPv6 CIDR（≤64，单项 ≤64 字符），**优先于** `allowedCIDRs`，在连接极早期直接阻断恶意网段。 |
| `spec.rateLimit.enabled` | `false` | 是否启用 `sshgw-proxy` 内置 64 分片有界内存单 IP 建连频率限制（按 IPv4 `/32`、IPv6 `/64` 聚合；**不会自动豁免 `127.0.0.1/32` 或 `::1/128`**，如需豁免请显式加入 `ignoreIPs`；内置 `/healthz` 与 `/readyz` 使用独立管理端口，不受影响）。 |
| `spec.rateLimit.maxConnections` | `20` | 单 IP（IPv6 为 `/64`）在单个时间窗口内允许的最大新建连接数（1–10000）。 |
| `spec.rateLimit.window` | `1m` | 限流统计窗口时长（整秒，`1s`–`1h`）。 |
| `spec.rateLimit.maxTrackedIPs` | `8192` | 内存限流表最大追踪桶数上限（64–65536），超限时 O(K) 优先保留已限流桶并清理过期/低频项，防止随机 IP 洪水引发 OOM。 |
| `spec.rateLimit.ignoreIPs` | 空 | 豁免限流的 IP/CIDR 列表（≤64，单项 ≤64 字符；不会自动豁免回环地址 `127.0.0.1/32`、`::1/128`，如需豁免请显式添加）。 |
| `spec.extraHostKeySecretName` | 空 | 网关命名空间内附加主机密钥 `type: Opaque` Secret 名（DNS 子域名，≤253，不得为 `sshgw-identity`、主主机密钥 Secret 或其他 `SSHGateway` 持有的 `sshgw-*-hostkey` Secret，且**必须带有标签 `sshgw.scclabs.dev/host-key: "true"`**；缺失、无标签、跨网关归属或类型错误均返回统一错误以消除存在性/类型探测 Oracle）。支持标准非 Ed25519 键名 `ssh_host_ecdsa_key`、`ssh_host_rsa_key` 或 `ssh_host_key`。因 OpenSSH/Go `AddHostKey` 每种算法仅保留一把主机密钥，**必须使用与主 ed25519 密钥不同的算法（ECDSA 或 RSA）**；传入 ed25519 会被拒绝。密钥变化时数据面自动热重载并同步更新 `sshgw.scclabs.dev/hostkey-hash`。 |
| `spec.audit.enabled` | `false` | 是否启用会话录屏审计（按网关子目录隔离写入容器 `/var/log/sshgw/recordings/<gateway>`，通过 `--audit-gateway-subdir` 与 `os.Root` 沙箱隔离，同时采集 `stdout` 与 `stderr`，打开/写入失败或单会话录屏超过 `spec.audit.maxSessionSize`（默认 `64Mi`）时 fail-closed 拒绝/中止会话）。生产环境建议使用 PVC + `maxSessionSize`。 |
| `spec.audit.format` | `asciicast` | 录屏格式：`asciicast`（v2 `.cast`，带时间戳与窗口缩放，可用 `asciinema play` 回放）或 `typescript`（纯终端输出文本记录，不含 timing 文件）。 |
| `spec.audit.usernameAsSubdir` | `true` | 是否按客户端登录用户名创建子目录。 |
| `spec.audit.persistentVolumeClaimName` | 空 | 持久化录屏的 PVC 名（DNS 子域名，≤253）；多副本需 `ReadWriteMany` PVC。**CEL 校验**：启用时与 `emptyDir` 必须二选一。 |
| `spec.audit.emptyDir` | `false` | 使用节点磁盘 `emptyDir` 暂存录屏（适合配合日志采集或测试）。**CEL 校验**：启用时与 `persistentVolumeClaimName` 必须二选一。 |
| `spec.audit.emptyDirSizeLimit` | `256Mi` | `emptyDir: true` 时的容量上限（`Quantity`，CRD 默认 `256Mi`）。 |
| `spec.audit.maxSessionSize` | `64Mi` | 单会话录屏大小上限（`Quantity`，须为正整字节数且不超过 `int64` 上限，CRD 默认 `64Mi`，映射数据面 `--audit-max-session-bytes`）；超限时 fail-closed 中止会话并递增 `sshgw_proxy_audit_write_errors_total`。 |

### 容量、配额与上游连接复用

| 字段 | 默认值 | 说明 |
| --- | --- | --- |
| `spec.maxUsernamesPerNamespace` | 空（不限制） | 可选，≥1；限制单个命名空间在该网关下已接纳及保留的去重 SSH 用户名总数（按路由创建时间、`namespace`、`name` 确定性裁决；超限路由报 `Invalid` 且不保留用户名）。 |
| `spec.connectionLimits.maxConnections` | `4096` | 单 Pod 并发下游 TCP 连接上限（1–262144），渲染为 `--max-connections`。调高时需同步调高 `spec.resources.limits.memory`：每个空闲代理连接约 `128Ki`，大流量传输会话最高约 `512Ki`。 |
| `spec.connectionLimits.maxUnauthConnections` | `512` | 单 Pod 并发未认证握手上限（1–65536，不得超过 `maxConnections`）。 |
| `spec.connectionLimits.maxUnauthPerIP` | `32` | 单来源 IP（IPv4 `/32`、IPv6 `/64`）并发未认证握手上限（1–4096，不得超过 `maxUnauthConnections`）。 |
| `spec.connectionLimits.maxSessionsPerConnection` | `16` | 单条下游 SSH 连接上的并发 `session` 通道上限（1–256）。 |
| `spec.connectionLimits.maxForwardsPerConnection` | `32` | 单条下游 SSH 连接上的并发转发通道上限（1–256，涵盖本地/反向端口转发与 Agent 转发通道），渲染为 `--max-forwards-per-connection`。 |
| `spec.connectionLimits.maxReverseForwardsPerConnection` | `16` | 单条下游 SSH 连接上同时注册的反向端口转发监听上限（1–64），渲染为 `--max-reverse-forwards-per-connection`。 |
| `spec.upstreamMultiplexing.enabled` | `false` | 开启后，解析到相同后端地址、后端用户、固定主机公钥与网关身份密钥的会话共享已认证的上游 SSH 连接（只开 `session` 通道，上游主动通道一律拒绝，`hostkeys-00@openssh.com` 照常丢弃），适合 Git over SSH / Ansible 等高频短连接场景，可省去每次的上游 TCP + SSH 握手并避开后端 `sshd` 的 `MaxStartups` 限制。默认关闭以保持“每个客户端独占一条后端连接”的隔离语义（开启后后端日志中多个客户端会话共享同一条连接，`no-more-sessions@openssh.com` 仅在网关本地生效）。 |
| `spec.upstreamMultiplexing.maxSessionsPerConnection` | `8` | 单条共享上游连接承载的并发会话上限（1–64），需小于后端 `sshd` 的 `MaxSessions`（OpenSSH 默认 `10`）。 |
| `spec.upstreamMultiplexing.idleTimeout` | `60s` | 共享上游连接无会话持续该时长后关闭（`1s`–`1h`）。 |
| `spec.scaleProfile` | `Standard` | 路由分发模式：`Standard`（通过 ConfigMap 承载 `SSHGWBIN v1` / 紧凑分片）或 `Hyperscale`（通过控制器 Ed25519 签名二进制增量快照流分发，突破 24 MiB etcd 限制）。 |
| `spec.partition.index` | — | `Hyperscale` 分区裁剪模式下当前网关负责的从 0 开始的分区索引（`0 <= index < count`）。 |
| `spec.partition.count` | — | `Hyperscale` 分区裁剪模式下的总分区数（`>= 1`）。 |

## SSHRoute

命名空间作用域，简称 `sroute`。`kubectl get sshroute` 默认展示 `Endpoint`、`Accepted`、`Age` 列，`-o wide` 额外展示 `ResolvedRefs` 列。

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `spec.parentRefs` | 是（1–8） | `name` 为网关名（DNS 子域名，1–253）；`namespace`（DNS 标签 ≤63）省略时**默认取网关命名空间**；`sectionName`（DNS 标签 ≤63）省略时匹配全部监听器。重复的 `parentRefs` 自动去重。 |
| `spec.disabled` | 否（默认 `false`） | 为 `true` 时停用整条路由（`Accepted=False`，`Disabled`），从网关路由表中移除；仅当本地字段及跨命名空间授权有效时保留用户名占用权。 |
| `spec.expiresAt` | 否 | RFC3339 绝对过期时间（如 `2026-12-31T23:59:59Z`）。到期后自动失效（`Expired=True`、`Accepted=False/Expired`）并释放用户名。 |
| `spec.rules` | 是（1–16） | 一条启用规则对应一条路由转发条目（单规则预算上限 `64 KiB` / `MaxRuleBytes`）。 |
| `spec.rules[].matches` | 是（1–16） | `username` 为客户端登录名，匹配 `^[a-z_][a-z0-9_-]{0,31}$`，在同一网关内全局唯一（同一路由跨规则重复亦报 `UsernameConflict`）。 |
| `spec.rules[].disabled` | 否（默认 `false`） | 停用单条规则；若所有规则均停用则整条路由报 `Disabled`。 |
| `spec.rules[].requireHardwareKey` | 否（默认 `false`） | 为 `true` 时，该规则仅允许 FIDO2/U2F 硬件驻留公钥（`sk-ssh-ed25519@openssh.com`、`sk-ecdsa-sha2-nistp256@openssh.com`，底层默认强制校验 `flagUserPresence` 物理触摸位）；若包含普通软公钥则控制面置 `InvalidAuthorizedKeys` 且数据面双重 fail-closed 拒绝。 |
| `spec.rules[].forwarding` | 否（默认全部禁用） | 可选声明该路由规则请求的转发能力：`local`（`Disabled`\|`LoopbackOnly`）、`remote`（`Disabled`\|`LoopbackOnly`）、`agent`（`bool`）。实际生效策略始终与父 `SSHGateway.spec.forwarding` 取交集；热更新收紧权限时数据面自动吊销受影响的活跃转发连接。 |
| `spec.rules[].authorizedKeys` | 条件必填（≤64） | 内联 OpenSSH 公钥行（OpenAPI 模式校验每条不含 `\n`/`\r`；CEL 校验与 `authorizedKeysFrom` 至少设置一项）。禁止 options、证书、DSA 与不在 **2048–8192 位**范围内的 RSA。 |
| `spec.rules[].authorizedKeysFrom` | 条件必填（≤16） | 从**同命名空间** `ConfigMap`（推荐，配合默认零集群级 `Secret` RBAC 模式）或启用 `rbac.legacyClusterSecretRead=true`（`--legacy-cluster-secret-read`）时的 `type: Opaque` `Secret` 加载公钥（每项通过 `configMapRef` 或 `secretRef` **二选一**指定 `name`（DNS 子域名 ≤253）与可选 `key`，默认 `key: authorized_keys`；单键大小上限 `256 KiB`）。支持多行、`#` 注释与空行，同样严格校验公钥；单规则内联与外部去重后上限 `256` 把。**`secretRef` 禁止引用 `sshgw-identity` 或 `sshgw-*-hostkey`，且需要启用 `--legacy-cluster-secret-read` 并为 Secret 打上标签 `sshgw.scclabs.dev/authorized-keys: "true"`**（未启用该标志、未标注、缺失或无键均返回统一的 `AuthorizedKeysSourceNotFound` 错误以防 Secret Oracle）；`configMapRef` 未标注 `sshgw.scclabs.dev/authorized-keys: "true"` 时，缺失 ConfigMap、缺键及解析错误亦统一报 `AuthorizedKeysSourceNotFound`，**标注 `sshgw.scclabs.dev/authorized-keys: "true"` 的 `ConfigMap` 才在格式错误时报告详细 `InvalidAuthorizedKeys`**。 |
| `spec.rules[].allowedCIDRs` | 否（≤64，单项 ≤64 字符） | 允许的客户端源 IPv4/IPv6 CIDR，由原生 `sshgw-proxy`（`routes-00..31.dat`）在认证阶段实时 fail-closed 强制执行；为空表示不限制（受 `deniedCIDRs` 约束）。 |
| `spec.rules[].deniedCIDRs` | 否（≤64，单项 ≤64 字符） | 拒绝的客户端源 IPv4/IPv6 CIDR，**优先于** `allowedCIDRs`；与 `allowedCIDRs` 均要求网关保留真实客户端 IP（`externalTrafficPolicy: Local` 或 `proxyProtocol`）。 |
| `spec.rules[].backendRefs` | 是（恰好 1 个） | `name`（DNS 标签 ≤63）为后端 `Service` 名（**必须定义非空 `spec.selector`**，禁止无 selector 的 Service 与 `ExternalName` 以防跨命名空间 `Endpoints` SSRF；违反时报 `BackendNotFound` 且不保留用户名）；`namespace`（可选，DNS 标签 ≤63，默认同命名空间；**跨命名空间时需目标命名空间存在匹配的 `SSHReferenceGrant`**）；`port`（1–65535，CRD 默认 `22`）；`username` 为网关登录后端的账号（≤32，`^[a-z_][a-z0-9_-]{0,31}$`）；`hostKey` 为可选内联 OpenSSH 主机公钥行（≤16384）。 |

客户端以 `username` 登录网关，网关再以 `backendRefs[].username` 登录后端，两个账号可以不同。当父网关开启 `spec.autoWake.enabled=true` 时，为 `SSHRoute` 添加注解 `sshgw.scclabs.dev/auto-wake: "true"`（或 `devbox.scclabs.dev/auto-wake: "true"`）即可启用按需自动唤醒（未标注的路由默认不触发唤醒且优先走 ClusterIP 快路径）。

## SSHReferenceGrant

命名空间作用域，简称 `srg`。`kubectl get sshreferencegrant` 展示 `Age` 列。放置于**目标后端 `Service` 所在命名空间**，用于显式授权其他命名空间的 `SSHRoute` 跨命名空间引用后端：

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `spec.from` | 是（1–16） | 来源列表：`group`（必须为 `sshgw.scclabs.dev`）、`kind`（必须为 `SSHRoute`）、`namespace`（允许的来源命名空间，DNS 标签 1–63）。 |
| `spec.to` | 是（1–16） | 允许访问的目标列表：`group`（可选，必须为 `""`）、`kind`（必须为 `Service`）、`name`（可选，DNS 标签 ≤63；省略或留空表示允许本命名空间内全部 `Service`）、`usernames`（可选，≤64，匹配 SSH 用户名正则；省略或留空表示允许全部后端登录账号，建议显式限定以避免授予 `root`）、`ports`（可选，≤16，1–65535；省略或留空表示允许全部端口）。 |

示例：

```yaml
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHReferenceGrant
metadata:
  name: allow-demo-routes
  namespace: shared-backends
spec:
  from:
    - group: sshgw.scclabs.dev
      kind: SSHRoute
      namespace: demo
  to:
    - group: ""
      kind: Service
      name: app
      usernames:
        - app
      ports:
        - 22
```

## SSHAccessPolicy

命名空间作用域，简称 `sap`。`kubectl get sshaccesspolicy` 展示 `Mode`、`Allowed`、`Denied`、`Accepted`、`Age` 列。放置于**目标后端 `Service` 所在命名空间**，用于强制约束所有访问该命名空间后端 `Service`（包括同命名空间 `SSHRoute` 以及经 `SSHReferenceGrant` 跨命名空间引用的 `SSHRoute`）的客户端源 IP。

策略在数据面按 **网关级 CIDR ∧ 目标命名空间全部 `SSHAccessPolicy` ∧ 路由级 `SSHRouteRule` CIDR** 执行严格交集（AND）校验：租户在 `SSHRoute` 上只能进一步收紧、无法放宽命名空间级白名单。

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `spec.mode` | 否（默认 `AllowList`） | `AllowList`（显式白名单模式：若全部条目过期或列表为空，则 **fail-closed 拒绝一切连接**，绝不退化为公网放行）或 `DenyOnly`（仅执行 `deniedCIDRs`，**CEL 校验**：此时禁止配置 `allowedCIDRs`）。 |
| `spec.disabled` | 否（默认 `false`） | 为 `true` 时临时停用该策略（`Accepted=False`，`Disabled`）而不删除对象。 |
| `spec.targetServiceNames` | 否（≤64） | 可选限定仅作用于本命名空间内指定名称的后端 `Service`（DNS 标签 ≤63）；留空表示对本命名空间内**全部后端 `Service`** 生效。 |
| `spec.allowedCIDRs` | 否（≤64） | 允许的客户端源 IPv4/IPv6 CIDR 条目列表（仅 `AllowList` 模式）：每项含 `cidr`（≤64）、可选 `comment`（≤256）与可选 RFC3339 `expiresAt`（到期后自动失效并由控制器按最近到期时间自动触发重规划）。 |
| `spec.deniedCIDRs` | 否（≤64） | 拒绝的客户端源 IPv4/IPv6 CIDR 条目列表（**优先于** `allowedCIDRs`），同样支持可选 `comment` 与 `expiresAt`。 |

> **故障安全（Fail-Closed）保证**：若 `SSHAccessPolicy` 存在非法 CIDR 或非法字段，控制器将报告 `Accepted=False`（`InvalidCIDR`/`Invalid`）并在数据面对匹配后端强制 fail-closed（`NONE` 拒绝全部连接），防止配置笔误导致安全策略被静默绕过。

示例（固定办公网白名单 + 临时排障自动过期）：

```yaml
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHAccessPolicy
metadata:
  name: namespace-ip-whitelist
  namespace: demo
spec:
  mode: AllowList
  allowedCIDRs:
    - cidr: "203.0.113.0/24"
      comment: "办公网固定出口"
    - cidr: "198.51.100.8/32"
      comment: "临时排障自动失效"
      expiresAt: "2026-12-31T23:59:59Z"
  deniedCIDRs:
    - cidr: "203.0.113.99/32"
      comment: "异常出口封禁"
```

### `SSHAccessPolicy.status`

| 字段 | 说明 |
| --- | --- |
| `activeAllowedCIDRs` | 当前未过期且生效的去重 `allowedCIDRs` 数量。 |
| `activeDeniedCIDRs` | 当前未过期且生效的去重 `deniedCIDRs` 数量。 |
| `conditions` | `Accepted`（Reason：`Accepted`、`Disabled`、`InvalidCIDR`、`Invalid`）。 |

## 后端主机公钥（`hostKey` 与带标签 `ConfigMap` / `<service>-hostkey`）

网关对后端执行**纯公钥**主机密钥校验（**严禁使用私钥 PEM**，`ParseHostKey` 检测并拒绝 `-----BEGIN ... PRIVATE KEY-----`），支持两种方式：

1. **内联公钥（推荐，无需额外外部对象）**：直接在 `SSHRoute.spec.rules[].backendRefs[].hostKey` 填写 OpenSSH 主机公钥行（如 `ssh-ed25519 AAAAC3...`，支持多行多算法公钥）。
2. **目标命名空间带标签 `ConfigMap` / `<service>-hostkey`（回落）**：未填写 `hostKey` 时，控制器从**后端 Service 所在命名空间**读取主机公钥（跨命名空间时仅在 `SSHReferenceGrant` 放行后读取；默认零集群级 `Secret` RBAC 下推荐使用带标签 `sshgw.scclabs.dev/host-keys: "true"` 的 `ConfigMap`，兼容 `<name>-hostkey` Secret 需开启 `rbac.legacyClusterSecretRead=true`）：

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-hostkey
  labels:
    sshgw.scclabs.dev/host-keys: "true"
data:
  host_public_keys: |
    <OpenSSH 主机公钥行，仅接受公钥（Ed25519/ECDSA/RSA 2048–8192/SK-*）；严禁私钥 PEM>
```

缺失、缺少对应公钥键名（`host_public_keys` / `ssh_host_ed25519_key`）、传入私钥 PEM 或格式非法时，路由报 `HostKeyNotFound`（`ResolvedRefs=False`）。

> **多主机密钥算法后端支持与密码学基线**：原生 `sshgw-proxy` 在与后端 `sshd` 握手时，会根据该路由固定的 `hostKey` 公钥类型自动锁定 `HostKeyAlgorithms`（如 `ssh-ed25519` 或 `rsa-sha2-512,rsa-sha2-256`，已移除 SHA-1 `ssh-rsa`）。即使后端 `sshd` 同时配置了 ECDSA、RSA 与 Ed25519 多把主机密钥，网关也能精准协商匹配，不再发生算法错配。上下游连接均仅允许 `mlkem768x25519-sha256`/`curve25519-sha256`/`curve25519-sha256@libssh.org` KEX、AEAD 加密（`chacha20-poly1305`/`aes256-gcm`/`aes128-gcm`）与 EtM SHA-2 MAC（`hmac-sha2-256-etm`/`hmac-sha2-512-etm`），入站公钥认证仅接受 Ed25519、SHA-2 RSA（`rsa-sha2-512`/`rsa-sha2-256`）、ECDSA 与 SK 算法（禁用 `diffie-hellman-group14-sha1`、`ecdh-sha2-nistp*`、`hmac-sha1*`、非 EtM MAC、`ssh-rsa` SHA-1 与 `ssh-dss`）。

## 状态、指纹与条件

### `SSHGateway.status`

| 字段 | 说明 |
| --- | --- |
| `addresses` | `host:port` 列表；`spec.externalHost` 在首位，其后是 `LoadBalancer` 入口地址。网关配置非法被拒时清空（`ConfigTooLarge` 时保留当前在服地址）。 |
| `listeners[].attachedRoutes` | 该监听器上**已接受并生效**的路由数。 |
| `hostKeyFingerprint` | 网关主密钥 `sshgw-<gateway>-hostkey` 的 `SHA256:...` 指纹。 |
| `extraHostKeyFingerprint` | 附加主机密钥（`spec.extraHostKeySecretName`）的 `SHA256:...` 指纹。 |
| `identityPublicKeyFingerprint` | 当前活跃 `sshgw-identity` 公钥的 `SHA256:...` 指纹。 |
| `nextIdentityPublicKeyFingerprint` | 身份密钥轮换 `prepare` 阶段预生成公钥的 `SHA256:...` 指纹。 |
| `configShards` | 当前写入的路由表 `ConfigMap` 分片数（`1, 2, 4, 8, 16, 32`）。 |
| `configSizeBytes` | 路由表配置总字节数。 |
| `conditions` | `Accepted`、`Programmed`、`Ready`（`Ready=True` 表示至少 1 个可用副本）。 |

`SSHGateway` 常见异常 reason：`NotGatewayNamespace`（不在网关命名空间；若旧命名空间中遗留了曾创建的数据面 `Deployment`，也会被自动缩容到 0 以 fail-closed 停止服务）、`Invalid`（名称超长或配置项非法，如 `selector`、`externalHost`、`loadBalancerIP`、`loginGraceTime`、`idleTimeout`、`upstreamDialTimeout`、`scaleProfile`、`partition`、`bannerText`、`proxyProtocol`、`failToBan`、`audit.maxSessionSize`、`extraHostKeySecretName` 等）、`InvalidCIDR`、`ConfigTooLarge`（分片编码意外超出 32 × 768 KiB 上限；此时网关保持 `Accepted=True` 以及当前在服的 `Ready`/`Addresses`/指纹，仅将 `Programmed` 置为 `False`。常规的分片桶溢出只会以 `ConfigTooLarge` 拒绝最新创建的路由）。已在服网关被拒（`Accepted=False`）时控制器会将其数据面 `Deployment` 缩容到 0（fail-closed），修复或回滚 `--gateway-namespace` 后自动恢复。若已有主主机密钥或 `sshgw-identity` 私钥损坏，控制器绝不自动重建，而是置 `Programmed=False` 并发出 Warning 事件。

### `SSHRoute.status`

| 字段 | 说明 |
| --- | --- |
| `endpoint` | 首个可用父网关生成的 SSH URI（仅在 `Accepted=True` 且 `ResolvedRefs=True` 时生成；默认 22 端口省略 `:22`），如 `ssh://alice@ssh.example.com:2222`。 |
| `parents[]` | 每个去重后的父网关一条状态，含 `parentRef`、`controllerName`、`endpoint` 及条件列表（`Accepted`、`ResolvedRefs`，配置 `expiresAt` 时另含 `Expired`）。多规则路由中 `ResolvedRefs` 独立评估所有启用规则。 |

`SSHRoute` 常见 reason：`Accepted`、`NoMatchingParent`、`ParentNotAccepted`、`NotAllowedByListeners`、`Disabled`、`Expired`、`NotExpired`、`Invalid`、`InvalidAuthorizedKeys`、`InvalidCIDR`、`ConfigTooLarge`（单条规则超过 64 KiB `MaxRuleBytes`，或超出网关总容量 `MaxTotalConfigBytes`，或用户名所在分片桶已满——按创建时间拒绝最新路由）、`UsernameConflict`、`ResolvedRefs`、`RefNotPermitted`、`BackendNotFound`、`HostKeyNotFound`、`AuthorizedKeysSourceNotFound`。

常用查询：

```bash
kubectl -n sshgw-system get sshgateway main
kubectl -n sshgw-system get sshgateway main -o jsonpath='{.status.hostKeyFingerprint}{"\n"}'
kubectl -n demo get sshroute app-ssh -o jsonpath='{.status.endpoint}{"\n"}'
kubectl -n demo describe sshroute app-ssh
```
