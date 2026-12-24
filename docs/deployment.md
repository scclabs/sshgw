# 部署与配置

## 前置依赖

- **Kubernetes 1.30+ 集群**（用于 CRD CEL 准入校验，含 `isIP()`），除本算子自身 5 个 CRD 外无需其他集群 CRD。
- 后端工作负载由用户或集群工作负载自行提供：在同命名空间（或经目标命名空间 `SSHReferenceGrant` 授权的命名空间）中暴露 `sshd` 的 `Service`，提供后端主机**公钥**（内联在 `SSHRoute` 的 `backendRefs[].hostKey`，或通过后端命名空间带标签 `sshgw.scclabs.dev/host-keys: "true"` 的 `ConfigMap` / `<service>-hostkey` 提供的 OpenSSH 公钥；**严禁私钥 PEM**），且后端 `sshd` 信任 `sshgw-identity` 的 `ssh-publickey`（或 `authorized-publickeys`）。
- `LoadBalancer` 类型需要集群具备负载均衡实现（如云厂商 LB 或 MetalLB）；否则使用 `NodePort`/`ClusterIP` 并自行暴露。

## Helm 安装

Chart 以 OCI 制品发布：

```bash
helm install sshgw oci://ghcr.io/scclabs/charts/sshgw \
  --namespace sshgw-system --create-namespace
```

安装后确认控制器就绪且 5 个 CRD 已注册：

```bash
kubectl -n sshgw-system rollout status deploy/sshgw-controller-manager
kubectl get crd | grep sshgw.scclabs.dev
```

从源码目录部署本地镜像（支持 `host:port/repo:tag` 与 `repo@sha256:...` 摘要引用）：

```bash
make helm-deploy IMG=ghcr.io/scclabs/sshgw:dev   # 需要先 make docker-build docker-push
```

## Chart 参数

[`charts/sshgw/values.yaml`](../charts/sshgw/values.yaml) 完整参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `nameOverride` / `fullnameOverride` | `""` | 部分或完全覆盖 Chart 派生资源名前缀。 |
| `manager.enabled` | `true` | 是否安装控制器 Deployment、ServiceAccount、控制器 RBAC（`manager-role`/`leader-election-role`/`metrics-auth-role`/`metrics-reader`）、指标 Service、控制器 `ServiceMonitor`、控制器 PDB 与控制器 `NetworkPolicy`（不影响 CRD、`gatewayClass`、`rbac.helpers` 与 `prometheus.gatewayMonitor`）。 |
| `manager.replicas` | `1` | 控制器副本数；Chart 始终渲染 `--leader-elect`（滚动更新期间也会短暂并存两个副本），多副本时建议开启 `manager.pdb.enabled=true`。 |
| `manager.image.repository` | `ghcr.io/scclabs/sshgw` | 控制器镜像。 |
| `manager.image.tag` | `""`（回落到 `Chart.appVersion`） | 镜像 tag（当 `repository` 含 `@sha256:` 摘要时忽略）。 |
| `manager.image.pullPolicy` | `IfNotPresent` | 拉取策略。 |
| `manager.args` | `[]` | 追加到控制器的参数（经 `tpl` 渲染并自动加引号；位于自动生成的参数之后，可用于覆盖标志）。`--leader-elect` 始终自动渲染，覆盖本列表不会再丢失 Leader 选举；仅本地调试可传入 `--leader-elect=false` 关闭。 |
| `manager.gatewayMaxConcurrentReconciles` | `4` | `SSHGateway` 控制器最大并发调谐数，渲染为 `--gateway-max-concurrent-reconciles`。 |
| `manager.maxConcurrentReconciles` | `8` | `SSHRoute` 控制器最大并发调谐数，渲染为 `--max-concurrent-reconciles`。 |
| `manager.kubeAPIQPS` / `manager.kubeAPIBurst` | `50` / `100` | Kubernetes API 客户端 QPS 与突发上限，渲染为 `--kube-api-qps` 与 `--kube-api-burst`。 |
| `manager.healthProbe.port` | `8081` | 健康检查端口（`/healthz`、`/readyz`）。 |
| `manager.imagePullSecrets` | `[]` | 控制器镜像拉取 Secret 列表。 |
| `manager.resources` | `10m/64Mi` → `500m/128Mi` | 资源请求/限制（万级路由集群建议将内存上限调高至 `256Mi`–`512Mi`）。 |
| `manager.pdb.enabled` / `minAvailable` / `maxUnavailable` | `false` / 默认 `1` / 空 | 是否为控制器 Deployment 创建 `PodDisruptionBudget`（`minAvailable` 与 `maxUnavailable` 互斥，两者均未设时默认 `minAvailable: 1`）。 |
| `manager.podSecurityContext` / `manager.securityContext` | 非 root（UID/GID `65532`）、`RuntimeDefault` seccomp、`enableServiceLinks: false`；丢弃全部 capability、只读根文件系统 | 安全上下文。 |
| `manager.strategy` | 空（Kubernetes 默认） | 控制器 Deployment 升级策略。 |
| `manager.affinity` / `nodeSelector` / `tolerations` / `topologySpreadConstraints` / `priorityClassName` | 空 | 调度相关。 |
| `manager.terminationGracePeriodSeconds` | `10` | 控制器优雅退出时间。 |
| `manager.extraVolumes` / `manager.extraVolumeMounts` | `[]` | 控制器 Pod 附加卷与挂载。 |
| `manager.labels` / `manager.annotations` | 空 | 控制器 Deployment 自定义标签与注解（保留核心受管标签）。 |
| `manager.pod.labels` / `manager.pod.annotations` | 空 | 控制器 Pod 模板自定义标签与注解。 |
| `gateway.namespace` | `""`（跟随 `.Release.Namespace`） | `SSHGateway` 与 `sshgw-identity` 所在命名空间，渲染为 `--gateway-namespace`。 |
| `gateway.image` | `""`（默认跟随 `manager.image`） | 每个网关运行的 `sshgw-proxy` 镜像，渲染为 `--gateway-image`。留空时自动复用 `manager.image`（镜像同时内置 `/manager` 与独立 `/sshgw-proxy` 二进制）；也可显式指向通过 `docker build --target proxy` 构建的独立零 `k8s.io/*` 依赖极简 `sshgw-proxy` 镜像。 |
| `gatewayClass.create` / `name` / `description` | `false` / `sshgw` / 说明 | 是否由 Chart 创建默认 `SSHGatewayClass`（CRD 已存在或升级时按需开启；`rbac.namespaced=true` 时自动跳过；新建 `SSHGateway` 亦可省略 `spec.gatewayClassName`）。 |
| `rbac.namespaced` | `false` | `false` 时创建最小权限分离的 `ClusterRole`（默认**零集群级 `Secret` 权限**，仅全局只读 `Namespace`/`Service`/`ConfigMap` 与 5 个 CRD、写状态子资源、`create;patch` `events` 与 `events.k8s.io/events`，默认**不授予**集群级 `apps/deployments` 或 `apps/deployments/scale` 权限）+ 仅限 `gateway.namespace` 的写权限 `Role`（管理网关 `Deployment`/`Service`/`ConfigMap`/`PodDisruptionBudget`/`NetworkPolicy`，不包含 `pods` 权限，对 `Secret` 仅授予 `create;get;list;patch;update;watch`，**不授予 `delete`**，且 `leader-election-role` 仅操作 `coordination.k8s.io/leases` 而不授予 `configmaps`）；`true` 时仅在 `gateway.namespace` 创建单命名空间 `Role`/`RoleBinding`，自动向控制器传入 `--watch-namespace=<gateway.namespace>`，关闭集群级 `SSHGatewayClass` 与 `Namespace` Watch 并跳过 `gatewayClass.create` 与 `sshgatewayclass` 角色。**注意：单命名空间模式下 `SSHGateway` 必须省略 `spec.gatewayClassName`（指定非空类名将被忽略），且不支持 `allowedRoutes.namespaces.from: Selector`。** 若安装者无集群级 RBAC 权限，还需同时设置 `metrics.secure=false` 或 `metrics.enabled=false`（否则 `metrics-auth-role` 会为 `TokenReview`/`SubjectAccessReview` 创建集群级 `ClusterRole`）及 `crd.enabled=false`（由集群管理员预先安装 CRD）。 |
| `rbac.legacyClusterSecretRead` | `false` | 兼容迁移开关：默认 `false` 保持**零集群级 `Secret` 读权限**（公钥请使用内联字段或带标签 `ConfigMap`）。仅在迁移窗口期设为 `true` 时，才会在 `ClusterRole` 中授予 `secrets` `get;list;watch` 并向控制器传入 `--legacy-cluster-secret-read`。 |
| `rbac.allowOutOfNamespaceSuspend` | `false` | 当且仅当设为 `true`（且 `rbac.namespaced=false`）时，在 `ClusterRole` 中额外授予 `apps/deployments` `get` 与 `apps/deployments/scale` `update`，用于在切换 `gateway.namespace` 后自动把旧命名空间遗留网关缩容到 0；默认为 `false`（遇到 403 Forbidden 时记录 Warning 日志并洁净将旧网关标为 `Accepted=False`）。 |
| `rbac.helpers.enabled` | `false` | 安装 5 个 CRD（`sshgatewayclass`/`sshgateway`/`sshroute`/`sshreferencegrant`/`sshaccesspolicy`）的 admin/editor/viewer 便捷角色（`rbac.namespaced=true` 时跳过集群级 `sshgatewayclass` 角色）。 |
| `serviceAccount.enabled` / `name` / `labels` / `annotations` | `true` / 生成 / 空 / 空 | 控制器 ServiceAccount 配置（`enabled=false` 时需显式设置 `name`）。 |
| `crd.enabled` | `true` | 随 Chart 安装 CRD。 |
| `crd.keep` | `true` | 卸载时保留 CRD（避免级联删除所有 CR）。 |
| `metrics.enabled` | `true` | 是否开启控制器 `/metrics`；关闭时以 `--metrics-bind-address=0` 启动。 |
| `metrics.port` | `8443` | 控制器指标端口（HTTPS）。 |
| `metrics.secure` | `true` | `true` 时 HTTPS + authn/authz；`false` 时渲染 `--metrics-secure=false`。 |
| `metrics.tlsSecretName` | `""` | 可选，挂载已有 TLS Secret（含 `tls.crt`/`tls.key` 供控制器 HTTPS 服务使用；开启 `prometheus.enabled=true` 时还需 `ca.crt` 供 ServiceMonitor 做服务端 CA 校验，Prometheus 不读取 `tls.key`）；留空时由 controller-runtime 生成自签名证书。 |
| `prometheus.enabled` | `false` | 安装控制器 `ServiceMonitor`（需 `metrics.enabled=true` 与 prometheus-operator）；安全模式下采用 Bearer Token 鉴权 + CA 校验（不启用 mTLS 客户端证书）。**注意：`metrics.secure=true` 时需将 Prometheus 使用的 ServiceAccount 通过 `ClusterRoleBinding` 绑定到 Chart 创建的 `<release>-metrics-reader` ClusterRole（授予 `/metrics` `get` 权限），否则抓取将返回 `403 Forbidden`。** |
| `prometheus.interval` / `labels` / `annotations` | 空 | 控制器 `ServiceMonitor` 的抓取周期、附加标签与注解。 |
| `prometheus.gatewayMonitor.enabled` | `false` | 在 `gateway.namespace` 安装数据面 `ServiceMonitor`，自动选择 `app.kubernetes.io/managed-by: sshgw` 与 `app.kubernetes.io/component: ssh-gateway-metrics` 的 `sshgw-<gateway>-metrics` Service 并抓取 `metrics` 端口 `/metrics`（配合 `SSHGateway.spec.metrics.enabled=true`）。 |
| `prometheus.gatewayMonitor.interval` / `labels` / `annotations` | 空 | 数据面 `ServiceMonitor` 的抓取周期、附加标签与注解。 |
| `snapshot.enabled` / `snapshot.port` | `false` / `9443` | 可选 `Hyperscale` 模式签名二进制快照端口（开启 `networkPolicy.enabled=true` 时放行来自 `gateway.namespace` 的入站 TCP 流量，并向控制器注入 `SSHGW_SNAPSHOT_SERVICE_HOST` 服务域名）。 |
| `snapshot.tlsSecretName` | `""` | 可选快照服务 HTTPS TLS Secret 名（含 `tls.crt` 与 `tls.key`，每次 TLS 握手按需热重载）。 |
| `snapshot.authTokenSecretName` | `""` | 可选快照服务静态 Bearer Token Secret 名（含非空键 `token`，支持零重启轮换；为空文件时启动 fail-closed 报错）。 |
| `snapshot.tokenReviewAuth` | `false` | 是否通过限定在 `gateway.namespace` 的 Kubernetes `TokenReview` 校验 `/v1/gateways/*` 请求（启用时自动渲染 `tokenreviews` `create` RBAC）。 |
| `networkPolicy.enabled` | `false` | 限制控制器 Pod 的双向流量：Ingress 放行健康探针端口（`manager.healthProbe.port`，默认 `8081`）、`metrics.enabled=true` 时放行带 `metrics: enabled` 标签命名空间访问指标端口（默认 `8443`），以及 `snapshot.enabled=true` 时放行 `gateway.namespace` 访问快照端口；Egress **严格仅放行** DNS（`53,5353/UDP,TCP`）与 `kube-apiserver`（`443/TCP`、`6443/TCP`）。网关数据面 `NetworkPolicy` 由 `SSHGateway.spec.networkPolicy` 独立控制。 |

> **Kustomize 清单说明**：`config/rbac/`、`config/network-policy/` 与 Helm Chart 默认保持一致的最小权限分离与加固策略（只读 `ClusterRole` 且默认不授予集群级 `apps/deployments` 或 `deployments/scale` 权限 + 仅限控制器命名空间的写权限 `Role`/`RoleBinding` 且不授予 `secrets` 的 `delete`、`leader-election-role` 仅授予 `leases`、控制器 `NetworkPolicy` 同时放行 `8081` 健康探针与 `8443` 指标端口），并同步包含全部 5 个 CRD（含 `sshreferencegrant` 与 `sshaccesspolicy`）的 admin/editor/viewer 便捷角色。

## 监控与 Prometheus 指标

### 控制面指标（Controller Manager）

通过控制器 `/metrics`（`metrics.enabled=true`，可选开启 `prometheus.enabled=true`）暴露：

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `sshgw_routes_total` | Gauge | `gateway`, `status` (`accepted`\|`unresolved`\|`rejected`) | 各网关不同状态的路由数量。 |
| `sshgw_gateway_routes` | Gauge | `gateway` | 网关当前生效的路由条目数量（从旧指标 `sshgw_gateway_pipes` 迁移）。 |
| `sshgw_gateway_ready` | Gauge | `gateway` | 网关就绪状态（`1` 就绪，`0` 未就绪或被拒）。 |
| `sshgw_gateway_config_bytes` | Gauge | `gateway` | 网关路由表配置总字节数。 |
| `sshgw_gateway_config_shards` | Gauge | `gateway` | 网关路由表 `ConfigMap` 分片数。 |
| `sshgw_gateway_plan_duration_seconds` | Histogram | `gateway` | 单次网关路由规划耗时。 |

删除 `SSHGateway` 或切换归属控制器时自动清理该网关对应的所有指标时间序列。

### 数据面指标（SSHGateway / `sshgw-proxy`）

在 `SSHGateway.spec.metrics.enabled=true` 时，原生 `sshgw-proxy` 通过内置零锁原生 OpenMetrics 输出器（无需 `prometheus/client_golang`）启动低基数 `/metrics` HTTP 服务并创建内部 `ClusterIP` Service `sshgw-<gateway>-metrics`（Pod 同时注入 `prometheus.io/scrape=true`、`prometheus.io/port`、`prometheus.io/path=/metrics` 注解；Prometheus Operator 可开启 Chart 的 `prometheus.gatewayMonitor.enabled=true` 自动抓取）。所有指标严格避免将客户端 IP 或临时端口作为标签，杜绝基数爆炸：

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `sshgw_proxy_active_connections` | Gauge | — | 当前打开的下游 TCP 连接数。 |
| `sshgw_proxy_active_sessions` | Gauge | — | 当前已认证的活跃 SSH 会话数。 |
| `sshgw_proxy_active_forwards` | Gauge | — | 当前活跃的转发通道数（本地 `direct-tcpip`、反向 `forwarded-tcpip` 与 `auth-agent@openssh.com` 合计）。 |
| `sshgw_proxy_forwards_total` | Counter | `result` | 按结果分类的转发通道与全局请求总数（`local_accepted`/`local_rejected`/`remote_accepted`/`remote_rejected`/`agent_accepted`/`agent_rejected`/`limit_exceeded`）。 |
| `sshgw_proxy_connections_total` | Counter | `result` | 按准入结果分类的下游 TCP 连接总数（`accepted`/`proxy_protocol_rejected`/`gateway_cidr_denied`/`failtoban_denied`/`rate_limited`/`max_connections`/`max_unauth_connections`/`max_unauth_per_ip`/`not_ready`/`draining`/`invalid_remote_addr`）。 |
| `sshgw_proxy_auth_total` | Counter | `result` | 按结果分类的 SSH 公钥认证评估总数（`success`/`key_mismatch`/`hardware_key_required`/`route_not_found`/`gateway_cidr_denied`/`policy_denied`/`route_cidr_denied`/`cert_rejected`/`config_not_ready`/`handshake_error`）。 |
| `sshgw_proxy_upstream_errors_total` | Counter | `reason` | 按原因分类的上游后端连接/握手错误总数（`dial_failed`/`hostkey_mismatch`/`auth_failed`/`handshake_failed`/`identity_missing`/`hostkey_missing`）。 |
| `sshgw_proxy_config_ready` | Gauge | — | 路由分片、主机密钥与身份密钥是否已就绪（`1` 就绪，`0` 未就绪）。 |
| `sshgw_proxy_config_routes` | Gauge | — | 当前生效快照中的已编译路由总数。 |
| `sshgw_proxy_config_shards` | Gauge | — | 当前生效快照中的配置分片数。 |
| `sshgw_proxy_config_reload_errors_total` | Counter | — | 路由分片重载错误或瞬时多分片同步漂移次数。 |
| `sshgw_proxy_audit_write_errors_total` | Counter | — | 审计会话录屏文件创建、写入失败或单会话录屏超过 `spec.audit.maxSessionSize`（默认 `64Mi`，`--audit-max-session-bytes`）触发 fail-closed 拒绝/中止会话的累计次数。 |
| `sshgw_proxy_idle_timeouts_total` | Counter | — | 因超过 `spec.idleTimeout`（`--idle-timeout`）被主动关闭的空闲已认证 SSH 连接总数。 |
| `sshgw_proxy_max_session_duration_timeouts_total` | Counter | — | 因达到 `spec.maxSessionDuration`（`--max-session-duration`）硬性最长存活时长被强制关闭的已认证 SSH 连接总数。 |
| `sshgw_proxy_revoked_sessions_total` | Counter | — | 因授权变更、路由摘除、CIDR 策略收敛、会话到期或身份密钥轮换被主动吊销关闭的活跃 SSH 连接总数。 |
| `sshgw_proxy_user_session_limit_rejects_total` | Counter | — | 因超出 `spec.maxConcurrentSessionsPerUser`（`--max-concurrent-sessions-per-user`）单用户并发连接上限被拒绝的已认证 SSH 连接总数。 |
| `sshgw_proxy_handshake_duration_seconds` | Histogram | — | 下游 SSH 握手与公钥认证耗时分布（秒）。 |
| `sshgw_proxy_upstream_pool_connections` | Gauge | — | 上游连接复用池（`spec.upstreamMultiplexing.enabled=true`）当前持有的共享上游 SSH 连接数。 |
| `sshgw_proxy_upstream_session_opens_total` | Counter | `mode` | 复用模式下打开的上游会话通道数，按 `dialed`（新建上游连接）/`reused`（复用已有连接）区分。 |

> **安全配置提示**：`sshgw-proxy` 默认强制执行加固 SSH 密码学套件（KEX 仅允许 `mlkem768x25519-sha256`、`curve25519-sha256`、`curve25519-sha256@libssh.org`；加密仅允许 `chacha20-poly1305@openssh.com`、`aes256-gcm@openssh.com`、`aes128-gcm@openssh.com`；MAC 仅允许 `hmac-sha2-256-etm@openssh.com`、`hmac-sha2-512-etm@openssh.com`；入站公钥认证仅允许 Ed25519、SHA-2 RSA `rsa-sha2-512`/`rsa-sha2-256`、ECDSA 与 SK 算法；后端 RSA `HostKeyAlgorithms` 锁定为 `rsa-sha2-512,rsa-sha2-256`，不再接受 `group14-sha1`、`ecdh-sha2-nistp*`、`hmac-sha1*`、非 EtM MAC、`ssh-rsa` SHA-1 与 `ssh-dss`）。生产环境建议保持中性 `spec.bannerText`（避免暴露集群或网关名称），按需设置 `spec.idleTimeout`（`10s`–`24h`），开启审计录屏时使用 PVC（`persistentVolumeClaimName`）并配置 `spec.audit.maxSessionSize`。

## 控制器参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--gateway-namespace` | `sshgw-system` | `SSHGateway` 与 `sshgw-identity` 所在命名空间（不可为空，为空时启动即报错退出）。Chart 中由 `gateway.namespace` 渲染（默认 `.Release.Namespace`）。 |
| `--gateway-image` | `SSHGW_GATEWAY_IMAGE` 或 `ghcr.io/scclabs/sshgw:0.7.1` | 网关数据面 `sshgw-proxy` 使用的镜像；Chart 中由 `gateway.image` 渲染（留空自动跟随 `manager.image`）。若传入 `:latest` 或未指定 tag/digest 会输出启动 Warning 日志。 |
| `--watch-namespace` | `""`（集群范围） | 非空时启用单命名空间隔离模式：所有缓存与调谐限定在该命名空间及 `--gateway-namespace`，关闭 `SSHGatewayClass` 与 `Namespace` Watch；指向未监听命名空间的 `parentRefs`/`backendRefs` 直接返回 `NoMatchingParent`/`RefNotPermitted` 而不查询集群。**注意：此模式下 `SSHGateway` 必须省略 `spec.gatewayClassName`（指定非空类名将被忽略），且不支持 `allowedRoutes.namespaces.from: Selector`。** Chart 在 `rbac.namespaced=true` 时自动设为 `gateway.namespace`。 |
| `--gateway-max-concurrent-reconciles` | `4` | `SSHGateway` 控制器最大并发调谐数（Chart 由 `manager.gatewayMaxConcurrentReconciles` 渲染）。 |
| `--max-concurrent-reconciles` | `8` | `SSHRoute` 控制器最大并发调谐数（Chart 由 `manager.maxConcurrentReconciles` 渲染）。 |
| `--leader-elect` | `false` | 启用 Leader 选举（租约 `sshgw.scclabs.dev`）。Chart 默认启用。 |
| `--metrics-bind-address` | `0` | 指标监听地址；`0` 表示关闭。Chart 在 `metrics.enabled=true` 时设为 `:8443`。 |
| `--metrics-secure` | `true` | 指标端点是否启用 HTTPS 与 authn/authz。 |
| `--metrics-cert-path` / `--metrics-cert-name` / `--metrics-cert-key` | 空 / `tls.crt` / `tls.key` | 指标服务证书；留空时使用自签名证书（不建议生产）。 |
| `--health-probe-bind-address` | `:8081` | `/healthz`、`/readyz` 监听地址。 |
| `--enable-http2` | `false` | 是否启用 HTTP/2（默认关闭以规避已知 TLS 漏洞）。 |
| `--kube-api-qps` | `50` | Kubernetes API 客户端 QPS 上限（Chart 由 `manager.kubeAPIQPS` 渲染）。 |
| `--kube-api-burst` | `100` | Kubernetes API 客户端突发上限（Chart 由 `manager.kubeAPIBurst` 渲染）。 |
| `--legacy-cluster-secret-read` | `false` | 允许在迁移过渡期读取集群中带 `sshgw.scclabs.dev/authorized-keys=true` 标签的跨命名空间 `Secret`（Chart 由 `rbac.legacyClusterSecretRead` 渲染）。 |
| `--snapshot-bind-address` | `""`（禁用） | `Hyperscale` 模式签名二进制快照 HTTP(S) 监听地址（Chart 在 `snapshot.enabled=true` 时设为 `:9443`）。 |
| `--snapshot-tls-cert-file` / `--snapshot-tls-key-file` | `""` | 快照服务 TLS 证书与私钥路径（需成对配置，支持热更新）。 |
| `--snapshot-auth-token-file` | `""` | 快照服务静态 Bearer Token 文件路径（非空，支持热重载）。 |
| `--snapshot-token-review-auth` | `false` | 对 `/v1/gateways/*` 启用限定在 `--gateway-namespace` 的 Kubernetes `TokenReview` 鉴权。 |

## 数据面参数（`sshgw-proxy`）

独立二进制 `/sshgw-proxy`（以及兼容入口 `/manager proxy`）接受以下关键命令行标志（由控制器根据 `SSHGateway` CR 自动渲染）：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--listen-addr` | `:2222` | SSH 服务监听地址（来自 `spec.listeners[0].port`）。 |
| `--probe-addr` | `:18081` | 专用 HTTP `/healthz` 与 `/readyz` 探针端口。 |
| `--metrics-addr` | `""` | 可选原生 OpenMetrics `/metrics` 监听地址（由 `spec.metrics` 控制）。 |
| `--config-dir` | `/etc/sshgw/config` | `SSHGWBIN v1` / 紧凑分片挂载目录（`inotify`/`kqueue` 事件驱动零轮询热加载）。 |
| `--host-key-dir` | `/etc/sshgw/hostkeys` | 网关主机私钥目录。 |
| `--identity-key` | `/etc/sshgw/identity/ssh-privatekey` | 网关后端登录身份私钥路径。 |
| `--login-grace-time` | `30s` | 下游 SSH 握手与公钥认证宽限期（来自 `spec.loginGraceTime`）。 |
| `--upstream-dial-timeout` | `10s` | 上游后端 TCP 拨号与 SSH 握手超时上限（`1s`–`60s`，来自 `spec.upstreamDialTimeout`）。 |
| `--auto-wake-url` | `""`（禁用） | 按需唤醒挂起上游后端的服务基础 URL（来自 `spec.autoWake.url`）。 |
| `--auto-wake-token-file` | `""` | 按需唤醒服务 Bearer Token 只读挂载文件路径（来自 `spec.autoWake.authTokenSecretName`，支持热轮换）。 |
| `--auto-wake-timeout` | `150s` | 按需唤醒请求及等待后端就绪的总超时上限（`1s`–`300s`，来自 `spec.autoWake.timeout`）。 |
| `--auto-wake-max-concurrent` | `64` | 单代理进程并发上游唤醒请求上限（同目标连接单飞合并）。 |
| `--shutdown-drain-timeout` | `290s` | `SIGTERM`/`SIGINT` 后存量 SSH 会话优雅排水超时上限。 |
| `--idle-timeout` | `0`（禁用） | 已认证会话无活动超时时间（来自 `spec.idleTimeout`）。 |
| `--forwarding-local` | `disabled` | 网关级本地端口转发（`direct-tcpip`）策略上限：`disabled` 或 `loopback-only`（来自 `spec.forwarding.local`）。 |
| `--forwarding-remote` | `disabled` | 网关级反向端口转发（`tcpip-forward` / `forwarded-tcpip`）策略上限：`disabled` 或 `loopback-only`（来自 `spec.forwarding.remote`）。 |
| `--forwarding-agent` | `false` | 网关级 SSH Agent 转发（`auth-agent-req@openssh.com` / `auth-agent@openssh.com`）上限开关（来自 `spec.forwarding.agent`）。 |
| `--max-forwards-per-connection` | `32` | 单条下游 SSH 连接允许的最大并发转发通道数（1–256，来自 `spec.connectionLimits.maxForwardsPerConnection`）。 |
| `--max-reverse-forwards-per-connection` | `16` | 单条下游 SSH 连接允许的最大并发反向转发监听端口数（1–64，来自 `spec.connectionLimits.maxReverseForwardsPerConnection`）。 |
| `--failtoban-max-tracked-ips` | `16384` | `FailToBan` 追踪源 IP 的最大有界桶数。 |
| `--log-format` | `json` | 结构化日志输出格式（`json` 或 `text`，基于标准库 `log/slog`）。 |

## 本地开发部署

```bash
make helm-lint                       # helm lint + 默认/单命名空间/可选参数渲染校验
make verify-crd-sync                 # 校验 CRD 生成物与 Helm Chart 同步
make run                             # 用当前 kubeconfig 在本地跑控制器
make install                         # 仅安装 CRD 到 ~/.kube/config 指向的集群（支持 KUBECONTEXT=）
```
