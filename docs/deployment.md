# 部署与配置

## 前置依赖

- Kubernetes 1.25+ 集群（用于 CRD CEL 准入校验），除本算子自身 4 个 CRD 外无需其他集群 CRD。
- 后端工作负载由上层平台或用户自行提供：在同命名空间（或经目标命名空间 `SSHReferenceGrant` 授权的命名空间）中暴露 `sshd` 的 `Service`，提供后端主机公钥（内联在 `SSHRoute` 的 `backendRefs[].hostKey`，或通过后端命名空间的 `<service>-hostkey` Secret 的 `ssh_host_ed25519_key` 提供），且后端 `sshd` 信任 `sshgw-identity` 的 `ssh-publickey`（或 `authorized-publickeys`）。
- `LoadBalancer` 类型需要集群具备负载均衡实现（如云厂商 LB 或 MetalLB）；否则使用 `NodePort`/`ClusterIP` 并自行暴露。

## Helm 安装

Chart 以 OCI 制品发布：

```bash
helm install sshgw oci://ghcr.io/scclabs/charts/sshgw \
  --version 0.6.1 \
  --namespace sshgw-system --create-namespace
```

安装后确认控制器就绪且 4 个 CRD 已注册：

```bash
kubectl -n sshgw-system rollout status deploy/sshgw-controller-manager
kubectl get crd | grep sshgw.scclabs.dev
```

从源码目录部署本地镜像：

```bash
make helm-deploy IMG=ghcr.io/scclabs/sshgw:dev   # 需要先 make docker-build docker-push
```

## Chart 参数

[`charts/sshgw/values.yaml`](../charts/sshgw/values.yaml) 参数：

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `manager.enabled` | `true` | 是否安装控制器 Deployment/RBAC。 |
| `manager.replicas` | `1` | 控制器副本数；多副本需保留 `--leader-elect`。 |
| `manager.image.repository` | `ghcr.io/scclabs/sshgw` | 控制器镜像。 |
| `manager.image.tag` | `""`（回落到 `Chart.appVersion`） | 镜像 tag。 |
| `manager.image.pullPolicy` | `IfNotPresent` | 拉取策略。 |
| `manager.args` | `["--leader-elect"]` | 追加到控制器的参数（支持 `tpl`）。 |
| `manager.healthProbe.port` | `8081` | 健康检查端口（`/healthz`、`/readyz`）。 |
| `manager.resources` | `10m/64Mi` → `500m/128Mi` | 资源请求/限制。 |
| `manager.podSecurityContext` / `manager.securityContext` | 非 root、`RuntimeDefault` seccomp；丢弃全部 capability、只读根文件系统 | 安全上下文。 |
| `manager.affinity` / `nodeSelector` / `tolerations` / `topologySpreadConstraints` / `priorityClassName` | 空 | 调度相关。 |
| `manager.terminationGracePeriodSeconds` | `10` | 控制器优雅退出时间。 |
| `manager.extraVolumes` / `manager.extraVolumeMounts` | `[]` | 控制器 Pod 附加卷与挂载。 |
| `gateway.namespace` | `""`（跟随 `.Release.Namespace`） | `SSHGateway` 与 `sshgw-identity` 所在命名空间，渲染为 `--gateway-namespace`。 |
| `gateway.image` | `ghcr.io/tg123/sshpiperd:full-v1.6.3` | 每个网关运行的 sshpiper 镜像，渲染为 `--gateway-image`。必须是包含 `yaml`/`metrics`/`failtoban` 插件的 `full` 变体。 |
| `gatewayClass.create` / `name` / `description` | `false` / `sshgw` / 说明 | 是否由 Chart 创建默认 `SSHGatewayClass`（CRD 已存在或升级时按需开启；新建 `SSHGateway` 亦可省略 `spec.gatewayClassName`）。 |
| `rbac.namespaced` | `false` | `false` 时创建只读 `ClusterRole`（全局读 `Namespace`/`Service`/`Secret`/`ConfigMap` 与 4 个 CRD、写状态子资源、创建/更新 `events` 与 `events.k8s.io/events`）+ 仅限 `gateway.namespace` 的写权限 `Role`（管理网关 `Deployment`/`Service`/`ConfigMap`/`Secret`/`PodDisruptionBudget`/`NetworkPolicy`）；`true` 时仅在 Release 命名空间创建包含全部所需权限的 `Role`（仅当网关与所有路由/后端/授权均在同一命名空间且不使用 `from: Selector` 时可用）。 |
| `rbac.helpers.enabled` | `false` | 安装 4 个 CRD（`sshgatewayclass`/`sshgateway`/`sshroute`/`sshreferencegrant`）的 admin/editor/viewer 便捷角色。 |
| `serviceAccount.enabled` / `name` | `true` / 生成 | 控制器 ServiceAccount。 |
| `crd.enabled` | `true` | 随 Chart 安装 CRD。 |
| `crd.keep` | `true` | 卸载时保留 CRD（避免级联删除所有 CR）。 |
| `metrics.enabled` | `true` | 是否开启控制器 `/metrics`；关闭时以 `--metrics-bind-address=0` 启动。 |
| `metrics.port` | `8443` | 控制器指标端口（HTTPS）。 |
| `metrics.secure` | `true` | `true` 时 HTTPS + authn/authz；`false` 时渲染 `--metrics-secure=false`。 |
| `metrics.tlsSecretName` | `""` | 可选，挂载已有 TLS Secret（含 `tls.crt`/`tls.key`，ServiceMonitor 校验需 `ca.crt`）供控制器指标服务端使用；留空时由 controller-runtime 生成自签名证书。 |
| `prometheus.enabled` | `false` | 安装控制器 `ServiceMonitor`（需 prometheus-operator）。 |
| `prometheus.labels` / `annotations` | 空 | 控制器 `ServiceMonitor` 的附加标签与注解。 |
| `prometheus.gatewayMonitor.enabled` | `false` | 在 `gateway.namespace` 安装数据面 `ServiceMonitor`，自动选择 `app.kubernetes.io/managed-by: sshgw` 与 `app.kubernetes.io/component: ssh-gateway-metrics` 的 `sshgw-<gateway>-metrics` Service 并抓取 `metrics` 端口 `/metrics`（配合 `SSHGateway.spec.metrics.enabled=true`）。 |
| `prometheus.gatewayMonitor.interval` / `labels` / `annotations` | 空 | 数据面 `ServiceMonitor` 的抓取周期、附加标签与注解。 |
| `networkPolicy.enabled` | `false` | 限制到控制器的入站流量（仅指标端口）。网关数据面 `NetworkPolicy` 由 `SSHGateway.spec.networkPolicy` 独立控制。 |

## 监控与 Prometheus 指标

### 控制面指标（Controller Manager）

通过控制器 `/metrics`（`metrics.enabled=true`，可选开启 `prometheus.enabled=true`）暴露：

| 指标 | 类型 | 标签 | 说明 |
| --- | --- | --- | --- |
| `sshgw_routes_total` | Gauge | `gateway`, `status` (`accepted`\|`unresolved`\|`rejected`) | 各网关不同状态的路由数量。 |
| `sshgw_gateway_pipes` | Gauge | `gateway` | 网关当前生效的 sshpiper pipe 数量。 |
| `sshgw_gateway_ready` | Gauge | `gateway` | 网关就绪状态（`1` 就绪，`0` 未就绪或被拒）。 |
| `sshgw_gateway_config_bytes` | Gauge | `gateway` | 网关路由表配置总字节数。 |
| `sshgw_gateway_config_shards` | Gauge | `gateway` | 网关路由表 `ConfigMap` 分片数。 |
| `sshgw_gateway_plan_duration_seconds` | Histogram | `gateway` | 单次网关路由规划耗时。 |

删除 `SSHGateway` 时控制器自动清理该网关对应的所有指标时间序列。

### 数据面指标（SSHGateway / sshpiper）

在 `SSHGateway.spec.metrics.enabled=true` 时，网关自动挂载 `/sshpiperd/plugins/metrics` 并创建内部 `ClusterIP` Service `sshgw-<gateway>-metrics`（Pod 同时注入 `prometheus.io/scrape=true`、`prometheus.io/port`、`prometheus.io/path=/metrics` 注解；Prometheus Operator 可开启 Chart 的 `prometheus.gatewayMonitor.enabled=true` 自动抓取）：

- `sshpiper_pipe_open_connections`：当前活跃 SSH 转发连接数。
- `sshpiper_pipe_create_errors`：创建转发管道失败计数（需 `collectPipeCreateErrors: true`）。
- `sshpiper_upstream_auth_failures`：网关登录后端认证失败计数（需 `collectUpstreamAuthFailures: true`）。

## 控制器参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--gateway-namespace` | `sshgw-system` | `SSHGateway` 与 `sshgw-identity` 所在命名空间。Chart 中由 `gateway.namespace` 渲染（默认 `.Release.Namespace`）。 |
| `--gateway-image` | `ghcr.io/tg123/sshpiperd:full-v1.6.3` | 网关使用的 sshpiper 镜像，Chart 中由 `gateway.image` 渲染。 |
| `--leader-elect` | `false` | 启用 Leader 选举（租约 `sshgw.scclabs.dev`）。Chart 默认启用。 |
| `--metrics-bind-address` | `0` | 指标监听地址；`0` 表示关闭。Chart 在 `metrics.enabled=true` 时设为 `:8443`。 |
| `--metrics-secure` | `true` | 指标端点是否启用 HTTPS 与 authn/authz。 |
| `--metrics-cert-path` / `--metrics-cert-name` / `--metrics-cert-key` | 空 / `tls.crt` / `tls.key` | 指标服务证书；留空时使用自签名证书（不建议生产）。 |
| `--health-probe-bind-address` | `:8081` | `/healthz`、`/readyz` 监听地址。 |
| `--enable-http2` | `false` | 是否启用 HTTP/2（默认关闭以规避已知 TLS 漏洞）。 |
| `--kube-api-qps` | `50` | Kubernetes API 客户端 QPS 上限。 |
| `--kube-api-burst` | `100` | Kubernetes API 客户端突发上限。 |
| `--max-concurrent-reconciles` | `8` | `SSHRoute` 控制器最大并发调谐数（`SSHGateway` 控制器默认并发为 `4` 以支持多网关并行收敛）。 |

## 本地开发部署

```bash
make helm-lint                       # helm lint + 默认/自定义 gateway.namespace 与可选参数渲染校验
make run                             # 用当前 kubeconfig 在本地跑控制器
make install                         # 仅安装 CRD 到 ~/.kube/config 指向的集群
```
