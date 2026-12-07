# 部署与配置

## 前置依赖

- Kubernetes 集群，除本算子自身 CRD 外无需其他 CRD。
- 后端工作负载由上层平台或用户自行提供：一个在同一命名空间中暴露 `sshd` 的 Service，提供后端主机公钥（直接在 `SSHRoute` 的 `backendRefs[].hostKey` 填写，或通过同命名空间 `<service>-hostkey` Secret 的 `ssh_host_ed25519_key` 提供），且 `sshd` 已信任 `sshgw-identity` 的 `ssh-publickey`。
- `LoadBalancer` 类型需要集群具备负载均衡实现；否则使用 `NodePort`/`ClusterIP` 并自行暴露。

## Helm 安装

Chart 以 OCI 制品发布：

```bash
helm install sshgw oci://ghcr.io/scclabs/charts/sshgw \
  --version 0.6.1 \
  --namespace sshgw-system --create-namespace
```

安装后确认控制器就绪：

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
| `gateway.image` | `ghcr.io/tg123/sshpiperd:full-v1.6.1` | 每个网关运行的 sshpiper 镜像，渲染为 `--gateway-image`。必须是含 yaml 插件的 `full` 变体。 |
| `gatewayClass.create` / `name` / `description` | `false` / `sshgw` / 说明 | 是否由 Chart 创建默认 `SSHGatewayClass`（CRD 已存在时或升级时按需开启；新建 `SSHGateway` 亦可直接省略 `spec.gatewayClassName`）。 |
| `rbac.namespaced` | `false` | `false` 时创建只读 `ClusterRole`（全局仅读 `Service`/`Opaque Secret`/`Namespace`/CRD，状态写入）+ 仅限 `gateway.namespace` 的写权限 `Role`（管理网关 `Deployment`/`Service`/`ConfigMap`/`Secret`）；`true` 时仅在 Release 命名空间创建 `Role`（仅当所有后端与网关均在同一命名空间且不使用集群级选择时可用）。 |
| `rbac.helpers.enabled` | `false` | 安装 CRD 的 admin/editor/viewer 便捷角色。 |
| `serviceAccount.enabled` / `name` | `true` / 生成 | 控制器 ServiceAccount。 |
| `crd.enabled` | `true` | 随 Chart 安装 CRD。 |
| `crd.keep` | `true` | 卸载时保留 CRD（避免级联删除所有 CR）。 |
| `metrics.enabled` | `true` | 是否开启 `/metrics`；关闭时控制器以 `--metrics-bind-address=0` 启动。 |
| `metrics.port` | `8443` | 指标端口（HTTPS）。 |
| `metrics.secure` | `true` | `true` 时 HTTPS + authn/authz；`false` 时渲染 `--metrics-secure=false`。 |
| `metrics.tlsSecretName` | `""` | 可选，挂载已有 TLS Secret（含 `tls.crt`/`tls.key`，ServiceMonitor 校验需 `ca.crt`）供指标服务端使用；留空时由 controller-runtime 自动生成自签名证书。 |
| `prometheus.enabled` | `false` | 安装 ServiceMonitor（需 prometheus-operator）。 |
| `networkPolicy.enabled` | `false` | 限制到控制器的入站流量（仅指标端口）。 |

## 控制器参数

| 参数 | 默认值 | 说明 |
| --- | --- | --- |
| `--gateway-namespace` | `sshgw-system` | `SSHGateway` 与 `sshgw-identity` 所在命名空间。Chart 中由 `gateway.namespace` 渲染（默认 `.Release.Namespace`）。 |
| `--gateway-image` | `ghcr.io/tg123/sshpiperd:full-v1.6.1` | 网关使用的 sshpiper 镜像，Chart 中由 `gateway.image` 渲染。 |
| `--leader-elect` | `false` | 启用 Leader 选举（租约 `sshgw.scclabs.dev`）。Chart 默认启用。 |
| `--metrics-bind-address` | `0` | 指标监听地址；`0` 表示关闭。Chart 在 `metrics.enabled=true` 时设为 `:8443`。 |
| `--metrics-secure` | `true` | 指标端点是否启用 HTTPS 与 authn/authz。 |
| `--metrics-cert-path` / `--metrics-cert-name` / `--metrics-cert-key` | 空 / `tls.crt` / `tls.key` | 指标服务证书；留空时使用自签名证书（不建议生产）。 |
| `--health-probe-bind-address` | `:8081` | `/healthz`、`/readyz` 监听地址。 |
| `--enable-http2` | `false` | 是否启用 HTTP/2（默认关闭以规避已知 TLS 漏洞）。 |
| `--kube-api-qps` | `50` | Kubernetes API 客户端 QPS 上限。 |
| `--kube-api-burst` | `100` | Kubernetes API 客户端突发上限。 |
| `--max-concurrent-reconciles` | `8` | `SSHRoute` 控制器最大并发调谐数。 |

## 本地开发部署

```bash
make helm-lint                       # helm lint + 默认/自定义 gateway.namespace 两次渲染
make run                             # 用当前 kubeconfig 在本地跑控制器
make install                         # 仅安装 CRD 到 ~/.kube/config 指向的集群
```
