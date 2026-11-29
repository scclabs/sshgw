# sshgw

面向 Kubernetes SSH 服务的统一网关算子。单个 `SSHGateway` 在集群内运行 [sshpiper](https://github.com/tg123/sshpiper) 实例，每条 `SSHRoute` 规则都会被渲染为 sshpiper 的路由条目：根据用户名与授权公钥校验接入请求，并将其转发至后端 Service。控制器使用 sshpiper 的 yaml 插件驱动，因此 sshpiper 本身无需额外 CRD。

API 设计参考 Kubernetes Gateway API，提供 `SSHGatewayClass`、`SSHGateway` 与 `SSHRoute` 三类资源，API Group 为 `sshgw.scclabs.dev/v1alpha1`。

## 工作原理

- **Gateway（网关实例）**：每个 `SSHGateway` 都会在网关命名空间生成名为 `sshgw-<name>` 的 `Deployment`、`Service` 与 `ConfigMap`。sshpiper 主机密钥在首次创建时生成并保存在 `Secret/sshgw-<name>-hostkey` 中，客户端可固定信任指纹。
- **Routes（路由分发）**：每条 `SSHRoute` 规则都会写入网关 ConfigMap 的 `sshpiperd.yaml` 中，允许匹配用户名配合 `authorizedKeys` 中的公钥转发至后端。sshpiper 每次新连接动态读取配置文件，变更路由无需重启 Pod（kubelet 投影 ConfigMap 生效延迟通常在 1 分钟内）。
- **Backends（后端工作负载）**：由 `backendRefs[].name` 指定同一命名空间下暴露 `sshd` 的 Service（默认端口 `22`）。后端主机公钥从 `<service>-hostkey` Secret（键名 `ssh_host_ed25519_key`）读取，供网关做严格后端主机校验。
- **后端身份认证**：网关使用身份密钥以 `backendRefs[].username` 指定的账号登录后端。密钥对（`ssh-privatekey`、`ssh-publickey`）保存在网关命名空间的 `Secret/sshgw-identity` 中；若不存在由控制器自动生成，后端 Pod 只需信任该 `ssh-publickey` 即可。
- **网关命名空间**：所有 `SSHGateway` 运行在 `--gateway-namespace` 指定的命名空间中（独立 Chart 默认与 Release 同命名空间）。同一命名空间仅允许存在一个活跃 `SSHGateway`，重复创建将被拒绝。

网关默认强化安全边界：sshpiper 运行时开启 `--disable-local-forwarding` 与 `--disable-remote-forwarding`、以非 root 用户运行并移除全部 Linux Capabilities；仅允许公钥认证，禁用密码登录。

## 前置依赖

- Kubernetes 集群（除本算子自身 CRD 外无需安装其他额外 CRD）。
- 后端工作负载由上层平台（如 `devbox`）或用户自行提供：即带有 `<service>-hostkey` Secret 且授权网关身份公钥的 `sshd` Service。

## 安装部署

Chart 以 OCI 制品形式发布：

```bash
helm install sshgw oci://ghcr.io/scclabs/charts/sshgw \
  --version 0.5.0 \
  --namespace sshgw-system --create-namespace
```

核心 Values 参数：

| 参数 | 默认值 | 说明 |
|---|---|---|
| `manager.image.repository` | `ghcr.io/scclabs/sshgw` | 控制器镜像仓库 |
| `gateway.namespace` | `""`（默认跟随 `.Release.Namespace`） | `SSHGateway` 与 `sshgw-identity` 所在命名空间 |
| `gateway.image` | `ghcr.io/tg123/sshpiperd:full-v1.6.1` | 每个网关运行的 sshpiper 镜像（需使用包含 yaml 插件的 `full` 变体） |
| `crd.keep` | `true` | 卸载 Chart 时保留 CRD |

控制器使用集群级 `ClusterRole`，监听各命名空间的 `Service` 与 `Secret` 以解析后端与公钥，并在网关命名空间写入网关身份与主机密钥 Secret。

## 使用示例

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
        - ssh-ed25519 AAAA... alice@example.com
      backendRefs:
        - name: agent
          username: agent
```

更多示例详见 [`config/samples`](config/samples)。

### 从 0.2.x 升级说明

自 0.4 起网关已全面改为基于 ConfigMap 驱动，不再创建 sshpiper `Pipe` 对象。升级后可手动清理旧版残留资源：

```bash
kubectl delete pipes.sshpiper.com,role,rolebinding,serviceaccount -n sshgw-system -l app.kubernetes.io/managed-by=sshgw
```

## 运行参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--gateway-namespace` | `sshgw-system`（Chart 默认随 `.Release.Namespace`） | 网关 Deployment 与 `sshgw-identity` 所在命名空间 |
| `--gateway-image` | `ghcr.io/tg123/sshpiperd:full-v1.6.1` | 网关使用的 sshpiper 镜像 |
| `--leader-elect` | `false` | 启用 Leader 选举（租约 ID：`sshgw.scclabs.dev`） |
| `--metrics-bind-address` | `0` | 监控指标监听地址（设为 `:8443` 开启 HTTPS） |
| `--health-probe-bind-address` | `:8081` | 健康与就绪探针地址 |

## 开发与校验

```bash
make help                     # 查看全部 Make 目标
make manifests generate       # 修改 *_types.go 或标记后重新生成 CRD、RBAC 与 DeepCopy
make test                     # 运行单元测试与 envtest 集成测试
make lint                     # 运行 golangci-lint
make run                      # 使用当前 kubeconfig 在本地运行控制器
make helm-lint                # 校验并渲染 Helm Chart
make helm-package CHART_VERSION=0.5.0
```

`make test-e2e` 面向独立的 [kind](https://kind.sigs.k8s.io/) 集群运行，请勿直连公共开发或生产集群。

## 发布

推送 `v<major>.<minor>.<patch>` 标签将触发 [`.github/workflows/release.yml`](.github/workflows/release.yml) 发布以下制品：

- `ghcr.io/scclabs/sshgw:<version>`（`linux/amd64` 与 `linux/arm64`）
- `oci://ghcr.io/scclabs/charts/sshgw:<version>`

## 许可证

Apache License 2.0，详见 [LICENSE](LICENSE)。
