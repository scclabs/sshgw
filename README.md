# sshgw

Kubernetes SSH 网关算子。单个 `SSHGateway` 在网关命名空间中运行一个 [sshpiper](https://github.com/tg123/sshpiper) 实例，每条 `SSHRoute` 渲染为 sshpiper yaml 插件的一条路由：按登录用户名与授权公钥校验接入请求，并转发到后端 `sshd` Service。

API 参考 Kubernetes Gateway API 的三段式模型：`SSHGatewayClass`（控制器归属）、`SSHGateway`（数据面实例）、`SSHRoute`（转发规则），API Group 为 `sshgw.scclabs.dev/v1alpha1`。sshpiper 通过配置文件驱动，本身不需要 CRD。

## 目录

- [架构](#架构)
  - [对象模型](#对象模型)
  - [控制器产出](#控制器产出)
  - [路由规划与冲突规则](#路由规划与冲突规则)
- [前置依赖](#前置依赖)
- [安装](#安装)
  - [Helm 安装](#helm-安装)
  - [Chart 参数](#chart-参数)
  - [本地开发部署](#本地开发部署)
- [使用](#使用)
  - [最小示例](#最小示例)
  - [SSHGatewayClass](#sshgatewayclass)
  - [SSHGateway](#sshgateway)
  - [SSHRoute](#sshroute)
  - [`<service>-hostkey` Secret](#service-hostkey-secret)
  - [状态与条件](#状态与条件)
- [运维](#运维)
  - [验证接入](#验证接入)
  - [排障](#排障)
  - [卸载与清理](#卸载与清理)
- [控制器参数](#控制器参数)
- [开发](#开发)
- [发布](#发布)
- [许可证](#许可证)

## 架构

```
客户端 ssh ──► Service sshgw-<gateway> (LoadBalancer/NodePort/ClusterIP)
                 │
                 ▼
           Deployment sshgw-<gateway>  (sshpiper, yaml 插件)
                 │  读 ConfigMap sshgw-<gateway>/sshpiperd.yaml
                 │  用 Secret sshgw-<gateway>-hostkey 作服务端主机密钥
                 │  用 Secret sshgw-identity 中的私钥登录后端
                 ▼
           SSHRoute 所在命名空间的 Service <backend>  (sshd)
             主机密钥来自 Secret <backend>-hostkey
```

### 对象模型

| 资源 | 作用域 | 作用 |
|---|---|---|
| `SSHGatewayClass` | 集群级 | 声明由哪个控制器处理；`controllerName` 必须为 `sshgw.scclabs.dev/ssh-gateway`，其他值被忽略。 |
| `SSHGateway` | 命名空间级 | 一个 sshpiper 实例。**只有网关命名空间中的、本控制器最早创建的那一个会被服务**，其余置为 `Accepted=False`。 |
| `SSHRoute` | 命名空间级 | 一条（或多条）用户名 → 后端 `sshd` 的转发规则，可挂到 1–8 个父网关。 |

所有 `SSHGateway` 必须位于 `--gateway-namespace`（Chart 中为 `gateway.namespace`，留空则跟随 Release 命名空间）所指的命名空间；`sshgw-identity` Secret 也创建在那里。一个 sshpiper 实例服务于其命名空间的全部路由，因此同一网关命名空间只服务一个活跃网关。

### 控制器产出

对每个被服务的 `SSHGateway`（名称记为 `<gateway>`），控制器在网关命名空间中以 ownerReference 形式创建并持续收敛：

| 对象 | 名称 | 内容 |
|---|---|---|
| `Deployment` | `sshgw-<gateway>` | sshpiper 单副本。以 UID 65532 非 root 运行，`fsGroup` 65532，丢弃全部 capability，不挂载 ServiceAccount token，关闭本地/远程端口转发，仅公钥认证。 |
| `Service` | `sshgw-<gateway>` | 暴露监听端口（默认 `2222`），类型由 `spec.serviceType` 决定，默认 `LoadBalancer`。 |
| `ConfigMap` | `sshgw-<gateway>` | 键 `sshpiperd.yaml`，即 sshpiper 的路由表。 |
| `Secret` | `sshgw-<gateway>-hostkey` | 键 `ssh_host_ed25519_key`，网关自身的 ed25519 主机密钥，**仅在首次创建时生成**，客户端可固定信任其指纹。 |

另有网关命名空间内共享的平台身份 Secret：

| 对象 | 名称 | 键 | 说明 |
|---|---|---|---|
| `Secret` | `sshgw-identity` | `ssh-privatekey`、`ssh-publickey` | 网关登录后端所用的 ed25519 密钥对。不存在时由控制器生成；平台或后端可读取 `ssh-publickey` 授权该网关。**删除或重建该 Secret 会使所有后端拒绝网关登录**。 |

sshpiper 在每个新连接上重新读取 ConfigMap，因此路由变更无需重启 Pod；kubelet 投影 ConfigMap 的生效延迟通常在 1 分钟内。

### 路由规划与冲突规则

网关的路由表由挂到它上面的所有 `SSHRoute` 计算得出，一条 `SSHRoute` 的任一规则无法满足则整条路由不进入路由表：

| 检查项 | 失败原因（`Accepted`/`ResolvedRefs` 上的 reason） |
|---|---|
| 后端 Service 不存在 | `ResolvedRefs=False`，`BackendNotFound` |
| 后端 `<service>-hostkey` Secret 缺失或没有 `ssh_host_ed25519_key` | `ResolvedRefs=False`，`HostKeyNotFound` |
| `authorizedKeys` 非法（含选项、证书、DSA、RSA < 2048 位） | `Accepted=False`，`InvalidAuthorizedKeys` |
| `allowedCIDRs`/`deniedCIDRs` 非法 | `Accepted=False`，`InvalidCIDR` |
| 用户名已被更早创建的路由占用 | `Accepted=False`，`UsernameConflict` |

用户名在同一网关内全局唯一：按路由创建时间（同一时刻按 `namespace/name`）排序，先创建者获胜，后来者 `UsernameConflict`。

## 前置依赖

- Kubernetes 集群，除本算子自身 CRD 外无需其他 CRD。
- 后端工作负载由上层平台或用户自行提供：一个在同一命名空间中暴露 `sshd` 的 Service，以及 `<service>-hostkey` Secret（含 `ssh_host_ed25519_key`），且 `sshd` 已信任 `sshgw-identity` 的 `ssh-publickey`。
- `LoadBalancer` 类型需要集群具备负载均衡实现；否则使用 `NodePort`/`ClusterIP` 并自行暴露。

## 安装

### Helm 安装

Chart 以 OCI 制品发布：

```bash
helm install sshgw oci://ghcr.io/scclabs/charts/sshgw \
  --version 0.6.0 \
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

### Chart 参数

| 参数 | 默认值 | 说明 |
|---|---|---|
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
| `rbac.namespaced` | `false` | `false` 用 `ClusterRole`；`true` 只授权 Release 命名空间。控制器需要跨命名空间读 `Service`/`Secret`，**仅当所有后端都在同一命名空间时才可设为 `true`**。 |
| `rbac.helpers.enabled` | `false` | 安装 CRD 的 admin/editor/viewer 便捷角色。 |
| `serviceAccount.enabled` / `name` | `true` / 生成 | 控制器 ServiceAccount。 |
| `crd.enabled` | `true` | 随 Chart 安装 CRD。 |
| `crd.keep` | `true` | 卸载时保留 CRD（避免级联删除所有 CR）。 |
| `metrics.enabled` | `true` | 是否开启 `/metrics`；关闭时控制器以 `--metrics-bind-address=0` 启动。 |
| `metrics.port` | `8443` | 指标端口（HTTPS）。 |
| `metrics.secure` | `true` | `true` 时 HTTPS + authn/authz；`false` 时渲染 `--metrics-secure=false`。 |
| `prometheus.enabled` | `false` | 安装 ServiceMonitor（需 prometheus-operator）。 |
| `networkPolicy.enabled` | `false` | 限制到控制器的入站流量（仅指标端口）。 |
| `certManager.enabled` | `false` | 由 cert-manager 提供指标/Webhook 证书。 |

### 本地开发部署

```bash
make helm-lint                       # helm lint + 默认/自定义 gateway.namespace 两次渲染
make run                             # 用当前 kubeconfig 在本地跑控制器
make install                         # 仅安装 CRD 到 ~/.kube/config 指向的集群
```

## 使用

完整的可运行样例见 [`config/samples`](config/samples)。

### 最小示例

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

### SSHGatewayClass

| 字段 | 必填 | 说明 |
|---|---|---|
| `spec.controllerName` | 是 | 必须为 `sshgw.scclabs.dev/ssh-gateway`，最长 253。 |
| `spec.description` | 否 | 用途说明，最长 256。 |

### SSHGateway

| 字段 | 默认 | 说明 |
|---|---|---|
| `spec.gatewayClassName` | — | 必填，指向一个本控制器处理的 `SSHGatewayClass`。 |
| `spec.listeners` | — | 必填，**恰好 1 个**（sshpiper 单端口）。 |
| `spec.listeners[].name` | — | 监听器名，`SSHRoute.spec.parentRefs[].sectionName` 用它选择。 |
| `spec.listeners[].port` | `2222` | 监听端口，Service 与 sshpiper 使用同一端口。 |
| `spec.listeners[].protocol` | `SSH` | 仅 `SSH`；只接受公钥认证。 |
| `spec.listeners[].allowedRoutes.namespaces.from` | `Same` | `Same` 只接受网关命名空间的路由；`All` 接受所有命名空间；`Selector` 按 `selector` 匹配命名空间标签。 |
| `spec.listeners[].allowedRoutes.namespaces.selector` | — | `from: Selector` 时使用的命名空间标签选择器。 |
| `spec.serviceType` | `LoadBalancer` | `LoadBalancer`/`NodePort`/`ClusterIP`。 |
| `spec.externalTrafficPolicy` | `Local` | 仅 `LoadBalancer`/`NodePort` 生效，`Local`/`Cluster`。 |
| `spec.loadBalancerSourceRanges` | 空 | 仅 `LoadBalancer` 生效，限制可访问的客户端 CIDR，最多 64 条。 |
| `spec.serviceAnnotations` | 空 | 附加到网关 Service 的注解（如云厂商 LB 参数）。 |
| `spec.externalHost` | 空 | 客户端实际使用的公网地址，如 `ssh.example.com` 或 `ssh.example.com:2222`。设置后优先写入 `status.addresses`，并用于生成路由的 `status.endpoint`；省略端口时使用监听端口。 |

`ClusterIP` 场景（例如由上层 Ingress 暴露 TCP 端口）无需 `LoadBalancer`；`externalHost` 用于在 `status` 中公布真实入口。

### SSHRoute

| 字段 | 必填 | 说明 |
|---|---|---|
| `spec.parentRefs` | 是（1–8） | `name` 为网关名；`namespace` 省略时**默认取网关命名空间**；`sectionName` 省略时匹配全部监听器。 |
| `spec.rules` | 是（1–16） | 一条规则对应 sshpiper 的一条 pipe。 |
| `spec.rules[].matches` | 是（1–16） | `username` 为客户端登录名，需匹配 `^[a-z_][a-z0-9_-]{0,31}$`，在同一网关内唯一。 |
| `spec.rules[].authorizedKeys` | 是（1–64） | 允许以该用户名登录的 OpenSSH 公钥。不允许 key options（`from=`、`command=` 等）、证书、DSA，RSA 至少 2048 位。 |
| `spec.rules[].allowedCIDRs` | 否（≤64） | 允许的客户端源地址，编译为 authorized_keys 的 `from="..."`。为空表示不限制（受 `deniedCIDRs` 约束）。 |
| `spec.rules[].deniedCIDRs` | 否（≤64） | 拒绝的客户端源地址，编译为取反的 `from` 模式，**优先于** `allowedCIDRs`；仅设置 deny 时会追加 `*`。 |
| `spec.rules[].backendRefs` | 是（恰好 1 个） | `name` 为同命名空间的 Service；`port` 默认 `22`；`username` 为网关登录后端使用的账号，需匹配 `^[a-z_][a-z0-9_-]{0,31}$`。 |

客户端以 `username` 登录网关，网关再以 `backendRefs[].username` 登录后端，因此两个账号可以不同。CIDR 同时接受单地址与网段（如 `10.0.0.5/32`）。

### `<service>-hostkey` Secret

网关对后端做严格主机密钥校验。后端 Service `<name>` 必须配套同名 Secret `<name>-hostkey`：

```yaml
apiVersion: v1
kind: Secret
metadata:
  name: agent-hostkey
type: Opaque
stringData:
  ssh_host_ed25519_key: |
    <OpenSSH 格式的 ed25519 私钥 PEM>

```

控制器从该私钥推导公钥并写入 `known_hosts`，Secret 缺失或键名不符时路由报 `HostKeyNotFound`。平台侧（例如 DevBox）负责生成该 Secret 与 `sshd` 配置。

### 状态与条件

`SSHGateway.status`：

| 字段 | 说明 |
|---|---|
| `addresses` | `host:port` 列表；`spec.externalHost` 在首位，其后是 `LoadBalancer` 入口地址。 |
| `listeners[].attachedRoutes` | 该监听器上已接受的路由数。 |
| `conditions` | `Accepted`、`Programmed`、`Ready`。`Ready=True` 表示 sshpiper 至少有 1 个可用副本。 |

`SSHGateway` 被拒时的 reason：`NotGatewayNamespace`（不在网关命名空间）、`Invalid`（网关命名空间已被另一个网关服务）、`InvalidCIDR`（`loadBalancerSourceRanges` 非法）。

`SSHRoute.status`：

| 字段 | 说明 |
|---|---|
| `endpoint` | 首个可用的 SSH URI，如 `ssh://alice@ssh.example.com:2222`。 |
| `parents[]` | 每个父网关一个条目，含 `controllerName`、`endpoint` 与 `Accepted`/`ResolvedRefs` 条件。 |

路由未挂上时的 reason：`NoMatchingParent`（网关不存在、不在网关命名空间、网关未被服务、`sectionName` 无匹配）、`NotAllowedByListeners`（命名空间不被 `allowedRoutes` 接受）。

常用查询：

```bash
kubectl -n sshgw-system get sshgateway main -o jsonpath='{.status.addresses}'
kubectl -n project-demo get sshroute agent-login -o jsonpath='{.status.endpoint}'
kubectl -n project-demo describe sshroute agent-login
```

## 运维

### 验证接入

```bash
# 网关地址（LoadBalancer 场景取 EXTERNAL-IP）
kubectl -n sshgw-system get svc sshgw-main

# 用路由中授权的私钥登录
ssh -i ~/.ssh/id_ed25519 -p 2222 alice@<gateway-address>
```

网关主机密钥指纹（便于客户端固定信任）：

```bash
kubectl -n sshgw-system get secret sshgw-main-hostkey \
  -o jsonpath='{.data.ssh_host_ed25519_key}' | base64 -d \
  | ssh-keygen -yf /dev/stdin | ssh-keygen -lf -
```

### 排障

| 现象 | 排查方向 |
|---|---|
| `ssh: handshake failed: no matching keys` / `Permission denied` | 客户端的公钥是否在对应规则的 `authorizedKeys` 中；`allowedCIDRs`/`deniedCIDRs` 是否把来源地址挡掉。 |
| 连接被拒绝或无响应 | `kubectl -n sshgw-system logs deploy/sshgw-main`；确认 `SSHGateway` 的 `Ready=True`、Service 有地址。 |
| 路由未生效 | `kubectl describe sshroute` 看条件 reason；`UsernameConflict` 时确认用户名是否被更早创建的路由占用。 |
| `ResolvedRefs=False` | 后端 Service 或 `<service>-hostkey` 缺失、键名不是 `ssh_host_ed25519_key`。 |
| 后端报 `Permission denied (publickey)` | 后端 `sshd` 未信任 `sshgw-identity` 的 `ssh-publickey`，或 `backendRefs[].username` 账号不存在。 |
| 后端主机密钥校验失败 | `<service>-hostkey` 与后端 `sshd` 实际主机密钥不一致（后端重建后常见），需重新同步该 Secret。 |
| 网关未创建 Deployment | `SSHGateway` 不在网关命名空间，或该命名空间已有更早创建的网关；查看条件 reason。 |

查看当前生效的路由表：

```bash
kubectl -n sshgw-system get configmap sshgw-main -o jsonpath='{.data.sshpiperd\.yaml}'
```

### 卸载与清理

```bash
helm uninstall sshgw -n sshgw-system          # CRD 默认保留（crd.keep=true）
kubectl get sshgateway,sshroute -A             # 仍存在的自定义资源
kubectl delete sshgateway --all -A
kubectl delete sshroute --all -A
kubectl delete crd sshgatewayclasses.sshgw.scclabs.dev sshgateways.sshgw.scclabs.dev sshroutes.sshgw.scclabs.dev
```

删除 `SSHGateway` 会级联删除其 `Deployment`/`Service`/`ConfigMap`/主机密钥 Secret；`sshgw-identity` 不属于任何网关，需手动删除，且删除前请确认没有后端仍在依赖它。

## 控制器参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `--gateway-namespace` | `sshgw-system` | `SSHGateway` 与 `sshgw-identity` 所在命名空间。Chart 中由 `gateway.namespace` 渲染（默认 `.Release.Namespace`）。 |
| `--gateway-image` | `ghcr.io/tg123/sshpiperd:full-v1.6.1` | 网关使用的 sshpiper 镜像，Chart 中由 `gateway.image` 渲染。 |
| `--leader-elect` | `false` | 启用 Leader 选举（租约 `sshgw.scclabs.dev`）。Chart 默认启用。 |
| `--metrics-bind-address` | `0` | 指标监听地址；`0` 表示关闭。Chart 在 `metrics.enabled=true` 时设为 `:8443`。 |
| `--metrics-secure` | `true` | 指标端点是否启用 HTTPS 与 authn/authz。 |
| `--metrics-cert-path` / `--metrics-cert-name` / `--metrics-cert-key` | 空 / `tls.crt` / `tls.key` | 指标服务证书；留空时使用自签名证书（不建议生产）。 |
| `--health-probe-bind-address` | `:8081` | `/healthz`、`/readyz` 监听地址。 |
| `--enable-http2` | `false` | 是否启用 HTTP/2（默认关闭以规避已知 TLS 漏洞）。 |
| `--webhook-port` / `--webhook-cert-*` | `9443` / `tls.crt` / `tls.key` | Webhook 服务器参数；本项目不使用 Webhook。 |

## 开发

```bash
make help                       # 全部 Make 目标
make manifests generate         # 修改 *_types.go 或 RBAC 标记后重新生成 CRD、RBAC、DeepCopy
make fmt vet test lint          # 格式化、静态检查、单测（含 envtest）、golangci-lint
make run                        # 本地运行控制器
make helm-lint                  # helm lint + 模板渲染
make helm-package CHART_VERSION=0.6.0
```

目录结构：

```
cmd/main.go                     入口：参数解析、Manager、控制器注册
api/v1alpha1/*_types.go         CRD 类型与 +kubebuilder 标记
api/v1alpha1/zz_generated.*     生成物
internal/controller/            网关与路由控制器、路由规划
internal/naming/                资源名、标签、注解约定
pkg/sshgateway/                 密钥处理、authorized_keys/CIDR 编译、sshpiper 配置生成（不访问集群）
config/{crd,rbac,samples}/      生成的清单与示例 CR
charts/sshgw/                   Helm Chart
test/e2e/                       Kind 端到端测试
```

修改 `*_types.go` 后必须重新生成并同步到 `charts/sshgw/templates/crd/`；端到端测试 `make test-e2e` 只面向独立的 Kind 集群，禁止指向共享开发或生产集群。

## 发布

推送 `v<major>.<minor>.<patch>` 标签触发 [`.github/workflows/release.yml`](.github/workflows/release.yml)，发布：

- `ghcr.io/scclabs/sshgw:<version>`（`linux/amd64`、`linux/arm64`）
- `oci://ghcr.io/scclabs/charts/sshgw:<version>`

## 许可证

Apache License 2.0，详见 [LICENSE](LICENSE)。
