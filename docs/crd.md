# CRD 参考与使用示例

完整的可运行样例见 [`config/samples`](../config/samples)。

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

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `spec.controllerName` | 是 | 必须为 `sshgw.scclabs.dev/ssh-gateway`，最长 253。 |
| `spec.description` | 否 | 用途说明，最长 256。 |

## SSHGateway

| 字段 | 默认 | 说明 |
| --- | --- | --- |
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

## SSHRoute

| 字段 | 必填 | 说明 |
| --- | --- | --- |
| `spec.parentRefs` | 是（1–8） | `name` 为网关名；`namespace` 省略时**默认取网关命名空间**；`sectionName` 省略时匹配全部监听器。 |
| `spec.rules` | 是（1–16） | 一条规则对应 sshpiper 的一条 pipe。 |
| `spec.rules[].matches` | 是（1–16） | `username` 为客户端登录名，需匹配 `^[a-z_][a-z0-9_-]{0,31}$`，在同一网关内唯一。 |
| `spec.rules[].authorizedKeys` | 是（1–64） | 允许以该用户名登录的 OpenSSH 公钥。不允许 key options（`from=`、`command=` 等）、证书、DSA，RSA 至少 2048 位。 |
| `spec.rules[].allowedCIDRs` | 否（≤64） | 允许的客户端源地址，编译为 authorized_keys 的 `from="..."`。为空表示不限制（受 `deniedCIDRs` 约束）。 |
| `spec.rules[].deniedCIDRs` | 否（≤64） | 拒绝的客户端源地址，编译为取反的 `from` 模式，**优先于** `allowedCIDRs`；仅设置 deny 时会追加 `*`。 |
| `spec.rules[].backendRefs` | 是（恰好 1 个） | `name` 为同命名空间的 Service；`port` 默认 `22`；`username` 为网关登录后端使用的账号，需匹配 `^[a-z_][a-z0-9_-]{0,31}$`。 |

客户端以 `username` 登录网关，网关再以 `backendRefs[].username` 登录后端，因此两个账号可以不同。CIDR 同时接受单地址与网段（如 `10.0.0.5/32`）。

## `<service>-hostkey` Secret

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

## 状态与条件

`SSHGateway.status`：

| 字段 | 说明 |
| --- | --- |
| `addresses` | `host:port` 列表；`spec.externalHost` 在首位，其后是 `LoadBalancer` 入口地址。 |
| `listeners[].attachedRoutes` | 该监听器上已接受的路由数。 |
| `conditions` | `Accepted`、`Programmed`、`Ready`。`Ready=True` 表示 sshpiper 至少有 1 个可用副本。 |

`SSHGateway` 被拒时的 reason：`NotGatewayNamespace`（不在网关命名空间）、`Invalid`（网关命名空间已被另一个网关服务）、`InvalidCIDR`（`loadBalancerSourceRanges` 非法）。

`SSHRoute.status`：

| 字段 | 说明 |
| --- | --- |
| `endpoint` | 首个可用的 SSH URI，如 `ssh://alice@ssh.example.com:2222`。 |
| `parents[]` | 每个父网关一个条目，含 `controllerName`、`endpoint` 与 `Accepted`/`ResolvedRefs` 条件。 |

路由未挂上时的 reason：`NoMatchingParent`（网关不存在、不在网关命名空间、网关未被服务、`sectionName` 无匹配）、`NotAllowedByListeners`（命名空间不被 `allowedRoutes` 接受）。

常用查询：

```bash
kubectl -n sshgw-system get sshgateway main -o jsonpath='{.status.addresses}'
kubectl -n project-demo get sshroute agent-login -o jsonpath='{.status.endpoint}'
kubectl -n project-demo describe sshroute agent-login
```
