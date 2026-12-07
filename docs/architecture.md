# 架构与路由规划

## 架构总览

```text
客户端 ssh ──► Service sshgw-<gateway> (LoadBalancer/NodePort/ClusterIP)
                 │
                 ▼
           Deployment sshgw-<gateway>  (sshpiper, yaml 插件)
                 │  读 ConfigMap sshgw-<gateway>/sshpiperd.yaml
                 │  用 Secret sshgw-<gateway>-hostkey 作服务端主机密钥
                 │  用 Secret sshgw-identity 中的私钥登录后端
                 ▼
           SSHRoute 所在命名空间的 Service <backend>  (sshd)
             主机公钥来自 SSHRoute.hostKey 或 Secret <backend>-hostkey
```

## 对象模型

| 资源 | 作用域 | 作用 |
| --- | --- | --- |
| `SSHGatewayClass` | 集群级 | 声明由哪个控制器处理；`controllerName` 必须为 `sshgw.scclabs.dev/ssh-gateway`，其他值被忽略。 |
| `SSHGateway` | 命名空间级 | 一个 sshpiper 实例。**只有网关命名空间中的、本控制器最早创建的那一个会被服务**，其余置为 `Accepted=False`。 |
| `SSHRoute` | 命名空间级 | 一条（或多条）用户名 → 后端 `sshd` 的转发规则，可挂到 1–8 个父网关。 |

所有 `SSHGateway` 必须位于 `--gateway-namespace`（Chart 中为 `gateway.namespace`，留空则跟随 Release 命名空间）所指的命名空间；`sshgw-identity` Secret 也创建在那里。一个 sshpiper 实例服务于其命名空间的全部路由，因此同一网关命名空间只服务一个活跃网关。

## 控制器产出

对每个被服务的 `SSHGateway`（名称记为 `<gateway>`），控制器在网关命名空间中以 ownerReference 形式创建并持续收敛：

| 对象 | 名称 | 内容 |
| --- | --- | --- |
| `Deployment` | `sshgw-<gateway>` | sshpiper（默认 1 副本，支持 `spec.replicas` 与 `spec.resources` 配置，内置监听端口 TCP 就绪/存活探针）。以 UID 65532 非 root 运行，`fsGroup` 65532，`seccompProfile: RuntimeDefault`，只读根文件系统（仅 `/tmp` 使用 16Mi 内存 `emptyDir`），丢弃全部 capability，禁止提权，不挂载 ServiceAccount token，关闭本地/远程端口转发，仅公钥认证。 |
| `Service` | `sshgw-<gateway>` | 暴露监听端口（默认 `2222`），类型由 `spec.serviceType` 决定，默认 `LoadBalancer`。 |
| `ConfigMap` | `sshgw-<gateway>` | 键 `sshpiperd.yaml`，即 sshpiper 的路由表。 |
| `Secret` | `sshgw-<gateway>-hostkey` | 键 `ssh_host_ed25519_key`，网关自身的 ed25519 主机密钥，**仅在首次创建时生成**，客户端可固定信任其指纹。 |

另有网关命名空间内共享的平台身份 Secret：

| 对象 | 名称 | 键 | 说明 |
| --- | --- | --- | --- |
| `Secret` | `sshgw-identity` | `ssh-privatekey`、`ssh-publickey` | 网关登录后端所用的 ed25519 密钥对。不存在时由控制器生成；平台或后端可读取 `ssh-publickey` 授权该网关。**删除或重建该 Secret 会使所有后端拒绝网关登录**。 |

sshpiper 在每个新连接上重新读取 ConfigMap，因此路由变更无需重启 Pod；kubelet 投影 ConfigMap 的生效延迟通常在 1 分钟内。

## 路由规划与冲突规则

网关的路由表由挂到它上面的所有 `SSHRoute` 计算得出，一条 `SSHRoute` 的任一规则无法满足则整条路由不进入路由表：

| 检查项 | 失败原因（`Accepted`/`ResolvedRefs` 上的 reason） |
| --- | --- |
| 后端 Service 不存在或类型为 `ExternalName` | `ResolvedRefs=False`，`BackendNotFound` |
| 后端 `<service>-hostkey` Secret 缺失或没有 `ssh_host_ed25519_key` | `ResolvedRefs=False`，`HostKeyNotFound` |
| `authorizedKeys` 非法（含选项、证书、DSA、RSA < 2048 位） | `Accepted=False`，`InvalidAuthorizedKeys` |
| `allowedCIDRs`/`deniedCIDRs` 非法 | `Accepted=False`，`InvalidCIDR` |
| 用户名已被更早创建的路由占用 | `Accepted=False`，`UsernameConflict` |

用户名在同一网关内全局唯一：按路由创建时间（同一时刻按 `namespace/name`）排序，先创建者获胜，后来者 `UsernameConflict`。
