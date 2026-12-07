# sshgw

Kubernetes SSH 网关算子。`SSHGateway` 在网关命名空间（`--gateway-namespace`）中独立运行 [sshpiper](https://github.com/tg123/sshpiper) 实例（支持同命名空间多网关并存），数据面由纯公钥 `/sshpiperd/plugins/lua` 路由引擎（`router.lua` + 哈希分片 `routes-00..31.dat`）驱动：按登录用户名与原始 SSH wire 公钥做 O(1) 内存哈希校验，结合 fail-closed IPv4/IPv6 CIDR 访问控制，转发到同命名空间或经 `SSHReferenceGrant` 授权的后端 `sshd` Service。

API 参考 Kubernetes Gateway API 模型（API Group：`sshgw.scclabs.dev/v1alpha1`）：

| 资源 | 作用域 | 作用 |
| --- | --- | --- |
| `SSHGatewayClass` | Cluster | 声明由哪个控制器处理（`controllerName` 必须为 `sshgw.scclabs.dev/ssh-gateway`） |
| `SSHGateway` | Namespace | 一个独立的 sshpiper 数据面实例（位于网关命名空间内，支持多网关并存、独立路由表、网关级 CIDR ACL 与单 IP 建连限流） |
| `SSHRoute` | Namespace | 用户名 → 后端 `sshd` Service 的公钥转发规则，支持外部公钥源、来源 CIDR ACL、临时停用、定时过期与多网关挂载 |
| `SSHReferenceGrant` | Namespace | 放在目标后端命名空间中，显式授权其他命名空间的 `SSHRoute` 跨命名空间引用指定或全部 `Service`（可选限定后端 `usernames` 与 `ports`） |
| `SSHAccessPolicy` | Namespace | 放在目标后端命名空间中，强制约束访问该命名空间内后端 `Service`（含跨命名空间路由）的客户端源 IP 白/黑名单，支持单条 CIDR `expiresAt` 自动回收与 `AllowList` 空表 fail-closed |

关键特性：
- **严格公钥与纵深加固**：仅支持公钥认证（禁止 key options、证书、DSA 与不在 2048–8192 位范围内的 RSA）；数据面以纯公钥 `/sshpiperd/plugins/lua`（`router.lua`，`next_auth_methods` 恒返回 `{"publickey"}`、按原始 SSH wire 公钥 O(1) 校验，证书永不匹配）为首位插件，同步 fail-closed 强制执行**网关级 ∧ 目标命名空间 `SSHAccessPolicy` ∧ 路由级** IPv4/IPv6/IPv4-mapped IPv6 CIDR 交集访问控制以及有界内存单 IP 建连限流（`rateLimit`）；sshpiper 以 UID/GID `65532` 非 root 运行、只读根文件系统、丢弃全部 capability、关闭本地/远程端口转发、`enableServiceLinks: false`、不挂载 ServiceAccount token；内置可选 `failtoban` 防爆破、数据面 `NetworkPolicy` 与可信源白名单 `PROXY protocol`。
- **多网关隔离、O(1) 内存路由与零重启热更新**：网关命名空间内多个 `SSHGateway` 彼此隔离运行；路由表按 `64 KiB` 单规则预算、分片内公钥集（`K`）、主机密钥（`H`）与访问策略（`P`）去重后，通过确定性 2 的幂次哈希分片（`1..32` 分片 `routes-00..31.dat` × `768 KiB`，总容量 ~24 MiB）写入 `ConfigMap` 并预投影到 Pod；`router.lua` 每秒按各分片首行 SHA-256 修订哈希仅增量重载变更分片，认证时 O(1) 内存查表，并每 5 秒自动热重载 `sshgw-identity` 私钥，全程**零 Pod 重启**且控制面重启期间数据面完全自治。
- **灵活密钥管理、防抢占与生命周期控制**：`SSHRoute` 支持内联 `authorizedKeys` 与同命名空间 `authorizedKeysFrom`（`ConfigMap`/`Secret`），支持路由/规则级 `disabled` 与基于 `expiresAt` 的自动过期与用户名释放；较早创建的停用或瞬时未解析路由保留用户名占用权，防止跨租户用户名抢占。
- **确定性密钥与可控无损轮换**：自动维护网关主机密钥（`sshgw-<gateway>-hostkey`）与后端身份密钥（`sshgw-identity`），在 `SSHGateway.status` 公布 SHA-256 指纹；支持 `extraHostKeySecretName` 多算法双主机密钥平滑切换（轮换自动通过 Pod 注解触发滚动生效）及 `prepare`/`promote`/`finalize` 三阶段身份密钥无损轮换。
- **高可用、可观测与会话审计**：支持多副本零中断滚动更新、按需 PDB、完整 Pod 调度与 Service 扩展；提供控制面与数据面 Prometheus 指标、Kubernetes Events 与可选 `asciicast`/`typescript` 会话录屏审计。

## 快速开始

使用 Helm 安装 `sshgw`（除本算子自身 CRD 外无需其他集群 CRD；当前 Chart 版本 `0.6.1`）：

```bash
helm install sshgw oci://ghcr.io/scclabs/charts/sshgw \
  --version 0.6.1 \
  --namespace sshgw-system --create-namespace
```

验证安装：

```bash
kubectl -n sshgw-system rollout status deploy/sshgw-controller-manager
kubectl get crd | grep sshgw.scclabs.dev
```

创建示例命名空间、应用最小样例并查看状态（完整样例见 [`config/samples/`](config/samples/)；上线前请将示例中的公钥替换为你自己的公钥）：

```bash
kubectl create namespace demo shared-backends --dry-run=client -o yaml | kubectl apply -f -
kubectl apply -f config/samples/
kubectl -n sshgw-system get sshgateway
kubectl -n demo get sshroute
```

## 常用运维命令

```bash
# 查看网关地址、主机密钥指纹、分片数与当前路由表
kubectl -n sshgw-system get svc,sshgateway
kubectl -n sshgw-system get sshgateway main -o jsonpath='{.status.hostKeyFingerprint}{"\n"}'
kubectl -n sshgw-system get configmap -l sshgw.scclabs.dev/ssh-gateway=main
```

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [`docs/architecture.md`](docs/architecture.md) | 架构图、对象模型、纯公钥 O(1) Lua 路由与 CIDR ACL、零重启增量分片、`sshgw-identity` 热重载与防抢占规则 |
| [`docs/crd.md`](docs/crd.md) | 最小示例、`SSHGatewayClass` / `SSHGateway` / `SSHRoute` / `SSHReferenceGrant` 完整字段参考、CEL 校验与状态条件 |
| [`docs/deployment.md`](docs/deployment.md) | 前置依赖、Helm 安装、完整 Chart 参数、控制面/数据面 Prometheus 指标与控制器参数 |
| [`docs/operations.md`](docs/operations.md) | 接入验证、指纹与事件排查、三阶段身份密钥/双主机密钥无损轮换、审计、规模调优与卸载清理 |
| [`docs/development.md`](docs/development.md) | 目录结构、开发与基准测试命令、CI 校验、Kind 隔离 e2e 注意与发布流程 |

## 许可证

Apache License 2.0，详见 [LICENSE](LICENSE)。
