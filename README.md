# sshgw

Kubernetes SSH 网关算子。`SSHGateway` 在网关命名空间（`--gateway-namespace`）中独立运行 [sshpiper](https://github.com/tg123/sshpiper) 实例（支持同命名空间多网关并存），每条 `SSHRoute` 渲染为 sshpiper yaml 插件的路由：按登录用户名与授权公钥校验接入请求，并转发到同命名空间或经 `SSHReferenceGrant` 授权的后端 `sshd` Service。

API 参考 Kubernetes Gateway API 模型（API Group：`sshgw.scclabs.dev/v1alpha1`）：

| 资源 | 作用域 | 作用 |
| --- | --- | --- |
| `SSHGatewayClass` | Cluster | 声明由哪个控制器处理（`controllerName` 必须为 `sshgw.scclabs.dev/ssh-gateway`） |
| `SSHGateway` | Namespace | 一个独立的 sshpiper 数据面实例（位于网关命名空间内，支持多网关并存与独立路由表） |
| `SSHRoute` | Namespace | 用户名 → 后端 `sshd` Service 的公钥转发规则，支持外部公钥源、来源 CIDR ACL、临时停用、定时过期与多网关挂载 |
| `SSHReferenceGrant` | Namespace | 放在目标后端命名空间中，显式授权其他命名空间的 `SSHRoute` 跨命名空间引用指定或全部 `Service` |

关键特性：
- **严格公钥与纵深加固**：仅支持公钥认证（禁止 key options、证书、DSA 与 < 2048 位 RSA）；sshpiper 以 UID 65532 非 root 运行、只读根文件系统、丢弃全部 capability、关闭本地/远程端口转发、不挂载 ServiceAccount token；内置可选 `failtoban` 防爆破、数据面 `NetworkPolicy` 与可信源白名单 `PROXY protocol`。
- **多网关隔离与大规模路由**：网关命名空间内多个 `SSHGateway` 彼此隔离运行；路由表自动按 768 KiB 分片写入最多 32 个 `ConfigMap`（总容量 ~24 MiB）并通过 Projected Volume 挂载，保持热更新（新连接生效、无需重启 Pod）与控制面重启期间的数据面自治。
- **灵活密钥管理与生命周期控制**：`SSHRoute` 支持内联 `authorizedKeys` 与同命名空间 `authorizedKeysFrom`（`ConfigMap`/`Secret`），支持路由/规则级 `disabled` 与基于 `expiresAt` 的自动过期与用户名释放。
- **确定性密钥与可控无损轮换**：自动维护网关主机密钥（`sshgw-<gateway>-hostkey`）与平台后端身份密钥（`sshgw-identity`），在 `SSHGateway.status` 公布 SHA-256 指纹；支持 `extraHostKeySecretName` 双主机密钥平滑切换及 `prepare`/`promote`/`finalize` 三阶段身份密钥轮换。
- **高可用、可观测与会话审计**：支持多副本零中断滚动更新、PDB、完整 Pod 调度与 Service 扩展；提供控制面与数据面 Prometheus 指标、Kubernetes Events 与可选 `asciicast`/`typescript` 会话录屏审计。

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

创建最小示例并查看状态（完整样例见 [`config/samples/`](config/samples/)）：

```bash
kubectl apply -f config/samples/
kubectl -n sshgw-system get sshgateway
kubectl -n project-demo get sshroute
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
| [`docs/architecture.md`](docs/architecture.md) | 架构图、对象模型、多网关与分片产出、`sshgw-identity`、缓存索引与路由规划规则 |
| [`docs/crd.md`](docs/crd.md) | 最小示例、`SSHGatewayClass` / `SSHGateway` / `SSHRoute` / `SSHReferenceGrant` 完整字段参考、CEL 校验与状态条件 |
| [`docs/deployment.md`](docs/deployment.md) | 前置依赖、Helm 安装、Chart 参数、控制面/数据面 Prometheus 指标与控制器参数 |
| [`docs/operations.md`](docs/operations.md) | 接入验证、指纹与事件排查、三阶段身份密钥/双主机密钥无损轮换、审计与卸载清理 |
| [`docs/development.md`](docs/development.md) | 目录结构、开发命令、e2e 测试注意与发布流程 |

## 许可证

Apache License 2.0，详见 [LICENSE](LICENSE)。
