# sshgw

Kubernetes SSH 网关算子。单个 `SSHGateway` 在网关命名空间中运行一个 [sshpiper](https://github.com/tg123/sshpiper) 实例，每条 `SSHRoute` 渲染为 sshpiper yaml 插件的一条路由：按登录用户名与授权公钥校验接入请求，并转发到后端 `sshd` Service。

API 参考 Kubernetes Gateway API 的三段式模型（API Group：`sshgw.scclabs.dev/v1alpha1`）：

| 资源 | 作用域 | 作用 |
| --- | --- | --- |
| `SSHGatewayClass` | Cluster | 声明由哪个控制器处理（`controllerName` 必须为 `sshgw.scclabs.dev/ssh-gateway`） |
| `SSHGateway` | Namespace | 一个 sshpiper 实例（同网关命名空间只服务最早创建的一个活跃网关） |
| `SSHRoute` | Namespace | 用户名 → 后端 `sshd` Service 的公钥转发规则，支持来源 CIDR ACL 与多网关挂载 |

关键特性：
- **严格公钥与安全加固**：仅支持公钥认证（禁止 key options、证书、DSA 与 < 2048 位 RSA）；sshpiper 以 UID 65532 非 root 运行，丢弃全部 capability，关闭本地/远程端口转发。
- **确定性主机密钥与身份密钥**：自动维护网关主密钥（`sshgw-<gateway>-hostkey`）与平台后端登录密钥（`sshgw-identity`），支持在 `SSHRoute` 中直接内联后端主机公钥（`hostKey`）或通过 `<service>-hostkey` Secret 校验后端主机身份。
- **路由热更新**：sshpiper 在每个新连接上重新读取 `ConfigMap`，路由变更无需重启网关 Pod。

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

创建最小示例并查看路由状态（完整样例见 [`config/samples/`](config/samples/)）：

```bash
kubectl apply -f config/samples/
kubectl -n sshgw-system get sshgateway
kubectl -n project-demo get sshroute
```

## 常用运维命令

```bash
# 查看网关对外地址与当前生效路由表
kubectl -n sshgw-system get svc,sshgateway
kubectl -n sshgw-system get configmap sshgw-main -o jsonpath='{.data.sshpiperd\.yaml}'
```

## 文档索引

| 文档 | 内容 |
| --- | --- |
| [`docs/architecture.md`](docs/architecture.md) | 架构图、对象模型、控制器产出、`sshgw-identity` 与路由冲突规则 |
| [`docs/crd.md`](docs/crd.md) | 最小示例、`SSHGatewayClass` / `SSHGateway` / `SSHRoute` 字段参考、`<service>-hostkey` 与状态条件 |
| [`docs/deployment.md`](docs/deployment.md) | 前置依赖、Helm 安装、Chart 参数、控制器 CLI 参数与本地开发部署 |
| [`docs/operations.md`](docs/operations.md) | 接入验证、指纹校验、排障表与卸载清理 |
| [`docs/development.md`](docs/development.md) | 目录结构、开发命令、e2e 测试注意与发布流程 |

## 许可证

Apache License 2.0，详见 [LICENSE](LICENSE)。
