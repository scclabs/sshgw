# sshgw — 开发红线

架构、安装、CRD 字段与运维说明见 [README.md](./README.md) 与 [docs/](./docs/)。本文件只列必须遵守的硬规则。

## 不可协商

1. **生成物禁止手改**：`config/crd/bases/*`、`config/rbac/*.yaml`、`**/zz_generated.*`。改 `*_types.go` 或 RBAC 标记后执行 `make manifests generate`，并同步 CRD 到 `charts/sshgw/templates/crd/`。
2. **契约变更需同步三处**：`pkg/sshgateway` 的配置结构、`internal/naming` 的资源名/标签/注解、Chart 与 `config/samples`。这些是与上层平台或调用方的接口。
3. **只支持公钥认证**：不得引入密码、keyboard-interactive、证书或带 options 的 authorized key。
4. **网关强化不可关闭**：sshpiper 必须非 root、丢弃全部 capability、关闭本地与远程端口转发、不挂载 ServiceAccount token。
5. **身份密钥只生成一次**：`sshgw-identity` 与 `sshgw-<gateway>-hostkey` 一旦存在不得重新生成，否则所有客户端与后端校验全部失效。
6. **网关作用域与跨命名空间隔离不可绕过**：只有位于 `--gateway-namespace` 且归属本控制器的 `SSHGateway` 可创建独立数据面（互不共享配置与路由表）；跨命名空间后端引用必须经目标命名空间 `SSHReferenceGrant` 显式授权，拒绝时不得探测目标 `Service`/`Secret`；数据面必须以纯公钥 `/sshpiperd/plugins/lua`（`router.lua`，仅注册 `new_connection` / `next_auth_methods={"publickey"}` / `publickey` 三个回调，禁止注册密码/none/keyboard-interactive 回调）排在插件链首位以维持纯公钥认证与 CIDR 访问控制。

## 校验

```bash
make fmt vet && make test && make lint
make helm-lint
```

`make test-e2e` 只面向独立 Kind 集群，禁止指向共享开发或生产集群。

## 日志

首字母大写、结尾不加句号、键值对成对平衡、明确资源类型。详见 Kubernetes 日志规范。
