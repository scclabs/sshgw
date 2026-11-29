# sshgw — 开发与 Agent 指南

`sshgw` 是基于 `sshpiper`（yaml 插件模式）的 Kubernetes SSH 网关算子，提供 `SSHGatewayClass`、`SSHGateway`、`SSHRoute`（`sshgw.scclabs.dev/v1alpha1`）。

## 项目结构

```
cmd/main.go                    Manager 入口（注册控制器与参数解析）
api/v1alpha1/*_types.go        SSHGatewayClass、SSHGateway、SSHRoute CRD 定义（含 +kubebuilder 标记）
api/v1alpha1/zz_generated.*    自动生成文件（严禁手动编辑）
internal/controller/*          控制器调谐逻辑（生成 sshpiper Deployment/Service/ConfigMap/Identity）
config/crd/bases/*             生成的 CRD 清单（严禁手动编辑）
config/rbac/role.yaml          生成的 RBAC 清单（严禁手动编辑）
config/samples/*               示例 CR 清单
charts/sshgw/                  Helm Chart（支持 --gateway-namespace 默认随 .Release.Namespace）
```

## 核心开发规则

- **严禁直接修改自动生成文件**：`config/crd/bases/*.yaml`、`config/rbac/role.yaml`、`**/zz_generated.*.go`。修改 `*_types.go` 或 RBAC 标记后执行 `make manifests generate` 并同步至 `charts/sshgw/templates/`。
- **遵循 Kubernetes 日志规范**：日志首字母大写、结尾不加句号、明确指明资源类型、键值对成对平衡。
- **端到端测试隔离**：`make test-e2e` 面向独立 Kind 集群运行，切勿直连生产/共用集群。

## 常用校验命令

```bash
make manifests generate fmt vet  # 生成清单与格式化检查
make lint                        # 运行 golangci-lint
make test                        # 运行单元测试与 envtest 集成测试
make helm-lint                   # 校验并渲染 charts/sshgw
```

## 发布工作流

推送 `v<major>.<minor>.<patch>` 标签会触发 `.github/workflows/release.yml`，构建并推送多架构容器镜像 `ghcr.io/scclabs/sshgw:<version>` 与 OCI Helm Chart `oci://ghcr.io/scclabs/charts/sshgw:<version>`。
