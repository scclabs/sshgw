# 开发与发布

## 常用命令

```bash
make help                       # 全部 Make 目标
make manifests generate         # 修改 *_types.go 或 RBAC 标记后重新生成 CRD、RBAC、DeepCopy
make fmt vet test lint          # 格式化、静态检查、单测（含 envtest）、golangci-lint
make run                        # 本地运行控制器
make helm-lint                  # helm lint + 模板渲染
make helm-package CHART_VERSION=0.6.1
```

## 目录结构

```text
cmd/main.go                     入口：参数解析、Manager、控制器注册
api/v1alpha1/*_types.go         CRD 类型与 +kubebuilder 标记
api/v1alpha1/zz_generated.*     生成物
internal/controller/            网关与路由控制器、路由规划、Informer 缓存裁剪、FieldIndexer 与 Predicate
internal/naming/                资源名、标签、注解约定
pkg/sshgateway/                 密钥处理、authorized_keys/CIDR 编译、sshpiper 配置生成（不访问集群）
config/{crd,rbac,samples}/      生成的清单与示例 CR
charts/sshgw/                   Helm Chart
test/e2e/                       Kind 端到端测试
```

修改 `*_types.go` 后必须重新生成并同步到 `charts/sshgw/templates/crd/`；端到端测试 `make test-e2e` 只面向独立的 Kind 集群，禁止指向共享开发或生产集群。更多开发红线见 [`AGENTS.md`](../AGENTS.md)。

## 发布

推送 `v<major>.<minor>.<patch>` 标签（或在 `main` 分支手动触发并传入 `version`）将运行 [`.github/workflows/release.yml`](../.github/workflows/release.yml)，发布：

- `ghcr.io/scclabs/sshgw:<version>`（`linux/amd64`、`linux/arm64`）
- `oci://ghcr.io/scclabs/charts/sshgw:<version>`
