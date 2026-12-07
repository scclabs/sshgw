# 开发与发布

## 常用命令

```bash
make help                                              # 全部 Make 目标
make manifests generate                                # 修改 *_types.go 或 RBAC 标记后重新生成 CRD、RBAC、DeepCopy
make verify-crd-sync                                   # 校验 charts/sshgw/templates/crd 与 config/crd/bases 完全同步
make fmt vet lint                                      # 格式化、静态检查、golangci-lint
make test TEST_ARGS="-race"                            # 单测与 envtest（支持通过 TEST_ARGS 传入额外 go test 参数）
go test -run=^$ -bench=. -benchmem ./pkg/... ./internal/...  # 运行规划、序列化、ACL 与控制器基准测试
make run                                               # 本地运行控制器
make helm-lint                                         # helm lint + 覆盖默认/单命名空间/可选参数组合的模板渲染校验
make docker-build IMG=... BASE_IMAGE=... RUNTIME_IMAGE=...   # 支持覆盖构建镜像与 distroless 运行时镜像源
make install KUBECONTEXT=<ctx>                         # 可通过 KUBECONTEXT 显式指定目标集群上下文
make helm-package CHART_VERSION=0.6.1
```

## 目录结构

```text
cmd/main.go, cmd/proxy.go       单一二进制入口：默认运行控制面 Manager，`proxy` 子命令运行原生 SSH 代理引擎
api/v1alpha1/*_types.go         CRD 类型与 +kubebuilder / CEL 标记
api/v1alpha1/zz_generated.*     生成物（禁止手改）
internal/controller/            控制器、增量状态缓存（gateway_index.go）、路由规划、Informer 缓存裁剪、FieldIndexer 与 Predicate
internal/proxy/                 自研原生 Go SSH 代理引擎（x/crypto/ssh、PROXY protocol、三层 CIDR、限流/防爆破、无锁热重载、os.Root 审计、低基数指标、优雅排水）
internal/naming/                资源名、标签、注解约定
pkg/sshgateway/                 64 分片密钥缓存、路由规划与紧凑 TSV 分片编解码（shard.go，不访问集群）
config/{crd,rbac,samples}/      生成的清单与示例 CR
charts/sshgw/                   Helm Chart
test/e2e/                       Kind 端到端测试（强校验 kind- 上下文）
.github/workflows/              CI 校验（ci.yml）与版本发布（release.yml）
```

修改 `*_types.go` 后必须执行 `make manifests generate`，将生成物同步到 `charts/sshgw/templates/crd/` 并运行 `make verify-crd-sync` 验证；端到端测试 `make test-e2e` 强制校验上下文为 `kind-$(KIND_CLUSTER)`（指向非 Kind 集群将立即中止），并在测试失败时同样执行 `cleanup-test-e2e` 清理临时集群。更多开发红线见 [`AGENTS.md`](../AGENTS.md)。

## CI 与发布

- **PR / `main` 分支 CI**（[`.github/workflows/ci.yml`](../.github/workflows/ci.yml)）：自动运行 `make test TEST_ARGS="-race"`、校验 `git diff --exit-code`（确保生成物与格式化无脏改动）、`make verify-crd-sync`、`make lint` 与 `make helm-lint`。
- **版本发布**（[`.github/workflows/release.yml`](../.github/workflows/release.yml)）：推送 `v<major>.<minor>.<patch>` 标签（或在 `main` 分支手动触发并传入 `version`）前先运行单元测试、静态检查与 Helm 校验，通过后通过 `ko` 与 Helm 发布：
  - `ghcr.io/scclabs/sshgw:<version>`（`linux/amd64`、`linux/arm64`；`config/manager/manager.yaml` 不硬编码 `command`，同时兼容 `ko` 与 `Dockerfile` 镜像）
  - `oci://ghcr.io/scclabs/charts/sshgw:<version>`
