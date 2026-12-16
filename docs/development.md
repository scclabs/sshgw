# 开发与发布

## 常用命令

```bash
make help                                              # 全部 Make 目标
make manifests generate                                # 修改 *_types.go 或 RBAC 标记后重新生成 CRD、RBAC、DeepCopy
make verify-crd-sync                                   # 校验 charts/sshgw/templates/crd 与 config/crd/bases 完全同步
make verify-proxy-deps                                 # 校验独立 cmd/sshgw-proxy 不依赖 k8s.io/prometheus/gRPC/OTel/zap
make verify-doc-consistency                            # 校验文档/API GoDoc/Chart 版本/指标注册一致性
make fmt vet lint                                      # 格式化、静态检查、标准 golangci-lint
make test TEST_ARGS="-race"                            # 标准库 testing 单测、envtest 与全栈真进程 E2E（支持 TEST_ARGS）
make test-e2e-fullstack TEST_ARGS="-race -count=3"     # 独立运行全栈控制面 + sshgw-proxy 真进程 E2E 套件
make test-e2e-cluster KUBECONTEXT=bz1-dev1             # 在指定开发集群中通过隔离临时命名空间运行非破坏性真集群 E2E 套件
go test -run=^$ -bench=. -benchtime=1x ./pkg/sshgateway ./internal/proxy ./internal/controller  # 基准测试冒烟校验
make run                                               # 本地运行控制器
make helm-lint                                         # helm lint + 覆盖默认/单命名空间/可选参数组合的模板渲染校验
make build                                             # 编译 bin/manager 与独立 bin/sshgw-proxy（注入 DefaultGatewayImage）
make docker-build IMG=... BASE_IMAGE=... RUNTIME_IMAGE=... GATEWAY_IMG=...  # 构建完整镜像（含 --target proxy 极简数据面目标）
make install KUBECONTEXT=<ctx>                         # 可通过 KUBECONTEXT 显式指定目标集群上下文
make helm-package CHART_VERSION=0.7.0
```

## 目录结构

```text
cmd/main.go, cmd/proxy.go       控制面 Manager 入口（并保留 proxy 子命令兼容入口）
cmd/sshgw-proxy/                独立极简零 k8s/零 Prometheus/log/slog 数据面二进制入口
api/v1alpha1/*_types.go         CRD 类型与 +kubebuilder / CEL 标记
api/v1alpha1/zz_generated.*     生成物（禁止手改）
internal/controller/            控制器、无损脏集状态缓存（gateway_index.go）、路由规划、Informer 缓存裁剪、FieldIndexer 与 Predicate
internal/proxy/                 自研原生 Go SSH 代理引擎（x/crypto/ssh、x/sys、PROXY protocol、三层 CIDR、限流/防爆破、inotify 零轮询热重载、SSHGWBIN v1 零拷贝查找、os.Root 审计、原生 OpenMetrics、优雅排水）
internal/naming/                资源名、标签、注解约定
pkg/sshgateway/                 64 分片密钥缓存、统一路由校验（ValidateRouteRule）、O(1) DeltaBuilder、SSHGWBIN v1 + SSHGWLZ4 二进制分片与 Ed25519 SnapshotManifest（零集群/外部依赖）
config/{crd,rbac,samples}/      生成的清单与示例 CR
charts/sshgw/                   Helm Chart（单一部署真源）
test/fullstack/                 全栈真进程 E2E 测试套件（envtest + 全控制器 + SnapshotServer + 真实 sshgw-proxy 子进程，涵盖正向、故障、重启与零残留回收）
test/e2e/                       Kubernetes 集群 E2E 测试（e2e_test.go 强制 kind- 隔离集群；cluster_e2e_test.go 非破坏性开发集群验证）
.ko.yaml                        ko 多平台构建与 DefaultGatewayImage -ldflags 注入配置
.github/workflows/              CI 校验（ci.yml）与版本发布（release.yml）
```

修改 `*_types.go` 后必须执行 `make manifests generate`，将生成物同步到 `charts/sshgw/templates/crd/` 并运行 `make verify-crd-sync` 验证；端到端测试 `make test-e2e` 强制校验上下文为 `kind-$(KIND_CLUSTER)`（指向非 Kind 集群将立即中止），并在测试失败时同样执行 `cleanup-test-e2e` 清理临时集群。更多开发红线见 [`AGENTS.md`](../AGENTS.md)。

## CI 与发布

- **PR / `main` 分支 CI**（[`.github/workflows/ci.yml`](../.github/workflows/ci.yml)）：自动运行 `make test TEST_ARGS="-race"`、校验 `git diff --exit-code`（确保生成物与格式化无脏改动）、`make verify-crd-sync`、`make verify-proxy-deps`、`make verify-doc-consistency`、`go test -run=^$ -bench=. -benchtime=1x ./pkg/sshgateway ./internal/proxy ./internal/controller`、`make build`、`docker build`（含 `--target proxy`）、标准 `make lint` 与 `make helm-lint`。
- **版本发布**（[`.github/workflows/release.yml`](../.github/workflows/release.yml)）：推送 `v<major>.<minor>.<patch>` 标签（或在 `main` 分支手动触发并传入 `version`）前先运行单元测试、静态检查、依赖/文档一致性与 Helm 校验，通过后由 `Dockerfile`（`docker buildx`）自动注入对应版本的 `DefaultGatewayImage`（`GATEWAY_IMG=ghcr.io/scclabs/sshgw:<version>`）并与 Helm 一并发布：
  - `ghcr.io/scclabs/sshgw:<version>`（`linux/amd64`、`linux/arm64`；默认产出同时内置 `/manager` 与独立零 `k8s.io/*` 依赖 `/sshgw-proxy` 的运行镜像，亦支持 `--target proxy` 产出独立极简数据面镜像）
  - `oci://ghcr.io/scclabs/charts/sshgw:<version>`
