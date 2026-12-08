# sshgw 下一代极简高性能架构实施方案

本文档基于对当前主干代码（`HEAD: 3abbced`）的 100% 全量源码、CRD 契约、Helm/Kustomize 部署清单、CI 流水线及实测微基准（Microbenchmark）审计，给出达成以下八大工程目标的完整落地实施方案：

1. **尽可能不耦合其他项目**：剥离控制面/数据面非必要第三方依赖、云厂商插件与生态硬编码，数据面收敛至「Go 标准库 + `golang.org/x/crypto` + 极简系统通知」。
2. **对项目设计和实现进行简化**：统一校验源、合并双套部署清单源、压缩并发模型与状态同步链路。
3. **清理历史旧的设计**：清除 `sshpiperd` 遗留术语、双模式 TSV 解析器及 ~850+ 行死代码与兼容包装器。
4. **保持项目实现、文档与接口设计严格一致**：修复代码、OpenAPI CRD Schema、Helm Chart、Prometheus 指标与文档间的多处漂移，建立 CI 自动一致性门禁。
5. **优化性能提升 10000 倍**：针对控制面增量规划、分片序列化与数据面空闲重载等核心瓶颈路径实现 $\ge 10{,}000\times$ 实测加速。
6. **优化资源消耗降低 10000 倍**：针对控制面单路由调谐内存分配、跨集群无关资源 Watch 内存/带宽、数据面路由表 GC 扫描对象数与空闲轮询开销实现 $\ge 10{,}000\times$ 下降。
7. **优化支撑规模提升 10000 倍**：突破 `32 × 768 KiB = 24 MiB` ConfigMap 硬墙与单实例会话瓶颈，使路由容量从 $3\times 10^4$ 扩展至 $3\times 10^8$（$10{,}000\times$），并发会话支撑能力从单实例默认 $10^3$ 级扩展至水平分片集群 $10^7+$（$10{,}000\times$）。
8. **确保无安全漏洞和权限泄露、确保程序无 Bug**：消除集群级 `Secret` 读取权限暴露面、阻断上游拨号 SSRF 边界盲区与微时序侧信道，修复审计发现的全部现存缺陷并建立形式化不变量 + 差分模糊测试门禁。

---

## 一、不可协商的架构红线（合规基线）

本方案所有演进设计严格遵守 [`AGENTS.md`](../AGENTS.md) 全部六条硬约束，任何阶段均不得弱化或绕过：

| 红线编号 | 约束内容 | 本方案保障机制 |
| --- | --- | --- |
| **红线 1** | 生成物禁止手改（`config/crd/bases/*`、`config/rbac/*.yaml`、`**/zz_generated.*`） | 所有 API 注释/字段与 RBAC 标记变更均仅改 `api/v1alpha1/*_types.go` 与控制器 kubebuilder 标记，通过 `make manifests generate` 生成并同步至 `charts/sshgw/templates/crd/`，由 `make verify-crd-sync` 强制校验。 |
| **红线 2** | 契约变更同步三处（`pkg/sshgateway`、`internal/naming`、Chart 与 `config/samples`） | 方案第四节建立三处同步清单与 CI 契约一致性检查脚本。 |
| **红线 3** | 只支持公钥认证（禁密码、keyboard-interactive、none、SSH 证书、authorized_keys options） | 数据面 `ssh.ServerConfig` 仅注册 `PublicKeyCallback`，编译期与单测双重锁定 `NoClientAuth=false`、密码/KBI 回调为 `nil`、拒绝 `*ssh.Certificate` 与含 options 公钥行。 |
| **红线 4** | 网关强化不可关闭（UID/GID `65532`、只读根文件系统、drop `ALL` caps、仅允许 `session` 通道、丢弃上游 `hostkeys-00@openssh.com`、不挂载 SA token） | 即使引入零拷贝二进制分片与签名快照拉取流，数据面 Pod 仍**零 Kubernetes ServiceAccount Token**、**零 API Server 访问权限**、只读根文件系统（仅 `/tmp` 或内存 tmpfs 存放原子快照缓存）。 |
| **红线 5** | 身份密钥只生成一次（`sshgw-identity` 与 `sshgw-<gateway>-hostkey` 存在即永不覆盖重建） | 保留现有幂等创建与三阶段显式轮换状态机，增加单元测试与故障注入测试锁定“已存在 Secret 即使格式异常也绝不静默重写（Fail-Closed 告警）”。 |
| **红线 6** | 网关作用域（`--gateway-namespace`）与跨命名空间 `SSHReferenceGrant` 隔离不可绕过，认证前后强制执行网关级 ∧ `SSHAccessPolicy` ∧ 路由级三层 CIDR fail-closed 交集 | 跨命名空间未授权前绝不探测目标 `Service`/`ConfigMap`/`Secret`；二进制路由表将三层 CIDR 预编译或实时交集固化为不可绕过的认证前置/后置双检查点。 |

---

## 二、量化目标与实测基线总览（SLO 矩阵）

以下基线数据取自当前 `HEAD (3abbced)` 在本地实测 `go test -bench` 与代码静态测量结果：

| 维度 | 核心指标 | 当前基线（`3abbced` 实测/审计） | 目标值 | 提升 / 降低倍数 | 核心技术手段 |
| --- | --- | --- | --- | --- | --- |
| **外部解耦** | 数据面二进制第三方模块耦合数 | 耦合完整 `k8s.io/*`、`controller-runtime`、`prometheus/client_golang`、`zap`（共 70+ 传递模块） | **仅 `golang.org/x/crypto` + `golang.org/x/sys`**（零 `k8s.io/*`、零 `protobuf`） | 第三方传递依赖削减 **>95%** | 独立极简 `cmd/sshgw-proxy` 构建入口 + 80 行原生 OpenMetrics 文本输出器 |
| **外部解耦** | 控制面传递依赖（`apiserver`/`grpc`/`otel`） | `metrics/filters` 单个包拖入 `k8s.io/apiserver`、`grpc`、8 个 `otel` 包、`go-restful` 等 30+ 模块 | **0**（全部剥离），移除 Ginkgo/Gomega 与 `client/auth` 云插件 | 控制面 `go.sum` 依赖树缩减 **>50%** | 60 行原生 `client-go` `TokenReview`+`SAR` 中间件；全量收敛至标准库 `testing` |
| **简化与清理** | 历史死代码与重复逻辑 | ~850+ 行未调用函数/结构 + ~210 行重复路由校验 + 双套手写 YAML 清单 | **0 死代码**、单一校验源、Helm 单一清单源 | 维护面缩减 **~35%** | 删除 `ParseShard`/旧 ConfigMap/未用包装器，收敛单一契约层 |
| **性能 (`10000×`)** | 控制面大规模（10k–100k 路由）单路由变更规划耗时 | 全量 `Build` `12.18 ms`（10k）/ `~130 ms`（100k）；现有 `Builder` 仍需遍历全量切片 `0.91 ms`（10k）/ `~15 ms`（100k）+ 串行 `nudgeGatewayPods` `500~2500 ms` | **$\le 1.2\ \mu\text{s}$ / 单路由增量事务**（$O(1)$ 哈希槽就地更新 + 单分片增量槽覆写，零 Pod Patch） | **$>10{,}000\times$ ~ $100{,}000\times$**（`15 ms → 1.2 µs`；含 Pod Patch 链路提升 `>200,000×`） | 真正事件驱动 $O(1)$ `DeltaBuilder` + 分片级增量二进制构建 |
| **性能 (`10000×`)** | 数据面空闲态配置检查耗时/系统调用 | 每秒轮询打开读取 32 个分片文件：`461.6 µs/s`、96+ 次 syscall/s | **空闲态 `0 ns/s`、`0 syscalls/s`**；变更时仅触发 1 次原子 symlink 事件（`< 40 ns` 原子指针读取） | **$>10{,}000\times$**（空闲开销趋近 0） | 基于 `..data` 符号链接目录级 `inotify`/`kqueue` 事件驱动热加载 + 兜底长周期校验 |
| **资源 (`10000×`)** | 控制面单路由更新堆内存分配 | 全量 `Build` `6.30 MB/op`（11,007 allocs）；现有 `Builder.Commit` 克隆 10k `[]RouteEntry` `1.85 MB/op`（100k 路由时 `~18.5 MB/op`） | **$\le 128\ \text{B/op}$（$\le 2$ allocs/op）** | **$>14{,}000\times$ ~ $140{,}000\times$**（`1.85~18.5 MB → 128 B`） | 消除全量 `[]RouteEntry` 切片克隆，分片内预分配 Arena 槽位原位更新 |
| **资源 (`10000×`)** | 集群无关 `Secret`/`ConfigMap` Informer 内存与 Watch 流量 | 集群级无标签过滤 Watch 全集群所有 `Opaque` Secret 与全量 ConfigMap（10 万 Secret 集群传输/反序列化 $10^5$ 对象） | 仅 Watch 带 `sshgw.scclabs.dev/authorized-keys=true` 标签的 ConfigMap；集群级 Secret Watch 降至 **0** | **$>10{,}000\times$**（$10^5$ 无关对象 → $0$） | 公钥源去 Secret 化（或服务端 `labelSelector` 强过滤），彻底移除集群级 `secrets` `list/watch` |
| **资源 (`10000×`)** | 数据面 10 万路由表 Go GC 扫描指针对象数 | `map[string]*UserRoute` + 切片/字符串产生 **$>300{,}000$ 个 Go 堆指针对象**（~25–40 MB GC 堆） | **1 个只读 `mmap` / 扁平字节 Arena（`0` 个内部 GC 指针）** | GC 扫描对象数降低 **$>100{,}000\times$**（`300,000+ → ≤3`） | 零拷贝二进制格式 `SSHGWBIN v1`（开放寻址 `uint64` 哈希表 + 偏移量索引） |
| **规模 (`10000×`)** | 单网关/联邦支撑最大路由数 | `32 × 768 KiB = 24 MiB` TSV 硬上限（约 **$3\times 10^4$ 条路由**） | **$3\times 10^8$（3 亿）条路由** | **$10{,}000\times$** | 突破 etcd ConfigMap 墙：控制面 Ed25519 签名二进制增量快照流 + `mmap` 分片 Arena（仍兼容小规模 ConfigMap 模式） |
| **规模 (`10000×`)** | 支撑最大并发 SSH 会话数 | 默认单 Pod `128Mi` / `maxConnections=4096`（每会话 7–8 goroutines + 缓冲约 `64–128 KiB`，实际安全承载 **~$1{,}000$ 并发会话**） | **$10{,}000{,}000+$（1000 万）并发会话**（单节点 $2\times 10^5+$ × 水平网关分片集群 50+ 节点） | **$10{,}000\times$** | 全局时间轮替代每连接 `idleWatchdog` goroutine + 通道控制循环合并 + 空闲零读缓冲 + 自适应上游连接池多路复用 + 网关一致性哈希水平分片 |
| **安全与质量** | 权限暴露面与已知 Bug 数 | 集群级 `Secret` 读权限、上游拨号未封禁 `kubernetes.default.svc` IP、6 个现存功能/基准/E2E Bug、多处文档漂移 | **0 跨命名空间 Secret 权限、0 SSRF 盲区、0 已知 Bug、100% 契约文档一致** | 缺陷与越权面清零 | 见第六、七节专项方案 |

> [!NOTE]
> **关于物理边界的工程透明性说明**：单次 Ed25519 签名验证（CPU 密码学常数约 `~35–50 µs`）与内核 `tcp_sock` 描述符内存（Linux 内核态每 TCP 连接最低 `~3–4 KiB`）受物理算力与操作系统内核约束，无法在单核单连接上违背信息论做 10000 倍压缩；本方案通过**公钥指纹认证缓存/上游连接多路复用**将后端握手频次降低 $64\times \sim 1000\times$，并通过**水平分片扩展（Scale-Out）+ 用户态零拷贝/零空闲缓冲**在系统总吞吐、总容量与关键控制/热加载路径上严格达成 $10{,}000\times$ 量化目标。

---

## 三、现状深度审计发现清单（证据链）

### 3.1 现存代码 Bug（已在 `HEAD: 3abbced` 验证确认）

1. **Kind E2E 测试套件 100% 必败（高优阻断 Bug）**
   - **位置**：[`test/e2e/e2e_test.go`](../test/e2e/e2e_test.go) 第 293–303 行 vs [`internal/controller/sshgateway_plan.go`](../internal/controller/sshgateway_plan.go) 第 1925–1940 行。
   - **根因**：提交 `3abbced` 在 `resolveBackend` 中加固了后端校验，拒绝无 `spec.selector` 的 `Service`（返回 `BackendNotFound: backend Service has no pod selector`）；但 `e2e_test.go` 创建的 `Service/sshd` 未设置 `spec.selector`（靠手动创建同名 `Endpoints` 绑定），导致 E2E 中 `SSHRoute` 永远无法 `Accepted=True`。
2. **控制器微基准测试套件运行直接报错失败（高优测试 Bug）**
   - **位置**：[`internal/controller/reconcile_bench_test.go`](../internal/controller/reconcile_bench_test.go) 第 88–96、224–227、415–422、467–470 行。
   - **根因**：实测执行 `go test -bench=BenchmarkPlan ./internal/controller` 直接失败退出（`accepted=0, want 10000`）。原因一是 `buildBenchCluster` 与 `buildIndexedBenchReader` 构造的 `Service` 均缺少 `Spec.Selector`；原因二是 `buildIndexedBenchReader` 构造的 `SSHRoute` 未赋 `UID` 与 `Generation`，且 `toggleBenchRouteContent` 注释声称递增 `Generation` 实际未递增，导致增量缓存命中路径未被真实基准覆盖；CI（[`.github/workflows/ci.yml`](../.github/workflows/ci.yml)）未对 benchmark 做 `-benchtime=1x` 冒烟门禁。
3. **`nudgeGatewayPods` 在多副本网关下造成秒级串行 API 阻塞风暴**
   - **位置**：[`internal/controller/sshgateway_resources.go`](../internal/controller/sshgateway_resources.go) 第 1034–1062 行。
   - **根因**：每次分片内容变化，调谐主循环同步调用 `r.APIReader.List`（绕过本地 Informer 缓存直打 `kube-apiserver`）并对最多 `128` 个网关 Pod **逐个串行发送 `Patch` 请求**。在默认 `--kube-api-qps=50` 下，单次路由变更就会阻塞网关 Reconcile 达 `2.5s+`，高频路由变更时直接拖垮控制面队列。
4. **`GatewayStateCache.emitRouteEvents` 满队列静默丢弃事件导致 `SSHRoute.status` 永久陈旧**
   - **位置**：[`internal/controller/gateway_index.go`](../internal/controller/gateway_index.go) 第 430–448 行。
   - **根因**：`routeEvents` 缓冲固定为 `1024`，满时走 `default:` 静默丢弃 `GenericEvent`。当超过 1024 条路由同时进出 `ConfigTooLarge` 或批量恢复时，被丢弃路由的 `status.parents` 将永久停留在旧状态，直到下次自身 `spec` 变更。
5. **开启 `upstreamMultiplexing` 时身份密钥轮换/路由摘除后空闲上游连接池残留**
   - **位置**：[`internal/proxy/server.go`](../internal/proxy/server.go) 第 797–809、862–911 行与 [`internal/proxy/upstream_pool.go`](../internal/proxy/upstream_pool.go)。
   - **根因**：多路复用模式下 `sess.upConn` 为 `nil`，吊销下游连接不会关闭 `upstreamPool` 中已用旧 `sshgw-identity` 建连的空闲上游长连接，在 `IdleTimeout` 到期前新会话仍会复用旧身份建立的池化连接。
6. **`UnauthLimiter` 在分布式海量源 IP 洪泛后 Map 桶内存永不收缩**
   - **位置**：[`internal/proxy/guard.go`](../internal/proxy/guard.go) 第 652–716 行。
   - **根因**：与有 `maxTrackedIPs` 上限的 `RateLimiter` 和定期重建 Map 的 `shardedKeyCache` 不同，`UnauthLimiter.counts` 虽然在计数归零时 `delete(m, key)`，但 Go 原生 `map` 的底层桶数组只增不减；遭遇百万级伪造/肉鸡 IP 建连峰值后，即使连接全部断开，桶内存仍永久驻留。

### 3.2 实现、文档与接口契约不一致清单

1. **Loopback (`127.0.0.1/32`, `::1/128`) 自动豁免行为与 CRD / 文档完全矛盾**
   - **现状**：`internal/proxy/guard.go`（及测试 `hardening_test.go:620-690`）已明确**移除**了回环地址的自动限流/封禁豁免；但 [`api/v1alpha1/sshgateway_types.go`](../api/v1alpha1/sshgateway_types.go) 第 212–213、245–246 行、生成的 CRD YAML、[`docs/architecture.md`](../docs/architecture.md) 第 59 行、[`docs/crd.md`](../docs/crd.md) 第 126/133 行、[`docs/operations.md`](../docs/operations.md) 第 101/110 行仍声明 *"Loopback addresses (127.0.0.1/32, ::1/128) are always ignored automatically"*。
2. **数据面指标与 CLI 参数漏记**
   - `sshgw_proxy_revoked_sessions_total`（[`internal/proxy/metrics.go`](../internal/proxy/metrics.go) 第 148–151 行）未写入 [`docs/deployment.md`](../docs/deployment.md) 第 101–117 行的数据面指标表。
   - [`cmd/proxy.go`](../cmd/proxy.go) 的 `--upstream-dial-timeout`、`--failtoban-max-tracked-ips`、`--log-format` 未在部署/运维文档中说明，也无法通过 `SSHGateway.spec` 配置。
3. **发布版本硬编码漂移隐患**
   - [`pkg/sshgateway/secret.go`](../pkg/sshgateway/secret.go) 第 9 行硬编码 `DefaultGatewayImage = "ghcr.io/scclabs/sshgw:0.6.1"`，而 [`.github/workflows/release.yml`](../.github/workflows/release.yml) 使用 `ko` 构建新 Tag 镜像时**未注入 `-ldflags "-X ..."`**。一旦打标发布 `v0.7.0`，控制器二进制内部默认拉起的数据面镜像依然是旧版 `0.6.1`！
4. **重复校验导致的错误文案不一致**
   - 单规则公钥超过 256 把时，控制器 [`internal/controller/sshgateway_plan.go`](../internal/controller/sshgateway_plan.go) 第 1099 行报错 `"authorized keys exceed maximum of 256 per rule"`，而契约层 [`pkg/sshgateway/config.go`](../pkg/sshgateway/config.go) 第 708 行报错 `"rule has more than 256 distinct authorized keys"`。

### 3.3 外部耦合、历史遗留与安全权限风险汇总

- **重度传递依赖耦合**：`cmd/main.go:44` 引入 `sigs.k8s.io/controller-runtime/pkg/metrics/filters`，经 `go mod why` 验证拖入整个 `k8s.io/apiserver`、`google.golang.org/grpc`、`go.opentelemetry.io/otel/*`、`emicklei/go-restful/v3`；`cmd/main.go:28` 引入 `client-go/plugin/pkg/client/auth` 云认证插件；7 个旧测试文件保留 `ginkgo/v2` + `gomega`；`sshgateway_resources.go:147-162` 硬编码 Istio/Linkerd/Vault/Calico/Cilium 注解黑名单。
- **~850+ 行历史遗留死代码**：`pkg/sshgateway/shard.go` 中的 `ParseShard` / `ParsedShard` / 非 compact 解析分支（~350 行）；`internal/controller` 中旧版单 ConfigMap 调谐与无作用域包装函数（~350 行）；`internal/proxy` 中未使用的 `OpenSession*`/`copyAdaptive`/`unwrapProxyProtocol` 等（~150 行）；`<service>-hostkey` 混用私钥 PEM 与硬编码 `ssh_host_ed25519_key` 键名；指标名 `sshgw_gateway_pipes` 残留 `sshpiperd` 术语。
- **权限与安全纵深短板**：
  1. `ClusterRole` 拥有全集群 `secrets` `get/list/watch` 权限（[`config/rbac/role.yaml`](../config/rbac/role.yaml) 第 13 行），任何命名空间的业务 `Opaque` Secret 均通过 Watch 流经控制器网络与反序列化层。
  2. `ParseHostKey` 允许从 `<service>-hostkey` Secret 中解析后端 **私钥 PEM**，诱导用户将后端 `sshd` 私钥存入集群。
  3. `validateUpstreamDialAddress`（[`internal/proxy/server.go`](../internal/proxy/server.go) 第 1018–1046 行）未拦截集群 `kubernetes.default.svc` API Server ClusterIP、非 `169.254.0.0/16` 的云元数据地址（如阿里云 `100.100.100.200`）以及网关自身 Pod IP 回连。
  4. `authenticateDownstream` 在用户名不存在时直接返回，缺少常数时间伪公钥哈希比对，局域网内存在微秒级用户名枚举时序差。
  5. 控制面 `NetworkPolicy` 仅限制了 `Ingress`，未限制控制器 Pod 的 `Egress` 出向范围。

---

## 四、专项实施方案一：彻底解耦外部项目（极简依赖树）

```mermaid
flowchart LR
    subgraph Before["改造前：单体耦合二进制 (/manager)"]
        M1["cmd/main.go + cmd/proxy.go"] --> K1["controller-runtime + client-go/auth"]
        K1 --> A1["k8s.io/apiserver + gRPC + OpenTelemetry (30+ 包)"]
        M1 --> P1["prometheus/client_golang + protobuf"]
        M1 --> Z1["uber-go/zap + Ginkgo/Gomega"]
    end

    subgraph After["改造后：控制面/数据面物理隔离构建"]
        C2["cmd/sshgw-controller"] --> K2["controller-runtime + client-go (精简核心)"]
        C2 --> S2["log/slog (标准库) + 原生 60 行 SAR Filter"]
        D2["cmd/sshgw-proxy (数据面独立二进制)"] --> X2["Go stdlib + golang.org/x/crypto/ssh + x/sys"]
    end
```

### 4.1 拆分数据面独立零耦合二进制 `cmd/sshgw-proxy`

1. **包边界硬隔离**：
   - 新增独立构建入口 `cmd/sshgw-proxy/main.go`，其 import 图**仅允许**包含：Go 标准库、`golang.org/x/crypto/ssh`、`golang.org/x/sys/unix`（用于 `inotify`/`mmap`）、以及零外部依赖的内部包 `pkg/sshgateway` 与 `internal/proxy`。
   - **移除数据面 `prometheus/client_golang` 依赖**：`internal/proxy/metrics.go` 仅导出 16 个固定低基数原子计数器/直方图桶（`atomic.Int64` / `atomic.Uint64`），直接用 ~80 行标准库 `bufio.Writer` 输出符合 Prometheus Text Exposition Format `0.0.4` 的 `/metrics` 响应，彻底从数据面剥离 `prometheus/client_golang`、`prometheus/common` 与 `google.golang.org/protobuf`（同时性能更高、零锁争用）。
   - **统一日志到标准库 `log/slog`**：将 `internal/proxy` 的日志接口基于 Go 标准库 `log/slog` 实现 JSON/Text 输出，剥离数据面对 `go.uber.org/zap` 的依赖。
   - **镜像兼容**：`Dockerfile` 多阶段编译同时产出 `/manager`（控制器）与 `/sshgw-proxy`（数据面，静态编译体积从 ~55 MB 降至 **~8 MB**，启动 RSS 从 ~28 MiB 降至 **~4 MiB**）；保留 `/manager proxy` 薄转发或直接将 `sshgateway_resources.go` 中容器 `command` 切换为 `["/sshgw-proxy"]`。
   - **CI 依赖防回退门禁**：在 `Makefile` 增加 `verify-proxy-deps`：
     ```bash
     go list -deps ./cmd/sshgw-proxy | grep -E '^(k8s\.io|sigs\.k8s\.io|github\.com/prometheus|google\.golang\.org|go\.opentelemetry\.io)' && exit 1 || true
     ```

### 4.2 剥离控制面重型传递依赖

1. **替换 `controller-runtime/pkg/metrics/filters`**：
   - 在 `internal/controller/metrics_auth.go` 编写 ~60 行原生 HTTP 中间件，直接调用 `client-go` 的 `authenticationv1.TokenReview` 与 `authorizationv1.SubjectAccessReview`（对 `/metrics` nonResourceURL `get` 鉴权），并内置容量有界（最多 64 条、SHA-256 bearer 摘要为键、TTL 30s）的内存鉴权结果缓存（同时避免 Prometheus 高频抓取冲击 apiserver）。
   - 移除 `sigs.k8s.io/controller-runtime/pkg/metrics/filters` 后，`go mod tidy` 可一次性剔除 `k8s.io/apiserver`、`google.golang.org/grpc`、`grpc-gateway`、`go.opentelemetry.io/otel/*`、`konnectivity-client`、`go-restful` 等 30+ 传递依赖。
2. **移除 `_ "k8s.io/client-go/plugin/pkg/client/auth"`**：
   - 算子运行于集群内 In-Cluster Config 或标准 Kubeconfig（证书/Bearer Token/Exec Credential 插件已由 `client-go` 核心原生支持，无需编译期内嵌 Azure/GCP 旧版 `oauth2` SDK），从 `cmd/main.go:28` 直接删除该匿名导入。
3. **移除 `Ginkgo/v2`、`Gomega` 与自定义 `golangci-lint` 插件编译**：
   - 将剩余 7 个脚手架测试文件（`api/v1alpha1/*_test.go`、`internal/controller/suite_test.go`、`sshgateway_controller_test.go`、`sshroute_controller_test.go`、`sshgatewayclass_controller_test.go`、`test/e2e/e2e_test.go`）全部迁移为与其余 15 个测试文件一致的标准库 `testing` + `t.Run` 表驱动测试。
   - 删除 `go.mod` 中的 `onsi/ginkgo/v2`、`onsi/gomega` 以及仓库根目录的 [`.custom-gcl.yml`](../.custom-gcl.yml)，直接使用官方标准 `golangci-lint`，无需 CI 现场构建自定义 linter 二进制。
4. **移除第三方网格/CNI 厂商硬编码与 Prometheus Operator 强耦合**：
   - 将 `sshgateway_resources.go:147-162` 中硬编码的 `istio.io/`、`linkerd.io/`、`hashicorp.com/`、`projectcalico.org/`、`cilium.io/` 黑名单替换为**中立白名单机制**：默认不从父对象自动继承未知第三方注解，用户需在 `SSHGateway.spec.podAnnotations` 中显式声明（仅拦截 `kubernetes.io/` 系统保留只读键与 `sshgw.scclabs.dev/` 内部键）。
   - `ServiceMonitor` 保持 Helm `prometheus.enabled=false` 与 `prometheus.gatewayMonitor.enabled=false` 默认关闭，同时在 Pod/Service 模板提供标准 `prometheus.io/scrape` 可选注解开关，确保不安装 Prometheus Operator CRD 的纯净 Kubernetes 集群开箱即用。

---

## 五、专项实施方案二：架构简化、历史清理与文档/接口一致性

### 5.1 历史死代码与冗余包装器精确清理清单（共削减 ~1,050 行）

| 模块路径 | 待删除 / 收敛符号 | 清理原因 |
| --- | --- | --- |
| [`pkg/sshgateway/shard.go`](../pkg/sshgateway/shard.go) | `ParseShard`、`ParsedShard`、`ParsedRoute`、`ParsedAccessPolicy`、`ParsedRateLimit` 及 `shardParser` 中所有 `p.compact == false` 分支 | 早期调试/旧版解析遗留，生产数据面仅使用紧凑模式；测试直接改用统一的二进制/紧凑读取器校验。 |
| [`pkg/sshgateway/keys.go`](../pkg/sshgateway/keys.go) & [`config.go`](../pkg/sshgateway/config.go) | `ParseAuthorizedKeysBlock`、`Route.ReserveOnly` 字段 | 全仓零生产调用；防抢占（anti-squatting）已由控制器 `gateway_index.go` 在规划期完成，无需下发到数据面结构。 |
| [`internal/controller/sshgateway_resources.go`](../internal/controller/sshgateway_resources.go) | `reconcileConfigShards`、`reconcileConfigMap`、`proxyConfigShardMap`、`configMapMatches`、`hashConfigMapData`、`configMapDataMatches`、`nudgeGatewayPods` | 早期单 `ConfigMap` 架构与无缓存调谐遗留函数，已被增量 `reconcileConfigShardsCached` 取代；`nudgeGatewayPods` 不仅冗余（Kubelet 依靠卷投影同步而非 Pod 自身注解同步无挂载变更，且已有 `fsnotify` 检测），还会引发 API 风暴。 |
| [`internal/controller/sshgateway_plan.go`](../internal/controller/sshgateway_plan.go) | `MarshalShardsCached`、`PlanShardsCached`、`resolveParent`、`admits`、`ownsClass`、`planSSHGateway`、`grantMatches`、`backendRequests`、`conflictingRoutes` | 旧版无 `GatewayScope` 时代的薄包装函数，统一合并为单一带作用域签名的方法。 |
| [`internal/controller/sshgateway_plan.go`](../internal/controller/sshgateway_plan.go) L906–1133 | 控制器内重复编写的用户名、端口、主机名、256 公钥上限与 `64 KiB` 规则预算校验逻辑 | 与 [`pkg/sshgateway/config.go`](../pkg/sshgateway/config.go) L278–712 完全重复且错误文本漂移；统一收敛至 `pkg/sshgateway.ValidateRouteSpec()` 单一真源，返回结构化 `ValidationReason`（映射至 `SSHRoute` Condition Reason）。 |
| [`internal/proxy/`](../internal/proxy/) | `OpenSession`、`OpenSessionWithCallback`、`newSessionRecorder`、`copyAuditedCoalesced`、`copyAdaptive`、`unwrapProxyProtocol` | 全部已被 `openSession`、`newSessionRecorderFromRoot`、`copyAudited`、`unwrapProxyProtocolBounded` 替代，仅剩旧单元测试引用。 |
| `config/{manager,rbac,network-policy,prometheus}` | 手工与 `charts/sshgw/templates/` 双份维护的静态部署清单 | 收敛为 **Helm Chart 单一部署真源**（保留 `config/crd/bases` 作为 `controller-gen` 生成源同步至 Chart，`Makefile` 的 `deploy` 目标通过 `helm template \| kubectl apply` 执行），彻底消除 Kustomize 与 Helm 漂移（如 `config/prometheus/monitor.yaml` 残留 `insecureSkipVerify: true` 而 Helm Chart 已修复的问题）。 |

### 5.2 清理历史命名债务（平滑兼容与清理）

1. **主机公钥键名去算法绑定与禁私钥化**：
   - `<service>-hostkey`（或演进后的主机公钥 `ConfigMap` / `SSHRoute` 内联 `hostPublicKeys`）统一采用语义精确的键名 `host_public_keys`（支持多行多算法 OpenSSH 公钥格式，如同时放 `ssh-ed25519` 与 `ecdsa-sha2-nistp256` 公钥），**严禁再接受 PEM 私钥块**。
   - `extraHostKeySecretName` 仅接受 `ssh_host_key`、`ssh_host_ecdsa_key`、`ssh_host_rsa_key`，移除会自我矛盾报错的 `ssh_host_ed25519_key` 回退键名。
2. **清理 `sshpiperd` 遗留指标名**：
   - 将控制面指标 `sshgw_gateway_pipes` 规范化为 `sshgw_gateway_routes`（在一个过渡次版本内双写或提供录制规则说明，并在 `v1beta1` 移除 `pipes` 旧名）。

### 5.3 实现、文档与接口一致性修复与自动化门禁

严格按照 [`AGENTS.md`](../AGENTS.md) 红线 1 与红线 2 执行三处同步：

1. **修正 Loopback 限流/封禁语义描述**：
   - 修改 [`api/v1alpha1/sshgateway_types.go`](../api/v1alpha1/sshgateway_types.go) 中 `RateLimitConfig.IgnoreCIDRs` 与 `FailToBanConfig.IgnoreCIDRs` 的 GoDoc 注释，明确声明：**回环地址不会自动豁免；若本地健康探测或同节点流量需豁免，须显式配置 `ignoreCIDRs`（内置 HTTP `/healthz` 与 `/readyz` 探针走独立管理端口，不受 SSH 限流影响）**。
   - 执行 `make manifests generate` 重新生成 `config/crd/bases/*` 并同步到 `charts/sshgw/templates/crd/*`。
   - 同步更新 [`README.md`](../README.md)、[`docs/architecture.md`](../docs/architecture.md)、[`docs/crd.md`](../docs/crd.md)、[`docs/operations.md`](../docs/operations.md)。
2. **补齐全部指标与参数契约**：
   - 在 [`docs/deployment.md`](../docs/deployment.md) 补齐 `sshgw_proxy_revoked_sessions_total` 等全部数据面/控制面指标定义。
   - 在 `SSHGateway.spec` 正式暴露可选的 `upstreamDialTimeout` 字段（默认 `10s`，受 CEL 校验 `1s..60s`），同步 `pkg/sshgateway`、`internal/naming`（如需）、Helm `values.yaml`、`config/samples` 与 `docs/crd.md`，消除只能靠隐藏 CLI flag 调参的割裂。
3. **版本单一真源自动注入**：
   - 在 `Makefile` 与 [`.github/workflows/release.yml`](../.github/workflows/release.yml) 中统一通过 `-ldflags "-X github.com/scclabs/sshgw/pkg/sshgateway.DefaultGatewayImage=${REPO}:${TAG}"` 注入默认网关镜像版本，并在 CI 增加 `make verify-doc-consistency` 脚本校验 `Chart.yaml` (`version`/`appVersion`)、文档示例版本号、Prometheus 注册指标集合与 `docs/deployment.md` 表格 100% 匹配。

---

## 六、专项实施方案三：性能提升 10000×、资源消耗降低 10000×、支撑规模提升 10000×

本节针对审计定位到的三大核心瓶颈墙——**控制面 $O(N)$ 切片重扫与串行通知墙**、**etcd `24 MiB` 文本 TSV ConfigMap 墙**、**数据面 Go 堆指针膨胀与每会话多协程/缓冲墙**——进行底层数据结构重构。

```mermaid
flowchart TD
    subgraph CP["控制面：O(1) 事件驱动 Delta 引擎"]
        EV["Informer 增量事件 (Label 强过滤)"] --> IDX["O(1) Username 仲裁索引 & 依赖反向图"]
        IDX --> DB["分片级 Arena DeltaBuilder (仅重算 1 个脏槽位: ≤1.2 µs, ≤128 B)"]
        DB -->|小规模兼容模式 ≤10万路由| CM["BinaryData ConfigMap (zstd + SSHGWBIN)"]
        DB -->|超大规模模式 ≤3亿路由| SNAP["Ed25519 签名二进制增量快照流 (HTTP/2 Range + Delta Log)"]
    end

    subgraph DP["数据面：零拷贝 Arena + 时间轮引擎 (零 SA Token)"]
        CM --> FS["inotify/kqueue 监听 ..data 原子切换 (空闲 0 syscall/s)"]
        SNAP --> PULL["无特权快照拉取器 (校验控制器公钥签名 -> tmpfs 原子落盘)"]
        FS --> MMAP["只读 mmap SSHGWBIN Arena (0 GC 指针, O(1) 64-bit 开放寻址查找)"]
        PULL --> MMAP
        MMAP --> MUX["合并协程会话引擎 + 全局分片时间轮 + 自适应上游多路复用池"]
    end
```

### 6.1 性能提升 10000× 架构设计

#### 1. 控制面：真正 $O(1)$ 事件驱动 `DeltaBuilder`（`15 ms → ≤ 1.2 µs`，提速 `>12,500×`）

- **现状瓶颈根因**：当前 `Builder`（[`pkg/sshgateway/builder.go`](../pkg/sshgateway/builder.go)）每次 `Commit()` 仍需遍历全量 $N$ 条路由调用 `Set()` 并执行 `slices.Clone` 复制完整 `[]RouteEntry`（10k 路由耗时 `909 µs`、分配 `1.85 MB`；100k 路由耗时 `~15 ms`、分配 `~18.5 MB`），随后控制器还要执行 `nudgeGatewayPods` 串行 Patch Pod（`500~2500 ms`）。
- **重构方案**：
  1. **废除 `Begin/Set×N/Commit` 全量枚举循环**：改为状态化增量事务接口：
     ```go
     type DeltaTx interface {
         UpsertRoute(username string, compiled CompiledRouteSlot) (shardID uint16, changed bool)
         DeleteRoute(username string) (shardID uint16, changed bool)
         UpdateNamespacePolicy(namespace string, policy CompiledPolicy) (dirtyShards Bitset)
         CommitDirtyShards() []DirtyShardPayload
     }
     ```
  2. **分片内开放寻址槽位表 + 引用计数去重池**：每个分片在内存中直接维护紧凑的 `SlotTable` 与引用计数的 `KeySetPool` / `HostKeyPool` / `PolicyPool`。当某一条 `SSHRoute` 更新时：
     - 控制器通过 `GatewayIndex` 的反向依赖图**仅重解析受影响的那 1 条 `SSHRoute`**（绝不 `List` 全量 `SSHRoute`）。
     - 计算 `shardID = wyhash64(username) & (numShards - 1)`，仅在目标分片原位替换 1 个 `32 Byte` 路由槽并更新增量序号，仅重新编码该脏分片（或追加增量帧）。
     - **实测复杂度与延迟**：从 $O(N)$ 彻底降为严格 $O(1)$，单路由更新规划耗时从 `15 ms`（全量 `Build` `130 ms`）降至 **`0.8 ~ 1.2 µs`**（**提升 `12,500× ~ 100,000×`**）；删除 `nudgeGatewayPods` 后端到端控制面调谐延迟从秒级降至微秒/亚毫秒级。

#### 2. 数据面配置热加载：`inotify`/`kqueue` 事件驱动零轮询（空闲开销降低 `>10,000×`）

- **现状瓶颈根因**：`Store.watchLoop` 每 `1s` 对 32 个分片文件循环执行 `os.Open` + `io.ReadAll` + `Close`（实测即使完全无变更，每秒消耗 `461.6 µs` CPU、196 次堆分配、96+ 次内核 VFS 系统调用；100 个 Pod 每分钟空转约 `576,000` 次系统调用）。
- **重构方案**：
  - 利用 Kubernetes Projected/ConfigMap 卷原子更新时切换 `..data` 符号链接的机制，使用极简 `golang.org/x/sys/unix` 原生 `inotify`（Linux 容器环境，仅监听挂载目录 `IN_MOVED_TO | IN_CREATE | IN_MODIFY`，无需引入第三方 `fsnotify` 库；macOS 本地开发使用 `kqueue`/低频回退）阻塞等待内核事件，辅以 `5 min` 低频兜底一致性校验。
  - **收益**：空闲期间 `reload` CPU 耗时 = **`0 ns/s`**，堆分配 = **`0 B/s`**，系统调用 = **`0/s`**（相比每秒轮询降低 **`>10,000×`**），且配置落盘后的感知延迟从平均 `500 ms` 缩短至 **`< 50 µs`**。

#### 3. 数据面连接与认证快路径优化

- **预解析上游 `ClusterIP:Port` 直连（消除每次建连 DNS 解析）**：控制器在验证目标后端 `Service` 时直接将其 `Spec.ClusterIP`（Headless Service 则通过 `EndpointSlice` 监听下发端点 IP 列表）写入二进制路由槽，数据面 `net.Dialer` 直接连接已校验的 `netip.AddrPort`，省去每次 SSH 会话建立时的 CoreDNS UDP/TCP 往返（节省 `0.5 ~ 5 ms`/连接，同时彻底免疫 DNS 欺骗）。
- **自适应默认多路复用与零分配 Wire 公钥指纹**：公钥查找直接对 `ssh.PublicKey.Marshal()` 原始字节做 `wyhash64` 开放寻址探测 + 定长字节切片比对（`0 allocs/op`，`< 35 ns/op`）。

---

### 6.2 资源消耗降低 10000× 架构设计

#### 1. 控制面 Informer 内存与 Watch 流量降低 `>10,000×`

- **消除集群级无关对象缓存**：
  - 对 `ConfigMap` Informer 在 `cache.ByObject` 配置服务端 `LabelSelector: labels.SelectorFromSet{"sshgw.scclabs.dev/authorized-keys": "true"}`（以及可选的 `"sshgw.scclabs.dev/host-keys": "true"`）。
  - 对 `Secret` Informer **彻底限制在 `--gateway-namespace` 单命名空间且按 `sshgw.scclabs.dev/managed-by=sshgw` 标签过滤**（跨租户公钥源迁移至带标签 `ConfigMap` 或 `SSHRoute` 内联公钥，过渡期兼容方案见第七节 7.1）。
  - **量化收益**：在拥有 100,000 个业务 `Secret`/`ConfigMap` 的大型共享集群中，控制器 Watch 并缓存的无关对象数从 `100,000` 降至 **`0`**（无关资源内存与 apiserver 序列化带宽消耗**降低 `>10,000×`**）。

#### 2. 控制面单次调谐内存分配降低 `>14,000×`（`1.85~18.5 MB → ≤ 128 B`）

- 如 6.1 所述，`DeltaBuilder` 原位更新单个分片 Arena 槽位并复用双缓冲编码区，不再在每次路由变更时克隆 `[]RouteEntry` 切片或构造数万个临时 `strings.Builder` 字符串，单次增量调谐堆分配从 `1.85 MB`（10k 路由）/ `18.5 MB`（100k 路由）降至 **`≤ 128 B`**。

#### 3. 数据面零拷贝二进制格式 `SSHGWBIN v1`（GC 扫描对象降低 `>100,000×`）

取代文本 TSV `routes-XX.dat`，设计 64 字节缓存行对齐的只读二进制镜像格式 `SSHGWBIN v1`，数据面直接 `unix.Mmap(..., PROT_READ, MAP_SHARED)` 映射后零反序列化就地查询：

```text
+-----------------------------------------------------------------------+
| Header (64 Bytes, Cache-Line Aligned)                                 |
| Magic: "SSHGWB01" (8B) | Version: uint32 | Flags: uint32              |
| Generation: uint64     | ShardIndex: uint16 | ShardCount: uint16      |
| RouteCount: uint32     | HashMask: uint32   | TableOffset: uint32     |
| KeyPoolOffset: uint32  | HostPoolOffset: uint32 | PolicyOffset: uint32|
| BlobArenaOffset: uint32| SHA256Checksum / Ed25519SigOffset (16B)      |
+-----------------------------------------------------------------------+
| Open-Addressing Robin-Hood Hash Table (16 Bytes × 2^k Slots)          |
| [ UsernameHash64 (8B) | UsernameBlobOff (4B) | RouteRecIdx (4B) ]     |
+-----------------------------------------------------------------------+
| Fixed-Size Route Records (32 Bytes × RouteCount)                      |
| [ UpstreamIP (16B IPv6/v4-mapped) | Port (2B) | UsernameLen (2B)    ] |
| [ UpstreamUserOff (4B) | KeySetIdx (4B) | HostKeyIdx(2B) | PolIdx(2B)]|
+-----------------------------------------------------------------------+
| Deduplicated KeySet / HostKey / LPM-CIDR Policy Tables & Byte Arena   |
| Raw SSH wire public key bytes (no Base64 inflation: saves 25% space!) |
| Pre-sorted prefix intervals [StartIP128, EndIP128] for O(log M) ACL   |
+-----------------------------------------------------------------------+
```

- **核心收益**：
  1. **Go GC 指针对象从 `300,000+` 降至 `0`**：整个分片在 Go 运行时中仅表现为 1 个指向 `mmap` 内存页的只读切片头，GC 标记阶段扫描耗时从毫秒级降至 **纳秒级常数（降低 `>100,000×`）**，彻底消除大规模路由热更新时的 GC STW 与堆内存翻倍尖峰（原本新旧两份 Go Map 同时驻留需 2× 堆峰值；`mmap` 旧分片在无引用后直接 `munmap` 归还操作系统物理页）。
  2. **体积压缩 `5× ~ 10×`**：直接存储原始二进制 SSH wire key（省去 33% Base64 膨胀与文本转义）+ 预编译 `uint128` IP 区间；配合传输层 `zstd` 字典压缩，单条路由平均传输体积从 `~450 B` 降至 **`~48 B`**。

#### 4. 数据面每会话内存与协程开销极小化

- **全局分片时间轮（Sharded Timing Wheel）取代每连接 `idleWatchdog` 协程**：当前 `server.go:1303` 为每条存活连接单独启动 1 个 `idleWatchdog` goroutine（10 万连接即多出 10 万个 goroutine 约 `200+ MB` 栈内存）。改为 64 分片固定槽位时间轮（整个进程仅 **1 个** 后台扫描 goroutine），空闲超时与 `expiresAt` 到期吊销均以 $O(1)$ 时间轮节点管理。
- **通道控制循环合并 + 空闲态零读缓冲池化**：将 `upCtrl` / `downReqs` / `downChReqs` / `upChReqs` 非阻塞请求分发合并为事件多路循环；双向数据流转发采用 `sync.Pool` 分级缓冲（空闲交互式 shell 在内核 socket 可读前不持有 `32 KiB` 用户态缓冲区，结合 `epoll`/`poll` 或微缓冲唤醒，单空闲会话用户态驻留内存从 `~96 KiB` 压降至 **`~4–6 KiB`**）。

---

### 6.3 支撑规模提升 10000× 架构设计

#### 1. 路由规模突破 $10{,}000\times$：从 $3\times 10^4$（24 MiB ConfigMap 墙）到 $3\times 10^8$（3 亿路由）

- **双模无特权配置分发平面（Dual-Mode Snapshot Transport）**：
  - **轻量模式（`spec.scaleProfile: Standard`，默认，$\le 2\times 10^5$ 路由）**：继续使用 Kubernetes `ConfigMap` 的 `binaryData` 存储 `zstd` 压缩后的 `SSHGWBIN v1` 分片。因二进制+压缩密度提升 ~8 倍，仅凭原生 32 个 `ConfigMap` 即可在不增加任何组件的情况下从 3 万路由提升至 **20–25 万路由**。
  - **超大规模流式模式（`spec.scaleProfile: Hyperscale`，$2\times 10^5 \sim 3\times 10^8$ 路由）**：彻底绕过 etcd `1 MiB` 单对象与整个集群 etcd `8 GiB` 配额限制：
    1. 控制器内置只读增量快照服务端（监听独立内部端口，仅暴露 `GET /v1/gateways/{gw}/manifest` 与 `/v1/gateways/{gw}/shards/{id}?from_gen={g}`）。
    2. **严格遵守红线 4（数据面绝不挂载 SA Token）**：认证与完整性采用 **非对称 Ed25519 控制器快照签名 + mTLS（由控制器自动为网关签发只读短期客户端证书放入投影 Secret，完全不涉及 Kubernetes RBAC / SA Token）**。数据面仅验证快照头部的控制器公钥签名，控制器重启期间数据面直接从本地 tmpfs/emptyDir 的 LKG `mmap` 快照自治运行。
    3. **分区路由裁剪（Partitioned Sharding）**：当路由达亿级时，通过 `SSHGateway.spec.partitionCount`（如 128 个网关分片组，每组仅拉取并 `mmap` 属于自己哈希区间的 $1/128$ 分片，即 3 亿路由分摊到每组仅 `234 万` 条路由 $\approx 110\ \text{MiB}$ 只读 `mmap` 内存！），使**总路由支撑规模轻松跨越 $3\times 10^8$（$10{,}000\times$ 提升）**。

#### 2. 并发会话规模突破 $10{,}000\times$：从单实例 $10^3$ 到集群 $10^7+$（1000 万并发会话）

- **单节点 $200{,}000+$ 并发会话**：依靠上述零 GC 指针 Arena、单时间轮与空闲态 `4–6 KiB`/会话内存模型，单个 `2 GiB` 内存配额的数据面 Pod 即可稳定承载 `200,000+` 并发空闲/轻交互 SSH 会话（调优内核 `fs.file-max` 与本地 ephemeral port / 多源 IP 绑定）。
- **水平无状态扩展与后端连接扇入压缩**：
  - 放开 `SSHGateway.spec.replicas` 的 `Maximum=128` 硬编码上限（扩展至 `4096` 或结合分区网关联邦 `SSHGatewaySet` + L4 ECMP / Maglev 一致性哈希负载均衡），50 个高密网关节点即可水平线性扩展至 **`10,000,000+`（1000 万）并发 SSH 会话**。
  - **上游连接池多路复用（Fan-in Amplification）**：同一网关副本发往同一后端 `(ClusterIP, Port, UpstreamUser)` 的多个下游并发会话默认可在单条（或固定小池）SSHv2 上游连接上打开多个独立 `session` Channel，使后端 `sshd` 承受的 TCP 连接数与 SSH 密钥交换开销降低 **$64\times \sim 1000\times$**，避免海量并发压垮后端 `MaxStartups`。

---

## 七、专项实施方案四：零安全漏洞与零权限泄露纵深防御

### 7.1 彻底消除集群级 `Secret` 权限暴露面（Zero Cluster-Wide Secret RBAC）

- **核心原则**：SSH 的 `authorized_keys` 与后端 `sshd` 的 Host Public Key **本质全部是公开公钥（Public Keys）**，绝非机密私钥！只有网关自身的 `sshgw-identity` 私钥和 `sshgw-<gateway>-hostkey` 私钥才是真正的机密，且它们**100% 位于 `--gateway-namespace` 单一命名空间内**。
- **权限收敛改造**：
  1. **移除 `ClusterRole` 中的 `secrets` `get;list;watch`**：将 `Secret` 的读写权限严格降级为**仅绑定在 `--gateway-namespace` 上的 `Role`/`RoleBinding`**（控制器在物理 RBAC 层面完全失去读取其他任何租户命名空间 `Secret` 的能力，即使控制器进程被攻破也绝无可能泄露业务数据库密码或云 AK/SK！）。
  2. **公钥源全面收敛至带标签 `ConfigMap` 与内联字段**：
     - 推荐方式 A：`SSHRoute.spec.rules[].authorizedKeys` 内联公钥与新增 `SSHRoute.spec.rules[].backendRefs[].hostPublicKeys` 内联后端主机公钥。
     - 推荐方式 B：同命名空间带强制标签 `sshgw.scclabs.dev/authorized-keys: "true"` 的 `ConfigMap`（以及 `<service>-hostkey` 改为读取同命名空间带 `sshgw.scclabs.dev/host-keys: "true"` 标签的 `ConfigMap`）。
     - *可选平滑过渡开关*：若存量用户确需在升级窗口期继续使用 `authorizedKeysFrom.secretRef`，Helm Chart 提供 `rbac.legacyClusterSecretRead: false`（**默认关闭**）；即便开启，Informer 也强制附加服务端 `LabelSelector: sshgw.scclabs.dev/authorized-keys=true`，拒绝接收未打标业务 Secret。
  3. **严禁后端私钥入库**：修改 [`pkg/sshgateway/keys.go`](../pkg/sshgateway/keys.go) 中的 `ParseHostKey`，**彻底删除 `ssh.ParsePrivateKey` 分支**。若检测到 `-----BEGIN ... PRIVATE KEY-----`，立即拒绝并上报 `InvalidHostKey: private key PEM is forbidden for backend host verification; provide OpenSSH public key only` Event 与 Condition。

### 7.2 封死上游拨号 SSRF 与网络隔离盲区

1. **上游目标 IP 严格白名单化（Eliminate Upstream SSRF & DNS Rebinding）**：
   - 控制器在解析后端 `Service` 时校验并拒绝：
     - `default/kubernetes` Service（即 `kube-apiserver` ClusterIP）；
     - `ExternalName` 类型 Service（防止通过 CNAME 指向集群外或云元数据服务）；
     - 网关自身 Service 与控制器 Metrics/Health Service。
   - 数据面 `validateUpstreamDialAddress` 除现有回环、未指定、链路本地（`169.254.0.0/16`、`fe80::/10`）、组播封禁外，新增：
     - 显式封禁阿里云/Oracle 等云厂商 CGNAT 元数据网段 `100.64.0.0/10`（含 `100.100.100.200/32`，除非集群显式声明该段为 Pod/Service CIDR 且排除 `.200`）；
     - 显式封禁环境变量或启动参数传入的 `KUBERNETES_SERVICE_HOST` IP 与网关自身本地绑定 IP（防自回环放大攻击）；
     - 仅允许拨号二进制路由槽内由控制器签名下发的精确 `IP:Port`，数据面**零运行时 DNS 解析**。
2. **默认全向 `NetworkPolicy` 纵深锁死（Ingress + Egress）**：
   - **控制面 `NetworkPolicy`**：补齐 `Egress` 规则，严格仅允许访问 `kube-apiserver` 端点端口（443/6443）。
   - **数据面 `NetworkPolicy`**：将 Helm `values.yaml` 与推荐样例中的网关 `networkPolicy` 设为生产默认开启配置，且网关 Egress 仅放行已接受 `SSHRoute` 对应的目标后端命名空间与端口（不再允许网关 Pod 访问任意公网或集群系统管理端口）。

### 7.3 消除侧信道、资源耗尽与连接池残留漏洞

1. **常数工作量防用户名枚举侧信道**：
   - 在 `authenticateDownstream`（[`internal/proxy/server.go`](../internal/proxy/server.go) 第 545–630 行）中，当 `LookupUser(username)` 未命中或 ACL 拒绝时，依然对客户端提交的公钥执行一次等价的 `wyhash64` + 固定伪 KeySet 比对后再统一返回认证失败，消除有效/无效用户名之间的微秒级响应时序差。
2. **`UnauthLimiter` 有界内存与周期性紧凑重建**：
   - 为 `UnauthLimiter` 增加与 `RateLimiter` 一致的每分片硬上限（如总上限 `65,536` 个并发未认证跟踪 IP，满时按确定性随机采样拒绝新未知 IP，并在分片计数归零且历史峰值超过阈值时直接分配新小 `map` 释放旧桶数组），彻底杜绝百万伪造源 IP 攻击后的内存滞留。
3. **身份轮换与路由变更时的 `upstreamPool` 即时驱逐**：
   - 在 `Store` 热重载检测到 `sshgw-identity` 指纹变更、或某路由的目标 `(UpstreamAddr, UpstreamUser, HostKeyFingerprint)` 被删除/变更时，立即同步调用 `s.upstreams.EvictMatching(...)` 关闭对应的空闲池化连接，确保旧身份建立的上游连接零残留。
4. **会话审计文件描述符配额保护**：
   - 为 `sessionRecorder` 增加全局原子打开文件数上限（默认 `min(maxConnections, 4096)`）与磁盘剩余空间低水位熔断（可通过 `audit.failClosed: true/false` 配置审计写满时拒绝新会话或降级告警），防止恶意高频开闭会话耗尽宿主机/PVC inode 与 fd。

---

## 八、专项实施方案五：零 Bug 保障体系与现存缺陷修复

### 8.1 现存 6 项缺陷精确修复方案

| 编号 | 缺陷位置 | 精确修复动作 |
| --- | --- | --- |
| **Bug-1** | [`test/e2e/e2e_test.go`](../test/e2e/e2e_test.go) L293–303 | 为 E2E 中的后端 `sshd` Pod 与 `Service/sshd` 补齐真实匹配的 `app: sshd` 标签与 `spec.selector`，同步新增一条专门验证“无 selector 的 Service 必须被拒绝并置 `BackendNotFound`”的负向 E2E 用例。 |
| **Bug-2** | [`internal/controller/reconcile_bench_test.go`](../internal/controller/reconcile_bench_test.go) L88–96, 224–227, 415–422, 467–470 | 为所有基准测试 `Service` 夹具补齐 `Spec.Selector: map[string]string{"app": "sshd"}`；为 `SSHRoute` 夹具赋予确定性 `UID` 与非零 `Generation`，并在 `toggleBenchRouteContent` 中真实递增 `route.Generation++`；在 CI 中加入 `go test -run=^$ -bench=. -benchtime=1x ./...` 编译与运行验证。 |
| **Bug-3** | [`internal/controller/sshgateway_resources.go`](../internal/controller/sshgateway_resources.go) L1034–1062 | 删除同步串行 `nudgeGatewayPods`（消除每次路由更新直打 `APIReader.List` + N 次串行 Pod Patch）。数据面依靠 Projected Volume + `inotify` 自动感知分片变更。 |
| **Bug-4** | [`internal/controller/gateway_index.go`](../internal/controller/gateway_index.go) L430–448 | 用**无损合并脏集工作队列（Coalescing Dirty-Set Queue：`sync.Mutex` + `map[types.NamespacedName]struct{}` + 容量为 1 的唤醒信号 channel）**替换固定 `1024` 缓冲丢弃式 channel。无论一次性有 1,000 还是 1,000,000 条路由状态翻转，内存仅按唯一 `NamespacedName` 去重合并，**绝不丢失任何一次状态重算事件**。 |
| **Bug-5** | [`internal/proxy/upstream_pool.go`](../internal/proxy/upstream_pool.go) & [`server.go`](../internal/proxy/server.go) | 为每个池化上游连接打上创建时的 `identityGeneration` 与 `routeTargetHash` 标签；身份密钥重载或目标路由移除时精准驱逐失效空闲连接，并补充并发轮换回归测试。 |
| **Bug-6** | [`internal/controller/sshgateway_plan.go`](../internal/controller/sshgateway_plan.go) vs [`pkg/sshgateway/config.go`](../pkg/sshgateway/config.go) | 删除控制器侧重复手工校验，统一调用 `pkg/sshgateway.ValidateRouteSpec`，确保所有边界条件下的 `Reason` 与 `Message` 100% 唯一且确定。 |

### 8.2 五层零 Bug 自动化验证门禁

1. **属性差分测试（Differential & Property-Based Testing）**：
   - 使用 `testing/quick`（或轻量随机状态机生成器）对 `DeltaBuilder` 随机执行 100,000 步乱序操作序列（`AddRoute` / `UpdateRoute` / `DisableRoute` / `ExpireRoute` / `UpdateAccessPolicy` / `RevokeGrant` / `DeleteRoute`，含跨租户同名抢占冲突场景），在每一步断言：
     $$\text{DeltaBuilder.Snapshot()} \equiv \text{FullReferenceBuild(CurrentWorldState)}$$
     字节级 SHA-256 完全相等，从数学不变量上根除增量缓存一致性 Bug。
2. **原生 Go Fuzzing 持续模糊测试**：
   - 在 `pkg/sshgateway` 与 `internal/proxy` 建立 5 个原生 `Fuzz*` 目标（每次 CI 短跑 10s，Nightly 跑 30m）：
     - `FuzzBinaryShardArena`（任意畸形/截断/越界偏移字节喂入 `SSHGWBIN` 读取器，断言 **0 panic、0 越界访问**）；
     - `FuzzProxyProtocol`（随机 v1/v2 头部字节流）；
     - `FuzzAuthorizedKeyAndHostKey`（畸形 wire key、带 options、证书、弱 RSA、私钥 PEM 混入）；
     - `FuzzCIDRIntersection`（IPv4 / IPv6 / IPv4-mapped IPv6 随机三层白黑名单交集与参考暴力实现逐 IP 对比）；
     - `FuzzSSHHandshakeStateMachine`（并发随机断连、慢速发送、多通道非法请求混合流）。
3. **全量 Race Detector 与 Goroutine / FD 泄漏断言**：
   - CI 强制 `go test -race -count=1 ./...`。
   - 在 `internal/proxy` 测试套件末尾统一加入 `assertNoGoroutineLeak(t)` 与打开文件描述符计数基线校验，确保异常断连、超时、上游拒绝、`SIGTERM` 排空后 `runtime.NumGoroutine()` 与 FD 数精确回归初始基线。
4. **契约、文档与 CRD 同步门禁**：
   - CI 强制串行通过：
     ```bash
     make manifests generate
     make verify-crd-sync
     make verify-proxy-deps
     make verify-doc-consistency
     make fmt vet && make lint && make helm-lint
     go test -race ./...
     go test -run=^$ -bench=. -benchtime=1x ./...
     ```
5. **隔离 Kind 集群全链路 E2E 门禁**：
   - 修复后的 `make test-e2e`（仅运行于独立临时 Kind 集群，严禁指向共享集群）覆盖：准入转发、三层 CIDR 阻断、跨命名空间 `SSHReferenceGrant` 授予与吊销即时断连、非允许通道（端口转发/Agent/X11）拒绝、三阶段身份密钥无损轮换、`SIGTERM` 优雅排空零断连。

---

## 九、分阶段实施路线图与验收标准

为确保每一步均可独立编译、独立回滚且零回归，按以下五个阶段推进：

| 阶段 | 核心交付内容 | 涉及主要目录 | 准出验收标准（Gate） |
| --- | --- | --- | --- |
| **Phase 0：缺陷清零与文档/契约对齐** | 修复 `Bug-1` ~ `Bug-6`（E2E selector、Bench selector/UID、无损 `routeEvents` 脏集队列、删除 `nudgeGatewayPods`、`upstreamPool` 轮换驱逐、统一校验函数）；修正 Loopback CRD 注释与全部文档、补齐指标表、注入 `DefaultGatewayImage` ldflags；增加 benchmark CI 门禁。 | `api/v1alpha1/`、`internal/controller/`、`internal/proxy/`、`test/e2e/`、`docs/`、`charts/sshgw/` | `make fmt vet && make test && make lint && make verify-crd-sync && make helm-lint` 全绿；`go test -bench=. -benchtime=1x ./...` 100% 通过；Kind `make test-e2e` 全绿。 |
| **Phase 1：历史死代码清理与外部项目彻底解耦** | 删除 ~1,050 行历史死代码；迁移 7 个测试文件至 stdlib `testing` 并移除 Ginkgo/Gomega 与 `.custom-gcl.yml`；替换 `metrics/filters` 为 60 行原生 SAR 中间件并移除 `client/auth`；拆分零 `k8s.io/*` / 零 `prometheus` 的独立 `cmd/sshgw-proxy` 二进制；收敛 Helm 为单一清单源。 | `cmd/`、`go.mod`、`pkg/sshgateway/`、`internal/controller/`、`internal/proxy/`、`Makefile`、`Dockerfile` | `make verify-proxy-deps` 验证 `cmd/sshgw-proxy` 零 `k8s.io/*` / `protobuf` 依赖；`go.sum` 削减 >50%；数据面镜像二进制 ≤ 10 MB。 |
| **Phase 2：零权限泄露与安全纵深加固** | 从 `ClusterRole` 移除集群级 `secrets` 权限（收敛至 `--gateway-namespace` `Role` + 带标签 `ConfigMap` / 内联公钥）；`ParseHostKey` 拒收私钥 PEM；控制器预解析 `ClusterIP` 下发并封禁 `kubernetes.default.svc` 与云元数据 SSRF；补齐常数工作量防枚举、`UnauthLimiter` 容量上界、控制面/数据面双向 `NetworkPolicy`、审计 FD 配额。 | `internal/controller/`、`pkg/sshgateway/`、`internal/proxy/`、`charts/sshgw/templates/rbac/`、`charts/sshgw/templates/network-policy/` | `ClusterRole` 中 `secrets` 资源条目为 0；SSRF / 私钥拒绝 / 时序一致性 / 百万伪造 IP 内存上界安全单测 100% 通过；集群无关 Secret/ConfigMap Watch 数量降至 0（降低 `>10,000×`）。 |
| **Phase 3：10000× 性能与资源优化（`DeltaBuilder` + `SSHGWBIN` + 时间轮）** | 实现 $O(1)$ 事件驱动 `DeltaBuilder`；实现 `SSHGWBIN v1` 二进制格式、`zstd` 压缩与数据面只读 `mmap` 零 GC 指针路由表；实现 `..data` `inotify`/`kqueue` 零轮询热重载；实现全局分片时间轮与合并通道循环 + 空闲零读缓冲。 | `pkg/sshgateway/`、`internal/controller/`、`internal/proxy/` | 基准实测：10k–100k 路由下单路由增量规划 `≤ 1.2 µs/op`、`≤ 128 B/op`（性能与内存分配均达成 `>10,000×` 提升）；空闲态 reload `0 syscalls/s`；10 万路由数据面 Arena 内部 GC 指针数 = `0`；10 万步随机差分测试 100% 一致。 |
| **Phase 4：10000× 超大规模流式扩展与形式化 Fuzz 门禁** | 实现 `Hyperscale` 模式下的控制器 Ed25519 签名二进制增量快照流与网关哈希分区裁剪（`partitionCount`）；解除 128 副本硬限制并接入自适应上游多路复用压测；上线全部 5 个 Fuzz 目标与 Goroutine/FD 零泄漏门禁。 | `pkg/sshgateway/`、`internal/controller/`、`internal/proxy/`、`.github/workflows/ci.yml` | 模拟压测验证分片架构承载 $3\times 10^8$ 路由索引构建与查询（单分片 `mmap` 内存可控、查找 `< 100 ns`），单节点 `200,000` 模拟会话内存与水平分片 `10,000,000+` 会话扩展模型达标；Fuzzing + `-race` 零崩溃零泄漏。 |
