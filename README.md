# sshgw

Kubernetes SSH 网关算子。`SSHGateway` 在网关命名空间（`--gateway-namespace`）中独立运行**自研原生 Go SSH 代理引擎**（独立零 `k8s.io/*` 依赖二进制 `sshgw-proxy` 或兼容入口 `/manager proxy`，基于官方 `golang.org/x/crypto/ssh`，支持同命名空间多网关并存与 `1–4096` 副本扩展）：按登录用户名与零拷贝二进制分片（`SSHGWBIN v1`）中的原始 SSH wire 公钥做无锁 O(1) 哈希校验，结合 fail-closed 三层 IPv4/IPv6 CIDR 访问控制，转发到同命名空间或经 `SSHReferenceGrant` 授权的后端 `sshd` Service。

API 参考 Kubernetes Gateway API 模型（API Group：`sshgw.scclabs.dev/v1alpha1`）：

| 资源 | 作用域 | 作用 |
| --- | --- | --- |
| `SSHGatewayClass` | Cluster | 声明由哪个控制器处理（`controllerName` 必须为 `sshgw.scclabs.dev/ssh-gateway`） |
| `SSHGateway` | Namespace | 一个独立的原生 `sshgw proxy` 数据面实例（位于网关命名空间内，支持多网关并存、独立路由表、网关级 CIDR ACL 与单 IP 建连限流） |
| `SSHRoute` | Namespace | 用户名 → 后端 `sshd` Service 的公钥转发规则，支持外部公钥源、来源 CIDR ACL、临时停用、定时过期与多网关挂载 |
| `SSHReferenceGrant` | Namespace | 放在目标后端命名空间中，显式授权其他命名空间的 `SSHRoute` 跨命名空间引用指定或全部 `Service`（可选限定后端 `usernames` 与 `ports`） |
| `SSHAccessPolicy` | Namespace | 放在目标后端命名空间中，强制约束访问该命名空间内后端 `Service`（含跨命名空间路由）的客户端源 IP 白/黑名单，支持单条 CIDR `expiresAt` 自动回收与 `AllowList` 空表 fail-closed |

关键特性：
- **原生纯公钥与零集群 Secret 权限**：仅支持公钥认证（禁止密码、keyboard-interactive、none、key options、SSH 证书、DSA 与不在 2048–8192 位范围内的 RSA；后端主机校验同样仅接受 OpenSSH 公钥，严禁私钥 PEM）；默认关闭集群级 `Secret` 读取权限（`rbac.legacyClusterSecretRead=false`，推荐内联公钥或带标签 `ConfigMap`），数据面默认严格实行 `session`-only 通道白名单（默认拒绝本地/远程端口转发、Agent 与 X11 转发；当 `SSHGateway.spec.forwarding` 与 `SSHRoute.spec.rules[].forwarding` 双向显式开启时按交集放行严格 loopback-only 的本地/远程端口转发与 Agent 转发，始终拒绝非回环目标与 X11），过滤上游 `hostkeys-00@openssh.com` 请求防止后端主机密钥泄漏，并按路由目标自动锁定 `HostKeyAlgorithms`（支持多主机密钥算法后端）；同步 fail-closed 强制执行**网关级 ∧ 目标命名空间 `SSHAccessPolicy` ∧ 路由级** IPv4/IPv6/IPv4-mapped IPv6 CIDR 交集访问控制以及 IPv6 `/64` 聚合的有界内存单 IP 建连限流（`rateLimit`）与防爆破（`failToBan`，回环地址 `127.0.0.1/32`、`::1/128` 不会自动豁免，如需豁免请显式配置 `ignoreIPs`）；数据面以 UID/GID `65532` 非 root 运行、只读根文件系统、丢弃全部 capability、`enableServiceLinks: false`、不挂载 ServiceAccount token，内置专用 HTTP `/healthz` 与 `/readyz` 探针（零 `HOST_IP` 注入、不污染 SSH 日志）、严格 fail-closed `PROXY protocol` v1/v2、可配 `spec.upstreamDialTimeout`（`1s..60s`）及双向 `NetworkPolicy`。
- **多网关隔离、零拷贝 `SSHGWBIN v1` 与事件驱动零重启热更新**：网关命名空间内多个 `SSHGateway` 彼此隔离运行；控制面采用 O(1) `DeltaBuilder` 仅更新受影响的脏分片；`Standard` 模式通过 `SSHGWBIN v1`（`SSHGWLZ4` 压缩）分片写入 `ConfigMap` 预投影到 Pod，`Hyperscale` 模式支持 Ed25519 签名二进制快照流与 `spec.partition` 分区裁剪；数据面通过 `inotify`/`kqueue` 事件驱动零轮询热加载与 `atomic.Pointer` 无锁切换路由分片（0 内部 GC 指针，带 90s 同步漂移 LKG 宽限窗）、网关主机密钥与 `sshgw-identity` 私钥，全程**零 Pod 重启**且控制面重启期间数据面完全自治。
- **真正优雅退出（`SIGTERM` Drain）**：收到 `SIGTERM` 后立即停止接收新连接并将 `/readyz` 翻转为 `503` 摘流，同时等待存量 SSH 会话平稳结束（最长不超过 `terminationGracePeriodSeconds` 宽限期）。
- **灵活密钥管理、防抢占与生命周期控制**：`SSHRoute` 支持内联 `authorizedKeys` 与同命名空间 `authorizedKeysFrom`（`ConfigMap`/`Secret`），支持路由/规则级 `disabled` 与基于 `expiresAt` 的自动过期与用户名释放；较早创建的停用或瞬时未解析路由保留用户名占用权，防止跨租户用户名抢占。
- **确定性密钥、按需唤醒与可控无损轮换**：自动维护网关主机密钥（`sshgw-<gateway>-hostkey`）、后端身份密钥（`sshgw-identity`）与零集群 Secret 权限的公钥投影 `ConfigMap/sshgw-trusted-keys`，在 `SSHGateway.status` 公布 SHA-256 指纹；支持 `extraHostKeySecretName` 多算法双主机密钥平滑切换、`prepare`/`promote`/`finalize` 三阶段身份密钥无损轮换，以及 `spec.autoWake` 按需唤醒挂起后端（单飞去重、有界并发、只读 Token 卷挂载与 SSH 连接保活）。
- **高可用、低基数可观测与会话审计**：支持多副本零中断滚动更新、按需 PDB、完整 Pod 调度与 Service 扩展；提供控制面与低基数数据面（`sshgw_proxy_*`）Prometheus 指标、Kubernetes Events 与基于 `os.Root` 沙箱化的 `asciicast` v2 / `typescript` 会话录屏审计。

## 快速开始

使用 Helm 安装 `sshgw`（除本算子自身 CRD 外无需其他集群 CRD）：

```bash
helm install sshgw oci://ghcr.io/scclabs/charts/sshgw \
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
| [`docs/architecture.md`](docs/architecture.md) | 架构图、对象模型、自研原生 Go SSH 代理与三层 CIDR ACL、零重启增量分片、`sshgw-identity` 热重载与防抢占规则 |
| [`docs/crd.md`](docs/crd.md) | 最小示例、`SSHGatewayClass` / `SSHGateway` / `SSHRoute` / `SSHReferenceGrant` / `SSHAccessPolicy` 完整字段参考、CEL 校验与状态条件 |
| [`docs/deployment.md`](docs/deployment.md) | 前置依赖、Helm 安装、完整 Chart 参数、控制面/数据面 Prometheus 指标与控制器参数 |
| [`docs/operations.md`](docs/operations.md) | 接入验证、指纹与事件排查、三阶段身份密钥/双主机密钥无损轮换、审计、规模调优与卸载清理 |
| [`docs/development.md`](docs/development.md) | 目录结构、开发与基准测试命令、CI 校验、Kind 隔离 e2e 注意与发布流程 |
| [`docs/implementation-plan.md`](docs/implementation-plan.md) | 下一代极简高性能架构实施方案（外部解耦、设计简化、历史清理、契约对齐、10000× 性能/资源/规模演进、零权限泄露与零 Bug 保障） |
| [`docs/leaked-key-defense-plan.md`](docs/leaked-key-defense-plan.md) | 用户密钥泄露直连入侵纵深防御与旁路异地/异常登录检测落地执行方案（Day 1 基线加固与 30 秒断流 SOP、增量代码改造清单、GeoIP/ASN 检测规则与最小权限自动熔断） |

## 许可证

Apache License 2.0，详见 [LICENSE](LICENSE)。
