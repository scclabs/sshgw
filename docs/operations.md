# 运维与排障

## 验证接入、指纹与事件

```bash
# 查看网关地址与就绪状态
kubectl -n sshgw-system get svc,sshgateway

# 直接从 SSHGateway.status 读取指纹与分片状态（便于客户端与后端核对）
kubectl -n sshgw-system get sshgateway main -o jsonpath='hostKey={.status.hostKeyFingerprint} extraHostKey={.status.extraHostKeyFingerprint} identity={.status.identityPublicKeyFingerprint} nextIdentity={.status.nextIdentityPublicKeyFingerprint} shards={.status.configShards} bytes={.status.configSizeBytes}{"\n"}'

# 用路由中授权的私钥登录
ssh -i ~/.ssh/id_ed25519 -p 2222 alice@<gateway-address>
```

也可直接从主机密钥 Secret 计算指纹核验：

```bash
kubectl -n sshgw-system get secret sshgw-main-hostkey \
  -o jsonpath='{.data.ssh_host_ed25519_key}' | base64 -d \
  | ssh-keygen -yf /dev/stdin | ssh-keygen -lf -
```

### Kubernetes Events

控制器发出以下显式生命周期事件及状态条件转换事件：

| 事件对象 | Reason | 类型 | 触发时机 |
| --- | --- | --- | --- |
| `SSHGateway` | `HostKeyCreated` | Normal | 首次创建 `sshgw-<gateway>-hostkey` Secret |
| `SSHGateway` | `ConfigShardsChanged` | Normal | 网关分片数发生变化（如 `1 → 2`、`2 → 4`） |
| `SSHGateway` / `SSHGatewayClass` / `SSHAccessPolicy` | 条件 Reason（`Accepted`/`Ready`/`Disabled`/`InvalidCIDR`/`ConfigTooLarge` 等） | Normal / Warning | 状态条件发生转换 |
| `Secret/sshgw-identity` | `IdentityKeyCreated` | Normal | 首次创建 `sshgw-identity` Secret |
| `Secret/sshgw-identity` | `IdentityKeyPrepared` / `IdentityKeyPromoted` / `IdentityKeyFinalized` | Normal | 三阶段身份密钥轮换推进成功 |
| `Secret/sshgw-identity` | `IdentityKeyRotationRejected` | Warning | 轮换前置条件不满足或注解动作非法 |
| `SSHRoute` | 条件 Reason（`UsernameConflict`/`RefNotPermitted`/`Expired` 等） | Warning / Normal（仅恢复） | 异常或冲突时始终发出 Warning（消息带 `gateway <name>:` 前缀）；首次正常上线抑制 Normal 事件以避免大规模接入事件风暴，仅在从异常恢复为正常时发出 Normal 恢复事件 |

常用查询命令：

```bash
kubectl -n sshgw-system describe sshgateway main
kubectl -n sshgw-system describe secret sshgw-identity
kubectl -n demo describe sshroute app-ssh
kubectl -n sshgw-system get events --field-selector reportingComponent=sshgw --sort-by=.lastTimestamp
```

## 查看分片路由表

在默认 `Standard` 模式下，分片 0（`sshgw-<gateway>`）与后续分片（`sshgw-<gateway>-shard-1..N-1`）承载 `SSHGWBIN v1`（`SSHGWLZ4` 压缩）零拷贝二进制分片或紧凑路由分片。所有分片槽位已通过 `optional: true` 预投影到 Deployment 卷中，独立 `sshgw-proxy` 通过原生 `inotify`/`kqueue` 监听 `..data` 符号链接原子切换事件执行零轮询无锁增量热重载（空闲时 `0 syscalls/s`，带 90s 多分片同步漂移 LKG 宽限窗），分片数扩缩与路由变更均**不会重启 Pod**。在 `Hyperscale` 模式下，数据面通过 Ed25519 签名二进制增量快照流配合 `spec.partition` 分区裁剪加载所属分区快照。

```bash
# 查看主分片 SSHGWBIN v1 二进制路由表（routes-00.dat，位于 binaryData）
kubectl -n sshgw-system get configmap sshgw-main -o jsonpath='{.binaryData.routes-00\.dat}' | base64 -d | wc -c

# 列出全部 ConfigMap 分片
kubectl -n sshgw-system get configmap -l sshgw.scclabs.dev/ssh-gateway=main,sshgw.scclabs.dev/config-shard
```

## 可控零中断密钥轮换

控制器在常规调谐中**绝不会自动重建已有密钥**；所有轮换均由运维人员显式触发，分阶段无中断完成。若已有 `sshgw-identity` 或 `sshgw-<gateway>-hostkey` 中的私钥损坏，控制器将置 `Programmed=False` 并发出 Warning 事件，而不会覆盖原 Secret。

### 1. 网关后端身份密钥 `sshgw-identity` 三阶段轮换

控制器在进程内对 `sshgw-identity` 轮换加锁串行化并采用乐观锁局部 Patch（保留原有 Finalizers 与自定义键），所有身份轮换事件均记录在 `Secret/sshgw-identity` 对象上：

1. **准备阶段（`prepare`）**：生成下一代密钥 K2 并写入聚合公钥 `authorized-publickeys`（含 K1 与 K2）：
   ```bash
   kubectl -n sshgw-system annotate secret sshgw-identity \
     sshgw.scclabs.dev/rotate-identity=prepare --overwrite
   ```
   通过 `kubectl -n sshgw-system describe secret sshgw-identity` 确认 `IdentityKeyPrepared` 事件、`sshgw.scclabs.dev/identity-rotation-phase=prepared` 注解以及 `SSHGateway.status.nextIdentityPublicKeyFingerprint`；将 `sshgw-identity`（或同步刷新的纯公钥 `ConfigMap/sshgw-trusted-keys`）的 `authorized-publickeys` 同步到所有后端 `sshd`，使后端同时信任 K1 与 K2。

2. **切换阶段（`promote`）**：确认所有后端已信任 K2 且当前处于 `prepared` 阶段后，将 K2 晋升为活跃私钥（K1 移入 `*-previous`，`authorized-publickeys` 仍保留 K2 与 K1）：
   ```bash
   kubectl -n sshgw-system annotate secret sshgw-identity \
     sshgw.scclabs.dev/rotate-identity=promote --overwrite
   ```
   在 `Secret/sshgw-identity` 上确认 `IdentityKeyPromoted` 事件与 `identity-rotation-phase=promoted`；kubelet 同步挂载后，`sshgw-proxy` 通过事件监听（inotify/kqueue）立即热重载身份私钥（零轮询、零 Pod 重启），新建立的 SSH 连接自动使用 K2 登录后端。

3. **清理阶段（`finalize`）**：确认业务稳定后移除旧密钥 K1，结束轮换：
   ```bash
   kubectl -n sshgw-system annotate secret sshgw-identity \
     sshgw.scclabs.dev/rotate-identity=finalize --overwrite
   ```
   确认 `IdentityKeyFinalized` 事件、`authorized-publickeys` 仅剩 K2、阶段注解已清除；后端可安全撤销旧公钥 K1。

若前置阶段缺失（例如未处于 `prepared` 阶段就执行 `promote`，或 `promoted` 阶段尚未 `finalize` 就再次触发 `prepare`）或触发注解值非法，控制器在 `Secret/sshgw-identity` 上记录 Warning 事件 `IdentityKeyRotationRejected` 且不会破坏现有密钥。

### 2. 网关主机密钥 `sshgw-<gateway>-hostkey` 多算法双密钥平滑轮换

OpenSSH 与 Go `ssh.ServerConfig.AddHostKey` 为每种主机密钥算法仅保留一把密钥。由于主密钥 `sshgw-<gateway>-hostkey` 为 `ed25519`，`extraHostKeySecretName` **必须使用不同算法**（ECDSA 或 RSA；传入 `ed25519` 会被控制器拒绝以避免静默覆盖主密钥），作为零中断切换的过渡密钥：

1. 在网关命名空间创建 `type: Opaque` 的附加主机密钥 Secret（例如使用 `ssh-keygen -t ecdsa -b 256` 生成 ECDSA 或 RSA 私钥，存入键名 `ssh_host_ecdsa_key`、`ssh_host_rsa_key` 或 `ssh_host_key`；Secret 名称不得为 `sshgw-identity` 或 `sshgw-<gateway>-hostkey`），并为其打上标签 `sshgw.scclabs.dev/host-key=true`（缺失该标签会统一报未找到或未授权错误）。
2. 在 `SSHGateway.spec.extraHostKeySecretName` 中引用该 Secret：控制器将其与主密钥一并挂载至 `/etc/sshgw/hostkeys`，`sshgw-proxy` 同时对外提供主 `ed25519` 与附加 `ECDSA`/`RSA` 两把主机密钥并自动更新 `sshgw.scclabs.dev/hostkey-hash` 触发滚动生效，`status.extraHostKeyFingerprint` 公布附加密钥指纹，客户端可先将附加算法指纹加入 `known_hosts`。
3. 如需轮换主 `ed25519` 密钥：待客户端完成附加算法指纹信任后，用新 `ed25519` 私钥替换 `sshgw-<gateway>-hostkey` 的 `ssh_host_ed25519_key`。数据面既支持热重载，控制器检测到指纹变化后也会自动更新 Pod 模板上的 `sshgw.scclabs.dev/hostkey-hash` 触发滚动更新（无需手工 `kubectl rollout restart`）；待客户端更新新 `ed25519` 指纹后，再清空 `spec.extraHostKeySecretName`。

## 安全、审计与大规模调优

- **`externalTrafficPolicy: Local`（来源 CIDR ACL、`SSHAccessPolicy`、`rateLimit` 与 `failToBan` 必需）**：网关级 `allowedCIDRs`/`deniedCIDRs`、目标命名空间 `SSHAccessPolicy`、`SSHRoute` 规则 CIDR（均由 `sshgw-proxy` fail-closed 强制执行）、`rateLimit` 以及 `failToBan` 均依赖真实客户端源 IP。对于 `LoadBalancer`/`NodePort` Service 必须保持 `externalTrafficPolicy: Local`（默认）；若设为 `Cluster`，kube-proxy 会将来源 IP SNAT 为节点 IP，导致 CIDR ACL 误拦截/误放行以及 `rateLimit`/`failToBan` 误封节点 IP。若网关位于 L4 负载均衡器或代理之后（如 `ClusterIP` 配合上游代理），请启用 `spec.proxyProtocol` 并配置可信代理网段 `allowedAddresses`。
- **公网抗扫描基线（单公网入口推荐）**：公网暴露的 `SSHGateway` 建议开启 `spec.rateLimit`（例如 `maxConnections: 20, window: 1m, maxTrackedIPs: 8192`，按 IPv4 `/32`、IPv6 `/64` 聚合计数；**注意：不会自动豁免 `127.0.0.1/32` 与 `::1/128`**，如需豁免回环地址请显式加入 `ignoreIPs`）、`spec.failToBan`、`spec.networkPolicy.enabled: true`，将 `spec.loginGraceTime` 收紧至 `10s`–`15s`、按需配置 `spec.upstreamDialTimeout`（`1s`–`60s`，默认 `10s`）并设置 `spec.idleTimeout`（如 `15m`），保持 `spec.bannerText` 为中性文本（例如 `"Authorized access only.\n"`，避免泄露集群名、网关名或环境拓扑），同时适当上调 `spec.resources`（如 `requests: 100m/64Mi`、`limits: 1000m/256Mi`）与 `replicas >= 2`；可随时通过 `SSHGateway.spec.deniedCIDRs` 在认证前秒级封禁恶意扫描网段；需按命名空间管控来源 IP 时，在目标后端命名空间创建 `SSHAccessPolicy`（支持 `expiresAt` 临时放行，全部过期后自动 fail-closed）。
- **SSH 密码学加固基线**：`sshgw-proxy` 在上下游握手强制显式算法白名单（不可关闭）：
  - **KEX**：`mlkem768x25519-sha256`、`curve25519-sha256`、`curve25519-sha256@libssh.org`（移除 `diffie-hellman-group14-sha1`、`ecdh-sha2-nistp*` 及传统 MODP DH）。
  - **Ciphers（仅 AEAD）**：`chacha20-poly1305@openssh.com`、`aes256-gcm@openssh.com`、`aes128-gcm@openssh.com`（移除 `*-ctr`/`*-cbc` 等非 AEAD 算法）。
  - **MACs（仅 EtM SHA-2）**：`hmac-sha2-256-etm@openssh.com`、`hmac-sha2-512-etm@openssh.com`（移除 `hmac-sha1`、`hmac-sha1-96` 与非 EtM MAC）。
  - **入站公钥认证算法**：`ssh-ed25519`、`sk-ssh-ed25519@openssh.com`、`rsa-sha2-512`、`rsa-sha2-256`、`ecdsa-sha2-nistp256`、`ecdsa-sha2-nistp384`、`ecdsa-sha2-nistp521`、`sk-ecdsa-sha2-nistp256@openssh.com`（移除 SHA-1 `ssh-rsa` 与 `ssh-dss`）。
  - **后端 RSA 主机密钥**：仅协商 `rsa-sha2-512,rsa-sha2-256`（已移除 SHA-1 `ssh-rsa`；老旧仅支持 SHA-1 的 RSA 后端需升级或改用 Ed25519/ECDSA 主机密钥）。
- **`bannerText` 中性配置**：pre-authentication banner 在认证前直接明文下发给任意连接方，应仅包含通用合法声明（如 `"Authorized access only.\n"`），勿写入集群名称、网关名称或内部标识。
- **`idleTimeout` 空闲会话回收**：配置 `spec.idleTimeout`（`10s`–`24h`）后，代理为每个已认证连接跟踪最近会话活跃时间（在开启会话通道、执行 `pty-req`/`shell`/`exec`/`subsystem`/`window-change`/`signal`/`break`/`env`/`xon-xoff` 请求或发生实际 `stdin`/`stdout`/`stderr` 载荷 I/O 时刷新；被动 `keepalive@openssh.com` 心跳不续期）。空闲超时后日志记录 `Closing idle SSH connection`，关闭上下游连接并递增 `sshgw_proxy_idle_timeouts_total`。
- **`failToBan`**：健康探针已独立至专用 HTTP `/healthz` & `/readyz` 端口（默认 `18081`），kubelet 探针不会触发任何 SSH 认证日志或封禁计数；**`127.0.0.1/32` 与 `::1/128` 不会自动豁免**，如需豁免回环测试流量请显式加入 `spec.failToBan.ignoreIPs`（同时支持 `--failtoban-max-tracked-ips` 与 `--log-format`）；认证成功会自动清零该来源的连续失败计数，且 `handshake_error`（如端口探测/认证前断开）、网关侧 `config_not_ready` 及优雅退出不会触发客户端封禁；如前端存在共享 NAT 出口 IP，建议先开启 `logOnly: true` 观察日志或将其加入 `ignoreIPs`。
- **`proxyProtocol`**：仅在上游四层代理（如 HAProxy、NLB、Nginx Stream）确实发送 PROXY protocol v1/v2 头时启用，并将代理源网段填入 `allowedAddresses`；启用后绕过代理、来自未授权源的直连握手，以及 v1 `UNKNOWN`、v2 `LOCAL`/`AF_UNSPEC` 和非 `STREAM` 传输类型均会立即 fail-closed 拒绝（上游负载均衡健康检查请指向专用 HTTP `/healthz` 探针端口）。
- **`audit` 会话录屏**：录屏通过 `os.Root` 沙箱隔离写入容器 `/var/log/sshgw/recordings`（`usernameAsSubdir: true` 时按用户名分子目录），同时采集会话的 `stdout` 与 `stderr`：
  - `asciicast` v2（`.cast`）：带单调时间戳与终端窗口缩放事件，可用 `asciinema play` 回放；
  - `typescript`（`.typescript`）：纯终端输出文本记录（不含 timing 时间戳文件，可用 `cat`/`less` 审阅，不支持 `scriptreplay`）。
  - **单会话录屏上限（`spec.audit.maxSessionSize`）**：CRD 默认 `64Mi`（映射数据面 `--audit-max-session-bytes`，可通过 `spec.audit.maxSessionSize` 按网关调整），限制单个会话录屏文件大小，超限时按 fail-closed 中止该会话并递增 `sshgw_proxy_audit_write_errors_total`，防止单个用户输出大量数据（如 `cat` 大文件、`scp`/`sftp` 下载）撑满存储或触发 Pod 驱逐。需要通过审计网关传输大文件时请改用未开启审计的网关。
- **Fail-Closed 保障**：若录屏文件无法创建或写入失败（例如 PVC 空间耗尽 `ENOSPC` 或挂载只读），代理会严格 fail-closed 拒绝或中止 SSH 会话并递增 `sshgw_proxy_audit_write_errors_total` 指标，绝不静默丢弃审计记录。生产持久化**必须使用专用 PVC（`persistentVolumeClaimName`）并结合 `spec.audit.maxSessionSize`**（多副本需 `ReadWriteMany` PVC；单副本挂 PVC 时 Deployment 自动采用 `Recreate` 策略；避免在生产长期使用 `emptyDir` 以防重启丢审计或磁盘驱逐），同时监控存储剩余容量及 `sshgw_proxy_audit_write_errors_total`。
- **`networkPolicy`**：开启后自动放行 SSH 端口入站、专用 HTTP 探针端口入站（默认 `18081`）、指标端口入站（`metricsIngressFrom` 留空时默认仅放行网关自身命名空间）与 DNS 出站（TCP/UDP `53` 与 `5353`，兼容 CoreDNS 与 NodeLocal DNSCache）；未配置 `egressTo` 时仅放行当前已规划的后端命名空间（不按 Service 端口过滤，确保 Cilium/Calico 等 post-DNAT CNI 下非 22 Pod `targetPort` 正常连通）及启用时的快照/自动唤醒服务端口，配置 `egressTo` 将替换默认后端出站目标（DNS 保持放行）。
- **`autoWake` 按需唤醒挂起后端**：在 `SSHGateway.spec.autoWake` 开启并配置 `url`（及可选 `authTokenSecretName`，以只读文件投影至 `/etc/sshgw/autowake/token`，不注入环境变量）后，带有 `sshgw.scclabs.dev/auto-wake: "true"`（或 `devbox.scclabs.dev/auto-wake: "true"`）注解的 `SSHRoute` 在首次拨号遇到缩容/挂起后端时会自动调用 `POST {url}/v1/wake/{namespace}/{name}` 唤醒目标工作负载，通过会话 `stderr` 向终端提示唤醒进度、持续处理下游 `keepalive@openssh.com` 心跳并对同目标并发请求单飞去重，后端 `sshd` 就绪后在同一条 SSH 会话内无感接通。
- **大规模集群并发、内存与 API 限流调优**：当单集群路由数量达到数千至数万条或多网关并行时，可按需通过 Helm Chart 参数或控制器标志调优：
  - `manager.gatewayMaxConcurrentReconciles` / `--gateway-max-concurrent-reconciles`（默认 `4`）控制多网关并发规划数；
  - `manager.maxConcurrentReconciles` / `--max-concurrent-reconciles`（默认 `8`）控制 `SSHRoute` 状态调谐并发数；
  - `manager.kubeAPIQPS` / `--kube-api-qps`（默认 `50`）与 `manager.kubeAPIBurst` / `--kube-api-burst`（默认 `100`）控制访问 apiserver 的客户端限流；
  - 网关数据面容量：默认 `spec.resources.limits.memory=128Mi` 时，单副本可稳定承载约 600–1000 个并发代理会话。需要更高并发时，按每连接约 `128Ki`（大流量会话最高约 `512Ki`）同时调高 `spec.resources.limits.memory` 与 `spec.connectionLimits.maxConnections`，并可把 `spec.replicas` 扩到最多 `4096`；超大规模路由（>20 万）可启用 `spec.scaleProfile: Hyperscale` 并结合 `spec.partition`（`index`/`count`）进行分区裁剪水平扩展。
  - 高频短连接（Git over SSH、Ansible 等）：可开启 `spec.upstreamMultiplexing.enabled=true` 复用上游 SSH 连接，并通过 `sshgw_proxy_upstream_session_opens_total{mode="reused"}` 观察复用率。
  - `manager.resources.limits.memory`：默认 `128Mi` 适合中小规模集群；当集群存在万级 `SSHRoute` 或大量外部公钥 `Secret`/`ConfigMap` 时，建议提升至 `256Mi`–`512Mi`（高可用多副本部署建议同时开启 `manager.pdb.enabled=true`）。

## 排障

| 现象 | 排查方向 |
| --- | --- |
| `ssh: handshake failed: no matching keys` / `Permission denied` / 算法协商失败 | 客户端公钥是否在 `authorizedKeys` 或 `authorizedKeysFrom` 中；是否被 `failToBan` 临时封禁；或客户端强制使用了已禁用的弱算法（`diffie-hellman-group14-sha1`、`ecdh-sha2-nistp*`、`hmac-sha1*`、非 AEAD 加密、SHA-1 `ssh-rsa` 或 `ssh-dss`），请改用 `mlkem768x25519-sha256`/`curve25519-sha256`、`chacha20-poly1305`/`aes*-gcm` 与 Ed25519/ECDSA/`rsa-sha2-512`/`rsa-sha2-256`。 |
| 连接被代理 CIDR ACL / 限流拒绝 | 查看 `kubectl -n sshgw-system logs deploy/sshgw-<gateway>` 与分片 `routes-00.dat`（含 `G`/`L`/`P`/`R` 记录）；核对网关级 `allowedCIDRs`/`deniedCIDRs`/`rateLimit`、目标命名空间 `kubectl get sap -n <backend-ns>`（注意 `AllowList` 所有临时 `expiresAt` 过期或配置非法时会输出 `P ... NONE` 强制 fail-closed）以及路由级 `allowedCIDRs`/`deniedCIDRs`；若经 `Cluster` 流量策略或未启用 `proxyProtocol` 导致看到节点/代理 IP，请切换 `externalTrafficPolicy: Local` 或启用 `proxyProtocol`。 |
| 连接被拒绝或握手超时 | `kubectl -n sshgw-system logs deploy/sshgw-<gateway>`；确认 `SSHGateway` 为 `Ready=True`（以及 Pod `/readyz` 返回 `200`）、Service 有地址；若启用 `proxyProtocol`，核对上游代理源 IP 是否在 `allowedAddresses` 且确实发送了 PROXY 头；若长连无输出后断连并出现 `Closing idle SSH connection` 日志，检查 `spec.idleTimeout` 是否过短。 |
| 路由未生效（`Accepted=False`） | `kubectl describe sshroute` 查看条件 reason：`ParentNotAccepted`（目标父网关未就绪/被拒）、`Disabled`（路由或全部规则已停用）、`Expired`（超过 `expiresAt`）、`UsernameConflict`（用户名被更早创建的路由占用，或同一路由跨规则重复）、`ConfigTooLarge`（单条规则序列化超过 64 KiB，或该路由用户名所在分片桶/网关总容量已满——仅拒绝最新创建的路由）、`Invalid`（含非法字段或所在命名空间超过网关 `spec.maxUsernamesPerNamespace` 配额）、`InvalidAuthorizedKeys`（含 RSA 不在 2048–8192 位）、`InvalidCIDR`、`NotAllowedByListeners`、`NoMatchingParent`。 |
| `ResolvedRefs=False` | 查看 reason：`RefNotPermitted`（跨命名空间后端缺少目标命名空间的 `SSHReferenceGrant`，或后端 `username`/`port` 不在授权范围内）、`BackendNotFound`（后端 Service 缺失、为 `ExternalName` 或未定义非空 `spec.selector`）、`HostKeyNotFound`（内联 `hostKey` 非法、误填私钥 PEM 或带标签 `ConfigMap`/`<service>-hostkey` 缺失）、`AuthorizedKeysSourceNotFound`（同命名空间 `authorizedKeysFrom` 引用的 ConfigMap 或 key 不存在、未开启 `rbac.legacyClusterSecretRead=true`（`--legacy-cluster-secret-read`）时使用了 `secretRef`、`secretRef` 引用了 `sshgw-identity`/`sshgw-*-hostkey` 或缺少 `sshgw.scclabs.dev/authorized-keys: "true"` 标签，或未标注 `ConfigMap` 存在非法公钥；推荐使用带 `sshgw.scclabs.dev/authorized-keys: "true"` 标签的 `ConfigMap`）。 |
| 后端报 `Permission denied (publickey)` | 后端 `sshd` 未信任 `sshgw-identity` 的活跃 `ssh-publickey`（轮换期间检查是否同步了 `authorized-publickeys`），或 `backendRefs[].username` 账号不存在。 |
| 后端主机密钥校验失败 | `hostKey` 或 `<service>-hostkey` 与后端 `sshd` 实际主机公钥不一致（后端重建后常见），需重新同步对应算法的 **OpenSSH 公钥**（严禁放入私钥 PEM；原生代理按固定公钥锁定 `HostKeyAlgorithms`；RSA 后端须支持 `rsa-sha2-512` 或 `rsa-sha2-256`，已移除 SHA-1 `ssh-rsa`）。 |
| 网关未创建或未更新数据面 | 查看 `SSHGateway` 条件与事件：`NotGatewayNamespace`（不在 `--gateway-namespace`；切换 `--gateway-namespace` 后若显式启用 `rbac.allowOutOfNamespaceSuspend=true` 将通过 `deployments/scale` 把旧网关缩容到 0，未授权时记录 Warning 日志并保持 `Accepted=False`）、`Invalid`（网关名 >49 字符、配置了受限 `podLabels`/`podAnnotations`/`serviceAnnotations`、`maxUsernamesPerNamespace < 1`，或 `loadBalancerIP`/`externalHost`/`selector`/`loginGraceTime`/`idleTimeout`/`proxyProtocol`/`failToBan`/`audit.maxSessionSize`/`extraHostKeySecretName`（需带 `sshgw.scclabs.dev/host-key: "true"`）等非法）、`InvalidCIDR`（含 `proxyProtocol.allowedAddresses` 中的 `/0` 通配前缀）、`ConfigTooLarge`（`Programmed=False`，分片编码意外超限；常规的分片桶溢出只拒绝最新路由，网关保持 `Programmed=True`，可通过路由状态或 `AttachedRoutes` 发现，需拆分到多个 `SSHGateway`）；已在服网关被拒（`Accepted=False`）时网关命名空间内数据面 `Deployment` 会被缩容到 0 以 fail-closed 停止服务旧路由表，修复后自动恢复；若 `Programmed=False` 且提示主主机密钥或 `sshgw-identity` 私钥损坏，请人工修复对应 Secret。 |

## 卸载与清理

```bash
helm uninstall sshgw -n sshgw-system          # CRD 默认保留（crd.keep=true）
kubectl get sshgw -A                           # 查看仍存在的自定义资源
kubectl delete sshgateway --all -A
kubectl delete sshroute --all -A
kubectl delete sshreferencegrant --all -A
kubectl delete sshaccesspolicy --all -A
kubectl delete crd \
  sshgatewayclasses.sshgw.scclabs.dev \
  sshgateways.sshgw.scclabs.dev \
  sshroutes.sshgw.scclabs.dev \
  sshreferencegrants.sshgw.scclabs.dev \
  sshaccesspolicies.sshgw.scclabs.dev
```

删除 `SSHGateway` 会级联删除其 `Deployment`、`Service`、`sshgw-<gateway>-metrics` Service、所有分片 `ConfigMap`、`PodDisruptionBudget`、`NetworkPolicy` 与控制器自动生成的主机密钥 Secret（运维预先创建或从备份恢复、不带控制器 ownerReference 的 `sshgw-<gateway>-hostkey` 不会被收养，删除网关时保留）；`sshgw-identity`、外部 `extraHostKeySecretName`、审计 PVC、`SSHReferenceGrant` 与 `SSHAccessPolicy` 不归属单个网关，需在确认无依赖后手动清理。
