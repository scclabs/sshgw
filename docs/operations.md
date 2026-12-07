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

查看控制器发出的 Kubernetes Events（仅在状态条件转换、密钥轮换与分片生命周期动作时产生，避免事件风暴）：

```bash
kubectl -n sshgw-system describe sshgateway main
kubectl -n project-demo describe sshroute agent-login
kubectl -n sshgw-system get events --field-selector reportingComponent=sshgw --sort-by=.lastTimestamp
```

## 查看分片路由表

```bash
# 单分片场景（status.configShards == 1）
kubectl -n sshgw-system get configmap sshgw-main -o jsonpath='{.data.sshpiperd\.yaml}'

# 多分片场景（列出全部 ConfigMap 分片）
kubectl -n sshgw-system get configmap -l sshgw.scclabs.dev/ssh-gateway=main,sshgw.scclabs.dev/config-shard
```

## 可控零中断密钥轮换

控制器在常规调谐中**绝不会自动重建已有密钥**；所有轮换均由运维人员显式触发，分阶段无中断完成。

### 1. 后端身份密钥 `sshgw-identity` 三阶段轮换

1. **准备阶段（`prepare`）**：生成下一代密钥 K2 并写入聚合公钥 `authorized-publickeys`（含 K1 与 K2）：
   ```bash
   kubectl -n sshgw-system annotate secret sshgw-identity \
     sshgw.scclabs.dev/rotate-identity=prepare --overwrite
   ```
   确认事件 `IdentityKeyPrepared`、`sshgw.scclabs.dev/identity-rotation-phase=prepared` 以及 `SSHGateway.status.nextIdentityPublicKeyFingerprint`；将 `sshgw-identity` 的 `authorized-publickeys` 同步到所有后端 `sshd`，使后端同时信任 K1 与 K2。

2. **切换阶段（`promote`）**：确认所有后端已信任 K2 后，将 K2 晋升为活跃私钥（K1 移入 `*-previous`，`authorized-publickeys` 仍保留 K2 与 K1）：
   ```bash
   kubectl -n sshgw-system annotate secret sshgw-identity \
     sshgw.scclabs.dev/rotate-identity=promote --overwrite
   ```
   确认事件 `IdentityKeyPromoted` 与 `identity-rotation-phase=promoted`；kubelet 同步挂载后，新建立的 SSH 连接自动使用 K2 登录后端。

3. **清理阶段（`finalize`）**：确认业务稳定后移除旧密钥 K1，结束轮换：
   ```bash
   kubectl -n sshgw-system annotate secret sshgw-identity \
     sshgw.scclabs.dev/rotate-identity=finalize --overwrite
   ```
   确认事件 `IdentityKeyFinalized`、`authorized-publickeys` 仅剩 K2、阶段注解已清除；后端可安全撤销旧公钥 K1。

若前置阶段缺失（例如 `promoted` 阶段尚未 `finalize` 就再次触发 `prepare`）或触发注解值非法，控制器记录 Warning 事件 `IdentityKeyRotationRejected` 且不会破坏现有密钥。

### 2. 网关主机密钥 `sshgw-<gateway>-hostkey` 多算法双密钥平滑轮换

OpenSSH 与 Go `ssh.ServerConfig.AddHostKey` 为每种主机密钥算法仅保留一把密钥。由于主密钥 `sshgw-<gateway>-hostkey` 为 `ed25519`，`extraHostKeySecretName` **必须使用不同算法**（如 ECDSA 或 RSA；传入 `ed25519` 会被控制器拒绝以避免静默覆盖主密钥），作为零中断切换的过渡密钥：

1. 在网关命名空间创建 `type: Opaque` 的附加主机密钥 Secret（例如使用 `ssh-keygen -t ecdsa -b 256` 生成 ECDSA 或 RSA 私钥，存入键名 `ssh_host_ed25519_key`，Secret 名称不得为 `sshgw-identity` 或 `sshgw-<gateway>-hostkey`）。
2. 在 `SSHGateway.spec.extraHostKeySecretName` 中引用该 Secret：网关通过 `--server-key /etc/sshpiper/ssh_host_*` 同时对外提供主 `ed25519` 与附加 `ECDSA`/`RSA` 两把主机密钥，`status.extraHostKeyFingerprint` 公布附加密钥指纹，客户端可先将附加算法指纹加入 `known_hosts`。
3. 如需轮换主 `ed25519` 密钥：待客户端完成附加算法指纹信任后，用新 `ed25519` 私钥替换 `sshgw-<gateway>-hostkey` 的 `ssh_host_ed25519_key` 并滚动重启网关 Deployment；待客户端更新新 `ed25519` 指纹后，再清空 `spec.extraHostKeySecretName`。

## 安全与会话审计运维

- **`failToBan`**：已自动将 `127.0.0.1/32`、`::1/128` 及节点 `$(HOST_IP)` 加入白名单以保护 kubelet TCP 探针；如前端存在共享 NAT 出口 IP，建议先开启 `logOnly: true` 观察日志或将其加入 `ignoreIPs`。
- **`proxyProtocol`**：仅在上游四层代理（如 HAProxy、NLB、Nginx Stream）确实发送 PROXY protocol 头时启用，并将代理源网段填入 `allowedAddresses`；启用后绕过代理的直连握手会失败。
- **`audit` 会话录屏**：录屏保存在容器 `/var/log/sshpiper/recordings`（`usernameAsSubdir: true` 时按用户名分子目录），`asciicast` 可用 `asciinema play` 回放，`typescript` 可用 `scriptreplay` 回放。生产持久化请使用 `persistentVolumeClaimName`（多副本需 `ReadWriteMany` PVC；单副本挂 PVC 时 Deployment 自动采用 `Recreate` 策略）。
- **`networkPolicy`**：开启后自动放行 SSH 端口入站、指标端口入站（启用 `metrics` 时）与 DNS（TCP/UDP 53）出站；未配置 `egressTo` 时默认放行允许接入及已规划的后端命名空间，配置 `egressTo` 将替换默认后端出站目标（DNS 保持放行），同时可通过 `ingressFrom`、`metricsIngressFrom` 收紧入站来源。

## 排障

| 现象 | 排查方向 |
| --- | --- |
| `ssh: handshake failed: no matching keys` / `Permission denied` | 客户端公钥是否在 `authorizedKeys` 或 `authorizedKeysFrom` 中；`allowedCIDRs`/`deniedCIDRs` 是否拦截了来源 IP；是否被 `failToBan` 临时封禁。 |
| 连接被拒绝或握手超时 | `kubectl -n sshgw-system logs deploy/sshgw-<gateway>`；确认 `SSHGateway` 为 `Ready=True`、Service 有地址；若启用 `proxyProtocol`，核对上游代理源 IP 是否在 `allowedAddresses` 且确实发送了 PROXY 头。 |
| 路由未生效（`Accepted=False`） | `kubectl describe sshroute` 查看条件 reason：`Disabled`（路由或全部规则已停用）、`Expired`（超过 `expiresAt`）、`UsernameConflict`（用户名被更早创建的活跃路由占用）、`InvalidAuthorizedKeys`、`InvalidCIDR`、`NotAllowedByListeners`、`NoMatchingParent`。 |
| `ResolvedRefs=False` | 查看 reason：`RefNotPermitted`（跨命名空间后端缺少目标命名空间的 `SSHReferenceGrant` 或规则不匹配）、`BackendNotFound`（后端 Service 缺失或为 `ExternalName`）、`HostKeyNotFound`（内联 `hostKey` 非法或 `<service>-hostkey` 缺失）、`AuthorizedKeysSourceNotFound`（同命名空间 `authorizedKeysFrom` 引用的 ConfigMap/`type: Opaque` Secret 或 key 不存在）。 |
| 后端报 `Permission denied (publickey)` | 后端 `sshd` 未信任 `sshgw-identity` 的活跃 `ssh-publickey`（轮换期间检查是否同步了 `authorized-publickeys`），或 `backendRefs[].username` 账号不存在。 |
| 后端主机密钥校验失败 | `hostKey` 或 `<service>-hostkey` 与后端 `sshd` 实际主机密钥不一致（后端重建后常见），需重新同步。 |
| 网关未创建或未更新数据面 | 查看 `SSHGateway` 条件与事件：`NotGatewayNamespace`（不在 `--gateway-namespace`）、`Invalid`（字段配置非法，如 `selector`/`loginGraceTime`/`proxyProtocol`/`failToBan`/`extraHostKeySecretName` 含同算法 ed25519 等）、`InvalidCIDR`、`ConfigTooLarge`（超过 32 × 768 KiB 分片上限，需拆分到多个 `SSHGateway`）。 |

## 卸载与清理

```bash
helm uninstall sshgw -n sshgw-system          # CRD 默认保留（crd.keep=true）
kubectl get sshgw -A                           # 查看仍存在的自定义资源
kubectl delete sshgateway --all -A
kubectl delete sshroute --all -A
kubectl delete sshreferencegrant --all -A
kubectl delete crd \
  sshgatewayclasses.sshgw.scclabs.dev \
  sshgateways.sshgw.scclabs.dev \
  sshroutes.sshgw.scclabs.dev \
  sshreferencegrants.sshgw.scclabs.dev
```

删除 `SSHGateway` 会级联删除其 `Deployment`、`Service`、`sshgw-<gateway>-metrics` Service、所有分片 `ConfigMap`、`PodDisruptionBudget`、`NetworkPolicy` 与主机密钥 Secret；`sshgw-identity`、外部 `extraHostKeySecretName`、审计 PVC 与 `SSHReferenceGrant` 不归属单个网关，需在确认无依赖后手动清理。
