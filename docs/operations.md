# 运维与排障

## 验证接入

```bash
# 网关地址（LoadBalancer 场景取 EXTERNAL-IP）
kubectl -n sshgw-system get svc sshgw-main

# 用路由中授权的私钥登录
ssh -i ~/.ssh/id_ed25519 -p 2222 alice@<gateway-address>
```

网关主机密钥指纹（便于客户端固定信任）：

```bash
kubectl -n sshgw-system get secret sshgw-main-hostkey \
  -o jsonpath='{.data.ssh_host_ed25519_key}' | base64 -d \
  | ssh-keygen -yf /dev/stdin | ssh-keygen -lf -
```

## 排障

| 现象 | 排查方向 |
| --- | --- |
| `ssh: handshake failed: no matching keys` / `Permission denied` | 客户端的公钥是否在对应规则的 `authorizedKeys` 中；`allowedCIDRs`/`deniedCIDRs` 是否把来源地址挡掉。 |
| 连接被拒绝或无响应 | `kubectl -n sshgw-system logs deploy/sshgw-main`；确认 `SSHGateway` 的 `Ready=True`、Service 有地址。 |
| 路由未生效 | `kubectl describe sshroute` 看条件 reason；`UsernameConflict` 时确认用户名是否被更早创建的路由占用。 |
| `ResolvedRefs=False` | 后端 Service 缺失、内联 `hostKey` 格式非法，或 `<service>-hostkey` 缺失/键名不是 `ssh_host_ed25519_key`。 |
| 后端报 `Permission denied (publickey)` | 后端 `sshd` 未信任 `sshgw-identity` 的 `ssh-publickey`，或 `backendRefs[].username` 账号不存在。 |
| 后端主机密钥校验失败 | `hostKey` 或 `<service>-hostkey` 与后端 `sshd` 实际主机密钥不一致（后端重建后常见），需重新同步。 |
| 网关未创建 Deployment | `SSHGateway` 不在网关命名空间，或该命名空间已有更早创建的网关；查看条件 reason。 |

查看当前生效的路由表：

```bash
kubectl -n sshgw-system get configmap sshgw-main -o jsonpath='{.data.sshpiperd\.yaml}'
```

## 卸载与清理

```bash
helm uninstall sshgw -n sshgw-system          # CRD 默认保留（crd.keep=true）
kubectl get sshgateway,sshroute -A             # 仍存在的自定义资源
kubectl delete sshgateway --all -A
kubectl delete sshroute --all -A
kubectl delete crd sshgatewayclasses.sshgw.scclabs.dev sshgateways.sshgw.scclabs.dev sshroutes.sshgw.scclabs.dev
```

删除 `SSHGateway` 会级联删除其 `Deployment`/`Service`/`ConfigMap`/主机密钥 Secret；`sshgw-identity` 不属于任何网关，需手动删除，且删除前请确认没有后端仍在依赖它。
