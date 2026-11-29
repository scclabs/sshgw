# sshgateway

A Kubernetes operator that serves SSH gateways in front of SSH services. An
`SSHGateway` runs [sshpiper](https://github.com/tg123/sshpiper) in the
cluster, and each `SSHRoute` rule becomes a sshpiper routing entry that admits a
username with the listed public keys and forwards the session to a backend
Service. The operator runs sshpiper's yaml plugin, so sshpiper needs no CRD.

The API is modelled on the Gateway API: `SSHGatewayClass`, `SSHGateway` and
`SSHRoute`. The API group is `sshgw.scclabs.dev/v1alpha1`.

## How it works

- **Gateway.** Each `SSHGateway` gets a Deployment, Service and ConfigMap named
  `sshgw-<name>`. The sshpiper host key is generated once and kept in the
  Secret `sshgw-<name>-hostkey`; clients pin it.
- **Routes.** Every rule of an `SSHRoute` becomes a pipe in the gateway's
  ConfigMap, under the key `sshpiperd.yaml`. The pipe accepts the keys in
  `authorizedKeys` for the listed usernames and forwards to the backend. sshpiper
  reads the file on every connection, so a route change needs no restart; the
  kubelet takes up to about a minute to project the change into the pod.
- **Backends.** A backend is a Service in the route's namespace that exposes an
  sshd, named by `backendRefs[].name`. The port is `backendRefs[].port`
  (22 by default). The host key of the sshd is read from the Secret
  `<service>-hostkey` (key `ssh_host_ed25519_key`), and the gateway pins it.
- **Login to backends.** The gateway logs in to a backend as the account named
  by `backendRefs[].username`, with the identity key. The Secret
  `sshgw-identity` in the gateway namespace holds the key pair
  (`ssh-privatekey`, `ssh-publickey`). The operator creates it when it is
  missing; the backend must accept `ssh-publickey` for that account.
- **Gateway namespace.** Gateways are served in one namespace, set by
  `--gateway-namespace` (default `sshgw-system`). Only one `SSHGateway` may
  serve it; a second one is rejected.

Forwarding is restricted: sshpiper runs with `--disable-local-forwarding` and
`--disable-remote-forwarding`, as non-root, with all capabilities dropped. Only
key authentication is accepted; there are no passwords.

## Requirements

- Kubernetes. No CRD is needed beyond the operator's own.
- Backends are created by the integrating platform, or by anyone else who
  runs an sshd: a backend is a Service that exposes the sshd, with its host key
  in the Secret `<service>-hostkey` and the identity key accepted for the login
  account.

## Install

The chart is published as an OCI artifact:

```bash
helm install sshgw oci://ghcr.io/scclabs/charts/sshgw \
  --version 0.2.0 \
  --namespace sshgw-system --create-namespace \
  --set gateway.namespace=sshgw-system
```

Values:

| Value | Default | Meaning |
|---|---|---|
| `manager.image.repository` | `ghcr.io/scclabs/sshgw` | Operator image |
| `gateway.namespace` | `sshgw-system` | Namespace the gateways are served in |
| `gateway.image` | `ghcr.io/tg123/sshpiperd:full-v1.6.1` | sshpiper image of each gateway. The `full` image ships the yaml plugin the gateway runs. |
| `crd.keep` | `true` | Keep the CRDs on uninstall |

The operator's RBAC is cluster-wide (`ClusterRole`). It watches Services and
Secrets in all namespaces to find the backends of routes and writes host-key
Secrets in the gateway's namespace.

## Usage

```yaml
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHGatewayClass
metadata:
  name: sshgateway
spec:
  controllerName: sshgw.scclabs.dev/ssh-gateway
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHGateway
metadata:
  name: main
  namespace: sshgw-system
spec:
  gatewayClassName: sshgateway
  listeners:
    - name: ssh
      port: 2222
      allowedRoutes:
        namespaces:
          from: All
  serviceType: ClusterIP
---
apiVersion: sshgw.scclabs.dev/v1alpha1
kind: SSHRoute
metadata:
  name: agent-login
  namespace: project-demo
spec:
  parentRefs:
    - name: main
  rules:
    - matches:
        - username: alice
      authorizedKeys:
        - ssh-ed25519 AAAA... alice@example.com
      backendRefs:
        - name: agent
          username: agent
```

Samples are in [`config/samples`](config/samples).

### Upgrading from 0.2.x

Version 0.4 serves gateways from a ConfigMap instead of sshpiper `Pipe` objects.
The upgrade does not delete the objects of 0.2.x. Once the gateway serves from
its ConfigMap, remove them in the gateway namespace (`sshgw-system` by
default):

```bash
kubectl delete pipes.sshpiper.com,role,rolebinding,serviceaccount -n sshgw-system -l app.kubernetes.io/managed-by=sshgw
```

The selector matches only the objects the operator wrote. The `Pipe` CRD is
not removed; delete it separately only if nothing else in the cluster uses it.

- A username is claimed by the first route that matches it, so keep login names
  unique across the cluster.
- `allowedRoutes` defaults to `Same`: only routes of the gateway's namespace
  attach.
- `status.parents` on an `SSHRoute` reports the `Accepted` and `ResolvedRefs`
  conditions. `status.conditions` on an `SSHGateway` reports `Accepted`,
  `Programmed` and `Ready`.

## Configuration

| Flag | Default | Meaning |
|---|---|---|
| `--gateway-namespace` | `sshgw-system` | Namespace the gateways are served in and that holds the `sshgw-identity` identity Secret |
| `--gateway-image` | `ghcr.io/tg123/sshpiperd:full-v1.6.1` | sshpiper image of each gateway |
| `--leader-elect` | `false` | Leader election (lease `sshgw.scclabs.dev`) |
| `--metrics-bind-address` | `0` | Metrics endpoint; `:8443` for HTTPS |
| `--health-probe-bind-address` | `:8081` | Health and readiness probes |

## Development

```bash
make help                  # all targets
make manifests generate    # regenerate CRDs, RBAC and deepcopy after editing *_types.go or markers
make test                  # unit and controller tests (envtest: real API server and etcd)
make lint                  # golangci-lint
make run                   # run the operator against the current kubeconfig
make docker-build IMG=ghcr.io/scclabs/sshgw:dev
make deploy IMG=ghcr.io/scclabs/sshgw:dev   # Kustomize install
make helm-lint             # lint and render the chart
make helm-package CHART_VERSION=0.2.0         # package into dist/
```

`make test-e2e` runs the end-to-end tests against a dedicated
[kind](https://kind.sigs.k8s.io/) cluster; do not point it at a shared cluster.

## Releases

Pushing a `v<major>.<minor>.<patch>` tag runs
[`.github/workflows/release.yml`](.github/workflows/release.yml), which publishes:

- `ghcr.io/scclabs/sshgw:<version>` (linux/amd64 and linux/arm64)
- `oci://ghcr.io/scclabs/charts/sshgw:<version>`

## License

Apache License 2.0. See [LICENSE](LICENSE).
