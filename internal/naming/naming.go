// Package naming holds the resource names, label keys, and annotations managed
// by the sshgw operator. Changing a value here changes the resource contract
// with external callers and existing cluster workloads.
package naming

import "strconv"

// Labels and annotations.
const (
	LabelManagedBy = "app.kubernetes.io/managed-by"
	LabelComponent = "app.kubernetes.io/component"
	// ManagedBy is the value of LabelManagedBy on the objects this operator
	// writes. The gateway Deployment selects its pods by it, so a change needs
	// the gateway Deployments to be recreated.
	ManagedBy = "sshgw"

	// LabelSSHGateway is set on the objects of an SSHGateway (value = SSHGateway name).
	LabelSSHGateway = "sshgw.scclabs.dev/ssh-gateway"
	// LabelConfigShard is set on sharded gateway ConfigMaps (value = shard index).
	LabelConfigShard = "sshgw.scclabs.dev/config-shard"
	// LabelAuthorizedKeys marks a ConfigMap or Secret as an SSHRoute authorized_keys source.
	LabelAuthorizedKeys = "sshgw.scclabs.dev/authorized-keys"

	// LabelHostKey marks a Secret as explicitly opted in as an SSHGateway extra host key.
	LabelHostKey = "sshgw.scclabs.dev/host-key"
	// LabelHostKeys marks a ConfigMap as a backend SSH host public-key source.
	LabelHostKeys = "sshgw.scclabs.dev/host-keys"

	// HostPublicKeysDataKey is the preferred ConfigMap/Secret data key holding
	// one or more OpenSSH host public keys for a backend Service.
	HostPublicKeysDataKey = "host_public_keys"
	// SnapshotVerifyPubKeyDataKey is the ConfigMap data key projecting the
	// controller's Ed25519 snapshot verification public key in Hyperscale mode.
	SnapshotVerifyPubKeyDataKey = "snapshot-verify-pubkey"

	ComponentSSHGateway        = "ssh-gateway"
	ComponentSSHGatewayMetrics = "ssh-gateway-metrics"

	// AnnotationManagedServiceAnnotations records the sorted comma-separated keys
	// of user-configured serviceAnnotations managed by the operator on a gateway Service.
	AnnotationManagedServiceAnnotations = "sshgw.scclabs.dev/service-annotations"
	// AnnotationSpecHash records a deterministic hash of the desired spec on
	// operator-managed gateway resources to skip redundant applies.
	AnnotationSpecHash = "sshgw.scclabs.dev/spec-hash"
	// AnnotationHostKeyHash records a hash of the mounted gateway host keys on
	// the gateway proxy Pod template so rotated host keys trigger a rollout.
	AnnotationHostKeyHash = "sshgw.scclabs.dev/hostkey-hash"
	// AnnotationConfigHash records a hash of rendered gateway routing config on
	// sharded ConfigMaps for fast drift comparison.
	AnnotationConfigHash = "sshgw.scclabs.dev/config-hash"
	// AnnotationConfigRevision is a legacy/reserved revision annotation key.
	// Gateway proxy Pods sync projected ConfigMap shards via filesystem watches
	// without controller Pod watch/patch RBAC.
	AnnotationConfigRevision = "sshgw.scclabs.dev/config-revision"
	// AnnotationAutoWake enables scale-to-zero auto-wake on an SSHRoute when set
	// to "true" and the parent SSHGateway enables spec.autoWake.
	AnnotationAutoWake = "sshgw.scclabs.dev/auto-wake"
	// AnnotationDevboxAutoWake is the DevBox platform auto-wake annotation key
	// recognized on SSHRoutes alongside AnnotationAutoWake.
	AnnotationDevboxAutoWake = "devbox.scclabs.dev/auto-wake"
	// AnnotationRotateIdentity triggers a controlled identity key rotation step
	// ("prepare", "promote", or "finalize") on the sshgw-identity Secret.
	AnnotationRotateIdentity = "sshgw.scclabs.dev/rotate-identity"
	// AnnotationIdentityRotationPhase tracks the active rotation phase ("prepared"
	// or "promoted") on the sshgw-identity Secret.
	AnnotationIdentityRotationPhase = "sshgw.scclabs.dev/identity-rotation-phase"
	// AnnotationIdentityPreparedAt records the RFC3339 UTC timestamp when the
	// identity rotation entered the "prepared" phase so promote can enforce a
	// minimum propagation window before switching the active signing key.
	AnnotationIdentityPreparedAt = "sshgw.scclabs.dev/identity-prepared-at"
)

// SSHIdentitySecretName is the Secret in the gateway namespace that holds the
// key the gateway uses to log in to backends. The operator creates it on first use.
const SSHIdentitySecretName = "sshgw-identity"

// SSHIdentityTrustedKeysConfigMapName is the read-only ConfigMap in the gateway
// namespace into which sshgw projects ssh-publickey and authorized-publickeys
// so external workloads (such as DevBox) can discover gateway public keys without
// holding RBAC to read the private-key Secret.
const SSHIdentityTrustedKeysConfigMapName = "sshgw-trusted-keys"

// SnapshotSigningSecretName is the Secret in the gateway namespace that persists
// the Hyperscale SnapshotServer Ed25519 signing keypair and monotonic epoch.
const SnapshotSigningSecretName = "sshgw-snapshot-signing-key"

// SSHHostKeySecret is the Secret of an SSH Service that holds the host key of
// the sshd behind it. The gateway pins that key from it.
func SSHHostKeySecret(service string) string { return service + "-hostkey" }

// SSHGatewayName is the name of the proxy Deployment, Service, and
// primary ConfigMap of an SSHGateway.
func SSHGatewayName(gateway string) string { return "sshgw-" + gateway }

// SSHGatewayMetricsServiceName is the name of the internal ClusterIP Service
// exposing Prometheus metrics for an SSHGateway.
func SSHGatewayMetricsServiceName(gateway string) string {
	return SSHGatewayName(gateway) + "-metrics"
}

// SSHGatewayConfigShardName returns the ConfigMap name for shard index of an
// SSHGateway. Shard 0 keeps the primary gateway name for backward compatibility.
func SSHGatewayConfigShardName(gateway string, index int) string {
	if index <= 0 {
		return SSHGatewayName(gateway)
	}
	return SSHGatewayName(gateway) + "-shard-" + strconv.Itoa(index)
}
