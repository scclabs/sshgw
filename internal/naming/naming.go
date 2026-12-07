// Package naming holds the names, label keys and annotations of the sshgateway
// operator. The integrating platform creates the backend Services and their
// host key Secrets; this operator serves the gateway in front of them. Changing
// a value here changes the contract with the platform.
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

	ComponentSSHGateway        = "ssh-gateway"
	ComponentSSHGatewayMetrics = "ssh-gateway-metrics"

	// AnnotationManagedServiceAnnotations records the sorted comma-separated keys
	// of user-configured serviceAnnotations managed by the operator on a gateway Service.
	AnnotationManagedServiceAnnotations = "sshgw.scclabs.dev/service-annotations"
	// AnnotationRotateIdentity triggers a controlled identity key rotation step
	// ("prepare", "promote", or "finalize") on the sshgw-identity Secret.
	AnnotationRotateIdentity = "sshgw.scclabs.dev/rotate-identity"
	// AnnotationIdentityRotationPhase tracks the active rotation phase ("prepared"
	// or "promoted") on the sshgw-identity Secret.
	AnnotationIdentityRotationPhase = "sshgw.scclabs.dev/identity-rotation-phase"
)

// SSHIdentitySecretName is the Secret in the gateway namespace that holds the
// key the gateway uses to log in to backends. The operator creates it on first use.
const SSHIdentitySecretName = "sshgw-identity"

// SSHHostKeySecret is the Secret of an SSH Service that holds the host key of
// the sshd behind it. The gateway pins that key from it.
func SSHHostKeySecret(service string) string { return service + "-hostkey" }

// SSHGatewayName is the name of the sshpiper Deployment, Service and
// ConfigMap of an SSHGateway.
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

// SSHGatewayConfigShardFileName returns the YAML file name for shard index in
// an SSHGateway's sshpiper configuration directory.
func SSHGatewayConfigShardFileName(index int) string {
	if index <= 0 {
		return "sshpiperd.yaml"
	}
	return "sshpiperd-shard-" + strconv.Itoa(index) + ".yaml"
}
