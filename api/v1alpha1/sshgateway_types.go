/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1alpha1

import (
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// Condition types of the SSH gateway API. They follow the Gateway API naming.
const (
	// SSHConditionAccepted is set on SSHGatewayClasses, SSHGateways and the
	// parents of SSHRoutes once the object is valid and admitted.
	SSHConditionAccepted = "Accepted"
	// SSHConditionProgrammed is set on SSHGateways whose data plane is configured.
	SSHConditionProgrammed = "Programmed"
	// SSHConditionReady is set on SSHGateways whose data plane serves connections.
	SSHConditionReady = "Ready"
	// SSHConditionResolvedRefs is set on the parents of SSHRoutes whose
	// backends exist and carry a host key.
	SSHConditionResolvedRefs = "ResolvedRefs"
	// SSHConditionExpired is set on the parents of SSHRoutes that specify
	// spec.expiresAt, reporting True once the expiry timestamp has passed.
	SSHConditionExpired = "Expired"
)

// Reasons of the SSH gateway conditions.
const (
	SSHReasonAccepted                     = "Accepted"
	SSHReasonInvalid                      = "Invalid"
	SSHReasonNotGatewayNamespace          = "NotGatewayNamespace"
	SSHReasonNoMatchingParent             = "NoMatchingParent"
	SSHReasonParentNotAccepted            = "ParentNotAccepted"
	SSHReasonNotAllowedByListeners        = "NotAllowedByListeners"
	SSHReasonInvalidAuthorizedKeys        = "InvalidAuthorizedKeys"
	SSHReasonInvalidCIDR                  = "InvalidCIDR"
	SSHReasonUsernameConflict             = "UsernameConflict"
	SSHReasonResolvedRefs                 = "ResolvedRefs"
	SSHReasonBackendNotFound              = "BackendNotFound"
	SSHReasonHostKeyNotFound              = "HostKeyNotFound"
	SSHReasonRefNotPermitted              = "RefNotPermitted"
	SSHReasonAuthorizedKeysSourceNotFound = "AuthorizedKeysSourceNotFound"
	SSHReasonDisabled                     = "Disabled"
	SSHReasonExpired                      = "Expired"
	SSHReasonNotExpired                   = "NotExpired"
	SSHReasonConfigTooLarge               = "ConfigTooLarge"
	SSHReasonProgrammed                   = "Programmed"
	SSHReasonReady                        = "Ready"
	SSHReasonNotReady                     = "NotReady"
)

// SSHPortForwardingMode controls TCP port forwarding scope on an SSHGateway or SSHRoute.
// +kubebuilder:validation:Enum=Disabled;LoopbackOnly
type SSHPortForwardingMode string

const (
	// SSHPortForwardingDisabled blocks TCP port forwarding (default, fail-closed).
	SSHPortForwardingDisabled SSHPortForwardingMode = "Disabled"
	// SSHPortForwardingLoopbackOnly restricts TCP port forwarding to loopback addresses
	// (localhost, 127.0.0.0/8, ::1 for local -L; "", localhost, 127.0.0.1, ::1 for remote -R).
	SSHPortForwardingLoopbackOnly SSHPortForwardingMode = "LoopbackOnly"
)

// SSHForwardingSpec configures optional SSH forwarding capabilities.
// All capabilities default to disabled (fail-closed) and are enforced as the
// intersection of SSHGateway.spec.forwarding (ceiling) and SSHRoute rule forwarding (opt-in).
type SSHForwardingSpec struct {
	// local controls local TCP port forwarding (direct-tcpip, ssh -L).
	// When LoopbackOnly, sshgw validates the destination is loopback and proxies
	// the channel through the upstream SSH connection (never dialing from the proxy pod).
	// +kubebuilder:default=Disabled
	// +optional
	Local SSHPortForwardingMode `json:"local,omitempty"`
	// remote controls reverse TCP port forwarding (tcpip-forward / forwarded-tcpip, ssh -R).
	// When LoopbackOnly, sshgw validates bind addresses are loopback and uses a
	// dedicated (non-multiplexed) upstream SSH connection.
	// +kubebuilder:default=Disabled
	// +optional
	Remote SSHPortForwardingMode `json:"remote,omitempty"`
	// agent permits SSH agent forwarding (auth-agent-req@openssh.com / auth-agent@openssh.com, ssh -A)
	// over a dedicated (non-multiplexed) upstream SSH connection. Defaults to false.
	// +optional
	Agent bool `json:"agent,omitempty"`
}

// SSHListenerProtocol is the protocol a listener accepts.
// +kubebuilder:validation:Enum=SSH
type SSHListenerProtocol string

// SSHProtocol is the only protocol: SSH, with public-key authentication only.
const SSHProtocol SSHListenerProtocol = "SSH"

// SSHLogLevel controls the verbosity of sshgw proxy logs.
// +kubebuilder:validation:Enum=debug;info;warn;error
type SSHLogLevel string

const (
	// SSHLogLevelDebug enables verbose debug logging in the sshgw proxy.
	SSHLogLevelDebug SSHLogLevel = "debug"
	// SSHLogLevelInfo enables standard informational logging in the sshgw proxy.
	SSHLogLevelInfo SSHLogLevel = "info"
	// SSHLogLevelWarn logs warnings and errors only.
	SSHLogLevelWarn SSHLogLevel = "warn"
	// SSHLogLevelError logs errors only.
	SSHLogLevelError SSHLogLevel = "error"
)

// SSHScreenRecordingFormat selects the output format for sshgw proxy session
// screen recordings.
// +kubebuilder:validation:Enum=asciicast;typescript
type SSHScreenRecordingFormat string

const (
	// SSHScreenRecordingFormatAsciicast writes recordings in asciinema cast format.
	SSHScreenRecordingFormatAsciicast SSHScreenRecordingFormat = "asciicast"
	// SSHScreenRecordingFormatTypescript writes recordings in script(1) typescript format.
	SSHScreenRecordingFormatTypescript SSHScreenRecordingFormat = "typescript"
)

// RouteNamespacesFrom selects the namespaces whose SSHRoutes may attach.
// +kubebuilder:validation:Enum=Same;All;Selector
type RouteNamespacesFrom string

const (
	// RouteNamespacesSame admits routes from the gateway's namespace only.
	RouteNamespacesSame RouteNamespacesFrom = "Same"
	// RouteNamespacesAll admits routes from every namespace.
	RouteNamespacesAll RouteNamespacesFrom = "All"
	// RouteNamespacesSelector admits routes from namespaces matching a label selector.
	RouteNamespacesSelector RouteNamespacesFrom = "Selector"
)

// RouteNamespaces selects the namespaces an SSHGateway accepts routes from.
// +kubebuilder:validation:XValidation:rule="!(has(self.from) && self.from == 'Selector') || has(self.selector)",message="selector is required when from is Selector"
// +kubebuilder:validation:XValidation:rule="(has(self.from) && self.from == 'Selector') || !has(self.selector)",message="selector is only allowed when from is Selector"
type RouteNamespaces struct {
	// from is Same (the default), All or Selector.
	// +kubebuilder:default=Same
	// +optional
	From RouteNamespacesFrom `json:"from,omitempty"`
	// selector matches the namespace labels when from is Selector.
	// +optional
	Selector *metav1.LabelSelector `json:"selector,omitempty"`
}

// AllowedRoutes says which SSHRoutes may attach to a listener.
type AllowedRoutes struct {
	// namespaces selects the namespaces the routes come from.
	// +optional
	Namespaces *RouteNamespaces `json:"namespaces,omitempty"`
}

// SSHListener is a port the gateway accepts SSH connections on.
type SSHListener struct {
	// name identifies the listener; SSHRoute parentRefs select it by sectionName.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=63
	Name string `json:"name"`
	// port the gateway listens on.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=2222
	// +optional
	Port int32 `json:"port,omitempty"`
	// protocol of the listener. Only SSH is offered, and only public-key
	// authentication: passwords and keyboard-interactive logins are never
	// accepted.
	// +kubebuilder:default=SSH
	// +optional
	Protocol SSHListenerProtocol `json:"protocol,omitempty"`
	// allowedRoutes selects the routes that may attach. Defaults to Same.
	// +optional
	AllowedRoutes *AllowedRoutes `json:"allowedRoutes,omitempty"`
}

// SSHGatewayPDBSpec configures a PodDisruptionBudget for the gateway Deployment.
// +kubebuilder:validation:XValidation:rule="!(has(self.minAvailable) && has(self.maxUnavailable))",message="minAvailable and maxUnavailable are mutually exclusive"
type SSHGatewayPDBSpec struct {
	// enabled creates a PodDisruptionBudget for the gateway Deployment when true.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// minAvailable is the minimum number or percentage of gateway pods that must
	// remain available during voluntary disruptions. Defaults to 1 when both
	// minAvailable and maxUnavailable are omitted.
	// +optional
	MinAvailable *intstr.IntOrString `json:"minAvailable,omitempty"`
	// maxUnavailable is the maximum number or percentage of gateway pods that may
	// be unavailable during voluntary disruptions.
	// +optional
	MaxUnavailable *intstr.IntOrString `json:"maxUnavailable,omitempty"`
}

// SSHGatewayMetricsSpec configures the sshgw proxy Prometheus metrics endpoint.
type SSHGatewayMetricsSpec struct {
	// enabled enables the sshgw proxy Prometheus metrics endpoint and exposes
	// it via an internal ClusterIP Service.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// port the sshgw proxy metrics HTTP endpoint listens on. Defaults to 9000.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=9000
	// +optional
	Port int32 `json:"port,omitempty"`
}

// SSHGatewayFailToBanSpec configures built-in brute-force protection on the sshgw proxy.
type SSHGatewayFailToBanSpec struct {
	// enabled turns on temporary client IP banning after repeated
	// authentication failures.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// maxFailures is the number of failed authentication attempts before an IP is
	// banned. Defaults to 5.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1000
	// +kubebuilder:default=5
	// +optional
	MaxFailures int32 `json:"maxFailures,omitempty"`
	// banDuration is how long a banned IP stays blocked (e.g. "60m"). Defaults to
	// 60m when omitted.
	// +kubebuilder:default="60m"
	// +optional
	BanDuration *metav1.Duration `json:"banDuration,omitempty"`
	// logOnly logs ban decisions without blocking connections when true.
	// +optional
	LogOnly bool `json:"logOnly,omitempty"`
	// ignoreIPs lists client IPs or CIDRs exempt from banning. Loopback
	// addresses (127.0.0.1/32, ::1/128) are NOT automatically exempted; add
	// them to ignoreIPs explicitly if desired. Built-in /healthz and /readyz
	// probes use the dedicated management port and are unaffected.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=64
	// +optional
	IgnoreIPs []string `json:"ignoreIPs,omitempty"`
}

// SSHGatewayRateLimitSpec configures bounded-memory per-IP connection rate
// limiting enforced by the sshgw proxy before authentication to mitigate
// external SSH port scanning and handshake floods.
type SSHGatewayRateLimitSpec struct {
	// enabled turns on per-IP connection rate limiting on the sshgw proxy.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// maxConnections is the maximum number of new connections permitted per
	// client IP within window. Defaults to 20.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=10000
	// +kubebuilder:default=20
	// +optional
	MaxConnections int32 `json:"maxConnections,omitempty"`
	// window is the fixed rate-limit counting window (1s..1h). Defaults to 1m.
	// +kubebuilder:default="1m"
	// +optional
	Window *metav1.Duration `json:"window,omitempty"`
	// maxTrackedIPs caps the in-memory tracking table size in the sshgw proxy
	// to prevent OOM under botnet random-IP floods. Defaults to 8192.
	// +kubebuilder:validation:Minimum=64
	// +kubebuilder:validation:Maximum=65536
	// +kubebuilder:default=8192
	// +optional
	MaxTrackedIPs int32 `json:"maxTrackedIPs,omitempty"`
	// ignoreIPs lists client IPs or CIDRs exempt from rate limiting. Loopback
	// addresses (127.0.0.1/32, ::1/128) are NOT automatically exempted; add
	// them to ignoreIPs explicitly if desired. Built-in /healthz and /readyz
	// probes use the dedicated management port and are unaffected.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=64
	// +optional
	IgnoreIPs []string `json:"ignoreIPs,omitempty"`
}

// SSHGatewayProxyProtocolSpec configures PROXY protocol header parsing on the sshgw proxy.
// +kubebuilder:validation:XValidation:rule="!(has(self.enabled) && self.enabled) || (has(self.allowedAddresses) && size(self.allowedAddresses) > 0)",message="allowedAddresses must be non-empty when proxyProtocol is enabled"
type SSHGatewayProxyProtocolSpec struct {
	// enabled enables PROXY protocol v1/v2 parsing for connections arriving from
	// trusted proxies or load balancers.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// allowedAddresses lists the trusted proxy IPs or CIDRs permitted to send
	// PROXY protocol headers. Required when enabled is true.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=64
	// +optional
	AllowedAddresses []string `json:"allowedAddresses,omitempty"`
	// readHeaderTimeout bounds how long the sshgw proxy waits to read the PROXY
	// header (must be > 0 and <= 30s when set).
	// +optional
	ReadHeaderTimeout *metav1.Duration `json:"readHeaderTimeout,omitempty"`
}

// SSHGatewayNetworkPolicySpec configures a NetworkPolicy for the gateway pods.
type SSHGatewayNetworkPolicySpec struct {
	// enabled creates a NetworkPolicy for the gateway pods when true.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// ingressFrom restricts peers allowed to reach the SSH listener port.
	// When empty, any source is permitted to reach the SSH port.
	// +kubebuilder:validation:MaxItems=32
	// +optional
	IngressFrom []networkingv1.NetworkPolicyPeer `json:"ingressFrom,omitempty"`
	// metricsIngressFrom restricts peers allowed to scrape the metrics port when
	// metrics are enabled. When empty, ingress defaults to the gateway namespace.
	// +kubebuilder:validation:MaxItems=32
	// +optional
	MetricsIngressFrom []networkingv1.NetworkPolicyPeer `json:"metricsIngressFrom,omitempty"`
	// egressTo configures destination peers the gateway pods may connect to (DNS
	// egress on TCP/UDP ports 53 and 5353 is always allowed, supporting both
	// CoreDNS and NodeLocal DNSCache). When empty, egress defaults to DNS plus
	// the currently planned backend namespaces (without Service-port filtering so
	// arbitrary backend Pod targetPorts work under post-DNAT CNIs); when
	// non-empty, it replaces those default backend egress peers.
	// +kubebuilder:validation:MaxItems=32
	// +optional
	EgressTo []networkingv1.NetworkPolicyPeer `json:"egressTo,omitempty"`
}

// SSHGatewayAuditSpec configures sshgw proxy session screen recording.
// +kubebuilder:validation:XValidation:rule="!(has(self.enabled) && self.enabled) || ((has(self.persistentVolumeClaimName) && size(self.persistentVolumeClaimName) > 0) != (has(self.emptyDir) && self.emptyDir))",message="when audit is enabled, specify exactly one of persistentVolumeClaimName or emptyDir"
type SSHGatewayAuditSpec struct {
	// enabled turns on sshgw proxy session screen recording when true.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// format selects the recording file format (asciicast or typescript).
	// Defaults to asciicast.
	// +kubebuilder:default=asciicast
	// +optional
	Format SSHScreenRecordingFormat `json:"format,omitempty"`
	// usernameAsSubdir stores recordings in per-username subdirectories when true.
	// Defaults to true.
	// +kubebuilder:default=true
	// +optional
	UsernameAsSubdir *bool `json:"usernameAsSubdir,omitempty"`
	// persistentVolumeClaimName names an existing PersistentVolumeClaim in the
	// gateway namespace to store recordings. Mutually exclusive with emptyDir.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^$|^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	// +optional
	PersistentVolumeClaimName string `json:"persistentVolumeClaimName,omitempty"`
	// emptyDir stores recordings in a pod-local emptyDir volume when true.
	// Mutually exclusive with persistentVolumeClaimName.
	// +optional
	EmptyDir bool `json:"emptyDir,omitempty"`
	// emptyDirSizeLimit sets the maximum size of the recording emptyDir volume
	// (defaults to 256Mi when emptyDir is true and omitted).
	// +kubebuilder:default="256Mi"
	// +optional
	EmptyDirSizeLimit *resource.Quantity `json:"emptyDirSizeLimit,omitempty"`
	// maxSessionSize caps the on-disk size of a single session recording.
	// Sessions exceeding this limit are terminated fail-closed to prevent a
	// single session from exhausting the audit volume. Defaults to 64Mi.
	// +kubebuilder:default="64Mi"
	// +optional
	MaxSessionSize *resource.Quantity `json:"maxSessionSize,omitempty"`
}

// SSHGatewaySpec defines the desired state of SSHGateway.
// +kubebuilder:validation:XValidation:rule="!has(self.loadBalancerSourceRanges) || size(self.loadBalancerSourceRanges) == 0 || !has(self.serviceType) || self.serviceType == 'LoadBalancer'",message="loadBalancerSourceRanges is only allowed when serviceType is LoadBalancer"
// +kubebuilder:validation:XValidation:rule="(!has(self.loadBalancerClass) && (!has(self.loadBalancerIP) || size(self.loadBalancerIP) == 0)) || !has(self.serviceType) || self.serviceType == 'LoadBalancer'",message="loadBalancerClass and loadBalancerIP are only allowed when serviceType is LoadBalancer"
// +kubebuilder:validation:XValidation:rule="!has(self.nodePort) || !has(self.serviceType) || self.serviceType != 'ClusterIP'",message="nodePort is not allowed when serviceType is ClusterIP"
// +kubebuilder:validation:XValidation:rule="(!has(self.externalTrafficPolicy) || size(self.externalTrafficPolicy) == 0) || !has(self.serviceType) || self.serviceType != 'ClusterIP'",message="externalTrafficPolicy is not allowed when serviceType is ClusterIP"
// +kubebuilder:validation:XValidation:rule="!has(self.ipFamilies) || self.ipFamilies.all(f, f == 'IPv4' || f == 'IPv6')",message="ipFamilies entries must be IPv4 or IPv6"
// +kubebuilder:validation:XValidation:rule="!has(self.ipFamilies) || size(self.ipFamilies) <= 1 || !((self.ipFamilies[0] == 'IPv4' && self.ipFamilies[1] == 'IPv4') || (self.ipFamilies[0] == 'IPv6' && self.ipFamilies[1] == 'IPv6'))",message="ipFamilies entries must be unique"
// +kubebuilder:validation:XValidation:rule="!has(self.ipFamilies) || size(self.ipFamilies) <= 1 || (has(self.ipFamilyPolicy) && self.ipFamilyPolicy != 'SingleStack')",message="ipFamilyPolicy must be PreferDualStack or RequireDualStack when two ipFamilies are specified"
// +kubebuilder:validation:XValidation:rule="!(has(self.metrics) && has(self.metrics.enabled) && self.metrics.enabled) || !has(self.listeners) || size(self.listeners) == 0 || ((has(self.metrics.port) && self.metrics.port > 0 ? self.metrics.port : 9000) != (has(self.listeners[0].port) && self.listeners[0].port > 0 ? self.listeners[0].port : 2222))",message="metrics.port must not equal the SSH listener port"
type SSHGatewaySpec struct {
	// gatewayClassName names the SSHGatewayClass that selects the controller.
	// When omitted, this controller serves the gateway directly.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	GatewayClassName string `json:"gatewayClassName,omitempty"`
	// listeners of the gateway. Currently exactly one SSH listener is supported.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=1
	Listeners []SSHListener `json:"listeners"`
	// replicas is the number of sshgw proxy gateway pods to run. Defaults to 1.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=4096
	// +kubebuilder:default=1
	// +optional
	Replicas *int32 `json:"replicas,omitempty"`
	// resources sets compute resource requests and limits for the sshgw-proxy container.
	// Defaults to lightweight requests/limits when omitted.
	// +optional
	Resources *corev1.ResourceRequirements `json:"resources,omitempty"`
	// serviceType exposes the gateway. LoadBalancer is the default.
	// +kubebuilder:validation:Enum=LoadBalancer;NodePort;ClusterIP
	// +kubebuilder:default=LoadBalancer
	// +optional
	ServiceType corev1.ServiceType `json:"serviceType,omitempty"`
	// externalTrafficPolicy controls source-IP preservation on LoadBalancer/NodePort
	// Services (defaults to Local when omitted).
	// +kubebuilder:validation:Enum=Local;Cluster
	// +optional
	ExternalTrafficPolicy corev1.ServiceExternalTrafficPolicy `json:"externalTrafficPolicy,omitempty"`
	// loadBalancerSourceRanges restricts client IP CIDRs permitted to reach a
	// LoadBalancer Service.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=64
	LoadBalancerSourceRanges []string `json:"loadBalancerSourceRanges,omitempty"`
	// serviceAnnotations sets extra annotations on the materialized gateway Service
	// (e.g. cloud load-balancer parameters).
	// +kubebuilder:validation:MaxProperties=64
	// +optional
	ServiceAnnotations map[string]string `json:"serviceAnnotations,omitempty"`
	// externalHost is the public hostname or host:port clients connect to
	// (e.g. "ssh.example.com" or "ssh.example.com:2222"). When set, it is
	// published first in status.addresses (using the listener port when no port
	// is specified) and used to build SSHRoute status endpoints.
	// +kubebuilder:validation:MaxLength=512
	// +kubebuilder:validation:XValidation:rule="self == '' || isIP(self) || self.matches(r'^([A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9.])?|\\[[0-9A-Fa-f:.]+\\])(:[1-9][0-9]{0,4})?$')",message="externalHost must be a valid host, IP, or host:port without whitespace, control characters, URI delimiters, or shell metacharacters"
	// +optional
	ExternalHost string `json:"externalHost,omitempty"`

	// podDisruptionBudget configures a PodDisruptionBudget for the gateway pods.
	// +optional
	PodDisruptionBudget *SSHGatewayPDBSpec `json:"podDisruptionBudget,omitempty"`
	// terminationGracePeriodSeconds sets the graceful shutdown period for gateway
	// pods in seconds. Defaults to 300 when omitted.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=86400
	// +kubebuilder:default=300
	// +optional
	TerminationGracePeriodSeconds *int64 `json:"terminationGracePeriodSeconds,omitempty"`
	// imagePullSecrets lists Secrets used to pull the sshgw proxy container image.
	// +kubebuilder:validation:MaxItems=16
	// +optional
	ImagePullSecrets []corev1.LocalObjectReference `json:"imagePullSecrets,omitempty"`
	// nodeSelector constrains gateway pods to nodes with matching labels.
	// +kubebuilder:validation:MaxProperties=64
	// +optional
	NodeSelector map[string]string `json:"nodeSelector,omitempty"`
	// tolerations allow gateway pods to schedule onto nodes with matching taints.
	// +kubebuilder:validation:MaxItems=32
	// +optional
	Tolerations []corev1.Toleration `json:"tolerations,omitempty"`
	// affinity configures node and pod scheduling affinity rules for gateway pods.
	// +optional
	Affinity *corev1.Affinity `json:"affinity,omitempty"`
	// topologySpreadConstraints controls how gateway pods are spread across
	// failure domains such as zones or nodes.
	// +kubebuilder:validation:MaxItems=16
	// +optional
	TopologySpreadConstraints []corev1.TopologySpreadConstraint `json:"topologySpreadConstraints,omitempty"`
	// priorityClassName assigns a PriorityClass to the gateway pods.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	PriorityClassName string `json:"priorityClassName,omitempty"`
	// podLabels adds custom labels to the gateway pod template metadata.
	// +kubebuilder:validation:MaxProperties=64
	// +optional
	PodLabels map[string]string `json:"podLabels,omitempty"`
	// podAnnotations adds custom annotations to the gateway pod template metadata.
	// +kubebuilder:validation:MaxProperties=64
	// +optional
	PodAnnotations map[string]string `json:"podAnnotations,omitempty"`

	// nodePort pins a specific NodePort for NodePort or LoadBalancer Services.
	// +kubebuilder:validation:Minimum=30000
	// +kubebuilder:validation:Maximum=32767
	// +optional
	NodePort *int32 `json:"nodePort,omitempty"`
	// loadBalancerClass selects the load balancer implementation for a
	// LoadBalancer Service.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +optional
	LoadBalancerClass *string `json:"loadBalancerClass,omitempty"`
	// loadBalancerIP requests a specific IP address for a LoadBalancer Service.
	// +kubebuilder:validation:MaxLength=64
	// +kubebuilder:validation:XValidation:rule="self == '' || isIP(self)",message="loadBalancerIP must be a valid IPv4 or IPv6 address"
	// +optional
	LoadBalancerIP string `json:"loadBalancerIP,omitempty"`
	// ipFamilyPolicy controls single-stack or dual-stack IP allocation on the
	// gateway Service.
	// +kubebuilder:validation:Enum=SingleStack;PreferDualStack;RequireDualStack
	// +optional
	IPFamilyPolicy *corev1.IPFamilyPolicy `json:"ipFamilyPolicy,omitempty"`
	// ipFamilies specifies the ordered list of IP families (IPv4, IPv6) assigned
	// to the gateway Service.
	// +kubebuilder:validation:MaxItems=2
	// +optional
	IPFamilies []corev1.IPFamily `json:"ipFamilies,omitempty"`

	// metrics configures the sshgw proxy Prometheus metrics endpoint and its
	// internal ClusterIP Service.
	// +optional
	Metrics *SSHGatewayMetricsSpec `json:"metrics,omitempty"`
	// failToBan configures built-in brute-force protection on the sshgw proxy.
	// +optional
	FailToBan *SSHGatewayFailToBanSpec `json:"failToBan,omitempty"`
	// allowedCIDRs restricts incoming client source IPv4/IPv6 CIDRs at the
	// gateway level, enforced fail-closed by the sshgw proxy before
	// authentication (works with LoadBalancer, NodePort, and ClusterIP + PROXY
	// protocol). Empty allows all sources not matched by deniedCIDRs.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=64
	// +optional
	AllowedCIDRs []string `json:"allowedCIDRs,omitempty"`
	// deniedCIDRs blocks incoming client source IPv4/IPv6 CIDRs at the gateway
	// level, enforced fail-closed by the sshgw proxy before authentication
	// (takes precedence over allowedCIDRs).
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=64
	// +optional
	DeniedCIDRs []string `json:"deniedCIDRs,omitempty"`
	// rateLimit configures bounded-memory per-IP connection rate limiting on
	// the sshgw proxy.
	// +optional
	RateLimit *SSHGatewayRateLimitSpec `json:"rateLimit,omitempty"`
	// bannerText sets the SSH pre-authentication banner sent by the sshgw proxy.
	// +kubebuilder:validation:MaxLength=4096
	// +optional
	BannerText string `json:"bannerText,omitempty"`
	// loginGraceTime bounds the SSH authentication handshake timeout (1s..10m).
	// +optional
	LoginGraceTime *metav1.Duration `json:"loginGraceTime,omitempty"`
	// idleTimeout closes authenticated SSH connections after the specified
	// duration without session activity (10s..24h). When omitted, idle
	// connections are not timed out.
	// +optional
	IdleTimeout *metav1.Duration `json:"idleTimeout,omitempty"`
	// maxSessionDuration enforces a hard upper bound on how long any
	// authenticated SSH connection may remain open regardless of activity
	// (1m..168h). When omitted, connections have no fixed maximum lifetime.
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1m') && duration(self) <= duration('168h')",message="maxSessionDuration must be between 1m and 168h"
	// +optional
	MaxSessionDuration *metav1.Duration `json:"maxSessionDuration,omitempty"`
	// maxConcurrentSessionsPerUser caps the number of concurrent authenticated
	// SSH connections per username on each gateway pod (1..4096). When omitted,
	// no per-user concurrency cap is enforced.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=4096
	// +optional
	MaxConcurrentSessionsPerUser *int32 `json:"maxConcurrentSessionsPerUser,omitempty"`
	// requireHardwareKey restricts public-key authentication across all routes
	// attached to this gateway to FIDO2/U2F hardware-backed key types
	// (sk-ssh-ed25519@openssh.com and sk-ecdsa-sha2-nistp256@openssh.com) with
	// mandatory user-presence touch.
	// +optional
	RequireHardwareKey bool `json:"requireHardwareKey,omitempty"`
	// upstreamDialTimeout bounds how long the sshgw proxy waits when dialing
	// and handshaking with an upstream SSH backend (1s..60s). Defaults to 10s.
	// +kubebuilder:default="10s"
	// +kubebuilder:validation:XValidation:rule="duration(self) >= duration('1s') && duration(self) <= duration('60s')",message="upstreamDialTimeout must be between 1s and 60s"
	// +optional
	UpstreamDialTimeout *metav1.Duration `json:"upstreamDialTimeout,omitempty"`
	// logLevel sets the sshgw proxy log verbosity. Defaults to info.
	// +kubebuilder:default=info
	// +optional
	LogLevel SSHLogLevel `json:"logLevel,omitempty"`
	// proxyProtocol configures PROXY protocol v1/v2 support for connections from
	// trusted proxies or load balancers.
	// +optional
	ProxyProtocol *SSHGatewayProxyProtocolSpec `json:"proxyProtocol,omitempty"`
	// networkPolicy configures a NetworkPolicy restricting gateway pod traffic.
	// +optional
	NetworkPolicy *SSHGatewayNetworkPolicySpec `json:"networkPolicy,omitempty"`
	// extraHostKeySecretName names an additional Secret in the gateway namespace
	// holding a private host key (under ssh_host_ecdsa_key, ssh_host_rsa_key, or
	// fallback ssh_host_key) of a different algorithm (e.g. ECDSA or RSA)
	// to serve alongside the primary Ed25519 host key. Ed25519 keys are rejected
	// to prevent overwriting the primary host key.
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^$|^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	// +optional
	ExtraHostKeySecretName string `json:"extraHostKeySecretName,omitempty"`
	// audit configures sshgw proxy session screen recording.
	// +optional
	Audit *SSHGatewayAuditSpec `json:"audit,omitempty"`
	// connectionLimits tunes per-pod sshgw proxy concurrency caps. Raise them
	// together with resources.limits.memory (budget roughly 128Ki per idle
	// proxied connection and up to 512Ki per bulk-transfer session).
	// +optional
	ConnectionLimits *SSHGatewayConnectionLimitsSpec `json:"connectionLimits,omitempty"`
	// upstreamMultiplexing lets sessions from different clients that resolve to
	// the same backend address, backend user, pinned host key, and gateway
	// identity share authenticated upstream SSH connections. Disabled by default
	// to keep per-client backend connection isolation.
	// +optional
	UpstreamMultiplexing *SSHGatewayUpstreamMultiplexingSpec `json:"upstreamMultiplexing,omitempty"`

	// maxUsernamesPerNamespace caps the total number of distinct SSH usernames
	// a single namespace can claim on this SSHGateway across admitted SSHRoutes
	// (ordered deterministically by creationTimestamp, namespace, name). Routes
	// that would push their namespace over the limit are rejected cleanly without
	// reserving their usernames. Unset means unlimited.
	// +kubebuilder:validation:Minimum=1
	// +optional
	MaxUsernamesPerNamespace *int32 `json:"maxUsernamesPerNamespace,omitempty"`
	// scaleProfile selects the route distribution mode: Standard (ConfigMap
	// shards) or Hyperscale (Ed25519-signed streaming binary snapshots with
	// optional partitioned sharding). Defaults to Standard.
	// +kubebuilder:validation:Enum=Standard;Hyperscale
	// +kubebuilder:default=Standard
	// +optional
	ScaleProfile string `json:"scaleProfile,omitempty"`
	// partition optionally assigns this gateway to one hash partition in
	// Hyperscale partitioned sharding mode.
	// +optional
	Partition *SSHGatewayPartitionSpec `json:"partition,omitempty"`
	// autoWake configures on-demand scale-to-zero auto-wake for routes annotated
	// with devbox.scclabs.dev/auto-wake="true" or sshgw.scclabs.dev/auto-wake="true".
	// +optional
	AutoWake *SSHGatewayAutoWakeSpec `json:"autoWake,omitempty"`
	// forwarding sets the gateway-level upper bound for SSH port and agent
	// forwarding. All forwarding defaults to disabled (fail-closed); a route
	// can only use forwarding capabilities permitted by both this gateway
	// ceiling and the route rule's forwarding spec.
	// +optional
	Forwarding *SSHForwardingSpec `json:"forwarding,omitempty"`
}

// SSHGatewayAutoWakeSpec configures scale-to-zero auto-wake integration for
// annotated SSHRoutes when dialing the backend fails after client authentication.
// +kubebuilder:validation:XValidation:rule="!(has(self.enabled) && self.enabled) || (has(self.url) && size(self.url) > 0 && (self.url.startsWith('http://') || self.url.startsWith('https://')))",message="url must be a non-empty http:// or https:// URL when autoWake is enabled"
// +kubebuilder:validation:XValidation:rule="!has(self.timeout) || (duration(self.timeout) >= duration('1s') && duration(self.timeout) <= duration('300s'))",message="autoWake.timeout must be between 1s and 300s"
type SSHGatewayAutoWakeSpec struct {
	// enabled activates on-demand auto-wake on the sshgw proxy.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// url is the base HTTP(S) URL of the wake service (for example
	// "http://devbox-wake.devbox-system.svc:8082"). The proxy calls
	// POST <url>/wake/<namespace>/<backendName>?wait=true&timeout=<timeout>.
	// +kubebuilder:validation:MaxLength=512
	// +optional
	URL string `json:"url,omitempty"`
	// authTokenSecretName optionally names a Secret in the SSHGateway's namespace
	// whose key holds the Bearer token sent to the wake service.
	// +kubebuilder:validation:MaxLength=253
	// +optional
	AuthTokenSecretName string `json:"authTokenSecretName,omitempty"`
	// authTokenSecretKey is the key within authTokenSecretName containing the
	// Bearer token. Defaults to "token".
	// +kubebuilder:validation:MaxLength=253
	// +optional
	AuthTokenSecretKey string `json:"authTokenSecretKey,omitempty"`
	// timeout bounds how long the proxy waits for the wake service to report the
	// backend Ready (defaults to 120s, max 300s).
	// +optional
	Timeout *metav1.Duration `json:"timeout,omitempty"`
}

const (
	// SSHScaleProfileStandard distributes routes via ConfigMap shards.
	SSHScaleProfileStandard = "Standard"
	// SSHScaleProfileHyperscale distributes routes via signed streaming binary snapshots.
	SSHScaleProfileHyperscale = "Hyperscale"
)

// SSHGatewayPartitionSpec configures Hyperscale partitioned sharding so an
// SSHGateway instance serves a deterministic hash slice of the route table.
// +kubebuilder:validation:XValidation:rule="self.index < self.count",message="partition.index must be less than partition.count"
type SSHGatewayPartitionSpec struct {
	// index is the zero-based partition index served by this gateway (0 <= index < count).
	// +kubebuilder:validation:Minimum=0
	Index int32 `json:"index"`
	// count is the total number of partitions across the gateway group (>= 1).
	// +kubebuilder:validation:Minimum=1
	Count int32 `json:"count"`
}

// SSHGatewayConnectionLimitsSpec configures per-pod sshgw proxy concurrency caps.
// +kubebuilder:validation:XValidation:rule="!has(self.maxUnauthConnections) || self.maxUnauthConnections <= (has(self.maxConnections) ? self.maxConnections : 4096)",message="maxUnauthConnections must not exceed maxConnections"
// +kubebuilder:validation:XValidation:rule="!has(self.maxUnauthPerIP) || self.maxUnauthPerIP <= (has(self.maxUnauthConnections) ? self.maxUnauthConnections : (has(self.maxConnections) && self.maxConnections < 512 ? self.maxConnections : 512))",message="maxUnauthPerIP must not exceed maxUnauthConnections"
type SSHGatewayConnectionLimitsSpec struct {
	// maxConnections caps concurrent downstream TCP connections per pod.
	// Defaults to 4096.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=262144
	// +optional
	MaxConnections int32 `json:"maxConnections,omitempty"`
	// maxUnauthConnections caps concurrent unauthenticated SSH handshakes per pod.
	// Defaults to 512.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65536
	// +optional
	MaxUnauthConnections int32 `json:"maxUnauthConnections,omitempty"`
	// maxUnauthPerIP caps concurrent unauthenticated SSH handshakes per source
	// IP (/32 IPv4, /64 IPv6) per pod. Defaults to 32.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=4096
	// +optional
	MaxUnauthPerIP int32 `json:"maxUnauthPerIP,omitempty"`
	// maxSessionsPerConnection caps concurrent session channels per downstream
	// SSH connection. Defaults to 16.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=256
	// +optional
	MaxSessionsPerConnection int32 `json:"maxSessionsPerConnection,omitempty"`
	// maxForwardsPerConnection caps concurrent forwarded channels (direct-tcpip,
	// forwarded-tcpip, and auth-agent@openssh.com) per downstream SSH connection.
	// Defaults to 32.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=256
	// +optional
	MaxForwardsPerConnection int32 `json:"maxForwardsPerConnection,omitempty"`
	// maxReverseForwardsPerConnection caps active tcpip-forward reverse port
	// listeners per downstream SSH connection. Defaults to 16.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=64
	// +optional
	MaxReverseForwardsPerConnection int32 `json:"maxReverseForwardsPerConnection,omitempty"`
}

// SSHGatewayUpstreamMultiplexingSpec configures shared upstream SSH connections.
type SSHGatewayUpstreamMultiplexingSpec struct {
	// enabled turns on upstream SSH connection sharing.
	// +optional
	Enabled bool `json:"enabled,omitempty"`
	// maxSessionsPerConnection caps concurrent session channels carried by one
	// shared upstream connection. Keep it below the backend sshd MaxSessions
	// (OpenSSH default 10). Defaults to 8.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=64
	// +optional
	MaxSessionsPerConnection int32 `json:"maxSessionsPerConnection,omitempty"`
	// idleTimeout closes a shared upstream connection after it carried no
	// sessions for this long (1s..1h). Defaults to 60s.
	// +optional
	IdleTimeout *metav1.Duration `json:"idleTimeout,omitempty"`
}

// SSHListenerStatus is the observed state of a listener.
type SSHListenerStatus struct {
	// name of the listener.
	Name string `json:"name"`
	// attachedRoutes counts the routes accepted on the listener.
	AttachedRoutes int32 `json:"attachedRoutes"`
}

// SSHGatewayStatus defines the observed state of SSHGateway.
type SSHGatewayStatus struct {
	// addresses the gateway is reachable at, as host:port.
	// +optional
	Addresses []string `json:"addresses,omitempty"`
	// listeners reports the state of each listener.
	// +optional
	Listeners []SSHListenerStatus `json:"listeners,omitempty"`
	// hostKeyFingerprint is the SHA256 fingerprint of the gateway's primary SSH
	// host key.
	// +optional
	HostKeyFingerprint string `json:"hostKeyFingerprint,omitempty"`
	// extraHostKeyFingerprint is the SHA256 fingerprint of the additional SSH
	// host key configured via spec.extraHostKeySecretName.
	// +optional
	ExtraHostKeyFingerprint string `json:"extraHostKeyFingerprint,omitempty"`
	// identityPublicKeyFingerprint is the SHA256 fingerprint of the active
	// gateway identity public key used to authenticate to backends.
	// +optional
	IdentityPublicKeyFingerprint string `json:"identityPublicKeyFingerprint,omitempty"`
	// nextIdentityPublicKeyFingerprint is the SHA256 fingerprint of the staged
	// next gateway identity public key during a prepared key rotation.
	// +optional
	NextIdentityPublicKeyFingerprint string `json:"nextIdentityPublicKeyFingerprint,omitempty"`
	// configShards is the number of ConfigMap shards holding the rendered
	// sshgw proxy routing configuration.
	// +optional
	ConfigShards int32 `json:"configShards,omitempty"`
	// configSizeBytes is the total byte size of the rendered sshgw proxy routing
	// configuration across all shards.
	// +optional
	ConfigSizeBytes int64 `json:"configSizeBytes,omitempty"`
	// conditions represent the current state of the SSHGateway.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sgw,categories=sshgw
// +kubebuilder:printcolumn:name="Class",type=string,JSONPath=`.spec.gatewayClassName`
// +kubebuilder:printcolumn:name="Address",type=string,JSONPath=`.status.addresses[0]`
// +kubebuilder:printcolumn:name="Programmed",type=string,JSONPath=`.status.conditions[?(@.type=='Programmed')].status`,priority=1
// +kubebuilder:printcolumn:name="Ready",type=string,JSONPath=`.status.conditions[?(@.type=='Ready')].status`
// +kubebuilder:printcolumn:name="Shards",type=integer,JSONPath=`.status.configShards`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`
// +kubebuilder:validation:XValidation:rule="!has(self.metadata.name) || size(self.metadata.name) == 0 || (size(self.metadata.name) <= 49 && self.metadata.name.matches('^[a-z0-9]([-a-z0-9]*[a-z0-9])?$'))",message="metadata.name must be a DNS label of at most 49 characters"

// SSHGateway is an entry point for SSH into backend Services, modelled on
// the Gateway API Gateway. The operator runs the native sshgw proxy for it;
// the proxy routes each connection by username to the SSHRoute that matches,
// and authenticates the client with the route's authorized keys.
//
// Gateways live in the gateway namespace. Routes attach from permitted
// namespaces when the listener's allowedRoutes admits them.
type SSHGateway struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of SSHGateway
	// +required
	Spec SSHGatewaySpec `json:"spec"`

	// status defines the observed state of SSHGateway
	// +optional
	Status SSHGatewayStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// SSHGatewayList contains a list of SSHGateway
type SSHGatewayList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []SSHGateway `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &SSHGateway{}, &SSHGatewayList{})
		return nil
	})
}
