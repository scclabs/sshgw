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
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
)

// ParentReference names the SSHGateway a route attaches to.
type ParentReference struct {
	// name of the SSHGateway.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
	// namespace of the SSHGateway. Defaults to the gateway namespace.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=63
	// +optional
	Namespace *string `json:"namespace,omitempty"`
	// sectionName is the listener of the gateway. Defaults to every listener.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=63
	// +optional
	SectionName *string `json:"sectionName,omitempty"`
}

// SSHRouteMatch selects a connection by the username it logs in as.
type SSHRouteMatch struct {
	// username the client logs in as. The gateway routes on this name, so it
	// must be unique across the routes of a gateway.
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern=`^[a-z_][a-z0-9_-]{0,31}$`
	Username string `json:"username"`
}

// SSHObjectKeySelector selects a key from a ConfigMap or Secret in the
// SSHRoute's namespace.
type SSHObjectKeySelector struct {
	// name of the ConfigMap or Secret in the same namespace as the SSHRoute.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`
	Name string `json:"name"`
	// key in the ConfigMap or Secret data holding an authorized_keys block.
	// Defaults to "authorized_keys".
	// +kubebuilder:validation:MaxLength=253
	// +kubebuilder:default=authorized_keys
	// +optional
	Key string `json:"key,omitempty"`
}

// SSHAuthorizedKeysSource references a ConfigMap or Secret key containing
// OpenSSH public keys (one per line, blank lines and '#' comments ignored).
// +kubebuilder:validation:XValidation:rule="has(self.configMapRef) != has(self.secretRef)",message="exactly one of configMapRef or secretRef must be set"
type SSHAuthorizedKeysSource struct {
	// configMapRef selects a key from a ConfigMap in the SSHRoute's namespace.
	// +optional
	ConfigMapRef *SSHObjectKeySelector `json:"configMapRef,omitempty"`
	// secretRef selects a key from a Secret in the SSHRoute's namespace.
	// +optional
	SecretRef *SSHObjectKeySelector `json:"secretRef,omitempty"`
}

// SSHBackendRef is the Service a matched connection is forwarded to.
type SSHBackendRef struct {
	// name of the Service that exposes an sshd. When hostKey is omitted, the
	// Secret <name>-hostkey in the backend namespace holds the SSH host key of
	// that sshd and the gateway pins it.
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	Name string `json:"name"`
	// namespace of the backend Service. Defaults to the SSHRoute's namespace.
	// Cross-namespace references require a matching SSHReferenceGrant in the
	// target namespace.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MaxLength=63
	// +optional
	Namespace *string `json:"namespace,omitempty"`
	// port of the sshd behind the Service. Defaults to 22.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	// +kubebuilder:default=22
	// +optional
	Port int32 `json:"port,omitempty"`
	// username is the account the gateway logs in to the backend as. The
	// backend must accept the gateway identity key for it.
	// +kubebuilder:validation:MaxLength=32
	// +kubebuilder:validation:Pattern="^[a-z_][a-z0-9_-]{0,31}$"
	Username string `json:"username"`
	// hostKey is an optional OpenSSH public host key line (e.g. "ssh-ed25519 AAAA...")
	// that pins the sshd behind the Service directly without requiring a
	// <name>-hostkey Secret. Only public keys are accepted.
	// +kubebuilder:validation:MaxLength=16384
	// +optional
	HostKey string `json:"hostKey,omitempty"`
}

// SSHRouteRule forwards the connections of some usernames to a backend.
// +kubebuilder:validation:XValidation:rule="(has(self.authorizedKeys) && size(self.authorizedKeys) > 0) || (has(self.authorizedKeysFrom) && size(self.authorizedKeysFrom) > 0)",message="at least one of authorizedKeys or authorizedKeysFrom must be non-empty"
// +kubebuilder:validation:XValidation:rule="!has(self.matches) || self.matches.all(m, self.matches.exists_one(n, n.username == m.username))",message="matches must not contain duplicate usernames"
type SSHRouteRule struct {
	// matches are the usernames the rule answers to.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	Matches []SSHRouteMatch `json:"matches"`
	// authorizedKeys are inline OpenSSH public keys allowed to log in as the
	// matched usernames. Passwords are never offered, so at least one key must
	// be provided via authorizedKeys or authorizedKeysFrom. Keys with options
	// (from=, command=) and certificates are rejected.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=16384
	// +kubebuilder:validation:items:Pattern=`^[^\r\n]*$`
	// +optional
	AuthorizedKeys []string `json:"authorizedKeys,omitempty"`
	// authorizedKeysFrom references ConfigMaps or Secrets in the route's
	// namespace containing OpenSSH public keys (one per line).
	// +kubebuilder:validation:MaxItems=16
	// +optional
	AuthorizedKeysFrom []SSHAuthorizedKeysSource `json:"authorizedKeysFrom,omitempty"`
	// allowedCIDRs restricts incoming client source IPv4/IPv6 CIDRs, enforced
	// fail-closed by the sshgw proxy. Empty allows all sources not matched by
	// deniedCIDRs.
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=64
	AllowedCIDRs []string `json:"allowedCIDRs,omitempty"`
	// deniedCIDRs blocks incoming client source IPv4/IPv6 CIDRs, enforced
	// fail-closed by the sshgw proxy (takes precedence over allowedCIDRs).
	// +optional
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=64
	DeniedCIDRs []string `json:"deniedCIDRs,omitempty"`
	// backendRefs is the backend. Exactly one is supported.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=1
	BackendRefs []SSHBackendRef `json:"backendRefs"`
	// disabled temporarily excludes this rule from the gateway routing table
	// without deleting it.
	// +optional
	Disabled bool `json:"disabled,omitempty"`
	// requireHardwareKey restricts public-key authentication for this rule to
	// FIDO2/U2F hardware-backed key types (sk-ssh-ed25519@openssh.com and
	// sk-ecdsa-sha2-nistp256@openssh.com) with mandatory user-presence touch.
	// +optional
	RequireHardwareKey bool `json:"requireHardwareKey,omitempty"`
	// forwarding requests optional SSH port and agent forwarding for connections
	// matching this rule. Effective permissions are intersected with the parent
	// SSHGateway's spec.forwarding ceiling (both default to disabled, fail-closed).
	// +optional
	Forwarding *SSHForwardingSpec `json:"forwarding,omitempty"`
}

// SSHRouteSpec defines the desired state of SSHRoute.
type SSHRouteSpec struct {
	// parentRefs are the gateways the route attaches to.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=8
	ParentRefs []ParentReference `json:"parentRefs"`
	// rules route the connections to their backends.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	Rules []SSHRouteRule `json:"rules"`
	// disabled temporarily suspends the entire route without deleting it.
	// +optional
	Disabled bool `json:"disabled,omitempty"`
	// expiresAt automatically suspends the route once the timestamp passes.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
}

// RouteParentStatus is the status of a route on one parent gateway.
type RouteParentStatus struct {
	// parentRef is the gateway the status is about.
	ParentRef ParentReference `json:"parentRef"`
	// controllerName of the controller that wrote the status.
	ControllerName string `json:"controllerName"`
	// endpoint is the SSH URI for this route on this gateway
	// (e.g. "ssh://user@ssh.example.com:2222"), populated when accepted and
	// the gateway reports an address.
	// +optional
	Endpoint string `json:"endpoint,omitempty"`
	// conditions represent the state of the route on the parent.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// SSHRouteStatus defines the observed state of SSHRoute.
type SSHRouteStatus struct {
	// endpoint is the primary SSH URI for this route (from the first accepted
	// parent gateway with a known address).
	// +optional
	Endpoint string `json:"endpoint,omitempty"`
	// parents reports the state of the route on each parent gateway.
	// +optional
	Parents []RouteParentStatus `json:"parents,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sroute,categories=sshgw
// +kubebuilder:printcolumn:name="Endpoint",type=string,JSONPath=`.status.endpoint`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.parents[0].conditions[?(@.type=='Accepted')].status`
// +kubebuilder:printcolumn:name="ResolvedRefs",type=string,JSONPath=`.status.parents[0].conditions[?(@.type=='ResolvedRefs')].status`,priority=1
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SSHRoute attaches SSH connections to a backend Service (in its namespace, or
// in another namespace permitted by an SSHReferenceGrant), modelled on the
// Gateway API routes. It lets an SSH client with one of the listed keys log in
// to the sshd behind the Service.
type SSHRoute struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of SSHRoute
	// +required
	Spec SSHRouteSpec `json:"spec"`

	// status defines the observed state of SSHRoute
	// +optional
	Status SSHRouteStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// SSHRouteList contains a list of SSHRoute
type SSHRouteList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []SSHRoute `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &SSHRoute{}, &SSHRouteList{})
		return nil
	})
}
