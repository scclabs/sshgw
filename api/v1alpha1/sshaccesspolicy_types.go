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

// SSHAccessPolicyMode selects how an SSHAccessPolicy evaluates allowedCIDRs.
// +kubebuilder:validation:Enum=AllowList;DenyOnly
type SSHAccessPolicyMode string

const (
	// SSHAccessPolicyModeAllowList enforces an explicit IP allowlist. When no
	// active (non-expired) allowedCIDRs remain, connections to matching backends
	// are denied fail-closed rather than falling back to open access.
	SSHAccessPolicyModeAllowList SSHAccessPolicyMode = "AllowList"
	// SSHAccessPolicyModeDenyOnly enforces only deniedCIDRs without requiring
	// client IPs to match an allowlist.
	SSHAccessPolicyModeDenyOnly SSHAccessPolicyMode = "DenyOnly"
)

// SSHAccessPolicyCIDR is one CIDR rule entry with an optional expiry timestamp.
type SSHAccessPolicyCIDR struct {
	// cidr is an IPv4 or IPv6 CIDR prefix (e.g. "203.0.113.0/24" or "198.51.100.8/32").
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=64
	CIDR string `json:"cidr"`
	// comment optionally documents the purpose or owner of this CIDR entry.
	// +kubebuilder:validation:MaxLength=256
	// +optional
	Comment string `json:"comment,omitempty"`
	// expiresAt optionally sets an RFC3339 timestamp after which this entry is
	// automatically ignored. When all allowedCIDRs in an AllowList policy expire,
	// matching backends remain denied fail-closed.
	// +optional
	ExpiresAt *metav1.Time `json:"expiresAt,omitempty"`
}

// SSHAccessPolicySpec defines namespace-scoped client source IP access controls
// enforced on all SSH connections targeting backend Services in this policy's
// namespace (including cross-namespace SSHRoutes authorized by SSHReferenceGrant).
// +kubebuilder:validation:XValidation:rule="!(has(self.mode) && self.mode == 'DenyOnly') || !has(self.allowedCIDRs) || size(self.allowedCIDRs) == 0",message="allowedCIDRs is not allowed when mode is DenyOnly"
type SSHAccessPolicySpec struct {
	// mode selects AllowList (default, fail-closed when empty/expired) or DenyOnly.
	// +kubebuilder:default=AllowList
	// +optional
	Mode SSHAccessPolicyMode `json:"mode,omitempty"`
	// disabled temporarily suspends this policy without deleting it.
	// +optional
	Disabled bool `json:"disabled,omitempty"`
	// targetServiceNames optionally restricts this policy to specific backend
	// Service names in this namespace. When empty, the policy applies to every
	// backend Service in this namespace.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MinLength=1
	// +kubebuilder:validation:items:MaxLength=63
	// +kubebuilder:validation:items:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +optional
	TargetServiceNames []string `json:"targetServiceNames,omitempty"`
	// allowedCIDRs lists client IPv4/IPv6 CIDR entries allowed when mode is
	// AllowList. Entries with a passed expiresAt are ignored automatically.
	// +kubebuilder:validation:MaxItems=64
	// +optional
	AllowedCIDRs []SSHAccessPolicyCIDR `json:"allowedCIDRs,omitempty"`
	// deniedCIDRs lists client IPv4/IPv6 CIDR entries blocked by this policy
	// (takes precedence over allowedCIDRs). Entries with a passed expiresAt are
	// ignored automatically.
	// +kubebuilder:validation:MaxItems=64
	// +optional
	DeniedCIDRs []SSHAccessPolicyCIDR `json:"deniedCIDRs,omitempty"`
}

// SSHAccessPolicyStatus reports the observed validation and active rule counts
// of an SSHAccessPolicy.
type SSHAccessPolicyStatus struct {
	// activeAllowedCIDRs counts the non-expired allowedCIDRs currently enforced.
	// +optional
	ActiveAllowedCIDRs int32 `json:"activeAllowedCIDRs,omitempty"`
	// activeDeniedCIDRs counts the non-expired deniedCIDRs currently enforced.
	// +optional
	ActiveDeniedCIDRs int32 `json:"activeDeniedCIDRs,omitempty"`
	// conditions represent the current state of the SSHAccessPolicy.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource:shortName=sap,categories=sshgw
// +kubebuilder:printcolumn:name="Mode",type=string,JSONPath=`.spec.mode`
// +kubebuilder:printcolumn:name="Allowed",type=integer,JSONPath=`.status.activeAllowedCIDRs`
// +kubebuilder:printcolumn:name="Denied",type=integer,JSONPath=`.status.activeDeniedCIDRs`
// +kubebuilder:printcolumn:name="Accepted",type=string,JSONPath=`.status.conditions[?(@.type=='Accepted')].status`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SSHAccessPolicy enforces namespace-level client source IP allow/deny policies
// on SSH connections targeting backend Services in the policy's namespace.
// Policies are intersected (AND) with gateway-level and per-route CIDR ACLs so
// routes can only tighten, never loosen, namespace access restrictions.
type SSHAccessPolicy struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of SSHAccessPolicy
	// +required
	Spec SSHAccessPolicySpec `json:"spec"`

	// status defines the observed state of SSHAccessPolicy
	// +optional
	Status SSHAccessPolicyStatus `json:"status,omitzero"`
}

// +kubebuilder:object:root=true

// SSHAccessPolicyList contains a list of SSHAccessPolicy
type SSHAccessPolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []SSHAccessPolicy `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &SSHAccessPolicy{}, &SSHAccessPolicyList{})
		return nil
	})
}
