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

// SSHReferenceGrantFrom describes the trusted referrers allowed to reference
// target resources in this grant's namespace.
type SSHReferenceGrantFrom struct {
	// group is the API group of the referent. Only sshgw.scclabs.dev is supported.
	// +kubebuilder:validation:Enum=sshgw.scclabs.dev
	Group string `json:"group"`
	// kind is the kind of the referent. Only SSHRoute is supported.
	// +kubebuilder:validation:Enum=SSHRoute
	Kind string `json:"kind"`
	// namespace is the namespace of the referent SSHRoutes.
	// +kubebuilder:validation:Pattern=`^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +kubebuilder:validation:MinLength=1
	// +kubebuilder:validation:MaxLength=63
	Namespace string `json:"namespace"`
}

// SSHReferenceGrantTo describes the target resources in this grant's namespace
// that may be referenced by trusted referrers.
type SSHReferenceGrantTo struct {
	// group is the API group of the target resource. Must be "" (the core API
	// group) for Services.
	// +kubebuilder:validation:Enum={""}
	// +optional
	Group string `json:"group,omitempty"`
	// kind is the kind of the target resource. Only Service is supported.
	// +kubebuilder:validation:Enum=Service
	Kind string `json:"kind"`
	// name optionally restricts the grant to a single Service name. When
	// omitted or empty, all Services in the grant's namespace are permitted.
	// +kubebuilder:validation:MaxLength=63
	// +kubebuilder:validation:Pattern=`^$|^[a-z0-9]([-a-z0-9]*[a-z0-9])?$`
	// +optional
	Name *string `json:"name,omitempty"`
	// usernames optionally restricts the grant to specific backend login usernames
	// (SSHBackendRef.username). When omitted or empty, any username is permitted.
	// +kubebuilder:validation:MaxItems=64
	// +kubebuilder:validation:items:MaxLength=32
	// +kubebuilder:validation:items:Pattern=`^[a-z_][a-z0-9_-]{0,31}$`
	// +optional
	Usernames []string `json:"usernames,omitempty"`
	// ports optionally restricts the grant to specific backend TCP ports
	// (SSHBackendRef.port, defaulting to 22). When omitted or empty, any port is permitted.
	// +kubebuilder:validation:MaxItems=16
	// +kubebuilder:validation:items:Minimum=1
	// +kubebuilder:validation:items:Maximum=65535
	// +optional
	Ports []int32 `json:"ports,omitempty"`
}

// SSHReferenceGrantSpec identifies the cross-namespace references permitted to
// resources in the SSHReferenceGrant's namespace.
type SSHReferenceGrantSpec struct {
	// from describes the trusted namespaces and kinds that may reference the
	// targets listed in to.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	From []SSHReferenceGrantFrom `json:"from"`
	// to describes the resources in this grant's namespace that may be referenced
	// by the referrers listed in from.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:MaxItems=16
	To []SSHReferenceGrantTo `json:"to"`
}

// +kubebuilder:object:root=true
// +kubebuilder:resource:shortName=srg,categories=sshgw
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// SSHReferenceGrant permits SSHRoutes in other namespaces to reference backend
// Services in this grant's namespace, modelled on the Gateway API ReferenceGrant.
type SSHReferenceGrant struct {
	metav1.TypeMeta `json:",inline"`

	// metadata is a standard object metadata
	// +optional
	metav1.ObjectMeta `json:"metadata,omitzero"`

	// spec defines the desired state of SSHReferenceGrant
	// +required
	Spec SSHReferenceGrantSpec `json:"spec"`
}

// +kubebuilder:object:root=true

// SSHReferenceGrantList contains a list of SSHReferenceGrant
type SSHReferenceGrantList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []SSHReferenceGrant `json:"items"`
}

func init() {
	SchemeBuilder.Register(func(s *runtime.Scheme) error {
		s.AddKnownTypes(SchemeGroupVersion, &SSHReferenceGrant{}, &SSHReferenceGrantList{})
		return nil
	})
}
