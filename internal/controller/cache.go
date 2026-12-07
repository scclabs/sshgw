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

package controller

import (
	"bytes"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	lastAppliedAnnotation  = "kubectl.kubernetes.io/last-applied-configuration"
	sshgwNamePrefix        = "sshgw-"
	sshHostKeyPrefix       = "ssh_host_"
	privateKeyPEMMarker    = "PRIVATE KEY"
	maxCachedAuthKeysBytes = 256 * 1024
)

var (
	privateKeyPEMBytes = []byte(privateKeyPEMMarker)

	sshPublicKeyTokenStrings = [...]string{
		"ssh-ed25519 ",
		"ssh-rsa ",
		"ecdsa-sha2-",
		"sk-ssh-",
		"sk-ecdsa-",
	}

	sshPublicKeyTokenBytes = func() [][]byte {
		out := make([][]byte, len(sshPublicKeyTokenStrings))
		for i, s := range sshPublicKeyTokenStrings {
			out[i] = []byte(s)
		}
		return out
	}()

	identitySecretKeys = [...]string{
		sshgateway.SSHIdentityPrivateKeyKey,
		sshgateway.SSHIdentityPublicKeyKey,
		sshgateway.SSHIdentityNextPrivateKeyKey,
		sshgateway.SSHIdentityNextPublicKeyKey,
		sshgateway.SSHIdentityPrevPrivateKeyKey,
		sshgateway.SSHIdentityPrevPublicKeyKey,
		sshgateway.SSHIdentityAuthorizedKeysKey,
	}
)

// CacheOptions builds a memory-minimal informer cache configuration.
// It scopes Deployment, PodDisruptionBudget, and NetworkPolicy watches to
// gatewayNamespace, filters Secrets server-side to Opaque, strips ManagedFields
// and large annotations, and drops unused payload fields from cached objects.
func CacheOptions(gatewayNamespace string) cache.Options {
	var gwNS map[string]cache.Config
	if gatewayNamespace != "" {
		gwNS = map[string]cache.Config{gatewayNamespace: {}}
	}

	return cache.Options{
		DefaultTransform: stripCommonMeta,
		ByObject: map[client.Object]cache.ByObject{
			&appsv1.Deployment{}: {
				Namespaces:            gwNS,
				Transform:             stripCommonMeta,
				UnsafeDisableDeepCopy: new(true),
			},
			&policyv1.PodDisruptionBudget{}: {
				Namespaces:            gwNS,
				Transform:             stripCommonMeta,
				UnsafeDisableDeepCopy: new(true),
			},
			&networkingv1.NetworkPolicy{}: {
				Namespaces:            gwNS,
				Transform:             stripCommonMeta,
				UnsafeDisableDeepCopy: new(true),
			},
			&corev1.ConfigMap{}: {
				Transform:             transformConfigMap(gatewayNamespace),
				UnsafeDisableDeepCopy: new(true),
			},
			&corev1.Namespace{}: {
				Transform:             transformNamespace,
				UnsafeDisableDeepCopy: new(true),
			},
			&corev1.Service{}: {
				Transform:             transformService(gatewayNamespace),
				UnsafeDisableDeepCopy: new(true),
			},
			&corev1.Secret{}: {
				Field:     fields.OneTermEqualSelector("type", string(corev1.SecretTypeOpaque)),
				Transform: transformSecret(gatewayNamespace),
			},
			&v1.SSHRoute{}: {
				Transform:             stripCommonMeta,
				UnsafeDisableDeepCopy: new(true),
			},
			&v1.SSHGatewayClass{}: {
				Transform:             stripCommonMeta,
				UnsafeDisableDeepCopy: new(true),
			},
			&v1.SSHReferenceGrant{}: {
				Transform:             stripCommonMeta,
				UnsafeDisableDeepCopy: new(true),
			},
		},
	}
}

func stripMeta(obj metav1.Object, dropAllAnnotations bool) {
	obj.SetManagedFields(nil)
	if dropAllAnnotations {
		obj.SetAnnotations(nil)
		return
	}
	ann := obj.GetAnnotations()
	if len(ann) == 0 {
		return
	}
	if _, ok := ann[lastAppliedAnnotation]; ok {
		delete(ann, lastAppliedAnnotation)
		if len(ann) == 0 {
			obj.SetAnnotations(nil)
		}
	}
}

func stripCommonMeta(obj any) (any, error) {
	if m, ok := obj.(metav1.Object); ok {
		stripMeta(m, false)
	}
	return obj, nil
}

func transformNamespace(obj any) (any, error) {
	ns, ok := obj.(*corev1.Namespace)
	if !ok {
		return obj, nil
	}
	stripMeta(ns, true)
	ns.Finalizers = nil
	ns.Spec = corev1.NamespaceSpec{}
	ns.Status = corev1.NamespaceStatus{}
	return ns, nil
}

func transformConfigMap(gatewayNamespace string) toolscache.TransformFunc {
	return func(obj any) (any, error) {
		cm, ok := obj.(*corev1.ConfigMap)
		if !ok {
			return obj, nil
		}
		stripMeta(cm, true)
		cm.Finalizers = nil
		cm.BinaryData = nil
		inGWNS := gatewayNamespace != "" && cm.Namespace == gatewayNamespace
		if inGWNS && strings.HasPrefix(cm.Name, sshgwNamePrefix) {
			return cm, nil
		}
		cm.Data = filterConfigMapKeys(cm.Data, hasAuthorizedKeysLabel(cm.Labels))
		return cm, nil
	}
}

func transformService(gatewayNamespace string) toolscache.TransformFunc {
	return func(obj any) (any, error) {
		svc, ok := obj.(*corev1.Service)
		if !ok {
			return obj, nil
		}
		inGWNS := gatewayNamespace != "" && svc.Namespace == gatewayNamespace
		stripMeta(svc, !inGWNS)
		svc.Finalizers = nil
		if inGWNS {
			svc.Spec = corev1.ServiceSpec{
				Type:                     svc.Spec.Type,
				Selector:                 svc.Spec.Selector,
				ExternalTrafficPolicy:    svc.Spec.ExternalTrafficPolicy,
				Ports:                    svc.Spec.Ports,
				LoadBalancerSourceRanges: svc.Spec.LoadBalancerSourceRanges,
				LoadBalancerClass:        svc.Spec.LoadBalancerClass,
				LoadBalancerIP:           svc.Spec.LoadBalancerIP,
				IPFamilyPolicy:           svc.Spec.IPFamilyPolicy,
				IPFamilies:               svc.Spec.IPFamilies,
			}
			svc.Status = corev1.ServiceStatus{
				LoadBalancer: svc.Status.LoadBalancer,
			}
		} else {
			svc.Spec = corev1.ServiceSpec{Type: svc.Spec.Type}
			svc.Status = corev1.ServiceStatus{}
		}
		return svc, nil
	}
}

func transformSecret(gatewayNamespace string) toolscache.TransformFunc {
	return func(obj any) (any, error) {
		sec, ok := obj.(*corev1.Secret)
		if !ok {
			return obj, nil
		}
		inGWNS := gatewayNamespace != "" && sec.Namespace == gatewayNamespace
		isIdentity := inGWNS && sec.Name == naming.SSHIdentitySecretName
		stripMeta(sec, !isIdentity)
		sec.Finalizers = nil
		sec.StringData = nil
		if isIdentity {
			sec.Data = filterSecretIdentityKeys(sec.Data)
			return sec, nil
		}
		isHostKey := strings.HasSuffix(sec.Name, hostKeySecretSuffix)
		labeled := hasAuthorizedKeysLabel(sec.Labels)
		sec.Data = filterSecretKeys(sec.Data, inGWNS, isHostKey, labeled)
		return sec, nil
	}
}

func hasAuthorizedKeysLabel(lbls map[string]string) bool {
	return lbls[naming.LabelAuthorizedKeys] == "true"
}

func filterConfigMapKeys(data map[string]string, labeled bool) map[string]string {
	if len(data) == 0 {
		return nil
	}
	var keep map[string]string
	for k, v := range data {
		if shouldKeepAuthorizedKeysString(labeled, k, v) {
			if keep == nil {
				keep = make(map[string]string, 2)
			}
			keep[k] = v
		}
	}
	return keep
}

func filterSecretIdentityKeys(data map[string][]byte) map[string][]byte {
	if len(data) == 0 {
		return nil
	}
	var keep map[string][]byte
	for _, k := range identitySecretKeys {
		if v, exists := data[k]; exists {
			if keep == nil {
				keep = make(map[string][]byte, len(identitySecretKeys))
			}
			keep[k] = v
		}
	}
	return keep
}

func filterSecretKeys(data map[string][]byte, inGWNS, isHostKey, labeled bool) map[string][]byte {
	if len(data) == 0 {
		return nil
	}
	var keep map[string][]byte
	for k, v := range data {
		keepKey := (inGWNS && strings.HasPrefix(k, sshHostKeyPrefix)) ||
			(isHostKey && k == sshgateway.SSHHostKeyKey) ||
			shouldKeepAuthorizedKeysBytes(labeled, k, v)
		if keepKey {
			if keep == nil {
				keep = make(map[string][]byte, 2)
			}
			keep[k] = v
		}
	}
	return keep
}

func shouldKeepAuthorizedKeysString(labeled bool, key, val string) bool {
	if len(val) > maxCachedAuthKeysBytes || strings.Contains(val, privateKeyPEMMarker) {
		return false
	}
	return labeled || key == sshgateway.DefaultAuthorizedKeysDataKey || hasSSHPublicKeyToken(val)
}

func shouldKeepAuthorizedKeysBytes(labeled bool, key string, val []byte) bool {
	if len(val) > maxCachedAuthKeysBytes || bytes.Contains(val, privateKeyPEMBytes) {
		return false
	}
	return labeled || key == sshgateway.DefaultAuthorizedKeysDataKey || hasSSHPublicKeyTokenBytes(val)
}

func hasSSHPublicKeyToken(s string) bool {
	for _, tok := range sshPublicKeyTokenStrings {
		if strings.Contains(s, tok) {
			return true
		}
	}
	return false
}

func hasSSHPublicKeyTokenBytes(b []byte) bool {
	for _, tok := range sshPublicKeyTokenBytes {
		if bytes.Contains(b, tok) {
			return true
		}
	}
	return false
}
