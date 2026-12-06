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
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/fields"
	toolscache "k8s.io/client-go/tools/cache"
	"sigs.k8s.io/controller-runtime/pkg/cache"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const lastAppliedAnnotation = "kubectl.kubernetes.io/last-applied-configuration"

// CacheOptions builds a memory-minimal informer cache configuration.
// It scopes Deployment and ConfigMap watches to gatewayNamespace, filters
// Secrets server-side to Opaque, strips ManagedFields and large annotations,
// and drops unused payload fields from cached cluster objects.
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
			&corev1.ConfigMap{}: {
				Namespaces:            gwNS,
				Transform:             transformConfigMap,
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
		},
	}
}

func stripMeta(meta metav1.Object, dropAllAnnotations bool) {
	meta.SetManagedFields(nil)
	if dropAllAnnotations {
		meta.SetAnnotations(nil)
		return
	}
	ann := meta.GetAnnotations()
	if len(ann) == 0 {
		return
	}
	if _, ok := ann[lastAppliedAnnotation]; ok {
		delete(ann, lastAppliedAnnotation)
		if len(ann) == 0 {
			meta.SetAnnotations(nil)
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

func transformConfigMap(obj any) (any, error) {
	cm, ok := obj.(*corev1.ConfigMap)
	if !ok {
		return obj, nil
	}
	stripMeta(cm, true)
	cm.Finalizers = nil
	cm.BinaryData = nil
	if !strings.HasPrefix(cm.Name, "sshgw-") {
		cm.Data = nil
	}
	return cm, nil
}

func transformService(gatewayNamespace string) toolscache.TransformFunc {
	return func(obj any) (any, error) {
		svc, ok := obj.(*corev1.Service)
		if !ok {
			return obj, nil
		}
		stripMeta(svc, svc.Namespace != gatewayNamespace)
		svc.Finalizers = nil
		if svc.Namespace == gatewayNamespace {
			svc.Spec = corev1.ServiceSpec{
				Type:                     svc.Spec.Type,
				Selector:                 svc.Spec.Selector,
				ExternalTrafficPolicy:    svc.Spec.ExternalTrafficPolicy,
				Ports:                    svc.Spec.Ports,
				LoadBalancerSourceRanges: svc.Spec.LoadBalancerSourceRanges,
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
		stripMeta(sec, true)
		sec.Finalizers = nil
		sec.StringData = nil
		if sec.Namespace == gatewayNamespace {
			keep := make(map[string][]byte, 2)
			for _, k := range []string{sshgateway.SSHHostKeyKey, sshPrivateKeyKey, sshPublicKeyKey} {
				if v, exists := sec.Data[k]; exists {
					keep[k] = v
				}
			}
			if len(keep) == 0 {
				sec.Data = nil
			} else {
				sec.Data = keep
			}
			return sec, nil
		}
		if strings.HasSuffix(sec.Name, "-hostkey") {
			if v, exists := sec.Data[sshgateway.SSHHostKeyKey]; exists {
				sec.Data = map[string][]byte{sshgateway.SSHHostKeyKey: v}
			} else {
				sec.Data = nil
			}
			return sec, nil
		}
		sec.Data = nil
		return sec, nil
	}
}
