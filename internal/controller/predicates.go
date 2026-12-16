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
	"maps"
	"slices"
	"strings"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
)

func deletionChanged(oldObj, newObj client.Object) bool {
	return oldObj.GetDeletionTimestamp().IsZero() != newObj.GetDeletionTimestamp().IsZero()
}

func updatePredicate[T client.Object](changed func(oldObj, newObj T) bool) predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldObj, okOld := e.ObjectOld.(T)
			newObj, okNew := e.ObjectNew.(T)
			if !okOld || !okNew {
				return true
			}
			return deletionChanged(oldObj, newObj) || changed(oldObj, newObj)
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

func generationOrDeletionPredicate() predicate.Predicate {
	return predicate.Or(
		predicate.GenerationChangedPredicate{},
		predicate.Funcs{
			CreateFunc: func(event.CreateEvent) bool { return false },
			DeleteFunc: func(event.DeleteEvent) bool { return true },
			UpdateFunc: func(e event.UpdateEvent) bool {
				if e.ObjectOld == nil || e.ObjectNew == nil {
					return true
				}
				return deletionChanged(e.ObjectOld, e.ObjectNew)
			},
			GenericFunc: func(event.GenericEvent) bool { return false },
		},
	)
}

func sshRouteWatchPredicate() predicate.Predicate {
	return predicate.Or(
		generationOrDeletionPredicate(),
		predicate.Funcs{
			CreateFunc:  func(event.CreateEvent) bool { return false },
			DeleteFunc:  func(event.DeleteEvent) bool { return false },
			GenericFunc: func(event.GenericEvent) bool { return false },
			UpdateFunc: func(e event.UpdateEvent) bool {
				oldRoute, okOld := e.ObjectOld.(*v1.SSHRoute)
				newRoute, okNew := e.ObjectNew.(*v1.SSHRoute)
				if !okOld || !okNew {
					return false
				}
				return routeAutoWakeEnabled(oldRoute) != routeAutoWakeEnabled(newRoute)
			},
		},
	)
}

func referenceGrantSpecChangedPredicate() predicate.Predicate {
	return updatePredicate(func(oldGrant, newGrant *v1.SSHReferenceGrant) bool {
		return !equality.Semantic.DeepEqual(oldGrant.Spec, newGrant.Spec)
	})
}

func accessPolicySpecChangedPredicate() predicate.Predicate {
	return updatePredicate(func(oldPol, newPol *v1.SSHAccessPolicy) bool {
		return !equality.Semantic.DeepEqual(oldPol.Spec, newPol.Spec)
	})
}

func serviceSpecChangedPredicate() predicate.Predicate {
	return updatePredicate(func(oldSvc, newSvc *corev1.Service) bool {
		return oldSvc.Spec.Type != newSvc.Spec.Type ||
			oldSvc.Spec.ClusterIP != newSvc.Spec.ClusterIP ||
			(len(oldSvc.Spec.Selector) == 0) != (len(newSvc.Spec.Selector) == 0) ||
			isProtectedBackendService(oldSvc) != isProtectedBackendService(newSvc)
	})
}

func namespaceLabelsChangedPredicate() predicate.Predicate {
	return updatePredicate(func(oldObj, newObj client.Object) bool {
		return !maps.Equal(oldObj.GetLabels(), newObj.GetLabels())
	})
}

func gatewayOwnedDeploymentPredicate() predicate.Predicate {
	return updatePredicate(func(oldDep, newDep *appsv1.Deployment) bool {
		return oldDep.Generation != newDep.Generation ||
			(oldDep.Status.AvailableReplicas > 0) != (newDep.Status.AvailableReplicas > 0) ||
			!maps.Equal(oldDep.Labels, newDep.Labels) ||
			oldDep.Annotations[naming.AnnotationSpecHash] != newDep.Annotations[naming.AnnotationSpecHash]
	})
}

func gatewayOwnedServicePredicate() predicate.Predicate {
	return updatePredicate(func(oldSvc, newSvc *corev1.Service) bool {
		return !equality.Semantic.DeepEqual(oldSvc.Spec, newSvc.Spec) ||
			!equality.Semantic.DeepEqual(oldSvc.Status.LoadBalancer.Ingress, newSvc.Status.LoadBalancer.Ingress) ||
			!maps.Equal(oldSvc.Annotations, newSvc.Annotations) ||
			!maps.Equal(oldSvc.Labels, newSvc.Labels)
	})
}

func gatewayOwnedConfigMapPredicate() predicate.Predicate {
	return updatePredicate(func(oldCM, newCM *corev1.ConfigMap) bool {
		return !maps.Equal(oldCM.Data, newCM.Data) ||
			!maps.EqualFunc(oldCM.BinaryData, newCM.BinaryData, bytes.Equal) ||
			!maps.Equal(oldCM.Labels, newCM.Labels) ||
			!equality.Semantic.DeepEqual(oldCM.OwnerReferences, newCM.OwnerReferences) ||
			oldCM.Annotations[naming.AnnotationConfigHash] != newCM.Annotations[naming.AnnotationConfigHash]
	})
}

func gatewayOwnedSecretPredicate() predicate.Predicate {
	return updatePredicate(func(oldSec, newSec *corev1.Secret) bool {
		return !maps.EqualFunc(oldSec.Data, newSec.Data, bytes.Equal) ||
			!maps.Equal(oldSec.Labels, newSec.Labels)
	})
}

func ownedMetaSpecPredicate[T client.Object](specEqual func(a, b T) bool) predicate.Predicate {
	return updatePredicate(func(oldObj, newObj T) bool {
		return oldObj.GetGeneration() != newObj.GetGeneration() ||
			!specEqual(oldObj, newObj) ||
			!maps.Equal(oldObj.GetLabels(), newObj.GetLabels()) ||
			oldObj.GetAnnotations()[naming.AnnotationSpecHash] != newObj.GetAnnotations()[naming.AnnotationSpecHash]
	})
}

func gatewayOwnedPDBPredicate() predicate.Predicate {
	return ownedMetaSpecPredicate(func(a, b *policyv1.PodDisruptionBudget) bool {
		return equality.Semantic.DeepEqual(a.Spec, b.Spec)
	})
}

func gatewayOwnedNetworkPolicyPredicate() predicate.Predicate {
	return ownedMetaSpecPredicate(func(a, b *networkingv1.NetworkPolicy) bool {
		return equality.Semantic.DeepEqual(a.Spec, b.Spec)
	})
}

func isRouteSecretRelevant(sec *corev1.Secret) bool {
	if sec == nil {
		return false
	}
	return strings.HasSuffix(sec.Name, hostKeySecretSuffix) ||
		len(sec.Data) > 0 ||
		hasAuthorizedKeysLabel(sec.Labels)
}

func isIdentitySecret(sec *corev1.Secret, gwNS string) bool {
	return sec != nil &&
		(gwNS == "" || sec.Namespace == gwNS) &&
		sec.Name == naming.SSHIdentitySecretName
}

func hasHostKeyLabel(lbls map[string]string) bool {
	return lbls[naming.LabelHostKey] == boolTrueString
}

// gatewaySecretPredicate consolidates identity, extra-hostkey, and route-referenced
// Secret predicates into a single watch filter for SSHGatewayReconciler.
func gatewaySecretPredicate(gwNS string) predicate.Predicate {
	inGWNS := func(sec *corev1.Secret) bool {
		return sec != nil && (gwNS == "" || sec.Namespace == gwNS)
	}
	isRelevant := func(obj client.Object) bool {
		sec, ok := obj.(*corev1.Secret)
		if !ok || sec == nil {
			return false
		}
		return inGWNS(sec) || isRouteSecretRelevant(sec)
	}
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return isRelevant(e.Object) },
		DeleteFunc: func(e event.DeleteEvent) bool { return isRelevant(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldSec, okOld := e.ObjectOld.(*corev1.Secret)
			newSec, okNew := e.ObjectNew.(*corev1.Secret)
			if !okOld || !okNew {
				return true
			}
			if !isRelevant(oldSec) && !isRelevant(newSec) {
				return false
			}
			if deletionChanged(oldSec, newSec) ||
				!maps.EqualFunc(oldSec.Data, newSec.Data, bytes.Equal) ||
				hasAuthorizedKeysLabel(oldSec.Labels) != hasAuthorizedKeysLabel(newSec.Labels) {
				return true
			}
			if inGWNS(newSec) && (oldSec.Type != newSec.Type ||
				hasHostKeyLabel(oldSec.Labels) != hasHostKeyLabel(newSec.Labels) ||
				oldSec.Labels[naming.LabelSSHGateway] != newSec.Labels[naming.LabelSSHGateway]) {
				return true
			}
			if isIdentitySecret(newSec, gwNS) {
				return oldSec.Annotations[naming.AnnotationRotateIdentity] != newSec.Annotations[naming.AnnotationRotateIdentity] ||
					oldSec.Annotations[naming.AnnotationIdentityRotationPhase] != newSec.Annotations[naming.AnnotationIdentityRotationPhase]
			}
			return false
		},
		GenericFunc: func(e event.GenericEvent) bool { return isRelevant(e.Object) },
	}
}

func secretForRoutesPredicate() predicate.Predicate {
	isRelevant := func(obj client.Object) bool {
		sec, ok := obj.(*corev1.Secret)
		return ok && isRouteSecretRelevant(sec)
	}
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return isRelevant(e.Object) },
		DeleteFunc: func(e event.DeleteEvent) bool { return isRelevant(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldSec, okOld := e.ObjectOld.(*corev1.Secret)
			newSec, okNew := e.ObjectNew.(*corev1.Secret)
			if !okOld || !okNew {
				return true
			}
			if !isRelevant(oldSec) && !isRelevant(newSec) {
				return false
			}
			return deletionChanged(oldSec, newSec) ||
				!maps.EqualFunc(oldSec.Data, newSec.Data, bytes.Equal) ||
				hasAuthorizedKeysLabel(oldSec.Labels) != hasAuthorizedKeysLabel(newSec.Labels)
		},
		GenericFunc: func(e event.GenericEvent) bool { return isRelevant(e.Object) },
	}
}

func isTrustedKeysConfigMap(cm *corev1.ConfigMap, gwNS string) bool {
	return cm != nil &&
		(gwNS == "" || cm.Namespace == gwNS) &&
		cm.Name == naming.SSHIdentityTrustedKeysConfigMapName
}

func isGatewayConfigMap(cm *corev1.ConfigMap, gwNS string) bool {
	return cm != nil &&
		(gwNS == "" || cm.Namespace == gwNS) &&
		strings.HasPrefix(cm.Name, sshgwNamePrefix) &&
		cm.Labels[naming.LabelManagedBy] == naming.ManagedBy &&
		cm.Labels[naming.LabelSSHGateway] != ""
}

func authorizedKeysConfigMapPredicate(gwNS string) predicate.Predicate {
	isRelevant := func(obj client.Object) bool {
		cm, ok := obj.(*corev1.ConfigMap)
		if !ok || cm == nil || isGatewayConfigMap(cm, gwNS) || isTrustedKeysConfigMap(cm, gwNS) {
			return false
		}
		return len(cm.Data) > 0 ||
			hasAuthorizedKeysLabel(cm.Labels) ||
			hasHostKeysLabel(cm.Labels) ||
			strings.HasSuffix(cm.Name, hostKeySecretSuffix)
	}
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return isRelevant(e.Object) },
		DeleteFunc: func(e event.DeleteEvent) bool { return isRelevant(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldCM, okOld := e.ObjectOld.(*corev1.ConfigMap)
			newCM, okNew := e.ObjectNew.(*corev1.ConfigMap)
			if !okOld || !okNew {
				return true
			}
			if isGatewayConfigMap(newCM, gwNS) || isTrustedKeysConfigMap(newCM, gwNS) {
				return false
			}
			if !isRelevant(oldCM) && !isRelevant(newCM) {
				return false
			}
			return deletionChanged(oldCM, newCM) ||
				!maps.Equal(oldCM.Data, newCM.Data) ||
				hasAuthorizedKeysLabel(oldCM.Labels) != hasAuthorizedKeysLabel(newCM.Labels) ||
				hasHostKeysLabel(oldCM.Labels) != hasHostKeysLabel(newCM.Labels)
		},
		GenericFunc: func(e event.GenericEvent) bool { return isRelevant(e.Object) },
	}
}

func gatewayAcceptedKey(gw *v1.SSHGateway) (metav1.ConditionStatus, string, string) {
	c := meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionAccepted)
	if c == nil {
		return "", "", ""
	}
	return c.Status, c.Reason, c.Message
}

// routeRelevantGatewayPredicate triggers SSHRoute reconciliation ONLY on
// gateway changes that can affect route status (GatewayClassName, Listeners,
// Status.Addresses, Accepted condition, or lifecycle), avoiding reconcile
// storms on unrelated spec edits (replicas, resources, logLevel, bannerText).
// Foreign-namespace gateways are NOT dropped on create/delete/class changes so
// routes referencing them update promptly.
func routeRelevantGatewayPredicate(gwNS string) predicate.Predicate {
	inGWNS := func(obj client.Object) bool {
		return obj != nil && (gwNS == "" || obj.GetNamespace() == gwNS)
	}
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return e.Object != nil },
		DeleteFunc: func(e event.DeleteEvent) bool { return e.Object != nil },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldGW, okOld := e.ObjectOld.(*v1.SSHGateway)
			newGW, okNew := e.ObjectNew.(*v1.SSHGateway)
			if !okOld || !okNew {
				return true
			}
			if deletionChanged(oldGW, newGW) || oldGW.Spec.GatewayClassName != newGW.Spec.GatewayClassName {
				return true
			}
			if !inGWNS(newGW) {
				return false
			}
			oldAcc, oldReason, oldMsg := gatewayAcceptedKey(oldGW)
			newAcc, newReason, newMsg := gatewayAcceptedKey(newGW)
			return oldAcc != newAcc ||
				oldReason != newReason ||
				oldMsg != newMsg ||
				!slices.Equal(oldGW.Status.Addresses, newGW.Status.Addresses) ||
				!equality.Semantic.DeepEqual(oldGW.Spec.Listeners, newGW.Spec.Listeners) ||
				!int32PtrEqual(oldGW.Spec.MaxUsernamesPerNamespace, newGW.Spec.MaxUsernamesPerNamespace) ||
				oldGW.Spec.RequireHardwareKey != newGW.Spec.RequireHardwareKey
		},
		GenericFunc: func(e event.GenericEvent) bool { return e.Object != nil },
	}
}

func int32PtrEqual(a, b *int32) bool {
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}
