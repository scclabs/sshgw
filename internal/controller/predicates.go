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
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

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
				return e.ObjectOld.GetDeletionTimestamp().IsZero() != e.ObjectNew.GetDeletionTimestamp().IsZero()
			},
			GenericFunc: func(event.GenericEvent) bool { return false },
		},
	)
}

func referenceGrantSpecChangedPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldGrant, okOld := e.ObjectOld.(*v1.SSHReferenceGrant)
			newGrant, okNew := e.ObjectNew.(*v1.SSHReferenceGrant)
			if !okOld || !okNew {
				return true
			}
			return !equality.Semantic.DeepEqual(oldGrant.Spec, newGrant.Spec) ||
				oldGrant.DeletionTimestamp.IsZero() != newGrant.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

func serviceSpecChangedPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldSvc, okOld := e.ObjectOld.(*corev1.Service)
			newSvc, okNew := e.ObjectNew.(*corev1.Service)
			if !okOld || !okNew {
				return true
			}
			return oldSvc.Spec.Type != newSvc.Spec.Type ||
				oldSvc.DeletionTimestamp.IsZero() != newSvc.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

func namespaceLabelsChangedPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if e.ObjectOld == nil || e.ObjectNew == nil {
				return true
			}
			return !maps.Equal(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels())
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

func gatewayOwnedDeploymentPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldDep, okOld := e.ObjectOld.(*appsv1.Deployment)
			newDep, okNew := e.ObjectNew.(*appsv1.Deployment)
			if !okOld || !okNew {
				return true
			}
			return oldDep.Generation != newDep.Generation ||
				(oldDep.Status.AvailableReplicas > 0) != (newDep.Status.AvailableReplicas > 0) ||
				!maps.Equal(oldDep.Labels, newDep.Labels) ||
				oldDep.DeletionTimestamp.IsZero() != newDep.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

func gatewayOwnedServicePredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldSvc, okOld := e.ObjectOld.(*corev1.Service)
			newSvc, okNew := e.ObjectNew.(*corev1.Service)
			if !okOld || !okNew {
				return true
			}
			return !equality.Semantic.DeepEqual(oldSvc.Spec, newSvc.Spec) ||
				!equality.Semantic.DeepEqual(oldSvc.Status.LoadBalancer.Ingress, newSvc.Status.LoadBalancer.Ingress) ||
				!maps.Equal(oldSvc.Annotations, newSvc.Annotations) ||
				!maps.Equal(oldSvc.Labels, newSvc.Labels) ||
				oldSvc.DeletionTimestamp.IsZero() != newSvc.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

func gatewayOwnedConfigMapPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldCM, okOld := e.ObjectOld.(*corev1.ConfigMap)
			newCM, okNew := e.ObjectNew.(*corev1.ConfigMap)
			if !okOld || !okNew {
				return true
			}
			return !maps.Equal(oldCM.Data, newCM.Data) ||
				!maps.Equal(oldCM.Labels, newCM.Labels) ||
				oldCM.DeletionTimestamp.IsZero() != newCM.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

func gatewayOwnedSecretPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldSec, okOld := e.ObjectOld.(*corev1.Secret)
			newSec, okNew := e.ObjectNew.(*corev1.Secret)
			if !okOld || !okNew {
				return true
			}
			return !bytes.Equal(oldSec.Data[sshgateway.SSHHostKeyKey], newSec.Data[sshgateway.SSHHostKeyKey]) ||
				!maps.Equal(oldSec.Labels, newSec.Labels) ||
				oldSec.DeletionTimestamp.IsZero() != newSec.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

func gatewayOwnedPDBPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldPDB, okOld := e.ObjectOld.(*policyv1.PodDisruptionBudget)
			newPDB, okNew := e.ObjectNew.(*policyv1.PodDisruptionBudget)
			if !okOld || !okNew {
				return true
			}
			return oldPDB.Generation != newPDB.Generation ||
				!equality.Semantic.DeepEqual(oldPDB.Spec, newPDB.Spec) ||
				!maps.Equal(oldPDB.Labels, newPDB.Labels) ||
				oldPDB.DeletionTimestamp.IsZero() != newPDB.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

func gatewayOwnedNetworkPolicyPredicate() predicate.Predicate {
	return predicate.Funcs{
		CreateFunc: func(event.CreateEvent) bool { return true },
		DeleteFunc: func(event.DeleteEvent) bool { return true },
		UpdateFunc: func(e event.UpdateEvent) bool {
			oldNP, okOld := e.ObjectOld.(*networkingv1.NetworkPolicy)
			newNP, okNew := e.ObjectNew.(*networkingv1.NetworkPolicy)
			if !okOld || !okNew {
				return true
			}
			return oldNP.Generation != newNP.Generation ||
				!equality.Semantic.DeepEqual(oldNP.Spec, newNP.Spec) ||
				!maps.Equal(oldNP.Labels, newNP.Labels) ||
				oldNP.DeletionTimestamp.IsZero() != newNP.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

func identitySecretPredicate(gwNS string) predicate.Predicate {
	isIdentity := func(obj client.Object) bool {
		return obj != nil &&
			(gwNS == "" || obj.GetNamespace() == gwNS) &&
			obj.GetName() == naming.SSHIdentitySecretName
	}
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return isIdentity(e.Object) },
		DeleteFunc: func(e event.DeleteEvent) bool { return isIdentity(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if !isIdentity(e.ObjectNew) {
				return false
			}
			oldSec, okOld := e.ObjectOld.(*corev1.Secret)
			newSec, okNew := e.ObjectNew.(*corev1.Secret)
			if !okOld || !okNew {
				return true
			}
			return oldSec.Annotations[naming.AnnotationRotateIdentity] != newSec.Annotations[naming.AnnotationRotateIdentity] ||
				oldSec.Annotations[naming.AnnotationIdentityRotationPhase] != newSec.Annotations[naming.AnnotationIdentityRotationPhase] ||
				!maps.EqualFunc(oldSec.Data, newSec.Data, bytes.Equal) ||
				oldSec.DeletionTimestamp.IsZero() != newSec.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(e event.GenericEvent) bool { return isIdentity(e.Object) },
	}
}

func extraHostKeySecretPredicate(gwNS string) predicate.Predicate {
	isCandidate := func(obj client.Object) bool {
		return obj != nil &&
			(gwNS == "" || obj.GetNamespace() == gwNS) &&
			obj.GetName() != naming.SSHIdentitySecretName
	}
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return isCandidate(e.Object) },
		DeleteFunc: func(e event.DeleteEvent) bool { return isCandidate(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if !isCandidate(e.ObjectNew) {
				return false
			}
			oldSec, okOld := e.ObjectOld.(*corev1.Secret)
			newSec, okNew := e.ObjectNew.(*corev1.Secret)
			if !okOld || !okNew {
				return true
			}
			return !bytes.Equal(oldSec.Data[sshgateway.SSHHostKeyKey], newSec.Data[sshgateway.SSHHostKeyKey]) ||
				oldSec.DeletionTimestamp.IsZero() != newSec.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(e event.GenericEvent) bool { return isCandidate(e.Object) },
	}
}

func secretForRoutesPredicate() predicate.Predicate {
	isRelevant := func(obj client.Object) bool {
		sec, ok := obj.(*corev1.Secret)
		if !ok || sec == nil {
			return false
		}
		return strings.HasSuffix(sec.Name, hostKeySecretSuffix) ||
			len(sec.Data) > 0 ||
			hasAuthorizedKeysLabel(sec.Labels)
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
			return !maps.EqualFunc(oldSec.Data, newSec.Data, bytes.Equal) ||
				oldSec.DeletionTimestamp.IsZero() != newSec.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(e event.GenericEvent) bool { return isRelevant(e.Object) },
	}
}

func isGatewayConfigMap(cm *corev1.ConfigMap, gwNS string) bool {
	return cm != nil &&
		(gwNS == "" || cm.Namespace == gwNS) &&
		strings.HasPrefix(cm.Name, sshgwNamePrefix) &&
		cm.Labels[naming.LabelManagedBy] == naming.ManagedBy
}

func authorizedKeysConfigMapPredicate(gwNS string) predicate.Predicate {
	isRelevant := func(obj client.Object) bool {
		cm, ok := obj.(*corev1.ConfigMap)
		if !ok || cm == nil || isGatewayConfigMap(cm, gwNS) {
			return false
		}
		return len(cm.Data) > 0 || hasAuthorizedKeysLabel(cm.Labels)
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
			if isGatewayConfigMap(newCM, gwNS) {
				return false
			}
			if !isRelevant(oldCM) && !isRelevant(newCM) {
				return false
			}
			return !maps.Equal(oldCM.Data, newCM.Data) ||
				oldCM.DeletionTimestamp.IsZero() != newCM.DeletionTimestamp.IsZero()
		},
		GenericFunc: func(e event.GenericEvent) bool { return isRelevant(e.Object) },
	}
}

func routeRelevantGatewayPredicate(gwNS string) predicate.Predicate {
	inGWNS := func(obj client.Object) bool {
		return obj != nil && (gwNS == "" || obj.GetNamespace() == gwNS)
	}
	acceptedStatus := func(gw *v1.SSHGateway) metav1.ConditionStatus {
		c := meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionAccepted)
		if c == nil {
			return ""
		}
		return c.Status
	}
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return inGWNS(e.Object) },
		DeleteFunc: func(e event.DeleteEvent) bool { return inGWNS(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if !inGWNS(e.ObjectNew) {
				return false
			}
			oldGW, okOld := e.ObjectOld.(*v1.SSHGateway)
			newGW, okNew := e.ObjectNew.(*v1.SSHGateway)
			if !okOld || !okNew {
				return true
			}
			return oldGW.Generation != newGW.Generation ||
				oldGW.DeletionTimestamp.IsZero() != newGW.DeletionTimestamp.IsZero() ||
				!slices.Equal(oldGW.Status.Addresses, newGW.Status.Addresses) ||
				acceptedStatus(oldGW) != acceptedStatus(newGW)
		},
		GenericFunc: func(e event.GenericEvent) bool { return inGWNS(e.Object) },
	}
}
