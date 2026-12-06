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
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/predicate"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func generationOrDeletionPredicate() predicate.Predicate {
	return predicate.Or(
		predicate.GenerationChangedPredicate{},
		predicate.Funcs{
			CreateFunc: func(event.CreateEvent) bool { return false },
			DeleteFunc: func(event.DeleteEvent) bool { return true },
			UpdateFunc: func(e event.UpdateEvent) bool {
				return e.ObjectOld.GetDeletionTimestamp().IsZero() != e.ObjectNew.GetDeletionTimestamp().IsZero()
			},
			GenericFunc: func(event.GenericEvent) bool { return false },
		},
	)
}

func hostKeySecretPredicate() predicate.Predicate {
	isHostKey := func(obj client.Object) bool {
		return obj != nil && strings.HasSuffix(obj.GetName(), "-hostkey")
	}
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return isHostKey(e.Object) },
		DeleteFunc: func(e event.DeleteEvent) bool { return isHostKey(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if !isHostKey(e.ObjectNew) {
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
		GenericFunc: func(e event.GenericEvent) bool { return isHostKey(e.Object) },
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
			return !maps.Equal(e.ObjectOld.GetLabels(), e.ObjectNew.GetLabels())
		},
		GenericFunc: func(event.GenericEvent) bool { return false },
	}
}

func gatewayNamespacePredicate(gwNS string) predicate.Predicate {
	inGWNS := func(obj client.Object) bool {
		return obj != nil && (gwNS == "" || obj.GetNamespace() == gwNS)
	}
	return predicate.Funcs{
		CreateFunc: func(e event.CreateEvent) bool { return inGWNS(e.Object) },
		DeleteFunc: func(e event.DeleteEvent) bool { return inGWNS(e.Object) },
		UpdateFunc: func(e event.UpdateEvent) bool {
			if !inGWNS(e.ObjectNew) {
				return false
			}
			return e.ObjectOld.GetGeneration() != e.ObjectNew.GetGeneration() ||
				e.ObjectOld.GetDeletionTimestamp().IsZero() != e.ObjectNew.GetDeletionTimestamp().IsZero()
		},
		GenericFunc: func(e event.GenericEvent) bool { return inGWNS(e.Object) },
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
			return oldCM.Data[sshgateway.ConfigKey] != newCM.Data[sshgateway.ConfigKey] ||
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
