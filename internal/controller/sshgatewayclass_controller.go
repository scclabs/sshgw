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
	"context"

	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
)

const acceptedGatewayClassMessage = "the SSHGatewayClass is served"

// SSHGatewayClassReconciler marks SSHGatewayClasses targeting this controller
// as Accepted so their status reflects controller readiness.
type SSHGatewayClassReconciler struct {
	client.Client
	// Recorder emits Kubernetes Events on condition transitions.
	Recorder events.EventRecorder
}

// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshgatewayclasses,verbs=get;list;watch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshgatewayclasses/status,verbs=get;update;patch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile updates Accepted=True on SSHGatewayClasses owned by this controller.
func (r *SSHGatewayClassReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	orig := &v1.SSHGatewayClass{}
	if err := r.Get(ctx, req.NamespacedName, orig); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !orig.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	if orig.Spec.ControllerName != v1.SSHGatewayControllerName {
		if cond := meta.FindStatusCondition(orig.Status.Conditions, v1.SSHConditionAccepted); cond != nil &&
			cond.Message == acceptedGatewayClassMessage {
			class := orig.DeepCopy()
			meta.RemoveStatusCondition(&class.Status.Conditions, v1.SSHConditionAccepted)
			if err := r.Status().Patch(ctx, class, client.MergeFrom(orig)); err != nil {
				return ctrl.Result{}, err
			}
		}
		return ctrl.Result{}, nil
	}
	if cond := meta.FindStatusCondition(orig.Status.Conditions, v1.SSHConditionAccepted); cond != nil &&
		cond.Status == metav1.ConditionTrue &&
		cond.Reason == v1.SSHReasonAccepted &&
		cond.Message == acceptedGatewayClassMessage &&
		cond.ObservedGeneration == orig.Generation {
		return ctrl.Result{}, nil
	}
	// Cache has UnsafeDisableDeepCopy enabled on SSHGatewayClass; copy before mutating.
	class := orig.DeepCopy()
	setSSHCondition(&class.Status.Conditions, class.Generation, v1.SSHConditionAccepted,
		metav1.ConditionTrue, v1.SSHReasonAccepted, acceptedGatewayClassMessage)
	if equality.Semantic.DeepEqual(orig.Status, class.Status) {
		return ctrl.Result{}, nil
	}
	if err := r.Status().Patch(ctx, class, client.MergeFrom(orig)); err != nil {
		return ctrl.Result{}, err
	}
	emitConditionTransitionEvents(r.Recorder, class, orig.Status.Conditions, class.Status.Conditions)
	return ctrl.Result{}, nil
}

// SetupWithManager registers the SSHGatewayClass controller.
func (r *SSHGatewayClassReconciler) SetupWithManager(mgr ctrl.Manager) error {
	return ctrl.NewControllerManagedBy(mgr).
		Named("sshgatewayclass").
		For(&v1.SSHGatewayClass{}, builder.WithPredicates(generationOrDeletionPredicate())).
		Complete(r)
}
