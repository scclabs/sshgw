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
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/equality"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	"k8s.io/client-go/util/workqueue"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/builder"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/controller"
	"sigs.k8s.io/controller-runtime/pkg/event"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1alpha1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const defaultRouteConcurrency = 8

// SSHRouteReconciler reports, for each parent gateway of an SSHRoute, whether the
// gateway accepted the route and whether its backends resolve. The gateway
// reconciler writes the routes themselves.
type SSHRouteReconciler struct {
	client.Client
	Scheme *runtime.Scheme
	// GatewayNamespace is where SSHGateways are served.
	GatewayNamespace string
	// MaxConcurrentReconciles bounds parallel SSHRoute reconciles.
	MaxConcurrentReconciles int
	// Recorder emits Kubernetes Events on condition transitions.
	Recorder events.EventRecorder
	// Now returns the current time; defaults to time.Now when nil.
	Now func() time.Time
}

func (r *SSHRouteReconciler) now() time.Time {
	if r.Now != nil {
		return r.Now()
	}
	return time.Now()
}

// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshroutes,verbs=get;list;watch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshroutes/status,verbs=get;update;patch
// +kubebuilder:rbac:groups=sshgw.scclabs.dev,resources=sshreferencegrants,verbs=get;list;watch
// +kubebuilder:rbac:groups="",resources=events,verbs=create;patch
// +kubebuilder:rbac:groups=events.k8s.io,resources=events,verbs=create;patch

// Reconcile writes the status of the route on each parent gateway of this
// controller. Statuses of other controllers are kept.
func (r *SSHRouteReconciler) Reconcile(ctx context.Context, req ctrl.Request) (ctrl.Result, error) {
	orig := &v1alpha1.SSHRoute{}
	if err := r.Get(ctx, req.NamespacedName, orig); err != nil {
		return ctrl.Result{}, client.IgnoreNotFound(err)
	}
	if !orig.DeletionTimestamp.IsZero() {
		return ctrl.Result{}, nil
	}
	// Cache may have UnsafeDisableDeepCopy enabled on SSHRoute; copy before mutating.
	route := orig.DeepCopy()
	now := r.now()

	var earliestExpiry time.Time
	trackExpiry := func(t time.Time) {
		if !t.IsZero() && now.Before(t) && (earliestExpiry.IsZero() || t.Before(earliestExpiry)) {
			earliestExpiry = t
		}
	}
	if route.Spec.ExpiresAt != nil {
		trackExpiry(route.Spec.ExpiresAt.Time)
	}

	prevParents := ourParentStatuses(orig.Status.Parents)
	plans := map[types.NamespacedName]sshgateway.Plan{}
	ours := make([]v1alpha1.RouteParentStatus, 0, len(route.Spec.ParentRefs))
	for _, ref := range route.Spec.ParentRefs {
		v, err := resolveParent(ctx, r.Client, r.GatewayNamespace, route, ref)
		if err != nil {
			return ctrl.Result{}, err
		}
		if !v.managed {
			continue
		}
		ps := v1alpha1.RouteParentStatus{
			ParentRef:      ref,
			ControllerName: v1alpha1.SSHGatewayControllerName,
			Conditions:     findParentConditions(prevParents, ref),
		}
		if v.reason != "" {
			setSSHCondition(&ps.Conditions, route.Generation, v1alpha1.SSHConditionAccepted,
				metav1.ConditionFalse, v.reason, v.message)
			meta.RemoveStatusCondition(&ps.Conditions, v1alpha1.SSHConditionResolvedRefs)
			setExpiryCondition(&ps.Conditions, route.Generation, route, now)
			ours = append(ours, ps)
			continue
		}
		problem, nextExpiry, err := resolveRouteForGateway(ctx, r.Client, r.GatewayNamespace, route, v.gw, now, plans)
		if err != nil {
			return ctrl.Result{}, err
		}
		trackExpiry(nextExpiry)
		routeConditions(&ps.Conditions, route.Generation, problem)
		setExpiryCondition(&ps.Conditions, route.Generation, route, now)
		if meta.IsStatusConditionTrue(ps.Conditions, v1alpha1.SSHConditionAccepted) &&
			meta.IsStatusConditionTrue(ps.Conditions, v1alpha1.SSHConditionResolvedRefs) {
			ps.Endpoint = formatSSHEndpoint(primaryRouteUsername(route), v.gw.Status.Addresses)
		}
		ours = append(ours, ps)
	}

	route.Status.Parents = mergeParents(route.Status.Parents, ours)
	route.Status.Endpoint = primaryRouteEndpoint(route.Status.Parents)
	res := ctrl.Result{RequeueAfter: requeueDurationForExpiry(earliestExpiry, now)}
	if equality.Semantic.DeepEqual(orig.Status, route.Status) {
		return res, nil
	}
	if err := r.Status().Patch(ctx, route, client.MergeFrom(orig)); err != nil {
		return ctrl.Result{}, err
	}
	for _, ps := range ours {
		emitConditionTransitionEvents(r.Recorder, route, findParentConditions(prevParents, ps.ParentRef), ps.Conditions)
	}
	return res, nil
}

func ourParentStatuses(parents []v1alpha1.RouteParentStatus) []v1alpha1.RouteParentStatus {
	var out []v1alpha1.RouteParentStatus
	for _, p := range parents {
		if p.ControllerName == v1alpha1.SSHGatewayControllerName {
			out = append(out, p)
		}
	}
	return out
}

func findParentConditions(parents []v1alpha1.RouteParentStatus, ref v1alpha1.ParentReference) []metav1.Condition {
	for _, p := range parents {
		if equality.Semantic.DeepEqual(p.ParentRef, ref) {
			return slices.Clone(p.Conditions)
		}
	}
	return nil
}

func primaryRouteUsername(route *v1alpha1.SSHRoute) string {
	for _, rule := range route.Spec.Rules {
		if rule.Disabled {
			continue
		}
		for _, match := range rule.Matches {
			if u := strings.TrimSpace(match.Username); u != "" {
				return u
			}
		}
	}
	return ""
}

func primaryRouteEndpoint(parents []v1alpha1.RouteParentStatus) string {
	for _, p := range parents {
		if p.Endpoint != "" {
			return p.Endpoint
		}
	}
	return ""
}

// formatSSHEndpoint builds a standard ssh:// URI from a username and the
// gateway's published addresses (host:port), omitting :22 for the default port.
func formatSSHEndpoint(username string, addresses []string) string {
	if username == "" || len(addresses) == 0 {
		return ""
	}
	addr := strings.TrimSpace(addresses[0])
	if addr == "" {
		return ""
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Sprintf("ssh://%s@%s", username, addr)
	}
	if port == "" || port == "22" {
		if strings.Contains(host, ":") {
			return fmt.Sprintf("ssh://%s@[%s]", username, host)
		}
		return fmt.Sprintf("ssh://%s@%s", username, host)
	}
	return fmt.Sprintf("ssh://%s@%s", username, net.JoinHostPort(host, port))
}

// routeConditions sets the Accepted and ResolvedRefs conditions of a route
// attached to a gateway, given the problem the plan found with it, if any.
func routeConditions(conds *[]metav1.Condition, gen int64, problem sshgateway.Problem) {
	switch problem.Reason {
	case "":
		setSSHCondition(conds, gen, v1alpha1.SSHConditionAccepted, metav1.ConditionTrue,
			v1alpha1.SSHReasonAccepted, "the route is attached to the gateway")
		setSSHCondition(conds, gen, v1alpha1.SSHConditionResolvedRefs, metav1.ConditionTrue,
			v1alpha1.SSHReasonResolvedRefs, "the backends and their host keys resolve")
	case sshgateway.ReasonBackendNotFound,
		sshgateway.ReasonHostKeyNotFound,
		sshgateway.ReasonRefNotPermitted,
		sshgateway.ReasonAuthorizedKeysSourceNotFound:
		setSSHCondition(conds, gen, v1alpha1.SSHConditionAccepted, metav1.ConditionTrue,
			v1alpha1.SSHReasonAccepted, "the route is attached to the gateway")
		setSSHCondition(conds, gen, v1alpha1.SSHConditionResolvedRefs, metav1.ConditionFalse,
			problem.Reason, problem.Message)
	case sshgateway.ReasonDisabled, sshgateway.ReasonExpired:
		setSSHCondition(conds, gen, v1alpha1.SSHConditionAccepted, metav1.ConditionFalse,
			problem.Reason, problem.Message)
		meta.RemoveStatusCondition(conds, v1alpha1.SSHConditionResolvedRefs)
	default:
		setSSHCondition(conds, gen, v1alpha1.SSHConditionAccepted, metav1.ConditionFalse,
			problem.Reason, problem.Message)
		setSSHCondition(conds, gen, v1alpha1.SSHConditionResolvedRefs, metav1.ConditionTrue,
			v1alpha1.SSHReasonResolvedRefs, "the backends and their host keys resolve")
	}
}

func setExpiryCondition(conds *[]metav1.Condition, gen int64, route *v1alpha1.SSHRoute, now time.Time) {
	if route.Spec.ExpiresAt == nil {
		meta.RemoveStatusCondition(conds, v1alpha1.SSHConditionExpired)
		return
	}
	exp := route.Spec.ExpiresAt.UTC().Format(time.RFC3339)
	if !now.Before(route.Spec.ExpiresAt.Time) {
		setSSHCondition(conds, gen, v1alpha1.SSHConditionExpired, metav1.ConditionTrue,
			v1alpha1.SSHReasonExpired, fmt.Sprintf("the route expired at %s", exp))
		return
	}
	setSSHCondition(conds, gen, v1alpha1.SSHConditionExpired, metav1.ConditionFalse,
		v1alpha1.SSHReasonNotExpired, fmt.Sprintf("the route expires at %s", exp))
}

// mergeParents replaces the statuses this controller wrote with ours, keeping
// the ones written by other controllers.
func mergeParents(existing, ours []v1alpha1.RouteParentStatus) []v1alpha1.RouteParentStatus {
	out := make([]v1alpha1.RouteParentStatus, 0, len(existing)+len(ours))
	for _, p := range existing {
		if p.ControllerName != v1alpha1.SSHGatewayControllerName {
			out = append(out, p)
		}
	}
	return append(out, ours...)
}

// SetupWithManager watches the routes and everything they are planned from:
// gateways, classes, namespaces (for selectors), conflicting username siblings,
// backend Services and host key Secrets, authorizedKeysFrom ConfigMaps and
// Secrets, and SSHReferenceGrants.
func (r *SSHRouteReconciler) SetupWithManager(mgr ctrl.Manager) error {
	concurrency := r.MaxConcurrentReconciles
	if concurrency <= 0 {
		concurrency = defaultRouteConcurrency
	}
	c := mgr.GetClient()
	all := func(ctx context.Context, _ client.Object) []reconcile.Request {
		return routeRequests(ctx, c)
	}
	forGateway := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return routesForGateway(ctx, c, obj)
	}
	inNamespace := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return routesInNamespace(ctx, c, obj)
	}
	enqueueAll := func(q workqueue.TypedRateLimitingInterface[reconcile.Request], reqs []reconcile.Request) {
		for _, req := range reqs {
			q.Add(req)
		}
	}
	conflicts := handler.Funcs{
		CreateFunc: func(
			ctx context.Context,
			e event.CreateEvent,
			q workqueue.TypedRateLimitingInterface[reconcile.Request],
		) {
			enqueueAll(q, conflictingRoutes(ctx, c, e.Object))
		},
		UpdateFunc: func(
			ctx context.Context,
			e event.UpdateEvent,
			q workqueue.TypedRateLimitingInterface[reconcile.Request],
		) {
			enqueueAll(q, conflictingRoutes(ctx, c, e.ObjectOld, e.ObjectNew))
		},
		DeleteFunc: func(
			ctx context.Context,
			e event.DeleteEvent,
			q workqueue.TypedRateLimitingInterface[reconcile.Request],
		) {
			enqueueAll(q, conflictingRoutes(ctx, c, e.Object))
		},
		GenericFunc: func(
			ctx context.Context,
			e event.GenericEvent,
			q workqueue.TypedRateLimitingInterface[reconcile.Request],
		) {
			enqueueAll(q, conflictingRoutes(ctx, c, e.Object))
		},
	}
	backend := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return backendRequests(ctx, c, obj)
	}
	secretRoutes := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return secretRouteRequests(ctx, c, obj)
	}
	authKeysCM := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return authorizedKeysSourceRequests(ctx, c, obj)
	}
	refGrant := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return referenceGrantRequests(ctx, c, obj)
	}
	return ctrl.NewControllerManagedBy(mgr).
		Named("sshroute").
		WithOptions(controller.Options{MaxConcurrentReconciles: concurrency}).
		For(&v1alpha1.SSHRoute{}, builder.WithPredicates(generationOrDeletionPredicate())).
		Watches(&v1alpha1.SSHGateway{}, handler.EnqueueRequestsFromMapFunc(forGateway),
			builder.WithPredicates(routeRelevantGatewayPredicate(r.GatewayNamespace))).
		Watches(&v1alpha1.SSHGatewayClass{}, handler.EnqueueRequestsFromMapFunc(all),
			builder.WithPredicates(generationOrDeletionPredicate())).
		Watches(&v1alpha1.SSHRoute{}, conflicts,
			builder.WithPredicates(generationOrDeletionPredicate())).
		Watches(&corev1.Namespace{}, handler.EnqueueRequestsFromMapFunc(inNamespace),
			builder.WithPredicates(namespaceLabelsChangedPredicate())).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(backend),
			builder.WithPredicates(serviceSpecChangedPredicate())).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(secretRoutes),
			builder.WithPredicates(secretForRoutesPredicate())).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(authKeysCM),
			builder.WithPredicates(authorizedKeysConfigMapPredicate(r.GatewayNamespace))).
		Watches(&v1alpha1.SSHReferenceGrant{}, handler.EnqueueRequestsFromMapFunc(refGrant),
			builder.WithPredicates(referenceGrantSpecChangedPredicate())).
		Complete(r)
}
