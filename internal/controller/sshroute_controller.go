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
	"sigs.k8s.io/controller-runtime/pkg/source"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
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
	// WatchNamespace, when non-empty, enables single-namespace mode and disables
	// cluster-scoped SSHGatewayClass and Namespace watches.
	WatchNamespace string
	// LegacyClusterSecretRead enables reading labeled cross-namespace Secrets
	// for authorizedKeysFrom and legacy <service>-hostkey Secrets.
	LegacyClusterSecretRead bool
	// MaxConcurrentReconciles bounds parallel SSHRoute reconciles.
	MaxConcurrentReconciles int
	// StateCache is shared with SSHGatewayReconciler so gateway-level
	// MaxTotalConfigBytes rejections surface on SSHRoute status. Optional.
	StateCache *GatewayStateCache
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
	orig := &v1.SSHRoute{}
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
	refs := dedupeParentRefs(route.Spec.ParentRefs, r.GatewayNamespace)
	ours := make([]v1.RouteParentStatus, 0, len(refs))
	for _, ref := range refs {
		verdict, err := resolveParentScoped(ctx, r.Client, r.GatewayNamespace, r.WatchNamespace, route, ref)
		if err != nil {
			return ctrl.Result{}, err
		}
		if !verdict.managed {
			continue
		}
		ps := v1.RouteParentStatus{
			ParentRef:      ref,
			ControllerName: v1.SSHGatewayControllerName,
			Conditions:     findParentConditions(prevParents, ref),
		}
		if verdict.reason != "" {
			setSSHCondition(&ps.Conditions, route.Generation, v1.SSHConditionAccepted,
				metav1.ConditionFalse, verdict.reason, verdict.message)
			meta.RemoveStatusCondition(&ps.Conditions, v1.SSHConditionResolvedRefs)
			setExpiryCondition(&ps.Conditions, route.Generation, route, now)
			ours = append(ours, ps)
			continue
		}
		acceptProblem, refProblem, nextExpiry, err := resolveRouteForGatewayDetailed(
			ctx, r.Client, r.GatewayNamespace, r.WatchNamespace, r.LegacyClusterSecretRead, route, verdict.gw, now,
		)
		if err != nil {
			return ctrl.Result{}, err
		}
		if acceptProblem.Reason == "" && r.StateCache != nil {
			if sizeProb, overflow := r.StateCache.ConfigTooLargeProblem(verdict.gw.Name, req.NamespacedName); overflow {
				acceptProblem = sizeProb
			}
		}
		trackExpiry(nextExpiry)
		routeConditionsDetailed(&ps.Conditions, route.Generation, acceptProblem, refProblem)
		setExpiryCondition(&ps.Conditions, route.Generation, route, now)
		if meta.IsStatusConditionTrue(ps.Conditions, v1.SSHConditionAccepted) &&
			meta.IsStatusConditionTrue(ps.Conditions, v1.SSHConditionResolvedRefs) {
			ps.Endpoint = formatSSHEndpoint(primaryRouteUsername(route), verdict.gw.Status.Addresses)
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
		emitRouteConditionTransitionEvents(
			r.Recorder,
			route,
			ps.ParentRef.Name,
			findParentConditions(prevParents, ps.ParentRef),
			ps.Conditions,
		)
	}
	return res, nil
}

type parentRefKey struct {
	gateway     types.NamespacedName
	sectionName string
}

// dedupeParentRefs removes duplicate parentRefs targeting the same gateway and
// sectionName while preserving first-occurrence order.
func dedupeParentRefs(refs []v1.ParentReference, gatewayNamespace string) []v1.ParentReference {
	if len(refs) <= 1 {
		return refs
	}
	seen := make(map[parentRefKey]struct{}, len(refs))
	out := make([]v1.ParentReference, 0, len(refs))
	for _, ref := range refs {
		var section string
		if ref.SectionName != nil {
			section = *ref.SectionName
		}
		key := parentRefKey{
			gateway:     parentGateway(ref, gatewayNamespace),
			sectionName: section,
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, ref)
	}
	return out
}

func ourParentStatuses(parents []v1.RouteParentStatus) []v1.RouteParentStatus {
	var out []v1.RouteParentStatus
	for _, p := range parents {
		if p.ControllerName == v1.SSHGatewayControllerName {
			out = append(out, p)
		}
	}
	return out
}

func findParentConditions(parents []v1.RouteParentStatus, ref v1.ParentReference) []metav1.Condition {
	for _, p := range parents {
		if equality.Semantic.DeepEqual(p.ParentRef, ref) {
			return slices.Clone(p.Conditions)
		}
	}
	return nil
}

func primaryRouteUsername(route *v1.SSHRoute) string {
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

func primaryRouteEndpoint(parents []v1.RouteParentStatus) string {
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

// routeConditionsDetailed sets the Accepted and ResolvedRefs conditions
// independently across all active rules so an acceptance failure on one rule
// cannot mask a backend or reference resolution failure on another.
func routeConditionsDetailed(conds *[]metav1.Condition, gen int64, acceptProblem, refProblem sshgateway.Problem) {
	if acceptProblem.Reason == sshgateway.ReasonDisabled || acceptProblem.Reason == sshgateway.ReasonExpired {
		setSSHCondition(conds, gen, v1.SSHConditionAccepted, metav1.ConditionFalse,
			acceptProblem.Reason, acceptProblem.Message)
		meta.RemoveStatusCondition(conds, v1.SSHConditionResolvedRefs)
		return
	}
	if acceptProblem.Reason == "" {
		setSSHCondition(conds, gen, v1.SSHConditionAccepted, metav1.ConditionTrue,
			v1.SSHReasonAccepted, "the route is attached to the gateway")
	} else {
		setSSHCondition(conds, gen, v1.SSHConditionAccepted, metav1.ConditionFalse,
			acceptProblem.Reason, acceptProblem.Message)
	}
	if refProblem.Reason == "" {
		setSSHCondition(conds, gen, v1.SSHConditionResolvedRefs, metav1.ConditionTrue,
			v1.SSHReasonResolvedRefs, "the backends and their host keys resolve")
	} else {
		setSSHCondition(conds, gen, v1.SSHConditionResolvedRefs, metav1.ConditionFalse,
			refProblem.Reason, refProblem.Message)
	}
}

func setExpiryCondition(conds *[]metav1.Condition, gen int64, route *v1.SSHRoute, now time.Time) {
	if route.Spec.ExpiresAt == nil {
		meta.RemoveStatusCondition(conds, v1.SSHConditionExpired)
		return
	}
	exp := route.Spec.ExpiresAt.UTC().Format(time.RFC3339)
	if !now.Before(route.Spec.ExpiresAt.Time) {
		setSSHCondition(conds, gen, v1.SSHConditionExpired, metav1.ConditionTrue,
			v1.SSHReasonExpired, fmt.Sprintf("the route expired at %s", exp))
		return
	}
	setSSHCondition(conds, gen, v1.SSHConditionExpired, metav1.ConditionFalse,
		v1.SSHReasonNotExpired, fmt.Sprintf("the route expires at %s", exp))
}

// mergeParents replaces the statuses this controller wrote with ours, keeping
// the ones written by other controllers.
func mergeParents(existing, ours []v1.RouteParentStatus) []v1.RouteParentStatus {
	out := make([]v1.RouteParentStatus, 0, len(existing)+len(ours))
	for _, p := range existing {
		if p.ControllerName != v1.SSHGatewayControllerName {
			out = append(out, p)
		}
	}
	return append(out, ours...)
}

func routeMultiObjectHandler(
	mapFn func(context.Context, ...client.Object) []reconcile.Request,
) handler.EventHandler {
	enqueue := func(q workqueue.TypedRateLimitingInterface[reconcile.Request], reqs []reconcile.Request) {
		for _, req := range reqs {
			q.Add(req)
		}
	}
	return handler.Funcs{
		CreateFunc: func(ctx context.Context, ev event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, mapFn(ctx, ev.Object))
		},
		UpdateFunc: func(ctx context.Context, ev event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, mapFn(ctx, ev.ObjectOld, ev.ObjectNew))
		},
		DeleteFunc: func(ctx context.Context, ev event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, mapFn(ctx, ev.Object))
		},
		GenericFunc: func(ctx context.Context, ev event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, mapFn(ctx, ev.Object))
		},
	}
}

func routeNamespaceWatchHandler(c client.Reader, gwNS string) handler.EventHandler {
	enqueue := func(q workqueue.TypedRateLimitingInterface[reconcile.Request], reqs []reconcile.Request) {
		for _, req := range reqs {
			q.Add(req)
		}
	}
	return handler.Funcs{
		CreateFunc: func(ctx context.Context, ev event.CreateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, routesForNamespaceUpdate(ctx, c, gwNS, nil, ev.Object))
		},
		UpdateFunc: func(ctx context.Context, ev event.UpdateEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, routesForNamespaceUpdate(ctx, c, gwNS, ev.ObjectOld, ev.ObjectNew))
		},
		DeleteFunc: func(ctx context.Context, ev event.DeleteEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, routesForNamespaceUpdate(ctx, c, gwNS, ev.Object, nil))
		},
		GenericFunc: func(ctx context.Context, ev event.GenericEvent, q workqueue.TypedRateLimitingInterface[reconcile.Request]) {
			enqueue(q, routesForNamespaceUpdate(ctx, c, gwNS, nil, ev.Object))
		},
	}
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
	forGateway := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return routesForGateway(ctx, c, obj)
	}
	forClass := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return routesForClass(ctx, c, r.GatewayNamespace, obj)
	}
	conflicts := routeMultiObjectHandler(func(ctx context.Context, objs ...client.Object) []reconcile.Request {
		return conflictingRoutesForGatewayNS(ctx, c, r.GatewayNamespace, objs...)
	})
	backend := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return backendRequestsForGatewayNS(ctx, c, r.GatewayNamespace, obj)
	}
	secretRoutes := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return secretRouteRequests(ctx, c, r.GatewayNamespace, obj)
	}
	authKeysCM := func(ctx context.Context, obj client.Object) []reconcile.Request {
		return configMapRouteRequests(ctx, c, r.GatewayNamespace, obj)
	}
	refGrant := routeMultiObjectHandler(func(ctx context.Context, objs ...client.Object) []reconcile.Request {
		return referenceGrantRequestsObjects(ctx, c, r.GatewayNamespace, objs...)
	})

	b := ctrl.NewControllerManagedBy(mgr).
		Named("sshroute").
		WithOptions(controller.Options{MaxConcurrentReconciles: concurrency}).
		For(&v1.SSHRoute{}, builder.WithPredicates(generationOrDeletionPredicate())).
		Watches(&v1.SSHGateway{}, handler.EnqueueRequestsFromMapFunc(forGateway),
			builder.WithPredicates(routeRelevantGatewayPredicate(r.GatewayNamespace))).
		Watches(&v1.SSHRoute{}, conflicts,
			builder.WithPredicates(generationOrDeletionPredicate())).
		Watches(&corev1.Service{}, handler.EnqueueRequestsFromMapFunc(backend),
			builder.WithPredicates(serviceSpecChangedPredicate())).
		Watches(&corev1.Secret{}, handler.EnqueueRequestsFromMapFunc(secretRoutes),
			builder.WithPredicates(secretForRoutesPredicate())).
		Watches(&corev1.ConfigMap{}, handler.EnqueueRequestsFromMapFunc(authKeysCM),
			builder.WithPredicates(authorizedKeysConfigMapPredicate(r.GatewayNamespace))).
		Watches(&v1.SSHReferenceGrant{}, refGrant,
			builder.WithPredicates(referenceGrantSpecChangedPredicate()))
	if r.StateCache != nil && r.StateCache.RouteEvents() != nil {
		b = b.WatchesRawSource(source.Channel(r.StateCache.RouteEvents(), &handler.EnqueueRequestForObject{}))
	}
	if r.WatchNamespace == "" {
		b = b.
			Watches(&v1.SSHGatewayClass{}, handler.EnqueueRequestsFromMapFunc(forClass),
				builder.WithPredicates(generationOrDeletionPredicate())).
			Watches(&corev1.Namespace{}, routeNamespaceWatchHandler(c, r.GatewayNamespace),
				builder.WithPredicates(namespaceLabelsChangedPredicate()))
	}
	return b.Complete(r)
}
