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
	"math"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	logf "sigs.k8s.io/controller-runtime/pkg/log"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

// Gateways and routes are planned together. The configuration of a gateway is
// the routes attached to it, and the status of a route is the plan's verdict on it,
// so both controllers run the same functions over the same cluster state.

const (
	hostKeySecretSuffix  = "-hostkey"
	kindSSHRoute         = "SSHRoute"
	kindService          = "Service"
	kindConfigMap        = "ConfigMap"
	kindSecret           = "Secret"
	expiryRequeueCushion = 100 * time.Millisecond

	secretAuthKeysNotFoundMsg = "authorizedKeysFrom source not found or missing key"
	msgGatewayNamespaceOnly   = "SSHGateways are served in the gateway namespace only"
)

func sshpiperIdentityKeyPath() string {
	return sshpiperIdentityDir + "/" + sshgateway.SSHIdentityPrivateKeyKey
}

// parentVerdict is what one parentRef of an SSHRoute means for the route.
type parentVerdict struct {
	gateway types.NamespacedName
	// managed is false when the parent is not an SSHGateway of this controller.
	managed bool
	// gw is the SSHGateway the parent names, once it is found.
	gw *v1.SSHGateway
	// reason and message say why the route does not attach; empty when it does.
	reason  string
	message string
}

type resolvedBackend struct {
	addr         string
	hostKey      ssh.PublicKey
	externalName bool
	svcDep       depState
	hasSecretDep bool
	secDep       depState
}

type resolvedAuthKeys struct {
	keySet    sshgateway.AuthorizedKeySet
	sourceErr string
	parseErr  string
	dep       depState
}

type admittedNS struct {
	admitted bool
	dep      depState
}

type gatewayPlanResult struct {
	plan              sshgateway.Plan
	nextExpiry        time.Time
	backendNamespaces []string
}

// parentGateway is the SSHGateway a parentRef names. Gateways live in the
// gateway namespace, which is the default.
func parentGateway(ref v1.ParentReference, gatewayNamespace string) types.NamespacedName {
	ns := gatewayNamespace
	if ref.Namespace != nil {
		ns = *ref.Namespace
	}
	return types.NamespacedName{Namespace: ns, Name: ref.Name}
}

func backendNamespace(routeNS string, ref v1.SSHBackendRef) string {
	if ref.Namespace != nil && *ref.Namespace != "" {
		return *ref.Namespace
	}
	return routeNS
}

// validateAllowedRoutes validates the listener's allowedRoutes.namespaces.selector
// configuration, returning the compiled selector when From is Selector.
func validateAllowedRoutes(listener v1.SSHListener) (labels.Selector, error) {
	if listener.AllowedRoutes == nil || listener.AllowedRoutes.Namespaces == nil {
		return nil, nil
	}
	namespaces := listener.AllowedRoutes.Namespaces
	if namespaces.From != v1.RouteNamespacesSelector {
		return nil, nil
	}
	if namespaces.Selector == nil {
		return nil, fmt.Errorf("allowedRoutes.namespaces.selector is required when from is Selector")
	}
	sel, err := metav1.LabelSelectorAsSelector(namespaces.Selector)
	if err != nil {
		return nil, fmt.Errorf("invalid allowedRoutes.namespaces.selector: %w", err)
	}
	return sel, nil
}

// resolveParent works out whether route may attach to the gateway ref names.
func resolveParent(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	route *v1.SSHRoute,
	ref v1.ParentReference,
) (parentVerdict, error) {
	return resolveParentScoped(ctx, c, gatewayNamespace, "", route, ref)
}

// resolveParentScoped works out whether route may attach to the gateway ref
// names, respecting single-namespace mode when watchNamespace is non-empty.
func resolveParentScoped(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	route *v1.SSHRoute,
	ref v1.ParentReference,
) (parentVerdict, error) {
	verdict := parentVerdict{gateway: parentGateway(ref, gatewayNamespace), managed: true}
	if watchNamespace != "" && verdict.gateway.Namespace != gatewayNamespace {
		verdict.reason = v1.SSHReasonNoMatchingParent
		verdict.message = msgGatewayNamespaceOnly
		return verdict, nil
	}
	gw := &v1.SSHGateway{}
	if err := c.Get(ctx, verdict.gateway, gw); err != nil {
		if apierrors.IsNotFound(err) {
			verdict.reason, verdict.message = v1.SSHReasonNoMatchingParent, "the SSHGateway does not exist"
			return verdict, nil
		}
		return parentVerdict{}, err
	}
	ours, err := ownsClassScoped(ctx, c, watchNamespace, gw.Spec.GatewayClassName)
	if err != nil {
		return parentVerdict{}, err
	}
	if !ours {
		return parentVerdict{}, nil
	}
	verdict.gw = gw
	if gw.Namespace != gatewayNamespace {
		verdict.reason = v1.SSHReasonNoMatchingParent
		verdict.message = msgGatewayNamespaceOnly
		return verdict, nil
	}
	if acc := meta.FindStatusCondition(gw.Status.Conditions, v1.SSHConditionAccepted); acc != nil &&
		acc.Status == metav1.ConditionFalse {
		verdict.reason = v1.SSHReasonParentNotAccepted
		if acc.Message != "" {
			verdict.message = fmt.Sprintf("the parent SSHGateway is not accepted: %s", acc.Message)
		} else {
			verdict.message = "the parent SSHGateway is not accepted"
		}
		return verdict, nil
	}
	if len(gw.Spec.Listeners) == 0 {
		verdict.reason, verdict.message = v1.SSHReasonNoMatchingParent, "the SSHGateway has no listener"
		return verdict, nil
	}
	listener := gw.Spec.Listeners[0]
	if ref.SectionName != nil && *ref.SectionName != listener.Name {
		verdict.reason = v1.SSHReasonNoMatchingParent
		verdict.message = fmt.Sprintf("the SSHGateway has no listener %q", *ref.SectionName)
		return verdict, nil
	}
	if watchNamespace != "" &&
		listener.AllowedRoutes != nil &&
		listener.AllowedRoutes.Namespaces != nil &&
		listener.AllowedRoutes.Namespaces.From == v1.RouteNamespacesSelector {
		verdict.reason = v1.SSHReasonNotAllowedByListeners
		verdict.message = "allowedRoutes.namespaces.from=Selector is not supported in single-namespace mode"
		return verdict, nil
	}
	ok, err := admits(ctx, c, listener, gw.Namespace, route.Namespace)
	if err != nil {
		return parentVerdict{}, err
	}
	if !ok {
		verdict.reason = v1.SSHReasonNotAllowedByListeners
		verdict.message = fmt.Sprintf("the listener does not admit routes from namespace %q", route.Namespace)
	}
	return verdict, nil
}

// admits reports whether listener accepts routes from routeNS to a gateway in
// gwNS. The default is Same: only routes of the gateway's namespace.
func admits(ctx context.Context, c client.Reader, listener v1.SSHListener, gwNS, routeNS string) (bool, error) {
	return admitsCached(ctx, c, listener, gwNS, routeNS, "", nil, nil, nil, nil)
}

func admitsCached(
	ctx context.Context,
	c client.Reader,
	listener v1.SSHListener,
	gwNS, routeNS, watchNamespace string,
	parsedSelector labels.Selector,
	nsCache map[string]admittedNS,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) (bool, error) {
	if listener.AllowedRoutes == nil || listener.AllowedRoutes.Namespaces == nil {
		return routeNS == gwNS, nil
	}
	namespaces := listener.AllowedRoutes.Namespaces
	switch namespaces.From {
	case v1.RouteNamespacesAll:
		return true, nil
	case v1.RouteNamespacesSelector:
		if watchNamespace != "" || namespaces.Selector == nil {
			return false, nil
		}
		nsKey := types.NamespacedName{Name: routeNS}
		if nsCache != nil {
			if cached, ok := nsCache[routeNS]; ok {
				depRec.add(depKindNamespace, nsKey, cached.dep)
				return cached.admitted, nil
			}
		}
		selector := parsedSelector
		if selector == nil {
			var err error
			selector, err = metav1.LabelSelectorAsSelector(namespaces.Selector)
			if err != nil {
				return false, nil
			}
		}
		ns := &corev1.Namespace{}
		if err := c.Get(ctx, nsKey, ns); err != nil {
			if apierrors.IsNotFound(err) {
				st := depState{missing: true}
				if depCache != nil {
					depCache.namespaces[routeNS] = st
				}
				if nsCache != nil {
					nsCache[routeNS] = admittedNS{admitted: false, dep: st}
				}
				depRec.add(depKindNamespace, nsKey, st)
				return false, nil
			}
			return false, err
		}
		st := depState{rv: ns.ResourceVersion}
		matched := selector.Matches(labels.Set(ns.Labels))
		if depCache != nil {
			depCache.namespaces[routeNS] = st
		}
		if nsCache != nil {
			nsCache[routeNS] = admittedNS{admitted: matched, dep: st}
		}
		depRec.add(depKindNamespace, nsKey, st)
		return matched, nil
	default:
		return routeNS == gwNS, nil
	}
}

// ownsClass reports whether the SSHGatewayClass named class is served by this
// controller. An empty class name defaults to this controller; a missing named
// class is not ours.
func ownsClass(ctx context.Context, c client.Reader, class string) (bool, error) {
	if class == "" {
		return true, nil
	}
	sc := &v1.SSHGatewayClass{}
	if err := c.Get(ctx, types.NamespacedName{Name: class}, sc); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	return sc.Spec.ControllerName == v1.SSHGatewayControllerName, nil
}

// ownsClassScoped skips cluster-scoped SSHGatewayClass lookups in
// single-namespace mode (watchNamespace != "").
func ownsClassScoped(ctx context.Context, c client.Reader, watchNamespace, class string) (bool, error) {
	if watchNamespace != "" {
		return true, nil
	}
	return ownsClass(ctx, c, class)
}

func routeExpiryState(route *v1.SSHRoute, now time.Time) (expired bool, expiredAt, nextExpiry time.Time) {
	if route.Spec.ExpiresAt == nil {
		return false, time.Time{}, time.Time{}
	}
	exp := route.Spec.ExpiresAt.Time
	if !now.Before(exp) {
		return true, exp, time.Time{}
	}
	return false, time.Time{}, exp
}

func requeueDurationForExpiry(expiry, now time.Time) time.Duration {
	if expiry.IsZero() {
		return 0
	}
	if !now.Before(expiry) {
		return expiryRequeueCushion
	}
	const maxRequeue = time.Duration(math.MaxInt64) - expiryRequeueCushion
	d := expiry.Sub(now)
	if d >= maxRequeue {
		return maxRequeue
	}
	return d + expiryRequeueCushion
}

func isUnresolvedReason(reason string) bool {
	switch reason {
	case sshgateway.ReasonBackendNotFound,
		sshgateway.ReasonHostKeyNotFound,
		sshgateway.ReasonRefNotPermitted,
		sshgateway.ReasonAuthorizedKeysSourceNotFound:
		return true
	default:
		return false
	}
}

func reasonReservesUsername(reason string) bool {
	switch reason {
	case sshgateway.ReasonDisabled,
		sshgateway.ReasonBackendNotFound,
		sshgateway.ReasonHostKeyNotFound,
		sshgateway.ReasonAuthorizedKeysSourceNotFound:
		return true
	default:
		return false
	}
}

func usernameOnlyRules(route *v1.SSHRoute) []sshgateway.Rule {
	if len(route.Spec.Rules) == 0 {
		return nil
	}
	rules := make([]sshgateway.Rule, 0, len(route.Spec.Rules))
	for i := range route.Spec.Rules {
		r := &route.Spec.Rules[i]
		if len(r.Matches) == 0 {
			continue
		}
		users := make([]string, 0, len(r.Matches))
		for _, m := range r.Matches {
			users = append(users, m.Username)
		}
		rules = append(rules, sshgateway.Rule{
			Disabled:  r.Disabled,
			Usernames: users,
		})
	}
	return rules
}

// planSSHGateway plans the configuration of gw from the SSHRoutes attached to
// it without cross-reconcile caching.
func planSSHGateway(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	gw *v1.SSHGateway,
	now time.Time,
) (gatewayPlanResult, error) {
	return planSSHGatewayWithCache(ctx, c, gatewayNamespace, "", gw, now, nil)
}

// planSSHGatewayWithCache plans the configuration of gw from its attached
// SSHRoutes, reusing resolved per-route state from stateCache whenever a route
// and all of its recorded dependencies retain identical ResourceVersions.
func planSSHGatewayWithCache(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	gw *v1.SSHGateway,
	now time.Time,
	stateCache *GatewayStateCache,
) (gatewayPlanResult, error) {
	keyPath := sshpiperIdentityKeyPath()
	if len(gw.Spec.Listeners) == 0 {
		return gatewayPlanResult{
			plan: sshgateway.Build(keyPath, nil),
		}, nil
	}
	gwKey := client.ObjectKeyFromObject(gw)
	routes := &v1.SSHRouteList{}
	if err := c.List(ctx, routes, client.MatchingFields{indexRouteParent: gwKey.String()}); err != nil {
		return gatewayPlanResult{}, err
	}

	listener := gw.Spec.Listeners[0]
	parsedSelector, err := validateAllowedRoutes(listener)
	if err != nil {
		return gatewayPlanResult{
			plan: sshgateway.Build(keyPath, nil),
		}, nil
	}

	var gwState *gatewayCachedState
	var depCache *depLookupCache
	var scanGen uint64
	dirty := true
	if stateCache != nil {
		gwState = stateCache.getOrCreateGateway(gw.Name)
		gwState.mu.Lock()
		defer gwState.mu.Unlock()

		sig := listenerSignature(gatewayNamespace, listener)
		if gwState.listenerSig != sig {
			gwState.listenerSig = sig
			clear(gwState.routes)
			gwState.hasLastPlan = false
		}
		gwState.scanGen++
		scanGen = gwState.scanGen
		depCache = newDepLookupCache(len(routes.Items))
		dirty = !gwState.hasLastPlan
	}

	memo := routePlanMemo{
		c:                c,
		gatewayNamespace: gatewayNamespace,
		watchNamespace:   watchNamespace,
		gwNamespace:      gw.Namespace,
		now:              now,
		listener:         listener,
		parsedSelector:   parsedSelector,
		gwState:          gwState,
		depCache:         depCache,
		scanGen:          scanGen,
		nsCache:          make(map[string]admittedNS, 16),
		backendCache:     make(map[string]resolvedBackend, min(len(routes.Items), 256)),
		grantCache:       make(map[string][]v1.SSHReferenceGrant),
		policyCache:      make(map[string][]v1.SSHAccessPolicy),
		authKeysCache:    make(map[string]resolvedAuthKeys),
	}
	attached := make([]sshgateway.Route, 0, len(routes.Items))
	var nextExpiry time.Time
	cachedCount := 0

	for i := range routes.Items {
		route := &routes.Items[i]
		if !routeMatchesGateway(route, gatewayNamespace, gwKey, listener.Name) {
			continue
		}
		expired, expiredAt, futureExp := routeExpiryState(route, now)
		nextExpiry = earlierNonZeroTime(nextExpiry, futureExp)

		gwRoute, polExpiry, admitted, cacheHit, cached, routeErr := memo.resolveOrCacheGatewayRoute(
			ctx, route, expired, expiredAt,
		)
		if routeErr != nil {
			return gatewayPlanResult{}, routeErr
		}
		nextExpiry = earlierNonZeroTime(nextExpiry, polExpiry)
		if !cacheHit {
			dirty = true
		}
		if cached {
			cachedCount++
		}
		if admitted {
			attached = append(attached, gwRoute)
		}
	}

	if gwState != nil {
		if sweepStaleCachedRoutes(gwState, scanGen, cachedCount) {
			dirty = true
		}
		if !dirty && gwState.hasLastPlan {
			res := gwState.lastPlan
			res.nextExpiry = nextExpiry
			return res, nil
		}
	}

	plan := sshgateway.Build(keyPath, attached)
	backendNS := collectAcceptedBackendNamespaces(attached, plan)
	res := gatewayPlanResult{
		plan:              plan,
		nextExpiry:        nextExpiry,
		backendNamespaces: backendNS,
	}
	if gwState != nil {
		gwState.lastPlan = res
		gwState.hasLastPlan = true
	}
	return res, nil
}

type routePlanMemo struct {
	c                client.Reader
	gatewayNamespace string
	watchNamespace   string
	gwNamespace      string
	now              time.Time
	listener         v1.SSHListener
	parsedSelector   labels.Selector
	gwState          *gatewayCachedState
	depCache         *depLookupCache
	scanGen          uint64
	nsCache          map[string]admittedNS
	backendCache     map[string]resolvedBackend
	grantCache       map[string][]v1.SSHReferenceGrant
	policyCache      map[string][]v1.SSHAccessPolicy
	authKeysCache    map[string]resolvedAuthKeys
}

func (m *routePlanMemo) resolveOrCacheGatewayRoute(
	ctx context.Context,
	route *v1.SSHRoute,
	expired bool,
	expiredAt time.Time,
) (gwRoute sshgateway.Route, policyNextExpiry time.Time, admitted, cacheHit, cached bool, err error) {
	routeKey := client.ObjectKeyFromObject(route)
	if m.gwState != nil && route.ResourceVersion != "" {
		if entry, ok := m.gwState.routes[routeKey]; ok &&
			entry.routeRV == route.ResourceVersion &&
			entry.routeGeneration == route.Generation &&
			entry.expired == expired &&
			(entry.policyNextExpiry.IsZero() || m.now.Before(entry.policyNextExpiry)) {
			unchanged, depErr := m.depCache.checkDepsUnchanged(
				ctx, m.c, m.gatewayNamespace, m.watchNamespace, entry.deps, m.grantCache, m.policyCache,
			)
			if depErr != nil {
				return sshgateway.Route{}, time.Time{}, false, false, false, depErr
			}
			if unchanged {
				entry.scanGen = m.scanGen
				m.gwState.routes[routeKey] = entry
				return entry.gwRoute, entry.policyNextExpiry, entry.admitted, true, true, nil
			}
		}
	}

	var depRec *routeDepRecorder
	if m.gwState != nil {
		depRec = &routeDepRecorder{}
	}
	admitted, err = admitsCached(
		ctx, m.c, m.listener, m.gwNamespace, route.Namespace, m.watchNamespace,
		m.parsedSelector, m.nsCache, m.depCache, depRec,
	)
	if err != nil {
		return sshgateway.Route{}, time.Time{}, false, false, false, err
	}

	if admitted {
		gwRoute, policyNextExpiry, err = buildGatewayRoute(
			ctx, m.c, m.gatewayNamespace, m.watchNamespace, route, expired, expiredAt, m.now, true,
			m.backendCache, m.grantCache, m.policyCache, m.authKeysCache, m.depCache, depRec,
		)
		if err != nil {
			return sshgateway.Route{}, time.Time{}, false, false, false, err
		}
	}

	if m.gwState != nil {
		if route.ResourceVersion != "" && !depRec.uncacheable {
			m.gwState.routes[routeKey] = cachedRouteEntry{
				routeRV:          route.ResourceVersion,
				routeGeneration:  route.Generation,
				expired:          expired,
				policyNextExpiry: policyNextExpiry,
				admitted:         admitted,
				gwRoute:          gwRoute,
				deps:             depRec.deps,
				scanGen:          m.scanGen,
			}
			cached = true
		} else {
			delete(m.gwState.routes, routeKey)
		}
	}
	return gwRoute, policyNextExpiry, admitted, false, cached, nil
}

func sweepStaleCachedRoutes(gwState *gatewayCachedState, scanGen uint64, cachedCount int) bool {
	if len(gwState.routes) <= cachedCount {
		return false
	}
	removed := false
	for k, entry := range gwState.routes {
		if entry.scanGen != scanGen {
			delete(gwState.routes, k)
			removed = true
		}
	}
	return removed
}

func buildGatewayRoute(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	route *v1.SSHRoute,
	expired bool,
	expiredAt, now time.Time,
	includePolicies bool,
	backendCache map[string]resolvedBackend,
	grantCache map[string][]v1.SSHReferenceGrant,
	policyCache map[string][]v1.SSHAccessPolicy,
	authKeysCache map[string]resolvedAuthKeys,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) (sshgateway.Route, time.Time, error) {
	gwRoute := sshgateway.Route{
		Namespace: route.Namespace,
		Name:      route.Name,
		Created:   route.CreationTimestamp.Time,
		Disabled:  route.Spec.Disabled,
		Expired:   expired,
		ExpiredAt: expiredAt,
	}
	if expired {
		return gwRoute, time.Time{}, nil
	}
	if route.Spec.Disabled {
		// Preserve syntactically valid usernames so disabled older routes reserve
		// their usernames without emitting active pipes or probing backends.
		gwRoute.Rules = usernameOnlyRules(route)
		return gwRoute, time.Time{}, nil
	}
	rules, _, policyNextExpiry, err := resolveRulesDetailed(
		ctx, c, gatewayNamespace, watchNamespace, route, now, includePolicies,
		backendCache, grantCache, policyCache, authKeysCache, depCache, depRec,
	)
	if err != nil {
		return sshgateway.Route{}, time.Time{}, err
	}
	gwRoute.Rules = rules
	return gwRoute, policyNextExpiry, nil
}

func collectAcceptedBackendNamespaces(routes []sshgateway.Route, plan sshgateway.Plan) []string {
	seenNS := make(map[string]struct{})
	for i := range routes {
		route := &routes[i]
		if _, rejected := plan.Problems[route.Namespace+"/"+route.Name]; rejected {
			continue
		}
		for j := range route.Rules {
			rule := &route.Rules[j]
			if rule.Disabled || rule.BackendRef == "" {
				continue
			}
			if ns, _, ok := strings.Cut(rule.BackendRef, "/"); ok && ns != "" {
				seenNS[ns] = struct{}{}
			}
		}
	}
	if len(seenNS) == 0 {
		return nil
	}
	outNS := make([]string, 0, len(seenNS))
	for ns := range seenNS {
		outNS = append(outNS, ns)
	}
	slices.Sort(outNS)
	return outNS
}

func routeMatchesGateway(route *v1.SSHRoute, gatewayNamespace string, gwKey types.NamespacedName, listenerName string) bool {
	if !route.DeletionTimestamp.IsZero() {
		return false
	}
	for _, ref := range route.Spec.ParentRefs {
		if parentGateway(ref, gatewayNamespace) != gwKey {
			continue
		}
		if ref.SectionName == nil || *ref.SectionName == listenerName {
			return true
		}
	}
	return false
}

// resolveRouteForGateway returns the primary problem for route on an admitted
// gateway using O(1) username-indexed conflict resolution (never calling full
// planSSHGateway).
//
//nolint:unparam // kept for compatibility with callers passing an optional plan cache
func resolveRouteForGateway(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	route *v1.SSHRoute,
	gw *v1.SSHGateway,
	now time.Time,
	_ map[types.NamespacedName]sshgateway.Plan,
) (sshgateway.Problem, time.Time, error) {
	acceptProb, refProb, nextExpiry, err := resolveRouteForGatewayDetailed(
		ctx, c, gatewayNamespace, "", route, gw, now,
	)
	if err != nil {
		return sshgateway.Problem{}, time.Time{}, err
	}
	if acceptProb.Reason == sshgateway.ReasonDisabled || acceptProb.Reason == sshgateway.ReasonExpired {
		return acceptProb, nextExpiry, nil
	}
	if refProb.Reason != "" {
		return refProb, nextExpiry, nil
	}
	return acceptProb, nextExpiry, nil
}

// resolveRouteForGatewayDetailed independently evaluates acceptance and
// reference-resolution problems across all active rules of route, then resolves
// cross-route username conflicts in O(k) over the route's username connected
// component via indexRouteUsername (never listing all routes on the gateway).
func resolveRouteForGatewayDetailed(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	route *v1.SSHRoute,
	gw *v1.SSHGateway,
	now time.Time,
) (sshgateway.Problem, sshgateway.Problem, time.Time, error) {
	expired, expiredAt, nextExpiry := routeExpiryState(route, now)
	if route.Spec.Disabled {
		return sshgateway.Problem{Reason: sshgateway.ReasonDisabled, Message: "the route is disabled"},
			sshgateway.Problem{}, nextExpiry, nil
	}
	if expired {
		msg := "the route has expired"
		if !expiredAt.IsZero() {
			msg = fmt.Sprintf("the route expired at %s", expiredAt.UTC().Format(time.RFC3339))
		}
		return sshgateway.Problem{Reason: sshgateway.ReasonExpired, Message: msg},
			sshgateway.Problem{}, nextExpiry, nil
	}
	if len(route.Spec.Rules) == 0 {
		return sshgateway.Problem{Reason: sshgateway.ReasonInvalid, Message: "the route has no rules"},
			sshgateway.Problem{}, nextExpiry, nil
	}

	rules, extNames, _, err := resolveRulesDetailed(
		ctx, c, gatewayNamespace, watchNamespace, route, now, false, nil, nil, nil, nil, nil, nil,
	)
	if err != nil {
		return sshgateway.Problem{}, sshgateway.Problem{}, time.Time{}, err
	}
	hasActive := false
	for i := range rules {
		if !rules[i].Disabled {
			hasActive = true
			break
		}
	}
	if !hasActive {
		return sshgateway.Problem{Reason: sshgateway.ReasonDisabled, Message: "all rules in the route are disabled"},
			sshgateway.Problem{}, nextExpiry, nil
	}

	acceptProb, refProb := evaluateRouteProblems(route, rules, extNames)
	if acceptProb.Reason == "" {
		if refProb.Reason == "" {
			gwRoute := sshgateway.Route{
				Namespace: route.Namespace,
				Name:      route.Name,
				Created:   route.CreationTimestamp.Time,
				Rules:     rules,
			}
			if p, bad := sshgateway.ValidateRoute(gwRoute); bad {
				if isUnresolvedReason(p.Reason) {
					refProb = p
				} else {
					acceptProb = p
				}
			}
		} else {
			// Also validate resolved active rules individually so a multi-rule
			// route with one unresolved backend still surfaces per-pipe size or
			// address acceptance failures on its other rules.
			for i := range rules {
				if rules[i].Disabled || evaluateRuleRefProblem(&rules[i], extNames[i]).Reason != "" {
					continue
				}
				single := sshgateway.Route{
					Namespace: route.Namespace,
					Name:      route.Name,
					Created:   route.CreationTimestamp.Time,
					Rules:     []sshgateway.Rule{rules[i]},
				}
				if p, bad := sshgateway.ValidateRoute(single); bad && !isUnresolvedReason(p.Reason) {
					acceptProb = p
					break
				}
			}
		}
	}

	if acceptProb.Reason == "" {
		conflictProb, contenderExpiry, err := checkUsernameConflictO1(
			ctx, c, gatewayNamespace, watchNamespace, route, rules, gw, now,
		)
		if err != nil {
			return sshgateway.Problem{}, sshgateway.Problem{}, time.Time{}, err
		}
		if !contenderExpiry.IsZero() && (nextExpiry.IsZero() || contenderExpiry.Before(nextExpiry)) {
			nextExpiry = contenderExpiry
		}
		if conflictProb.Reason != "" {
			acceptProb = conflictProb
		}
	}

	return acceptProb, refProb, nextExpiry, nil
}

func evaluateRouteProblems(
	route *v1.SSHRoute,
	rules []sshgateway.Rule,
	extNames map[int]string,
) (sshgateway.Problem, sshgateway.Problem) {
	var acceptProb, refProb sshgateway.Problem
	seenUsers := make(map[string]bool, len(rules))

	for i := range rules {
		rule := &rules[i]
		if rule.Disabled {
			continue
		}
		if refProb.Reason == "" {
			refProb = evaluateRuleRefProblem(rule, extNames[i])
		}
		if acceptProb.Reason == "" {
			skippedAuthFrom := rule.RefNotPermitted && len(route.Spec.Rules[i].AuthorizedKeysFrom) > 0
			acceptProb = evaluateRuleAcceptProblem(rule, seenUsers, skippedAuthFrom)
		}
	}
	return acceptProb, refProb
}

func evaluateRuleRefProblem(rule *sshgateway.Rule, extName string) sshgateway.Problem {
	if rule.RefNotPermitted {
		msg := "cross-namespace backend reference is not permitted by any SSHReferenceGrant"
		if rule.BackendRef != "" {
			msg = fmt.Sprintf("backend reference %q is not permitted by any SSHReferenceGrant", rule.BackendRef)
		}
		return sshgateway.Problem{Reason: sshgateway.ReasonRefNotPermitted, Message: msg}
	}
	if extName != "" {
		return sshgateway.Problem{
			Reason:  sshgateway.ReasonBackendNotFound,
			Message: fmt.Sprintf("backend Service %q has unsupported type ExternalName", extName),
		}
	}
	if rule.Backend == "" {
		msg := "the backend Service does not exist"
		if rule.BackendRef != "" {
			msg = fmt.Sprintf("the backend Service %q does not exist", rule.BackendRef)
		}
		return sshgateway.Problem{Reason: sshgateway.ReasonBackendNotFound, Message: msg}
	}
	if rule.HostKey == nil {
		return sshgateway.Problem{Reason: sshgateway.ReasonHostKeyNotFound, Message: "the backend has no SSH host key"}
	}
	if rule.AuthKeysSourceError != "" {
		return sshgateway.Problem{
			Reason:  sshgateway.ReasonAuthorizedKeysSourceNotFound,
			Message: rule.AuthKeysSourceError,
		}
	}
	return sshgateway.Problem{}
}

func evaluateRuleAcceptProblem(
	rule *sshgateway.Rule,
	seenUsers map[string]bool,
	skippedAuthFrom bool,
) sshgateway.Problem {
	if rule.AuthKeysParseError != "" {
		return sshgateway.Problem{Reason: sshgateway.ReasonInvalidAuthorizedKeys, Message: rule.AuthKeysParseError}
	}
	if !sshgateway.IsValidUsername(rule.BackendUser) {
		return sshgateway.Problem{
			Reason:  sshgateway.ReasonInvalid,
			Message: fmt.Sprintf("backend username %q is invalid", rule.BackendUser),
		}
	}
	if rule.AuthKeysSourceError == "" {
		if p := evaluateRuleAuthKeys(rule.AuthorizedKeys, rule.AuthorizedKeySets, skippedAuthFrom); p.Reason != "" {
			return p
		}
	}
	if len(rule.Usernames) == 0 {
		return sshgateway.Problem{Reason: sshgateway.ReasonInvalid, Message: "rule must match at least one username"}
	}
	if _, err := sshgateway.ParseCIDRList(rule.AllowedCIDRs); err != nil {
		return sshgateway.Problem{Reason: sshgateway.ReasonInvalidCIDR, Message: fmt.Sprintf("source CIDR ACL: %v", err)}
	}
	if _, err := sshgateway.ParseCIDRList(rule.DeniedCIDRs); err != nil {
		return sshgateway.Problem{Reason: sshgateway.ReasonInvalidCIDR, Message: fmt.Sprintf("source CIDR ACL: %v", err)}
	}
	for _, u := range rule.Usernames {
		if !sshgateway.IsValidUsername(u) {
			return sshgateway.Problem{
				Reason:  sshgateway.ReasonInvalid,
				Message: fmt.Sprintf("username %q is invalid", u),
			}
		}
		if seenUsers[u] {
			return sshgateway.Problem{
				Reason:  sshgateway.ReasonUsernameConflict,
				Message: fmt.Sprintf("duplicate username %q in route", u),
			}
		}
		seenUsers[u] = true
	}
	return sshgateway.Problem{}
}

func evaluateRuleAuthKeys(
	rawKeys []string,
	keySets []sshgateway.AuthorizedKeySet,
	skippedAuthFrom bool,
) sshgateway.Problem {
	if len(rawKeys) == 0 && len(keySets) == 0 {
		if skippedAuthFrom {
			return sshgateway.Problem{}
		}
		return sshgateway.Problem{
			Reason:  sshgateway.ReasonInvalidAuthorizedKeys,
			Message: "at least one authorized key is required",
		}
	}
	if len(rawKeys) == 1 && len(keySets) == 0 {
		if _, err := sshgateway.NormalizeAuthorizedKey(rawKeys[0]); err != nil {
			return sshgateway.Problem{
				Reason:  sshgateway.ReasonInvalidAuthorizedKeys,
				Message: fmt.Sprintf("authorized key: %v", err),
			}
		}
		return sshgateway.Problem{}
	}
	if len(rawKeys) == 0 && len(keySets) == 1 {
		n := keySets[0].Len()
		if n == 0 {
			return sshgateway.Problem{
				Reason:  sshgateway.ReasonInvalidAuthorizedKeys,
				Message: "at least one authorized key is required",
			}
		}
		if n > sshgateway.MaxAuthorizedKeysPerRule {
			return sshgateway.Problem{
				Reason:  sshgateway.ReasonInvalidAuthorizedKeys,
				Message: fmt.Sprintf("authorized keys exceed maximum of %d per rule", sshgateway.MaxAuthorizedKeysPerRule),
			}
		}
		return sshgateway.Problem{}
	}
	seen := make(map[string]struct{}, min(len(rawKeys)+len(keySets), sshgateway.MaxAuthorizedKeysPerRule))
	for _, k := range rawKeys {
		norm, err := sshgateway.NormalizeAuthorizedKey(k)
		if err != nil {
			return sshgateway.Problem{
				Reason:  sshgateway.ReasonInvalidAuthorizedKeys,
				Message: fmt.Sprintf("authorized key: %v", err),
			}
		}
		seen[norm] = struct{}{}
		if len(seen) > sshgateway.MaxAuthorizedKeysPerRule {
			return sshgateway.Problem{
				Reason:  sshgateway.ReasonInvalidAuthorizedKeys,
				Message: fmt.Sprintf("authorized keys exceed maximum of %d per rule", sshgateway.MaxAuthorizedKeysPerRule),
			}
		}
	}
	for i := range keySets {
		for _, k := range keySets[i].Keys() {
			seen[k] = struct{}{}
			if len(seen) > sshgateway.MaxAuthorizedKeysPerRule {
				return sshgateway.Problem{
					Reason:  sshgateway.ReasonInvalidAuthorizedKeys,
					Message: fmt.Sprintf("authorized keys exceed maximum of %d per rule", sshgateway.MaxAuthorizedKeysPerRule),
				}
			}
		}
	}
	return sshgateway.Problem{}
}

func checkUsernameConflictO1(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	route *v1.SSHRoute,
	rules []sshgateway.Rule,
	gw *v1.SSHGateway,
	now time.Time,
) (sshgateway.Problem, time.Time, error) {
	if len(gw.Spec.Listeners) == 0 {
		return sshgateway.Problem{}, time.Time{}, nil
	}
	listener := gw.Spec.Listeners[0]
	parsedSelector, err := validateAllowedRoutes(listener)
	if err != nil {
		return sshgateway.Problem{}, time.Time{}, nil
	}

	component, earliestExpiry, err := collectOlderConflictComponent(
		ctx, c, gatewayNamespace, watchNamespace, route, rules, gw, listener, parsedSelector, now,
	)
	if err != nil || len(component) == 0 {
		return sshgateway.Problem{}, earliestExpiry, err
	}

	backendCache := make(map[string]resolvedBackend, len(component))
	grantCache := make(map[string][]v1.SSHReferenceGrant)
	authKeysCache := make(map[string]resolvedAuthKeys)
	compRoutes := make([]sshgateway.Route, 0, len(component))

	for _, cr := range component {
		expired, expiredAt, _ := routeExpiryState(cr, now)
		gwRoute, _, buildErr := buildGatewayRoute(
			ctx, c, gatewayNamespace, watchNamespace, cr, expired, expiredAt, now, false,
			backendCache, grantCache, nil, authKeysCache, nil, nil,
		)
		if buildErr != nil {
			return sshgateway.Problem{}, time.Time{}, buildErr
		}
		compRoutes = append(compRoutes, gwRoute)
	}

	plan := sshgateway.Build(sshpiperIdentityKeyPath(), compRoutes)
	claimed := claimedUsernamesFromPlan(compRoutes, plan)
	for i := range rules {
		if rules[i].Disabled {
			continue
		}
		for _, u := range rules[i].Usernames {
			if claimed[u] {
				return sshgateway.Problem{
					Reason:  sshgateway.ReasonUsernameConflict,
					Message: fmt.Sprintf("username %q is used by another route", u),
				}, earliestExpiry, nil
			}
		}
	}
	return sshgateway.Problem{}, earliestExpiry, nil
}

func collectOlderConflictComponent(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	route *v1.SSHRoute,
	rules []sshgateway.Rule,
	gw *v1.SSHGateway,
	listener v1.SSHListener,
	parsedSelector labels.Selector,
	now time.Time,
) ([]*v1.SSHRoute, time.Time, error) {
	gwKey := client.ObjectKeyFromObject(gw)
	selfKey := client.ObjectKeyFromObject(route)
	visitedUsers := make(map[string]struct{}, len(rules))
	visitedRoutes := map[types.NamespacedName]struct{}{selfKey: {}}
	nsCache := make(map[string]admittedNS, 4)
	var queue []string

	for i := range rules {
		if rules[i].Disabled {
			continue
		}
		for _, u := range rules[i].Usernames {
			if _, ok := visitedUsers[u]; !ok {
				visitedUsers[u] = struct{}{}
				queue = append(queue, u)
			}
		}
	}

	var component []*v1.SSHRoute
	var earliestExpiry time.Time
	candidates := &v1.SSHRouteList{}

	for len(queue) > 0 {
		u := queue[0]
		queue = queue[1:]
		if err := c.List(ctx, candidates, client.MatchingFields{indexRouteUsername: u}); err != nil {
			return nil, time.Time{}, err
		}
		for i := range candidates.Items {
			other := &candidates.Items[i]
			otherKey := client.ObjectKeyFromObject(other)
			if _, seen := visitedRoutes[otherKey]; seen {
				continue
			}
			if !routeMatchesGateway(other, gatewayNamespace, gwKey, listener.Name) {
				continue
			}
			if !routeSortsBefore(other, route) {
				continue
			}
			ok, err := admitsCached(
				ctx, c, listener, gw.Namespace, other.Namespace, watchNamespace, parsedSelector, nsCache, nil, nil,
			)
			if err != nil {
				return nil, time.Time{}, err
			}
			if !ok {
				continue
			}
			visitedRoutes[otherKey] = struct{}{}
			otherExpired, _, exp := routeExpiryState(other, now)
			if !exp.IsZero() && (earliestExpiry.IsZero() || exp.Before(earliestExpiry)) {
				earliestExpiry = exp
			}
			component = append(component, other.DeepCopy())
			if otherExpired {
				continue
			}
			for j := range other.Spec.Rules {
				for _, m := range other.Spec.Rules[j].Matches {
					if m.Username != "" {
						if _, seen := visitedUsers[m.Username]; !seen {
							visitedUsers[m.Username] = struct{}{}
							queue = append(queue, m.Username)
						}
					}
				}
			}
		}
	}
	return component, earliestExpiry, nil
}

func claimedUsernamesFromPlan(routes []sshgateway.Route, plan sshgateway.Plan) map[string]bool {
	claimed := make(map[string]bool, len(routes))
	for i := range routes {
		cr := &routes[i]
		prob, rejected := plan.Problems[cr.Namespace+"/"+cr.Name]
		if !rejected || (!cr.Expired && (cr.ReserveOnly || reasonReservesUsername(prob.Reason))) {
			for j := range cr.Rules {
				for _, u := range cr.Rules[j].Usernames {
					if sshgateway.IsValidUsername(u) {
						claimed[u] = true
					}
				}
			}
		}
	}
	return claimed
}

func routeSortsBefore(a, b *v1.SSHRoute) bool {
	if c := a.CreationTimestamp.Compare(b.CreationTimestamp.Time); c != 0 {
		return c < 0
	}
	if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
		return c < 0
	}
	return a.Name < b.Name
}

// resolveRulesDetailed resolves backends, host keys, cross-namespace grants,
// target-namespace SSHAccessPolicies, and authorizedKeysFrom key sets of each rule.
func resolveRulesDetailed(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	route *v1.SSHRoute,
	now time.Time,
	includePolicies bool,
	backendCache map[string]resolvedBackend,
	grantCache map[string][]v1.SSHReferenceGrant,
	policyCache map[string][]v1.SSHAccessPolicy,
	authKeysCache map[string]resolvedAuthKeys,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) ([]sshgateway.Rule, map[int]string, time.Time, error) {
	rules := make([]sshgateway.Rule, 0, len(route.Spec.Rules))
	var extNames map[int]string
	var nextPolicyExpiry time.Time
	for idx := range route.Spec.Rules {
		r := &route.Spec.Rules[idx]
		rule := sshgateway.Rule{
			Disabled:     r.Disabled,
			AllowedCIDRs: r.AllowedCIDRs,
			DeniedCIDRs:  r.DeniedCIDRs,
		}
		if len(r.Matches) > 0 {
			rule.Usernames = make([]string, 0, len(r.Matches))
			for _, m := range r.Matches {
				rule.Usernames = append(rule.Usernames, m.Username)
			}
		}
		if r.Disabled {
			rules = append(rules, rule)
			continue
		}
		if len(r.BackendRefs) > 0 {
			ref := r.BackendRefs[0]
			bNS := backendNamespace(route.Namespace, ref)
			rule.BackendRef = backendKey(bNS, ref.Name)
			addr, key, refNotPermitted, isExternalName, err := resolveRuleBackend(
				ctx, c, gatewayNamespace, watchNamespace, route.Namespace, bNS, ref, backendCache, grantCache, depCache, depRec,
			)
			if err != nil {
				return nil, nil, time.Time{}, err
			}
			rule.RefNotPermitted = refNotPermitted
			rule.Backend, rule.BackendUser, rule.HostKey = addr, ref.Username, key
			if isExternalName {
				if extNames == nil {
					extNames = make(map[int]string, 1)
				}
				extNames[idx] = rule.BackendRef
			}
			if includePolicies && !refNotPermitted {
				pols, polExp, polErr := resolveRuleAccessPolicies(
					ctx, c, gatewayNamespace, watchNamespace, bNS, ref.Name, now, policyCache, depCache, depRec,
				)
				if polErr != nil {
					return nil, nil, time.Time{}, polErr
				}
				rule.AccessPolicies = pols
				nextPolicyExpiry = earlierNonZeroTime(nextPolicyExpiry, polExp)
			}
		}
		if len(r.AuthorizedKeys) > 0 {
			rule.AuthorizedKeys = slices.Clone(r.AuthorizedKeys)
		}
		if !rule.RefNotPermitted && len(r.AuthorizedKeysFrom) > 0 {
			keySets, srcErr, parseErr, err := resolveAuthorizedKeysFrom(
				ctx, c, route.Namespace, r.AuthorizedKeysFrom, authKeysCache, depCache, depRec,
			)
			if err != nil {
				return nil, nil, time.Time{}, err
			}
			rule.AuthKeysSourceError = srcErr
			rule.AuthKeysParseError = parseErr
			if len(keySets) > 0 {
				rule.AuthorizedKeySets = keySets
			}
		}
		rules = append(rules, rule)
	}
	return rules, extNames, nextPolicyExpiry, nil
}

func resolveRuleAccessPolicies(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace, targetNS, svcName string,
	now time.Time,
	policyCache map[string][]v1.SSHAccessPolicy,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) ([]sshgateway.AccessPolicy, time.Time, error) {
	if !isNamespaceWatched(gatewayNamespace, watchNamespace, targetNS) {
		return nil, time.Time{}, nil
	}
	var policies []v1.SSHAccessPolicy
	var cached bool
	if policyCache != nil {
		policies, cached = policyCache[targetNS]
	}
	if !cached {
		list := &v1.SSHAccessPolicyList{}
		if err := c.List(ctx, list, client.InNamespace(targetNS)); err != nil {
			return nil, time.Time{}, err
		}
		policies = list.Items
		slices.SortFunc(policies, func(a, b v1.SSHAccessPolicy) int {
			return strings.Compare(a.Name, b.Name)
		})
		if policyCache != nil {
			policyCache[targetNS] = policies
		}
	}
	if depRec != nil || depCache != nil {
		var st depState
		var haveState bool
		if depCache != nil {
			st, haveState = depCache.accessPolicies[targetNS]
		}
		if !haveState {
			st = computeAccessPolicyNamespaceState(policies)
			if depCache != nil {
				depCache.accessPolicies[targetNS] = st
			}
		}
		depRec.add(depKindAccessPolicyNamespace, types.NamespacedName{Namespace: targetNS}, st)
	}
	if len(policies) == 0 {
		return nil, time.Time{}, nil
	}
	var out []sshgateway.AccessPolicy
	var nextExpiry time.Time
	for i := range policies {
		pol := &policies[i]
		if !pol.DeletionTimestamp.IsZero() || pol.Spec.Disabled {
			continue
		}
		if !accessPolicyAppliesToService(pol, svcName) {
			continue
		}
		ev := evaluateAccessPolicy(pol, now)
		nextExpiry = earlierNonZeroTime(nextExpiry, ev.nextExpiry)
		if !ev.policy.AllowListMode && len(ev.policy.AllowedCIDRs) == 0 && len(ev.policy.DeniedCIDRs) == 0 {
			continue
		}
		out = append(out, ev.policy)
	}
	return out, nextExpiry, nil
}

func resolveRuleBackend(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace, routeNS, targetNS string,
	ref v1.SSHBackendRef,
	backendCache map[string]resolvedBackend,
	grantCache map[string][]v1.SSHReferenceGrant,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) (string, ssh.PublicKey, bool, bool, error) {
	port := ref.Port
	if port == 0 {
		port = sshPort
	}
	if targetNS != routeNS {
		permitted, err := isReferencePermitted(
			ctx, c, gatewayNamespace, watchNamespace, routeNS, targetNS, ref.Name, ref.Username, port,
			grantCache, depCache, depRec,
		)
		if err != nil {
			return "", nil, false, false, err
		}
		if !permitted {
			// Never probe the target Service or Secret when unpermitted to prevent existence oracles.
			return "", nil, true, false, nil
		}
	}
	svcKey := types.NamespacedName{Namespace: targetNS, Name: ref.Name}
	secKey := types.NamespacedName{Namespace: targetNS, Name: naming.SSHHostKeySecret(ref.Name)}
	if ref.HostKey == "" && backendCache != nil {
		cacheKey := targetNS + "/" + ref.Name + ":" + strconv.Itoa(int(port))
		if rb, hit := backendCache[cacheKey]; hit {
			depRec.add(depKindService, svcKey, rb.svcDep)
			if rb.hasSecretDep {
				depRec.add(depKindSecret, secKey, rb.secDep)
			}
			return rb.addr, rb.hostKey, false, rb.externalName, nil
		}
		rb, err := resolveBackend(ctx, c, targetNS, ref, depCache, depRec)
		if err != nil {
			return "", nil, false, false, err
		}
		backendCache[cacheKey] = rb
		return rb.addr, rb.hostKey, false, rb.externalName, nil
	}
	rb, err := resolveBackend(ctx, c, targetNS, ref, depCache, depRec)
	if err != nil {
		return "", nil, false, false, err
	}
	return rb.addr, rb.hostKey, false, rb.externalName, nil
}

func isReferencePermitted(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace, fromNS, toNS, svcName, backendUser string,
	port int32,
	grantCache map[string][]v1.SSHReferenceGrant,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) (bool, error) {
	if fromNS == toNS {
		return true, nil
	}
	if !isNamespaceWatched(gatewayNamespace, watchNamespace, toNS) {
		return false, nil
	}
	var grants []v1.SSHReferenceGrant
	var cached bool
	if grantCache != nil {
		grants, cached = grantCache[toNS]
	}
	if !cached {
		list := &v1.SSHReferenceGrantList{}
		if err := c.List(ctx, list, client.InNamespace(toNS)); err != nil {
			return false, err
		}
		grants = list.Items
		if grantCache != nil {
			grantCache[toNS] = grants
		}
	}
	if depRec != nil || depCache != nil {
		var st depState
		var haveState bool
		if depCache != nil {
			st, haveState = depCache.grants[toNS]
		}
		if !haveState {
			st = computeGrantNamespaceState(grants)
			if depCache != nil {
				depCache.grants[toNS] = st
			}
		}
		depRec.add(depKindGrantNamespace, types.NamespacedName{Namespace: toNS}, st)
	}
	for i := range grants {
		if grantMatchesRef(&grants[i], fromNS, svcName, backendUser, port) {
			return true, nil
		}
	}
	return false, nil
}

func grantMatches(grant *v1.SSHReferenceGrant, fromNS, svcName string) bool {
	return grantMatchesRef(grant, fromNS, svcName, "", 0)
}

func grantMatchesRef(grant *v1.SSHReferenceGrant, fromNS, svcName, backendUser string, port int32) bool {
	if !grant.DeletionTimestamp.IsZero() {
		return false
	}
	fromMatched := false
	for _, f := range grant.Spec.From {
		if f.Group == v1.GroupVersion.Group && f.Kind == kindSSHRoute && f.Namespace == fromNS {
			fromMatched = true
			break
		}
	}
	if !fromMatched {
		return false
	}
	for _, t := range grant.Spec.To {
		if t.Group != "" || t.Kind != kindService {
			continue
		}
		if t.Name != nil && *t.Name != "" && *t.Name != svcName {
			continue
		}
		if len(t.Usernames) > 0 && !slices.Contains(t.Usernames, backendUser) {
			continue
		}
		if len(t.Ports) > 0 && !slices.Contains(t.Ports, port) {
			continue
		}
		return true
	}
	return false
}

func resolveAuthorizedKeysFrom(
	ctx context.Context,
	c client.Reader,
	routeNS string,
	sources []v1.SSHAuthorizedKeysSource,
	authKeysCache map[string]resolvedAuthKeys,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) ([]sshgateway.AuthorizedKeySet, string, string, error) {
	sets := make([]sshgateway.AuthorizedKeySet, 0, len(sources))
	for _, src := range sources {
		res, err := loadAuthorizedKeysSource(ctx, c, routeNS, src, authKeysCache, depCache, depRec)
		if err != nil {
			return nil, "", "", err
		}
		if res.sourceErr != "" || res.parseErr != "" {
			return nil, res.sourceErr, res.parseErr, nil
		}
		sets = append(sets, res.keySet)
	}
	return sets, "", "", nil
}

func loadAuthorizedKeysSource(
	ctx context.Context,
	c client.Reader,
	routeNS string,
	src v1.SSHAuthorizedKeysSource,
	authKeysCache map[string]resolvedAuthKeys,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) (resolvedAuthKeys, error) {
	hasCM := src.ConfigMapRef != nil
	hasSec := src.SecretRef != nil
	if hasCM == hasSec {
		return resolvedAuthKeys{
			sourceErr: "authorizedKeysFrom source must specify exactly one of configMapRef or secretRef",
		}, nil
	}

	var kind, name, dataKey string
	depKind := depKindSecret
	if hasCM {
		kind, name, dataKey = kindConfigMap, src.ConfigMapRef.Name, src.ConfigMapRef.Key
		depKind = depKindConfigMap
	} else {
		kind, name, dataKey = kindSecret, src.SecretRef.Name, src.SecretRef.Key
	}
	if name == "" {
		return resolvedAuthKeys{sourceErr: fmt.Sprintf("%s name must not be empty", kind)}, nil
	}
	if dataKey == "" {
		dataKey = sshgateway.DefaultAuthorizedKeysDataKey
	}

	objKey := types.NamespacedName{Namespace: routeNS, Name: name}
	cacheKey := kind + "/" + routeNS + "/" + name + "/" + dataKey
	if authKeysCache != nil {
		if cached, ok := authKeysCache[cacheKey]; ok {
			depRec.add(depKind, objKey, cached.dep)
			return cached, nil
		}
	}

	raw, sourceErr, st, err := fetchAuthorizedKeysData(ctx, c, objKey, dataKey, hasCM, depCache)
	if err != nil {
		return resolvedAuthKeys{}, err
	}
	depRec.add(depKind, objKey, st)
	res := resolvedAuthKeys{sourceErr: sourceErr, dep: st}
	if res.sourceErr == "" {
		keySet, parseErr := sshgateway.ParseAuthorizedKeySet(raw, sshgateway.MaxAuthorizedKeysPerRule)
		if parseErr != nil {
			res.parseErr = fmt.Sprintf("%s %q[%q]: %v", kind, name, dataKey, parseErr)
		} else {
			res.keySet = keySet
		}
	}

	if authKeysCache != nil {
		authKeysCache[cacheKey] = res
	}
	return res, nil
}

func fetchAuthorizedKeysData(
	ctx context.Context,
	c client.Reader,
	key types.NamespacedName,
	dataKey string,
	isConfigMap bool,
	depCache *depLookupCache,
) (string, string, depState, error) {
	if isConfigMap {
		cm := &corev1.ConfigMap{}
		err := c.Get(ctx, key, cm)
		if apierrors.IsNotFound(err) {
			st := depState{missing: true}
			if depCache != nil {
				depCache.configMaps[key] = st
			}
			return "", fmt.Sprintf("ConfigMap %q not found", key.Name), st, nil
		}
		if err != nil {
			return "", "", depState{}, err
		}
		st := depState{rv: cm.ResourceVersion}
		if depCache != nil {
			depCache.configMaps[key] = st
		}
		val, ok := cm.Data[dataKey]
		if !ok {
			return "", fmt.Sprintf("key %q not found in ConfigMap %q", dataKey, key.Name), st, nil
		}
		return val, "", st, nil
	}
	sec := &corev1.Secret{}
	err := c.Get(ctx, key, sec)
	if apierrors.IsNotFound(err) {
		st := depState{missing: true}
		if depCache != nil {
			depCache.secrets[key] = st
		}
		return "", secretAuthKeysNotFoundMsg, st, nil
	}
	if err != nil {
		return "", "", depState{}, err
	}
	st := depState{rv: sec.ResourceVersion}
	if depCache != nil {
		depCache.secrets[key] = st
	}
	val, ok := sec.Data[dataKey]
	if !ok {
		return "", secretAuthKeysNotFoundMsg, st, nil
	}
	return string(val), "", st, nil
}

// resolveBackend finds the Service ref names in namespace and the host key of
// the sshd behind it. ExternalName Services are rejected to prevent CNAME/SSRF
// cross-namespace or external redirection. When ref.HostKey is provided, it is
// parsed directly as an OpenSSH public key without looking up <service>-hostkey.
func resolveBackend(
	ctx context.Context,
	c client.Reader,
	namespace string,
	ref v1.SSHBackendRef,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) (resolvedBackend, error) {
	svcKey := types.NamespacedName{Namespace: namespace, Name: ref.Name}
	svc := &corev1.Service{}
	if err := c.Get(ctx, svcKey, svc); err != nil {
		if apierrors.IsNotFound(err) {
			st := depState{missing: true}
			if depCache != nil {
				depCache.services[svcKey] = st
			}
			depRec.add(depKindService, svcKey, st)
			return resolvedBackend{svcDep: st}, nil
		}
		return resolvedBackend{}, err
	}
	svcSt := depState{
		rv:           svc.ResourceVersion,
		externalName: svc.Spec.Type == corev1.ServiceTypeExternalName,
	}
	if depCache != nil {
		depCache.services[svcKey] = svcSt
	}
	depRec.add(depKindService, svcKey, svcSt)
	if svc.Spec.Type == corev1.ServiceTypeExternalName {
		return resolvedBackend{externalName: true, svcDep: svcSt}, nil
	}

	port := ref.Port
	if port == 0 {
		port = sshPort
	}
	addr := net.JoinHostPort(svc.Name+"."+namespace+".svc", strconv.Itoa(int(port)))

	if ref.HostKey != "" {
		key, err := sshgateway.ParsePublicKey(ref.HostKey)
		if err != nil {
			return resolvedBackend{addr: addr, svcDep: svcSt}, nil
		}
		return resolvedBackend{addr: addr, hostKey: key, svcDep: svcSt}, nil
	}

	secKey := types.NamespacedName{Namespace: namespace, Name: naming.SSHHostKeySecret(svc.Name)}
	sec := &corev1.Secret{}
	if err := c.Get(ctx, secKey, sec); err != nil {
		if apierrors.IsNotFound(err) {
			secSt := depState{missing: true}
			if depCache != nil {
				depCache.secrets[secKey] = secSt
			}
			depRec.add(depKindSecret, secKey, secSt)
			return resolvedBackend{addr: addr, svcDep: svcSt, hasSecretDep: true, secDep: secSt}, nil
		}
		return resolvedBackend{}, err
	}
	secSt := depState{rv: sec.ResourceVersion}
	if depCache != nil {
		depCache.secrets[secKey] = secSt
	}
	depRec.add(depKindSecret, secKey, secSt)

	key, err := sshgateway.ParseHostKey(sec.Data[sshgateway.SSHHostKeyKey])
	if err != nil {
		return resolvedBackend{addr: addr, svcDep: svcSt, hasSecretDep: true, secDep: secSt}, nil
	}
	return resolvedBackend{addr: addr, hostKey: key, svcDep: svcSt, hasSecretDep: true, secDep: secSt}, nil
}

// setSSHCondition sets one condition, keeping its transition time when the status is unchanged.
func setSSHCondition(
	conds *[]metav1.Condition,
	generation int64,
	typ string,
	status metav1.ConditionStatus,
	reason, message string,
) {
	meta.SetStatusCondition(conds, metav1.Condition{
		Type: typ, Status: status, Reason: reason, Message: message, ObservedGeneration: generation,
	})
}

// routesForBackend returns all SSHRoutes referencing obj (Service or
// <service>-hostkey Secret) via indexRouteBackend, filtering out cross-namespace
// routes not authorized by any SSHReferenceGrant in obj's namespace.
func routesForBackend(ctx context.Context, c client.Reader, obj client.Object) []v1.SSHRoute {
	svcName := obj.GetName()
	if _, isSecret := obj.(*corev1.Secret); isSecret {
		trimmed, ok := strings.CutSuffix(svcName, hostKeySecretSuffix)
		if !ok {
			return nil
		}
		svcName = trimmed
	}
	objNS := obj.GetNamespace()
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list,
		client.MatchingFields{indexRouteBackend: backendKey(objNS, svcName)},
	); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for backend")
		return nil
	}
	if len(list.Items) == 0 {
		return nil
	}

	var grants []v1.SSHReferenceGrant
	grantsLoaded := false
	out := make([]v1.SSHRoute, 0, len(list.Items))
	for i := range list.Items {
		route := &list.Items[i]
		if route.Namespace == objNS {
			out = append(out, *route)
			continue
		}
		if !grantsLoaded {
			grantList := &v1.SSHReferenceGrantList{}
			if err := c.List(ctx, grantList, client.InNamespace(objNS)); err != nil {
				logf.FromContext(ctx).Error(err, "Failed to list SSHReferenceGrants for backend")
				return list.Items
			}
			grants = grantList.Items
			grantsLoaded = true
		}
		if routePermittedForBackend(route, objNS, svcName, grants) {
			out = append(out, *route)
		}
	}
	return out
}

func routePermittedForBackend(route *v1.SSHRoute, targetNS, svcName string, grants []v1.SSHReferenceGrant) bool {
	for i := range route.Spec.Rules {
		for _, ref := range route.Spec.Rules[i].BackendRefs {
			if backendNamespace(route.Namespace, ref) != targetNS || ref.Name != svcName {
				continue
			}
			port := ref.Port
			if port == 0 {
				port = sshPort
			}
			for j := range grants {
				if grantMatchesRef(&grants[j], route.Namespace, svcName, ref.Username, port) {
					return true
				}
			}
		}
	}
	return false
}

// backendRequests requests reconciles for SSHRoutes referencing obj as a
// backend and any username-conflicting siblings.
func backendRequests(ctx context.Context, c client.Reader, obj client.Object) []reconcile.Request {
	return requestsWithConflictingRoutes(ctx, c, routesForBackend(ctx, c, obj))
}

// routesForAuthorizedKeysSource returns SSHRoutes referencing obj (ConfigMap or
// Secret) via authorizedKeysFrom.
func routesForAuthorizedKeysSource(ctx context.Context, c client.Reader, obj client.Object) []v1.SSHRoute {
	var field string
	switch obj.(type) {
	case *corev1.ConfigMap:
		field = indexRouteAuthKeysConfigMap
	case *corev1.Secret:
		field = indexRouteAuthKeysSecret
	default:
		return nil
	}
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list,
		client.MatchingFields{field: backendKey(obj.GetNamespace(), obj.GetName())},
	); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for authorizedKeysFrom source")
		return nil
	}
	return list.Items
}

// authorizedKeysSourceRequests requests reconciles for SSHRoutes referencing
// obj via authorizedKeysFrom and any username-conflicting siblings.
func authorizedKeysSourceRequests(ctx context.Context, c client.Reader, obj client.Object) []reconcile.Request {
	return requestsWithConflictingRoutes(ctx, c, routesForAuthorizedKeysSource(ctx, c, obj))
}

// routesForSecret returns all SSHRoutes referencing obj as either a backend
// hostkey Secret or an authorizedKeysFrom Secret, deduplicated.
func routesForSecret(ctx context.Context, c client.Reader, obj client.Object) []v1.SSHRoute {
	byBackend := routesForBackend(ctx, c, obj)
	byAuthKeys := routesForAuthorizedKeysSource(ctx, c, obj)
	if len(byBackend) == 0 {
		return byAuthKeys
	}
	if len(byAuthKeys) == 0 {
		return byBackend
	}
	seen := make(map[types.NamespacedName]struct{}, len(byBackend)+len(byAuthKeys))
	out := make([]v1.SSHRoute, 0, len(byBackend)+len(byAuthKeys))
	for i := range byBackend {
		k := client.ObjectKeyFromObject(&byBackend[i])
		seen[k] = struct{}{}
		out = append(out, byBackend[i])
	}
	for i := range byAuthKeys {
		k := client.ObjectKeyFromObject(&byAuthKeys[i])
		if _, ok := seen[k]; !ok {
			seen[k] = struct{}{}
			out = append(out, byAuthKeys[i])
		}
	}
	return out
}

func secretRouteRequests(ctx context.Context, c client.Reader, obj client.Object) []reconcile.Request {
	return requestsWithConflictingRoutes(ctx, c, routesForSecret(ctx, c, obj))
}

// routesForReferenceGrant returns all SSHRoutes targeting a backend in the
// namespace of obj via indexRouteBackendNamespace.
func routesForReferenceGrant(ctx context.Context, c client.Reader, obj client.Object) []v1.SSHRoute {
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list,
		client.MatchingFields{indexRouteBackendNamespace: obj.GetNamespace()},
	); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for SSHReferenceGrant")
		return nil
	}
	return list.Items
}

// routesForAccessPolicy returns all SSHRoutes targeting a backend (same-ns or
// cross-ns) in the namespace of obj via indexRouteAllBackendNamespaces.
func routesForAccessPolicy(ctx context.Context, c client.Reader, obj client.Object) []v1.SSHRoute {
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list,
		client.MatchingFields{indexRouteAllBackendNamespaces: obj.GetNamespace()},
	); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for SSHAccessPolicy")
		return nil
	}
	return list.Items
}

// referenceGrantRequests requests reconciles for SSHRoutes targeting backends
// in the namespace of an SSHReferenceGrant and any username-conflicting siblings.
func referenceGrantRequests(ctx context.Context, c client.Reader, obj client.Object) []reconcile.Request {
	return requestsWithConflictingRoutes(ctx, c, routesForReferenceGrant(ctx, c, obj))
}

// gatewaySecretRequests consolidates all Secret watch fan-out for
// SSHGatewayReconciler: platform identity Secret, gateway extraHostKey Secrets,
// backend hostkey Secrets, and authorizedKeysFrom Secrets.
func gatewaySecretRequests(ctx context.Context, c client.Reader, gatewayNamespace string, obj client.Object) []reconcile.Request {
	if obj.GetNamespace() == gatewayNamespace && obj.GetName() == naming.SSHIdentitySecretName {
		return gatewayRequests(ctx, c, gatewayNamespace)
	}
	var extraReqs []reconcile.Request
	if obj.GetNamespace() == gatewayNamespace {
		extraReqs = gatewayRequestsForExtraHostKey(ctx, c, gatewayNamespace, obj.GetName())
	}
	routeReqs := gatewaysForRoutes(gatewayNamespace, routesForSecret(ctx, c, obj))
	if len(extraReqs) == 0 {
		return routeReqs
	}
	if len(routeReqs) == 0 {
		return extraReqs
	}
	seen := make(map[types.NamespacedName]struct{}, len(extraReqs)+len(routeReqs))
	out := make([]reconcile.Request, 0, len(extraReqs)+len(routeReqs))
	for _, req := range extraReqs {
		seen[req.NamespacedName] = struct{}{}
		out = append(out, req)
	}
	for _, req := range routeReqs {
		if _, ok := seen[req.NamespacedName]; !ok {
			seen[req.NamespacedName] = struct{}{}
			out = append(out, req)
		}
	}
	return out
}

func collectGatewayRequests(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, reason string,
	include func(*v1.SSHGateway) bool,
) []reconcile.Request {
	list := &v1.SSHGatewayList{}
	var opts []client.ListOption
	if gatewayNamespace != "" {
		opts = append(opts, client.InNamespace(gatewayNamespace))
	}
	if err := c.List(ctx, list, opts...); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHGateways", "reason", reason)
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		gw := &list.Items[i]
		if include == nil || include(gw) {
			reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
		}
	}
	return reqs
}

// gatewayRequests requests a reconcile of every SSHGateway in gatewayNamespace.
func gatewayRequests(ctx context.Context, c client.Reader, gatewayNamespace string) []reconcile.Request {
	return collectGatewayRequests(ctx, c, gatewayNamespace, "identity", nil)
}

func gatewayRequestsForClass(ctx context.Context, c client.Reader, gatewayNamespace, className string) []reconcile.Request {
	return collectGatewayRequests(ctx, c, gatewayNamespace, "sshgatewayclass", func(gw *v1.SSHGateway) bool {
		return gw.Spec.GatewayClassName == className
	})
}

func gatewayRequestsForExtraHostKey(ctx context.Context, c client.Reader, gatewayNamespace, secretName string) []reconcile.Request {
	return collectGatewayRequests(ctx, c, gatewayNamespace, "extraHostKey", func(gw *v1.SSHGateway) bool {
		return gw.Spec.ExtraHostKeySecretName == secretName
	})
}

func gatewayRequestsForSelectorNamespaces(ctx context.Context, c client.Reader, gatewayNamespace string) []reconcile.Request {
	return collectGatewayRequests(ctx, c, gatewayNamespace, "namespace", func(gw *v1.SSHGateway) bool {
		return len(gw.Spec.Listeners) > 0 &&
			gw.Spec.Listeners[0].AllowedRoutes != nil &&
			gw.Spec.Listeners[0].AllowedRoutes.Namespaces != nil &&
			gw.Spec.Listeners[0].AllowedRoutes.Namespaces.From == v1.RouteNamespacesSelector
	})
}

func gatewaysForRoutes(gatewayNamespace string, items []v1.SSHRoute) []reconcile.Request {
	if len(items) == 0 {
		return nil
	}
	seen := make(map[types.NamespacedName]struct{}, len(items))
	reqs := make([]reconcile.Request, 0, len(items))
	for i := range items {
		for _, ref := range items[i].Spec.ParentRefs {
			gwKey := parentGateway(ref, gatewayNamespace)
			if gatewayNamespace != "" && gwKey.Namespace != gatewayNamespace {
				continue
			}
			if _, ok := seen[gwKey]; !ok {
				seen[gwKey] = struct{}{}
				reqs = append(reqs, reconcile.Request{NamespacedName: gwKey})
			}
		}
	}
	return reqs
}

func gatewaysForRouteObjects(gatewayNamespace string, objs ...client.Object) []reconcile.Request {
	seen := make(map[types.NamespacedName]struct{}, len(objs))
	var reqs []reconcile.Request
	for _, obj := range objs {
		route, ok := obj.(*v1.SSHRoute)
		if !ok || route == nil {
			continue
		}
		for _, ref := range route.Spec.ParentRefs {
			gwKey := parentGateway(ref, gatewayNamespace)
			if gatewayNamespace != "" && gwKey.Namespace != gatewayNamespace {
				continue
			}
			if _, exists := seen[gwKey]; !exists {
				seen[gwKey] = struct{}{}
				reqs = append(reqs, reconcile.Request{NamespacedName: gwKey})
			}
		}
	}
	return reqs
}

// routesForGateway requests reconciles for SSHRoutes referencing gwObj.
func routesForGateway(ctx context.Context, c client.Reader, gwObj client.Object) []reconcile.Request {
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list, client.MatchingFields{indexRouteParent: client.ObjectKeyFromObject(gwObj).String()}); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for gateway")
		return nil
	}
	return requestsFromRoutes(list.Items)
}

// routesForClass scopes SSHGatewayClass watch fan-out to routes attached to
// gateways referencing classObj.
func routesForClass(ctx context.Context, c client.Reader, gatewayNamespace string, classObj client.Object) []reconcile.Request {
	gwReqs := gatewayRequestsForClass(ctx, c, gatewayNamespace, classObj.GetName())
	if len(gwReqs) == 0 {
		return nil
	}
	seen := make(map[types.NamespacedName]struct{})
	var reqs []reconcile.Request
	list := &v1.SSHRouteList{}
	for _, gwReq := range gwReqs {
		if err := c.List(ctx, list, client.MatchingFields{indexRouteParent: gwReq.String()}); err != nil {
			logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for SSHGatewayClass")
			return reqs
		}
		for i := range list.Items {
			k := client.ObjectKeyFromObject(&list.Items[i])
			if _, ok := seen[k]; !ok {
				seen[k] = struct{}{}
				reqs = append(reqs, reconcile.Request{NamespacedName: k})
			}
		}
	}
	return reqs
}

// routesInNamespace requests reconciles for SSHRoutes inside nsObj and any
// username-conflicting siblings across namespaces.
func routesInNamespace(ctx context.Context, c client.Reader, nsObj client.Object) []reconcile.Request {
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list, client.InNamespace(nsObj.GetName())); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes in namespace")
		return nil
	}
	return requestsWithConflictingRoutes(ctx, c, list.Items)
}

// conflictingRoutes requests reconciles for other SSHRoutes sharing a username
// with any of routeObjs (e.g. both ObjectOld and ObjectNew on UpdateEvent).
func conflictingRoutes(ctx context.Context, c client.Reader, routeObjs ...client.Object) []reconcile.Request {
	seenRoutes := make(map[types.NamespacedName]struct{}, len(routeObjs))
	seenUsers := make(map[string]struct{})
	var reqs []reconcile.Request
	list := &v1.SSHRouteList{}
	for _, obj := range routeObjs {
		route, ok := obj.(*v1.SSHRoute)
		if !ok || route == nil {
			continue
		}
		seenRoutes[client.ObjectKeyFromObject(route)] = struct{}{}
	}
	for _, obj := range routeObjs {
		route, ok := obj.(*v1.SSHRoute)
		if !ok || route == nil {
			continue
		}
		reqs = appendConflictingUserRoutes(ctx, c, route, seenRoutes, seenUsers, list, reqs)
	}
	return reqs
}

func requestsWithConflictingRoutes(ctx context.Context, c client.Reader, items []v1.SSHRoute) []reconcile.Request {
	if len(items) == 0 {
		return nil
	}
	seenRoutes := make(map[types.NamespacedName]struct{}, len(items))
	seenUsers := make(map[string]struct{}, len(items))
	reqs := make([]reconcile.Request, 0, len(items))
	for i := range items {
		k := client.ObjectKeyFromObject(&items[i])
		if _, ok := seenRoutes[k]; !ok {
			seenRoutes[k] = struct{}{}
			reqs = append(reqs, reconcile.Request{NamespacedName: k})
		}
	}
	list := &v1.SSHRouteList{}
	for i := range items {
		reqs = appendConflictingUserRoutes(ctx, c, &items[i], seenRoutes, seenUsers, list, reqs)
	}
	return reqs
}

func appendConflictingUserRoutes(
	ctx context.Context,
	c client.Reader,
	route *v1.SSHRoute,
	seenRoutes map[types.NamespacedName]struct{},
	seenUsers map[string]struct{},
	list *v1.SSHRouteList,
	reqs []reconcile.Request,
) []reconcile.Request {
	for i := range route.Spec.Rules {
		for _, m := range route.Spec.Rules[i].Matches {
			if m.Username == "" {
				continue
			}
			if _, visited := seenUsers[m.Username]; visited {
				continue
			}
			seenUsers[m.Username] = struct{}{}
			if err := c.List(ctx, list, client.MatchingFields{indexRouteUsername: m.Username}); err != nil {
				logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for username")
				return reqs
			}
			for j := range list.Items {
				k := client.ObjectKeyFromObject(&list.Items[j])
				if _, exists := seenRoutes[k]; !exists {
					seenRoutes[k] = struct{}{}
					reqs = append(reqs, reconcile.Request{NamespacedName: k})
				}
			}
		}
	}
	return reqs
}

func requestsFromRoutes(items []v1.SSHRoute) []reconcile.Request {
	if len(items) == 0 {
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(items))
	for i := range items {
		reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&items[i])})
	}
	return reqs
}
