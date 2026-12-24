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
	"errors"
	"fmt"
	"math"
	"net"
	"net/netip"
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
	kindSSHGateway       = "SSHGateway"
	kindSSHRoute         = "SSHRoute"
	kindService          = "Service"
	kindConfigMap        = "ConfigMap"
	kindSecret           = "Secret"
	kindDeployment       = "Deployment"
	kindPDB              = "PodDisruptionBudget"
	kindNetworkPolicy    = "NetworkPolicy"
	expiryRequeueCushion = 100 * time.Millisecond

	authKeysSourceNotFoundMsg = "authorizedKeysFrom source not found or missing key"
	secretAuthKeysNotFoundMsg = authKeysSourceNotFoundMsg
	msgGatewayNamespaceOnly   = "SSHGateways are served in the gateway namespace only"
)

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
	addr                 string
	resolvedClusterIP    bool
	hostKey              ssh.PublicKey
	hostKeyErr           string
	hostKeyInlineInvalid bool
	externalName         bool
	noSelector           bool
	forbiddenTarget      bool
	forbiddenErr         string
	svcDep               depState
	hasCMDep             bool
	cmDep                depState
	hasSecretDep         bool
	secDep               depState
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
	// shardHint identifies the incremental Builder revision plan.Routes was
	// committed at, letting shard planning skip unchanged shards. A zero hint
	// selects the full shard planning path.
	shardHint shardPlanHint
}

// shardPlanHint ties a plan to the Builder revision that produced it.
type shardPlanHint struct {
	builder *sshgateway.Builder
	rev     uint64
}

// parentGateway is the SSHGateway a parentRef names. Gateways live in the
// gateway namespace, which is the default.
func parentGateway(ref v1.ParentReference, gatewayNamespace string) types.NamespacedName {
	ns := gatewayNamespace
	if ref.Namespace != nil && *ref.Namespace != "" {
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
	ok, err := admitsCached(ctx, c, listener, gw.Namespace, route.Namespace, watchNamespace, nil, nil, nil, nil)
	if err != nil {
		return parentVerdict{}, err
	}
	if !ok {
		verdict.reason = v1.SSHReasonNotAllowedByListeners
		verdict.message = fmt.Sprintf("the listener does not admit routes from namespace %q", route.Namespace)
	}
	return verdict, nil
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

// ownsClassScoped reports whether the SSHGatewayClass named class is served by
// this controller. In single-namespace mode (watchNamespace != ""), cluster-scoped
// SSHGatewayClass lookups are skipped and only gateways with an empty
// gatewayClassName are owned.
func ownsClassScoped(ctx context.Context, c client.Reader, watchNamespace, class string) (bool, error) {
	if class == "" {
		return true, nil
	}
	if watchNamespace != "" {
		return false, nil
	}
	sc := &v1.SSHGatewayClass{}
	if err := c.Get(ctx, types.NamespacedName{Name: class}, sc); err != nil {
		return false, client.IgnoreNotFound(err)
	}
	return sc.Spec.ControllerName == v1.SSHGatewayControllerName, nil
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

// planSSHGatewayWithCache plans the configuration of gw from its attached
// SSHRoutes, reusing resolved per-route state from stateCache whenever a route
// retains identical (UID, Generation) (or ResourceVersion when Generation is 0)
// and none of its recorded dependencies changed.
func planSSHGatewayWithCache(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	legacyClusterSecretRead bool,
	gw *v1.SSHGateway,
	now time.Time,
	stateCache *GatewayStateCache,
) (gatewayPlanResult, error) {
	if len(gw.Spec.Listeners) == 0 {
		return gatewayPlanResult{
			plan: sshgateway.Build(nil),
		}, nil
	}
	gwKey := client.ObjectKeyFromObject(gw)

	listener := gw.Spec.Listeners[0]
	parsedSelector, err := validateAllowedRoutes(listener)
	if err != nil {
		return gatewayPlanResult{
			plan: sshgateway.Build(nil),
		}, nil
	}

	maxUsers := maxUsernamesPerNamespace(gw)
	gwForwarding := forwardingPolicyFromSpec(gw.Spec.Forwarding)
	var gwState *gatewayCachedState
	var depCache *depLookupCache
	var scanGen uint64
	var snapEpochs [depKindCount]uint64
	changedMask := allDepKindsMask
	dirty := true
	if stateCache != nil {
		gwState = stateCache.getOrCreateGateway(gw.Name)
		gwState.mu.Lock()
		defer gwState.mu.Unlock()

		// Snapshot dependency epochs BEFORE reading cluster state so any
		// concurrent watch event that bumps an epoch after this point is
		// guaranteed to be observed on the follow-up reconcile.
		snapEpochs = stateCache.snapshotEpochs()
		sig := gatewayPlanSignature(gatewayNamespace, listener, maxUsers, gw.Spec.RequireHardwareKey, gwForwarding)
		if gwState.listenerSig != sig {
			gwState.listenerSig = sig
			clear(gwState.routes)
			gwState.hasLastPlan = false
			gwState.hasLastEpochs = false
			gwState.builder = nil
		}
		if gwState.builder == nil {
			gwState.builder = sshgateway.NewBuilder(sshgateway.BuilderOptions{
				OmitClaimedUsernames:     true,
				MaxUsernamesPerNamespace: maxUsers,
				RequireHardwareKey:       gw.Spec.RequireHardwareKey,
				ForwardingCeiling:        gwForwarding,
			})
			gwState.backendNSCounts = nil
		}
		gwState.builder.Begin()
		changedMask = depChangedMask(
			stateCache.watchEpochsEnabled.Load(), gwState.hasLastEpochs, snapEpochs, gwState.lastEpochs,
		)
		gwState.scanGen++
		scanGen = gwState.scanGen
		dirty = !gwState.hasLastPlan
	}

	routes := &v1.SSHRouteList{}
	if err := c.List(ctx, routes, client.MatchingFields{indexRouteParent: gwKey.String()}); err != nil {
		return gatewayPlanResult{}, err
	}
	if stateCache != nil {
		depCache = newDepLookupCache(len(routes.Items))
	}

	memo := routePlanMemo{
		c:                       c,
		gatewayNamespace:        gatewayNamespace,
		watchNamespace:          watchNamespace,
		legacyClusterSecretRead: legacyClusterSecretRead,
		gwNamespace:             gw.Namespace,
		now:                     now,
		listener:                listener,
		parsedSelector:          parsedSelector,
		gwState:                 gwState,
		depCache:                depCache,
		changedMask:             changedMask,
		scanGen:                 scanGen,
		nsCache:                 make(map[string]admittedNS, 16),
		backendCache:            make(map[string]resolvedBackend, min(len(routes.Items), 256)),
		grantCache:              make(map[string][]v1.SSHReferenceGrant),
		policyCache:             make(map[string][]v1.SSHAccessPolicy),
		authKeysCache:           make(map[string]resolvedAuthKeys),
	}
	var attached []sshgateway.Route
	if gwState == nil {
		attached = make([]sshgateway.Route, 0, len(routes.Items))
	}
	var nextExpiry time.Time
	cachedCount := 0

	for i := range routes.Items {
		route := &routes.Items[i]
		if !routeMatchesGateway(route, gatewayNamespace, gwKey, listener.Name) {
			continue
		}
		expired, expiredAt, futureExp := routeExpiryState(route, now)
		nextExpiry = earlierNonZeroTime(nextExpiry, futureExp)

		gwRoute, polExpiry, admitted, cacheHit, version, routeErr := memo.resolveOrCacheGatewayRoute(
			ctx, route, expired, expiredAt,
		)
		if routeErr != nil {
			return gatewayPlanResult{}, routeErr
		}
		nextExpiry = earlierNonZeroTime(nextExpiry, polExpiry)
		if !cacheHit {
			dirty = true
		}
		if version != 0 {
			cachedCount++
		}
		if !admitted {
			continue
		}
		if gwState != nil {
			gwState.builder.Set(gwRoute, version)
		} else {
			attached = append(attached, gwRoute)
		}
	}

	if gwState != nil {
		gwState.lastEpochs = snapEpochs
		gwState.hasLastEpochs = true
		if sweepStaleCachedRoutes(gwState, scanGen, cachedCount) {
			dirty = true
		}
		if !dirty && gwState.hasLastPlan {
			res := gwState.lastPlan
			res.nextExpiry = nextExpiry
			return res, nil
		}
	}

	if gwState == nil {
		plan := sshgateway.BuildWithOptions(attached, sshgateway.BuildOptions{
			MaxUsernamesPerNamespace: maxUsers,
			RequireHardwareKey:       gw.Spec.RequireHardwareKey,
			ForwardingCeiling:        gwForwarding,
		})
		return gatewayPlanResult{
			plan:              plan,
			nextExpiry:        nextExpiry,
			backendNamespaces: collectAcceptedBackendNamespaces(attached, plan),
		}, nil
	}

	// The incremental Builder re-evaluates only routes whose content or
	// username-claim context changed and returns exactly sshgateway.Build's plan.
	plan := gwState.builder.Commit()
	res := gatewayPlanResult{
		plan:              plan,
		nextExpiry:        nextExpiry,
		backendNamespaces: builderBackendNamespaces(gwState, plan),
		shardHint:         shardPlanHint{builder: gwState.builder, rev: gwState.builder.Rev()},
	}
	gwState.lastPlan = res
	gwState.hasLastPlan = true
	changedTooLarge := updateConfigTooLargeLocked(gwState, plan.Problems)
	stateCache.emitRouteEvents(changedTooLarge)
	return res, nil
}

// builderBackendNamespaces returns collectAcceptedBackendNamespaces over the
// routes held by gwState.builder, maintained incrementally from the Builder's
// RouteChanges via per-namespace reference counts. Callers must hold
// gwState.mu and call it after every Builder Commit.
func builderBackendNamespaces(gwState *gatewayCachedState, plan sshgateway.Plan) []string {
	b := gwState.builder
	if b.Rev() == 0 {
		// A fallback plan may reject additional routes (ConfigTooLarge): recount
		// from the plan and rebuild the counters on the next incremental Commit.
		gwState.backendNSCounts = nil
		seenNS := make(map[string]struct{})
		b.RangeRoutes(func(route *sshgateway.Route, _ bool) bool {
			if _, rejected := plan.Problems[route.Namespace+"/"+route.Name]; !rejected {
				addRouteBackendNamespaces(seenNS, route)
			}
			return true
		})
		return sortedNamespaceSet(seenNS)
	}
	counts := gwState.backendNSCounts
	if counts == nil {
		counts = make(map[string]int)
		b.RangeRoutes(func(route *sshgateway.Route, rejected bool) bool {
			if !rejected {
				adjustRouteBackendNamespaces(counts, route, 1)
			}
			return true
		})
		gwState.backendNSCounts = counts
		gwState.backendNS = sortedNamespaceCounts(counts)
		return gwState.backendNS
	}
	changed := false
	for _, ch := range b.RouteChanges() {
		if ch.Old != nil && !ch.OldRejected && adjustRouteBackendNamespaces(counts, ch.Old, -1) {
			changed = true
		}
		if ch.New != nil && !ch.NewRejected && adjustRouteBackendNamespaces(counts, ch.New, 1) {
			changed = true
		}
	}
	if changed {
		gwState.backendNS = sortedNamespaceCounts(counts)
	}
	return gwState.backendNS
}

// adjustRouteBackendNamespaces adds delta to the reference count of every
// backend namespace of route's enabled rules, reporting whether the set of
// namespaces with a positive count changed.
func adjustRouteBackendNamespaces(counts map[string]int, route *sshgateway.Route, delta int) bool {
	changed := false
	for j := range route.Rules {
		rule := &route.Rules[j]
		if rule.Disabled || rule.BackendRef == "" {
			continue
		}
		ns, _, ok := strings.Cut(rule.BackendRef, "/")
		if !ok || ns == "" {
			continue
		}
		prev := counts[ns]
		next := prev + delta
		if next <= 0 {
			delete(counts, ns)
		} else {
			counts[ns] = next
		}
		if (prev > 0) != (next > 0) {
			changed = true
		}
	}
	return changed
}

func sortedNamespaceCounts(counts map[string]int) []string {
	if len(counts) == 0 {
		return nil
	}
	out := make([]string, 0, len(counts))
	for ns := range counts {
		out = append(out, ns)
	}
	slices.Sort(out)
	return out
}

type routePlanMemo struct {
	c                       client.Reader
	gatewayNamespace        string
	watchNamespace          string
	legacyClusterSecretRead bool
	gwNamespace             string
	now                     time.Time
	listener                v1.SSHListener
	parsedSelector          labels.Selector
	gwState                 *gatewayCachedState
	depCache                *depLookupCache
	changedMask             uint8
	scanGen                 uint64
	nsCache                 map[string]admittedNS
	backendCache            map[string]resolvedBackend
	grantCache              map[string][]v1.SSHReferenceGrant
	policyCache             map[string][]v1.SSHAccessPolicy
	authKeysCache           map[string]resolvedAuthKeys
}

func (m *routePlanMemo) resolveOrCacheGatewayRoute(
	ctx context.Context,
	route *v1.SSHRoute,
	expired bool,
	expiredAt time.Time,
) (gwRoute sshgateway.Route, policyNextExpiry time.Time, admitted, cacheHit bool, version uint64, err error) {
	routeKey := client.ObjectKeyFromObject(route)
	if m.gwState != nil && routeCacheable(route) {
		if entry, ok := m.gwState.routes[routeKey]; ok &&
			routeCacheEntryMatches(entry, route) &&
			entry.expired == expired &&
			(entry.policyNextExpiry.IsZero() || m.now.Before(entry.policyNextExpiry)) {
			unchanged, depErr := m.depCache.checkDepsUnchanged(
				ctx, m.c, m.gatewayNamespace, m.watchNamespace, entry.deps, m.changedMask, m.grantCache, m.policyCache,
			)
			if depErr != nil {
				return sshgateway.Route{}, time.Time{}, false, false, 0, depErr
			}
			if unchanged {
				entry.scanGen = m.scanGen
				return entry.gwRoute, entry.policyNextExpiry, entry.admitted, true, entry.buildVersion, nil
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
		return sshgateway.Route{}, time.Time{}, false, false, 0, err
	}

	if admitted {
		gwRoute, policyNextExpiry, err = buildGatewayRoute(
			ctx, m.c, m.gatewayNamespace, m.watchNamespace, m.legacyClusterSecretRead, route, expired, expiredAt, m.now,
			m.backendCache, m.grantCache, m.policyCache, m.authKeysCache, m.depCache, depRec,
		)
		if err != nil {
			return sshgateway.Route{}, time.Time{}, false, false, 0, err
		}
	}

	if m.gwState != nil {
		if routeCacheable(route) && !depRec.uncacheable {
			// A fresh build version tells the incremental Builder this content
			// differs from any route previously Set under the same key.
			m.gwState.nextBuildVersion++
			version = m.gwState.nextBuildVersion
			m.gwState.routes[routeKey] = &cachedRouteEntry{
				routeUID:         route.UID,
				routeGeneration:  route.Generation,
				routeRV:          route.ResourceVersion,
				autoWake:         routeAutoWakeEnabled(route),
				expired:          expired,
				policyNextExpiry: policyNextExpiry,
				admitted:         admitted,
				gwRoute:          gwRoute,
				deps:             depRec.deps,
				scanGen:          m.scanGen,
				buildVersion:     version,
			}
		} else {
			delete(m.gwState.routes, routeKey)
		}
	}
	return gwRoute, policyNextExpiry, admitted, false, version, nil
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
	legacyClusterSecretRead bool,
	route *v1.SSHRoute,
	expired bool,
	expiredAt, now time.Time,
	backendCache map[string]resolvedBackend,
	grantCache map[string][]v1.SSHReferenceGrant,
	policyCache map[string][]v1.SSHAccessPolicy,
	authKeysCache map[string]resolvedAuthKeys,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) (sshgateway.Route, time.Time, error) {
	var expiresAtUnix int64
	if !expired && !route.Spec.Disabled && route.Spec.ExpiresAt != nil {
		expiresAtUnix = route.Spec.ExpiresAt.Unix()
	}
	gwRoute := sshgateway.Route{
		Namespace:     route.Namespace,
		Name:          route.Name,
		Created:       route.CreationTimestamp.Time,
		Disabled:      route.Spec.Disabled,
		Expired:       expired,
		ExpiredAt:     expiredAt,
		ExpiresAtUnix: expiresAtUnix,
	}
	if expired {
		return gwRoute, time.Time{}, nil
	}
	rules, policyNextExpiry, err := resolveRulesDetailed(
		ctx, c, gatewayNamespace, watchNamespace, legacyClusterSecretRead, route, now,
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
		addRouteBackendNamespaces(seenNS, route)
	}
	return sortedNamespaceSet(seenNS)
}

func addRouteBackendNamespaces(seenNS map[string]struct{}, route *sshgateway.Route) {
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

func sortedNamespaceSet(seenNS map[string]struct{}) []string {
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

// resolveRouteForGatewayDetailed independently evaluates acceptance and
// reference-resolution problems across all active rules of route, then resolves
// cross-route username conflicts in O(k) over the route's username connected
// component via indexRouteUsername (never listing all routes on the gateway).
func resolveRouteForGatewayDetailed(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	legacyClusterSecretRead bool,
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

	policyCache := make(map[string][]v1.SSHAccessPolicy)
	rules, _, err := resolveRulesDetailed(
		ctx, c, gatewayNamespace, watchNamespace, legacyClusterSecretRead, route, now, nil, nil, policyCache, nil, nil, nil,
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

	acceptProb, refProb := evaluateRouteProblemsWithGateway(route, rules, gw != nil && gw.Spec.RequireHardwareKey)

	if acceptProb.Reason == "" {
		conflictProb, contenderExpiry, err := checkUsernameConflictO1(
			ctx, c, gatewayNamespace, watchNamespace, legacyClusterSecretRead, route, rules, gw, now,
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
) (sshgateway.Problem, sshgateway.Problem) {
	return evaluateRouteProblemsWithGateway(route, rules, false)
}

func evaluateRouteProblemsWithGateway(
	route *v1.SSHRoute,
	rules []sshgateway.Rule,
	gwRequireHardwareKey bool,
) (sshgateway.Problem, sshgateway.Problem) {
	var refProb sshgateway.Problem
	for i := range rules {
		if rules[i].Disabled {
			continue
		}
		if p := evaluateRuleRefProblem(&rules[i]); p.Reason != "" {
			refProb = p
			break
		}
	}

	// Happy path: all active rule refs resolved — delegate directly to
	// sshgateway.ValidateRouteWithOptions once to avoid duplicate key/CIDR parsing.
	if refProb.Reason == "" {
		gwRoute := sshgateway.Route{
			Namespace: route.Namespace,
			Name:      route.Name,
			Created:   route.CreationTimestamp.Time,
			Rules:     rules,
		}
		if p, bad := sshgateway.ValidateRouteWithOptions(gwRoute, sshgateway.BuildOptions{
			RequireHardwareKey: gwRequireHardwareKey,
		}); bad {
			if isUnresolvedReason(p.Reason) {
				return sshgateway.Problem{}, p
			}
			return p, sshgateway.Problem{}
		}
		return sshgateway.Problem{}, sshgateway.Problem{}
	}

	// At least one active rule has an unresolved ref: still evaluate local
	// acceptance problems independently across all active rules via
	// pkg/sshgateway.ValidateRouteRule / ValidateRouteInputs.
	var acceptProb sshgateway.Problem
	seenUsers := make(map[string]bool, len(rules))
	for i := range rules {
		rule := rules[i]
		if rule.Disabled {
			continue
		}
		if gwRequireHardwareKey {
			rule.RequireHardwareKey = true
		}
		if evaluateRuleRefProblem(&rule).Reason == "" {
			if err := sshgateway.ValidateRouteRule(rule); err != nil {
				var ve sshgateway.RouteValidationError
				if errors.As(err, &ve) && !isUnresolvedReason(ve.Reason) {
					acceptProb = ve.Problem()
					break
				}
			}
			if p := trackUniqueRuleUsernames(rule.Usernames, seenUsers); p.Reason != "" {
				acceptProb = p
				break
			}
			continue
		}
		if rule.AuthKeysParseError != "" {
			acceptProb = sshgateway.Problem{Reason: sshgateway.ReasonInvalidAuthorizedKeys, Message: rule.AuthKeysParseError}
			break
		}
		host, port := "placeholder.svc", sshPort
		if rule.Backend != "" {
			if h, pStr, err := net.SplitHostPort(rule.Backend); err == nil {
				if p, ok := sshgateway.ParsePort(pStr); ok {
					host, port = h, p
				}
			}
		}
		skippedAuthFrom := rule.RefNotPermitted && len(route.Spec.Rules[i].AuthorizedKeysFrom) > 0
		err := sshgateway.ValidateRouteInputs(sshgateway.RouteInputs{
			Usernames:          rule.Usernames,
			Hostname:           host,
			Port:               port,
			BackendUser:        rule.BackendUser,
			AuthorizedKeys:     rule.AuthorizedKeys,
			AuthorizedKeySets:  rule.AuthorizedKeySets,
			AllowedCIDRs:       rule.AllowedCIDRs,
			DeniedCIDRs:        rule.DeniedCIDRs,
			AccessPolicies:     rule.AccessPolicies,
			HostKey:            rule.HostKey,
			AllowEmptyKeys:     skippedAuthFrom || rule.AuthKeysSourceError != "",
			RequireHardwareKey: rule.RequireHardwareKey,
		})
		if err != nil {
			if ve, ok := errors.AsType[sshgateway.RouteValidationError](err); ok {
				acceptProb = ve.Problem()
			} else {
				acceptProb = sshgateway.Problem{Reason: sshgateway.ReasonInvalid, Message: err.Error()}
			}
			break
		}
		if p := trackUniqueRuleUsernames(rule.Usernames, seenUsers); p.Reason != "" {
			acceptProb = p
			break
		}
	}
	return acceptProb, refProb
}

func trackUniqueRuleUsernames(usernames []string, seenUsers map[string]bool) sshgateway.Problem {
	for _, u := range usernames {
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

func evaluateRuleRefProblem(rule *sshgateway.Rule) sshgateway.Problem {
	if rule.RefNotPermitted {
		msg := "cross-namespace backend reference is not permitted by any SSHReferenceGrant"
		if rule.BackendRef != "" {
			msg = fmt.Sprintf("backend reference %q is not permitted by any SSHReferenceGrant", rule.BackendRef)
		}
		return sshgateway.Problem{Reason: sshgateway.ReasonRefNotPermitted, Message: msg}
	}
	if rule.Backend == "" {
		msg := "the backend Service does not exist"
		if rule.BackendError != "" {
			msg = rule.BackendError
		} else if rule.BackendRef != "" {
			msg = fmt.Sprintf("the backend Service %q does not exist", rule.BackendRef)
		}
		return sshgateway.Problem{Reason: sshgateway.ReasonBackendNotFound, Message: msg}
	}
	if rule.HostKey == nil {
		msg := "the backend has no SSH host key"
		if rule.HostKeyError != "" {
			msg = rule.HostKeyError
		}
		return sshgateway.Problem{Reason: sshgateway.ReasonHostKeyNotFound, Message: msg}
	}
	if rule.AuthKeysSourceError != "" {
		return sshgateway.Problem{
			Reason:  sshgateway.ReasonAuthorizedKeysSourceNotFound,
			Message: rule.AuthKeysSourceError,
		}
	}
	return sshgateway.Problem{}
}

func forwardingPolicyFromSpec(spec *v1.SSHForwardingSpec) sshgateway.ForwardingPolicy {
	if spec == nil {
		return sshgateway.ForwardingPolicy{}
	}
	return sshgateway.ForwardingPolicy{
		LocalLoopback:  spec.Local == v1.SSHPortForwardingLoopbackOnly,
		RemoteLoopback: spec.Remote == v1.SSHPortForwardingLoopbackOnly,
		Agent:          spec.Agent,
	}
}

func maxUsernamesPerNamespace(gw *v1.SSHGateway) int {
	if gw == nil || gw.Spec.MaxUsernamesPerNamespace == nil || *gw.Spec.MaxUsernamesPerNamespace <= 0 {
		return 0
	}
	return int(*gw.Spec.MaxUsernamesPerNamespace)
}

func checkUsernameConflictO1(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	legacyClusterSecretRead bool,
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

	maxUsers := maxUsernamesPerNamespace(gw)
	component, earliestExpiry, err := collectOlderConflictComponent(
		ctx, c, gatewayNamespace, watchNamespace, route, rules, gw, listener, parsedSelector, now, maxUsers > 0,
	)
	if err != nil || (len(component) == 0 && maxUsers == 0) {
		return sshgateway.Problem{}, earliestExpiry, err
	}

	var compRoutes []sshgateway.Route
	if len(component) > 0 {
		backendCache := make(map[string]resolvedBackend, len(component))
		grantCache := make(map[string][]v1.SSHReferenceGrant)
		policyCache := make(map[string][]v1.SSHAccessPolicy)
		authKeysCache := make(map[string]resolvedAuthKeys)
		compRoutes = make([]sshgateway.Route, 0, len(component))

		for i := range component {
			cr := &component[i]
			expired, expiredAt, _ := routeExpiryState(cr, now)
			gwRoute, _, buildErr := buildGatewayRoute(
				ctx, c, gatewayNamespace, watchNamespace, legacyClusterSecretRead, cr, expired, expiredAt, now,
				backendCache, grantCache, policyCache, authKeysCache, nil, nil,
			)
			if buildErr != nil {
				return sshgateway.Problem{}, time.Time{}, buildErr
			}
			compRoutes = append(compRoutes, gwRoute)
		}
	}

	selfRoute := sshgateway.Route{
		Namespace: route.Namespace,
		Name:      route.Name,
		Created:   route.CreationTimestamp.Time,
		Rules:     rules,
	}
	prob := sshgateway.CheckRouteConflictAndQuota(
		selfRoute,
		compRoutes,
		sshgateway.BuildOptions{
			MaxUsernamesPerNamespace: maxUsers,
			RequireHardwareKey:       gw != nil && gw.Spec.RequireHardwareKey,
		},
	)
	return prob, earliestExpiry, nil
}

type conflictComponentState struct {
	visitedUsers   map[string]struct{}
	visitedRoutes  map[types.NamespacedName]struct{}
	queue          []string
	component      []v1.SSHRoute
	earliestExpiry time.Time
}

func seedConflictUserQueue(rules []sshgateway.Rule) (map[string]struct{}, []string) {
	visitedUsers := make(map[string]struct{}, len(rules))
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
	return visitedUsers, queue
}

func (s *conflictComponentState) addOlder(other *v1.SSHRoute, now time.Time) {
	s.visitedRoutes[client.ObjectKeyFromObject(other)] = struct{}{}
	otherExpired, _, exp := routeExpiryState(other, now)
	if !exp.IsZero() && (s.earliestExpiry.IsZero() || exp.Before(s.earliestExpiry)) {
		s.earliestExpiry = exp
	}
	s.component = append(s.component, *other)
	if otherExpired {
		return
	}
	for j := range other.Spec.Rules {
		for _, m := range other.Spec.Rules[j].Matches {
			if m.Username == "" {
				continue
			}
			if _, seen := s.visitedUsers[m.Username]; !seen {
				s.visitedUsers[m.Username] = struct{}{}
				s.queue = append(s.queue, m.Username)
			}
		}
	}
}

func drainOlderNamespaceRoutes(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	gwKey types.NamespacedName,
	listenerName string,
	route *v1.SSHRoute,
	now time.Time,
	nsQueue []string,
	st *conflictComponentState,
) error {
	for len(nsQueue) > 0 {
		ns := nsQueue[0]
		nsQueue = nsQueue[1:]
		nsList := &v1.SSHRouteList{}
		if err := c.List(ctx, nsList, client.InNamespace(ns)); err != nil {
			return err
		}
		for i := range nsList.Items {
			other := &nsList.Items[i]
			if _, seen := st.visitedRoutes[client.ObjectKeyFromObject(other)]; seen {
				continue
			}
			if !routeMatchesGateway(other, gatewayNamespace, gwKey, listenerName) {
				continue
			}
			if !routeSortsBefore(other, route) {
				continue
			}
			st.addOlder(other, now)
		}
	}
	return nil
}

func collectOlderForUsername(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, gwNamespace, watchNamespace string,
	gwKey types.NamespacedName,
	route *v1.SSHRoute,
	listener v1.SSHListener,
	parsedSelector labels.Selector,
	nsCache map[string]admittedNS,
	candidates *v1.SSHRouteList,
	username string,
	now time.Time,
	includeSameNS bool,
	listedNS map[string]struct{},
	st *conflictComponentState,
) ([]string, error) {
	if err := c.List(ctx, candidates, client.MatchingFields{indexRouteUsername: username}); err != nil {
		return nil, err
	}
	var nsQueue []string
	for i := range candidates.Items {
		other := &candidates.Items[i]
		if _, seen := st.visitedRoutes[client.ObjectKeyFromObject(other)]; seen {
			continue
		}
		if !routeMatchesGateway(other, gatewayNamespace, gwKey, listener.Name) {
			continue
		}
		if !routeSortsBefore(other, route) {
			continue
		}
		ok, err := admitsCached(
			ctx, c, listener, gwNamespace, other.Namespace, watchNamespace, parsedSelector, nsCache, nil, nil,
		)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		st.addOlder(other, now)
		if includeSameNS {
			if _, done := listedNS[other.Namespace]; !done {
				listedNS[other.Namespace] = struct{}{}
				nsQueue = append(nsQueue, other.Namespace)
			}
		}
	}
	return nsQueue, nil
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
	includeSameNS bool,
) ([]v1.SSHRoute, time.Time, error) {
	gwKey := client.ObjectKeyFromObject(gw)
	visitedUsers, queue := seedConflictUserQueue(rules)
	st := &conflictComponentState{
		visitedUsers:  visitedUsers,
		visitedRoutes: map[types.NamespacedName]struct{}{client.ObjectKeyFromObject(route): {}},
		queue:         queue,
	}
	nsCache := make(map[string]admittedNS, 4)
	listedNS := map[string]struct{}{}
	if includeSameNS {
		listedNS[route.Namespace] = struct{}{}
		if err := drainOlderNamespaceRoutes(
			ctx, c, gatewayNamespace, gwKey, listener.Name, route, now, []string{route.Namespace}, st,
		); err != nil {
			return nil, time.Time{}, err
		}
	}

	candidates := &v1.SSHRouteList{}
	for len(st.queue) > 0 {
		u := st.queue[0]
		st.queue = st.queue[1:]
		nsQueue, err := collectOlderForUsername(
			ctx, c, gatewayNamespace, gw.Namespace, watchNamespace, gwKey, route,
			listener, parsedSelector, nsCache, candidates, u, now, includeSameNS, listedNS, st,
		)
		if err != nil {
			return nil, time.Time{}, err
		}
		if len(nsQueue) > 0 {
			if err := drainOlderNamespaceRoutes(
				ctx, c, gatewayNamespace, gwKey, listener.Name, route, now, nsQueue, st,
			); err != nil {
				return nil, time.Time{}, err
			}
		}
	}
	return st.component, st.earliestExpiry, nil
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
// Disabled routes and disabled rules still validate cross-namespace grants,
// inline host keys, and authorizedKeysFrom without probing backend Services or
// Secrets so invalid or unpermitted disabled routes cannot squat usernames.
func resolveRulesDetailed(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace string,
	legacyClusterSecretRead bool,
	route *v1.SSHRoute,
	now time.Time,
	backendCache map[string]resolvedBackend,
	grantCache map[string][]v1.SSHReferenceGrant,
	policyCache map[string][]v1.SSHAccessPolicy,
	authKeysCache map[string]resolvedAuthKeys,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) ([]sshgateway.Rule, time.Time, error) {
	rules := make([]sshgateway.Rule, 0, len(route.Spec.Rules))
	var nextPolicyExpiry time.Time
	for idx := range route.Spec.Rules {
		r := &route.Spec.Rules[idx]
		noProbe := route.Spec.Disabled || r.Disabled
		rule := sshgateway.Rule{
			Disabled:           r.Disabled,
			AllowedCIDRs:       r.AllowedCIDRs,
			DeniedCIDRs:        r.DeniedCIDRs,
			RequireHardwareKey: r.RequireHardwareKey,
			Forwarding:         forwardingPolicyFromSpec(r.Forwarding),
		}
		if len(r.Matches) > 0 {
			rule.Usernames = make([]string, 0, len(r.Matches))
			for _, m := range r.Matches {
				rule.Usernames = append(rule.Usernames, m.Username)
			}
		}
		if len(r.BackendRefs) > 0 {
			ref := r.BackendRefs[0]
			bNS := backendNamespace(route.Namespace, ref)
			rule.BackendRef = backendKey(bNS, ref.Name)
			rule.BackendUser = ref.Username
			if routeAutoWakeEnabled(route) {
				rule.WakeTarget = rule.BackendRef
			}
			if noProbe {
				if err := resolveDisabledRuleRef(
					ctx, c, gatewayNamespace, watchNamespace, route.Namespace, bNS, ref,
					&rule, grantCache, depCache, depRec,
				); err != nil {
					return nil, time.Time{}, err
				}
			} else {
				rb, refNotPermitted, err := resolveRuleBackend(
					ctx, c, gatewayNamespace, watchNamespace, legacyClusterSecretRead, route.Namespace, bNS, ref,
					backendCache, grantCache, depCache, depRec,
				)
				if err != nil {
					return nil, time.Time{}, err
				}
				rule.RefNotPermitted = refNotPermitted
				rule.Backend, rule.HostKey = rb.addr, rb.hostKey
				rule.ResolvedClusterIP = rb.resolvedClusterIP
				rule.HostKeyError = rb.hostKeyErr
				rule.HostKeyInlineInvalid = rb.hostKeyInlineInvalid
				rule.BackendInvalid = rb.externalName || rb.noSelector || rb.forbiddenTarget
				switch {
				case rb.forbiddenTarget:
					rule.BackendError = rb.forbiddenErr
				case rb.externalName:
					rule.BackendError = fmt.Sprintf("backend Service %q has unsupported type ExternalName", rule.BackendRef)
				case rb.noSelector:
					rule.BackendError = fmt.Sprintf("backend Service %q must define a non-empty pod selector", rule.BackendRef)
				}
				if !refNotPermitted {
					pols, polExp, polErr := resolveRuleAccessPolicies(
						ctx, c, gatewayNamespace, watchNamespace, bNS, ref.Name, now, policyCache, depCache, depRec,
					)
					if polErr != nil {
						return nil, time.Time{}, polErr
					}
					rule.AccessPolicies = pols
					nextPolicyExpiry = earlierNonZeroTime(nextPolicyExpiry, polExp)
				}
			}
		}
		if len(r.AuthorizedKeys) > 0 {
			rule.AuthorizedKeys = slices.Clone(r.AuthorizedKeys)
		}
		if !rule.RefNotPermitted && len(r.AuthorizedKeysFrom) > 0 {
			keySets, srcErr, parseErr, err := resolveAuthorizedKeysFrom(
				ctx, c, gatewayNamespace, legacyClusterSecretRead, route.Namespace, r.AuthorizedKeysFrom, authKeysCache, depCache, depRec,
			)
			if err != nil {
				return nil, time.Time{}, err
			}
			rule.AuthKeysSourceError = srcErr
			rule.AuthKeysParseError = parseErr
			if len(keySets) > 0 {
				rule.AuthorizedKeySets = keySets
			}
		}
		rules = append(rules, rule)
	}
	return rules, nextPolicyExpiry, nil
}

// resolveDisabledRuleRef checks cross-namespace SSHReferenceGrant permission
// and inline hostKey syntax on a disabled route/rule without ever probing the
// target backend Service or Secret.
func resolveDisabledRuleRef(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace, watchNamespace, routeNS, targetNS string,
	ref v1.SSHBackendRef,
	rule *sshgateway.Rule,
	grantCache map[string][]v1.SSHReferenceGrant,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) error {
	if targetNS != routeNS {
		port := ref.Port
		if port == 0 {
			port = sshPort
		}
		permitted, err := isReferencePermitted(
			ctx, c, gatewayNamespace, watchNamespace, routeNS, targetNS, ref.Name, ref.Username, port,
			grantCache, depCache, depRec,
		)
		if err != nil {
			return err
		}
		if !permitted {
			rule.RefNotPermitted = true
			return nil
		}
	}
	if ref.HostKey != "" {
		if _, err := sshgateway.ParsePublicKey(ref.HostKey); err != nil {
			rule.HostKeyInlineInvalid = true
			rule.HostKeyError = fmt.Sprintf("inline hostKey is invalid: %v", err)
		}
	}
	return nil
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
	gatewayNamespace, watchNamespace string,
	legacyClusterSecretRead bool,
	routeNS, targetNS string,
	ref v1.SSHBackendRef,
	backendCache map[string]resolvedBackend,
	grantCache map[string][]v1.SSHReferenceGrant,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) (resolvedBackend, bool, error) {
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
			return resolvedBackend{}, false, err
		}
		if !permitted {
			// Never probe the target Service or Secret when unpermitted to prevent existence oracles.
			return resolvedBackend{}, true, nil
		}
	}
	svcKey := types.NamespacedName{Namespace: targetNS, Name: ref.Name}
	hostKeyObj := types.NamespacedName{Namespace: targetNS, Name: naming.SSHHostKeySecret(ref.Name)}
	if ref.HostKey == "" && backendCache != nil {
		cacheKey := targetNS + "/" + ref.Name + ":" + strconv.Itoa(int(port))
		if rb, hit := backendCache[cacheKey]; hit {
			depRec.add(depKindService, svcKey, rb.svcDep)
			if rb.hasCMDep {
				depRec.add(depKindConfigMap, hostKeyObj, rb.cmDep)
			}
			if rb.hasSecretDep {
				depRec.add(depKindSecret, hostKeyObj, rb.secDep)
			}
			return rb, false, nil
		}
		rb, err := resolveBackend(ctx, c, targetNS, ref, legacyClusterSecretRead, depCache, depRec)
		if err != nil {
			return resolvedBackend{}, false, err
		}
		backendCache[cacheKey] = rb
		return rb, false, nil
	}
	rb, err := resolveBackend(ctx, c, targetNS, ref, legacyClusterSecretRead, depCache, depRec)
	if err != nil {
		return resolvedBackend{}, false, err
	}
	return rb, false, nil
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
	gatewayNamespace string,
	legacyClusterSecretRead bool,
	routeNS string,
	sources []v1.SSHAuthorizedKeysSource,
	authKeysCache map[string]resolvedAuthKeys,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) ([]sshgateway.AuthorizedKeySet, string, string, error) {
	sets := make([]sshgateway.AuthorizedKeySet, 0, len(sources))
	for _, src := range sources {
		res, err := loadAuthorizedKeysSource(
			ctx, c, gatewayNamespace, legacyClusterSecretRead, routeNS, src, authKeysCache, depCache, depRec,
		)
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
	gatewayNamespace string,
	legacyClusterSecretRead bool,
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
	if !hasCM && isProtectedGatewaySecretName(name) {
		return resolvedAuthKeys{sourceErr: secretAuthKeysNotFoundMsg}, nil
	}
	if !hasCM && !legacyClusterSecretRead && routeNS != gatewayNamespace {
		return resolvedAuthKeys{sourceErr: secretAuthKeysNotFoundMsg}, nil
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

	raw, sourceErr, sourceLabeled, st, err := fetchAuthorizedKeysData(ctx, c, objKey, dataKey, hasCM, depCache)
	if err != nil {
		return resolvedAuthKeys{}, err
	}
	depRec.add(depKind, objKey, st)
	res := resolvedAuthKeys{sourceErr: sourceErr, dep: st}
	if res.sourceErr == "" {
		keySet, parseErr := sshgateway.ParseAuthorizedKeySet(raw, sshgateway.MaxAuthorizedKeysPerRule)
		if parseErr != nil {
			if !sourceLabeled {
				// Never distinguish a missing ConfigMap/Secret/key from an unlabeled
				// object whose payload is not valid authorized_keys (prevents existence oracle).
				res.sourceErr = authKeysSourceNotFoundMsg
			} else {
				res.parseErr = fmt.Sprintf("%s %q[%q]: %v", kind, name, dataKey, parseErr)
			}
		} else {
			res.keySet = keySet
		}
	}

	if authKeysCache != nil {
		authKeysCache[cacheKey] = res
	}
	return res, nil
}

func isProtectedGatewaySecretName(name string) bool {
	return name == naming.SSHIdentitySecretName ||
		name == naming.SnapshotSigningSecretName ||
		strings.HasPrefix(name, "sh.helm.release.") ||
		(strings.HasPrefix(name, sshgwNamePrefix) && strings.HasSuffix(name, hostKeySecretSuffix))
}

func fetchAuthorizedKeysData(
	ctx context.Context,
	c client.Reader,
	key types.NamespacedName,
	dataKey string,
	isConfigMap bool,
	depCache *depLookupCache,
) (string, string, bool, depState, error) {
	if isConfigMap {
		cm := &corev1.ConfigMap{}
		err := c.Get(ctx, key, cm)
		if apierrors.IsNotFound(err) {
			st := depState{missing: true}
			if depCache != nil {
				depCache.configMaps[key] = st
			}
			return "", authKeysSourceNotFoundMsg, false, st, nil
		}
		if err != nil {
			return "", "", false, depState{}, err
		}
		st := depState{rv: cm.ResourceVersion}
		if depCache != nil {
			depCache.configMaps[key] = st
		}
		labeled := hasAuthorizedKeysLabel(cm.Labels)
		val, ok := cm.Data[dataKey]
		if !ok {
			return "", authKeysSourceNotFoundMsg, labeled, st, nil
		}
		return val, "", labeled, st, nil
	}
	sec := &corev1.Secret{}
	err := c.Get(ctx, key, sec)
	if apierrors.IsNotFound(err) {
		st := depState{missing: true}
		if depCache != nil {
			depCache.secrets[key] = st
		}
		return "", secretAuthKeysNotFoundMsg, false, st, nil
	}
	if err != nil {
		return "", "", false, depState{}, err
	}
	st := depState{rv: sec.ResourceVersion}
	if depCache != nil {
		depCache.secrets[key] = st
	}
	labeled := hasAuthorizedKeysLabel(sec.Labels)
	if !labeled {
		return "", secretAuthKeysNotFoundMsg, false, st, nil
	}
	val, ok := sec.Data[dataKey]
	if !ok {
		return "", secretAuthKeysNotFoundMsg, true, st, nil
	}
	return string(val), "", true, st, nil
}

func isProtectedBackendService(svc *corev1.Service) bool {
	if svc == nil {
		return false
	}
	if svc.Namespace == "default" && svc.Name == kubeAPIServiceName {
		return true
	}
	if svc.Labels[naming.LabelManagedBy] == naming.ManagedBy {
		return true
	}
	if svc.Labels["control-plane"] == "controller-manager" {
		return true
	}
	if comp := svc.Labels[naming.LabelComponent]; comp == "controller-manager" ||
		comp == "gateway" || comp == "metrics" || comp == "snapshot" ||
		comp == naming.ComponentSSHGateway || comp == naming.ComponentSSHGatewayMetrics {
		return true
	}
	return false
}

// resolveBackend finds the Service ref names in namespace and the host public
// key of the sshd behind it. ExternalName Services, selector-less Services,
// default/kubernetes, and gateway/controller Services are rejected to prevent
// SSRF and control-plane loopback. When ref.HostKey is provided, it is parsed
// directly as an OpenSSH public key without looking up <service>-hostkey.
// Otherwise, <service>-hostkey ConfigMap (keys host_public_keys or
// ssh_host_ed25519_key) is preferred, falling back to <service>-hostkey Secret
// only when legacyClusterSecretRead is true. Private key PEMs are never accepted.
func resolveBackend(
	ctx context.Context,
	c client.Reader,
	namespace string,
	ref v1.SSHBackendRef,
	legacyClusterSecretRead bool,
	depCache *depLookupCache,
	depRec *routeDepRecorder,
) (resolvedBackend, error) {
	svcKey := types.NamespacedName{Namespace: namespace, Name: ref.Name}
	if namespace == "default" && ref.Name == "kubernetes" {
		return resolvedBackend{
			forbiddenTarget: true,
			forbiddenErr:    `backend Service "default/kubernetes" is forbidden`,
		}, nil
	}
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
	noSelector := len(svc.Spec.Selector) == 0
	protected := isProtectedBackendService(svc)
	svcSt := depState{
		rv:           svc.ResourceVersion,
		clusterIP:    svc.Spec.ClusterIP,
		externalName: svc.Spec.Type == corev1.ServiceTypeExternalName,
		noSelector:   noSelector,
		protected:    protected,
	}
	if depCache != nil {
		depCache.services[svcKey] = svcSt
	}
	depRec.add(depKindService, svcKey, svcSt)
	if protected {
		return resolvedBackend{
			forbiddenTarget: true,
			forbiddenErr:    fmt.Sprintf("backend Service %q is a protected gateway or controller Service", svcKey.String()),
			svcDep:          svcSt,
		}, nil
	}
	if svc.Spec.Type == corev1.ServiceTypeExternalName {
		return resolvedBackend{externalName: true, svcDep: svcSt}, nil
	}
	if noSelector {
		return resolvedBackend{noSelector: true, svcDep: svcSt}, nil
	}

	port := ref.Port
	if port == 0 {
		port = sshPort
	}
	var addr string
	var resolvedClusterIP bool
	if ip, err := netip.ParseAddr(svc.Spec.ClusterIP); err == nil && !ip.IsUnspecified() {
		addr = net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
		resolvedClusterIP = true
	} else {
		addr = net.JoinHostPort(svc.Name+"."+namespace+".svc", strconv.Itoa(int(port)))
	}

	if ref.HostKey != "" {
		key, err := sshgateway.ParsePublicKey(ref.HostKey)
		if err != nil {
			return resolvedBackend{
				addr:                 addr,
				resolvedClusterIP:    resolvedClusterIP,
				hostKeyErr:           fmt.Sprintf("inline hostKey is invalid: %v", err),
				hostKeyInlineInvalid: true,
				svcDep:               svcSt,
			}, nil
		}
		return resolvedBackend{addr: addr, resolvedClusterIP: resolvedClusterIP, hostKey: key, svcDep: svcSt}, nil
	}

	hostKeyObj := types.NamespacedName{Namespace: namespace, Name: naming.SSHHostKeySecret(svc.Name)}
	cm := &corev1.ConfigMap{}
	if err := c.Get(ctx, hostKeyObj, cm); err == nil {
		cmSt := depState{rv: cm.ResourceVersion}
		if depCache != nil {
			depCache.configMaps[hostKeyObj] = cmSt
		}
		depRec.add(depKindConfigMap, hostKeyObj, cmSt)
		raw := cm.Data[naming.HostPublicKeysDataKey]
		if raw == "" {
			raw = cm.Data[sshgateway.SSHHostKeyKey]
		}
		key, parseErr := sshgateway.ParseHostKey([]byte(raw))
		if parseErr != nil {
			return resolvedBackend{
				addr:              addr,
				resolvedClusterIP: resolvedClusterIP,
				hostKeyErr:        fmt.Sprintf("backend host key ConfigMap %q is invalid: %v", cm.Name, parseErr),
				svcDep:            svcSt,
				hasCMDep:          true,
				cmDep:             cmSt,
			}, nil
		}
		return resolvedBackend{
			addr:              addr,
			resolvedClusterIP: resolvedClusterIP,
			hostKey:           key,
			svcDep:            svcSt,
			hasCMDep:          true,
			cmDep:             cmSt,
		}, nil
	} else if !apierrors.IsNotFound(err) {
		return resolvedBackend{}, err
	}

	cmSt := depState{missing: true}
	if depCache != nil {
		depCache.configMaps[hostKeyObj] = cmSt
	}
	depRec.add(depKindConfigMap, hostKeyObj, cmSt)

	if !legacyClusterSecretRead {
		return resolvedBackend{
			addr:              addr,
			resolvedClusterIP: resolvedClusterIP,
			svcDep:            svcSt,
			hasCMDep:          true,
			cmDep:             cmSt,
		}, nil
	}

	sec := &corev1.Secret{}
	if err := c.Get(ctx, hostKeyObj, sec); err != nil {
		if apierrors.IsNotFound(err) {
			secSt := depState{missing: true}
			if depCache != nil {
				depCache.secrets[hostKeyObj] = secSt
			}
			depRec.add(depKindSecret, hostKeyObj, secSt)
			return resolvedBackend{
				addr:              addr,
				resolvedClusterIP: resolvedClusterIP,
				svcDep:            svcSt,
				hasCMDep:          true,
				cmDep:             cmSt,
				hasSecretDep:      true,
				secDep:            secSt,
			}, nil
		}
		return resolvedBackend{}, err
	}
	secSt := depState{rv: sec.ResourceVersion}
	if depCache != nil {
		depCache.secrets[hostKeyObj] = secSt
	}
	depRec.add(depKindSecret, hostKeyObj, secSt)

	rawSec := sec.Data[naming.HostPublicKeysDataKey]
	if len(rawSec) == 0 {
		rawSec = sec.Data[sshgateway.SSHHostKeyKey]
	}
	key, err := sshgateway.ParseHostKey(rawSec)
	if err != nil {
		return resolvedBackend{
			addr:              addr,
			resolvedClusterIP: resolvedClusterIP,
			hostKeyErr:        fmt.Sprintf("backend host key Secret %q is invalid: %v", sec.Name, err),
			svcDep:            svcSt,
			hasCMDep:          true,
			cmDep:             cmSt,
			hasSecretDep:      true,
			secDep:            secSt,
		}, nil
	}
	return resolvedBackend{
		addr:              addr,
		resolvedClusterIP: resolvedClusterIP,
		hostKey:           key,
		svcDep:            svcSt,
		hasCMDep:          true,
		cmDep:             cmSt,
		hasSecretDep:      true,
		secDep:            secSt,
	}, nil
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

// routesForBackend returns all SSHRoutes referencing obj (Service,
// <service>-hostkey ConfigMap, or legacy <service>-hostkey Secret) via
// indexRouteBackend, filtering out cross-namespace routes not authorized by
// any SSHReferenceGrant in obj's namespace.
func routesForBackend(ctx context.Context, c client.Reader, obj client.Object) []v1.SSHRoute {
	svcName := obj.GetName()
	switch obj.(type) {
	case *corev1.Secret, *corev1.ConfigMap:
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
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for backend",
			"service", svcName, "namespace", objNS)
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
				logf.FromContext(ctx).Error(err, "Failed to list SSHReferenceGrants for backend",
					"service", svcName, "namespace", objNS)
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

func backendRequestsForGatewayNS(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	obj client.Object,
) []reconcile.Request {
	return requestsWithConflictingRoutesScoped(ctx, c, gatewayNamespace, routesForBackend(ctx, c, obj))
}

// routesForAuthorizedKeysSource returns SSHRoutes referencing obj (ConfigMap or
// Secret) via authorizedKeysFrom.
func routesForAuthorizedKeysSource(ctx context.Context, c client.Reader, obj client.Object) []v1.SSHRoute {
	var field, kindKey string
	switch obj.(type) {
	case *corev1.ConfigMap:
		field = indexRouteAuthKeysConfigMap
		kindKey = "configMap"
	case *corev1.Secret:
		field = indexRouteAuthKeysSecret
		kindKey = "secret"
	default:
		return nil
	}
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list,
		client.MatchingFields{field: backendKey(obj.GetNamespace(), obj.GetName())},
	); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for authorizedKeysFrom source",
			kindKey, obj.GetName(), "namespace", obj.GetNamespace(), "field", field)
		return nil
	}
	return list.Items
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

// routesForConfigMap returns all SSHRoutes referencing obj as either a backend
// <service>-hostkey ConfigMap or an authorizedKeysFrom ConfigMap, deduplicated.
func routesForConfigMap(ctx context.Context, c client.Reader, obj client.Object) []v1.SSHRoute {
	return routesForSecret(ctx, c, obj)
}

func configMapRouteRequests(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	obj client.Object,
) []reconcile.Request {
	return requestsWithConflictingRoutesScoped(ctx, c, gatewayNamespace, routesForConfigMap(ctx, c, obj))
}

func secretRouteRequests(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	obj client.Object,
) []reconcile.Request {
	return requestsWithConflictingRoutesScoped(ctx, c, gatewayNamespace, routesForSecret(ctx, c, obj))
}

// routesForReferenceGrantObjects returns cross-namespace SSHRoutes targeting
// the grant's namespace that match the union of from.namespace and to.name
// filters across grantObjs (e.g. ObjectOld + ObjectNew on UpdateEvent).
func routesForReferenceGrantObjects(ctx context.Context, c client.Reader, grantObjs ...client.Object) []v1.SSHRoute {
	var (
		targetNS    string
		grantName   string
		fromNS      = make(map[string]struct{}, 4)
		targetSvcs  map[string]struct{}
		wildcardSvc bool
	)
	for _, obj := range grantObjs {
		g, ok := obj.(*v1.SSHReferenceGrant)
		if !ok || g == nil {
			continue
		}
		if targetNS == "" {
			targetNS = g.Namespace
			grantName = g.Name
		}
		for _, f := range g.Spec.From {
			if f.Group == v1.GroupVersion.Group && f.Kind == kindSSHRoute && f.Namespace != "" {
				fromNS[f.Namespace] = struct{}{}
			}
		}
		for _, t := range g.Spec.To {
			if t.Group != "" || t.Kind != kindService {
				continue
			}
			if t.Name == nil || *t.Name == "" {
				wildcardSvc = true
				continue
			}
			if targetSvcs == nil {
				targetSvcs = make(map[string]struct{}, 4)
			}
			targetSvcs[*t.Name] = struct{}{}
		}
	}
	if targetNS == "" || len(fromNS) == 0 || (!wildcardSvc && len(targetSvcs) == 0) {
		return nil
	}

	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list,
		client.MatchingFields{indexRouteBackendNamespace: targetNS},
	); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for SSHReferenceGrant",
			"sshreferencegrant", grantName, "namespace", targetNS)
		return nil
	}
	if len(list.Items) == 0 {
		return nil
	}
	out := make([]v1.SSHRoute, 0, len(list.Items))
	for i := range list.Items {
		route := &list.Items[i]
		if _, ok := fromNS[route.Namespace]; !ok {
			continue
		}
		if wildcardSvc || routeTargetsAnyService(route, targetNS, targetSvcs) {
			out = append(out, *route)
		}
	}
	return out
}

func routeTargetsAnyService(route *v1.SSHRoute, targetNS string, svcNames map[string]struct{}) bool {
	for i := range route.Spec.Rules {
		for _, ref := range route.Spec.Rules[i].BackendRefs {
			if backendNamespace(route.Namespace, ref) != targetNS {
				continue
			}
			if _, ok := svcNames[ref.Name]; ok {
				return true
			}
		}
	}
	return false
}

// routesForAccessPolicyObjects returns SSHRoutes affected by policyObjs
// (ObjectOld + ObjectNew on UpdateEvent). When every policy specifies explicit
// TargetServiceNames, lookups are narrowed via indexRouteBackend instead of
// waking every route in the namespace.
func routesForAccessPolicyObjects(ctx context.Context, c client.Reader, policyObjs ...client.Object) []v1.SSHRoute {
	var (
		targetNS    string
		policyName  string
		wildcardNS  bool
		targetSvcs  map[string]struct{}
		policyFound bool
	)
	for _, obj := range policyObjs {
		pol, ok := obj.(*v1.SSHAccessPolicy)
		if !ok || pol == nil {
			continue
		}
		policyFound = true
		if targetNS == "" {
			targetNS = pol.Namespace
			policyName = pol.Name
		}
		if len(pol.Spec.TargetServiceNames) == 0 {
			wildcardNS = true
			continue
		}
		if targetSvcs == nil {
			targetSvcs = make(map[string]struct{}, len(pol.Spec.TargetServiceNames))
		}
		for _, svcName := range pol.Spec.TargetServiceNames {
			if svcName != "" {
				targetSvcs[svcName] = struct{}{}
			}
		}
	}
	if !policyFound || targetNS == "" {
		return nil
	}
	if wildcardNS {
		list := &v1.SSHRouteList{}
		if err := c.List(ctx, list,
			client.MatchingFields{indexRouteAllBackendNamespaces: targetNS},
		); err != nil {
			logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for SSHAccessPolicy",
				"sshaccesspolicy", policyName, "namespace", targetNS)
			return nil
		}
		return list.Items
	}
	if len(targetSvcs) == 0 {
		return nil
	}
	seen := make(map[types.NamespacedName]struct{}, len(targetSvcs))
	var out []v1.SSHRoute
	list := &v1.SSHRouteList{}
	for svcName := range targetSvcs {
		if err := c.List(ctx, list,
			client.MatchingFields{indexRouteBackend: backendKey(targetNS, svcName)},
		); err != nil {
			logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for SSHAccessPolicy",
				"sshaccesspolicy", policyName, "namespace", targetNS, "service", svcName)
			return out
		}
		for i := range list.Items {
			k := client.ObjectKeyFromObject(&list.Items[i])
			if _, dup := seen[k]; !dup {
				seen[k] = struct{}{}
				out = append(out, list.Items[i])
			}
		}
	}
	return out
}

// referenceGrantRequestsObjects requests reconciles for SSHRoutes affected by
// an SSHReferenceGrant event and any gateway-scoped username-conflicting siblings.
func referenceGrantRequestsObjects(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	grantObjs ...client.Object,
) []reconcile.Request {
	return requestsWithConflictingRoutesScoped(ctx, c, gatewayNamespace, routesForReferenceGrantObjects(ctx, c, grantObjs...))
}

// gatewaySecretRequests consolidates all Secret watch fan-out for
// SSHGatewayReconciler: platform identity Secret, externally-managed primary
// host key Secrets, gateway extraHostKey Secrets, backend hostkey Secrets, and
// authorizedKeysFrom Secrets.
func gatewaySecretRequests(ctx context.Context, c client.Reader, gatewayNamespace string, obj client.Object) []reconcile.Request {
	if obj.GetNamespace() == gatewayNamespace && obj.GetName() == naming.SSHIdentitySecretName {
		return gatewayRequests(ctx, c, gatewayNamespace)
	}
	var directReqs []reconcile.Request
	if obj.GetNamespace() == gatewayNamespace {
		if strings.HasPrefix(obj.GetName(), sshgwNamePrefix) && strings.HasSuffix(obj.GetName(), hostKeySecretSuffix) {
			if ctrlRef := metav1.GetControllerOf(obj); ctrlRef != nil && ctrlRef.Kind == kindSSHGateway {
				// Gateway-owned primary host key Secrets are already handled by Owns(&corev1.Secret{}).
				return nil
			}
			gwName := strings.TrimSuffix(strings.TrimPrefix(obj.GetName(), sshgwNamePrefix), hostKeySecretSuffix)
			if gwName != "" {
				directReqs = []reconcile.Request{{NamespacedName: types.NamespacedName{Namespace: gatewayNamespace, Name: gwName}}}
			}
		} else {
			directReqs = gatewayRequestsForGatewaySecret(ctx, c, gatewayNamespace, obj.GetName())
		}
	}
	routeReqs := gatewaysForRoutes(gatewayNamespace, routesForSecret(ctx, c, obj))
	if len(directReqs) == 0 {
		return routeReqs
	}
	if len(routeReqs) == 0 {
		return directReqs
	}
	seen := make(map[types.NamespacedName]struct{}, len(directReqs)+len(routeReqs))
	out := make([]reconcile.Request, 0, len(directReqs)+len(routeReqs))
	for _, req := range directReqs {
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
		logf.FromContext(ctx).Error(err, "Failed to list SSHGateways",
			"namespace", gatewayNamespace, "reason", reason)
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

func gatewayRequestsForGatewaySecret(ctx context.Context, c client.Reader, gatewayNamespace, secretName string) []reconcile.Request {
	return collectGatewayRequests(ctx, c, gatewayNamespace, "gatewaySecret", func(gw *v1.SSHGateway) bool {
		if gw.Spec.ExtraHostKeySecretName == secretName {
			return true
		}
		return gw.Spec.AutoWake != nil && strings.TrimSpace(gw.Spec.AutoWake.AuthTokenSecretName) == secretName
	})
}

func gatewaySelectorChangedForNamespace(gw *v1.SSHGateway, oldObj, newObj client.Object) bool {
	if len(gw.Spec.Listeners) == 0 ||
		gw.Spec.Listeners[0].AllowedRoutes == nil ||
		gw.Spec.Listeners[0].AllowedRoutes.Namespaces == nil ||
		gw.Spec.Listeners[0].AllowedRoutes.Namespaces.From != v1.RouteNamespacesSelector {
		return false
	}
	sel, err := validateAllowedRoutes(gw.Spec.Listeners[0])
	if err != nil || sel == nil {
		return false
	}
	oldMatch := oldObj != nil && sel.Matches(labels.Set(oldObj.GetLabels()))
	newMatch := newObj != nil && sel.Matches(labels.Set(newObj.GetLabels()))
	return oldMatch != newMatch
}

func namespaceNameFromObjects(oldObj, newObj client.Object) string {
	if newObj != nil {
		return newObj.GetName()
	}
	if oldObj != nil {
		return oldObj.GetName()
	}
	return ""
}

// gatewayRequestsForNamespaceUpdate enqueues only Selector SSHGateways whose
// namespace selector match result flipped AND only when the namespace actually
// contains at least one SSHRoute.
func gatewayRequestsForNamespaceUpdate(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	oldObj, newObj client.Object,
) []reconcile.Request {
	nsName := namespaceNameFromObjects(oldObj, newObj)
	if nsName == "" {
		return nil
	}
	routes := &v1.SSHRouteList{}
	if err := c.List(ctx, routes, client.InNamespace(nsName)); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes in namespace", "namespace", nsName)
		return nil
	}
	if len(routes.Items) == 0 {
		return nil
	}
	return collectGatewayRequests(ctx, c, gatewayNamespace, "namespace", func(gw *v1.SSHGateway) bool {
		return gatewaySelectorChangedForNamespace(gw, oldObj, newObj)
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
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for gateway",
			"sshgateway", gwObj.GetName(), "namespace", gwObj.GetNamespace())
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
			logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for SSHGatewayClass",
				"sshgatewayclass", classObj.GetName(), "sshgateway", gwReq.Name)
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

// routesForNamespaceUpdate requests reconciles for SSHRoutes inside a modified
// namespace (and their gateway-scoped conflicting siblings) ONLY when at least
// one Selector SSHGateway's match result for that namespace actually changed.
func routesForNamespaceUpdate(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	oldObj, newObj client.Object,
) []reconcile.Request {
	nsName := namespaceNameFromObjects(oldObj, newObj)
	if nsName == "" {
		return nil
	}
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list, client.InNamespace(nsName)); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes in namespace", "namespace", nsName)
		return nil
	}
	if len(list.Items) == 0 {
		return nil
	}
	changedGWs := collectGatewayRequests(ctx, c, gatewayNamespace, "namespace", func(gw *v1.SSHGateway) bool {
		return gatewaySelectorChangedForNamespace(gw, oldObj, newObj)
	})
	if len(changedGWs) == 0 {
		return nil
	}
	return requestsWithConflictingRoutesScoped(ctx, c, gatewayNamespace, list.Items)
}

func conflictingRoutesForGatewayNS(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	routeObjs ...client.Object,
) []reconcile.Request {
	seenRoutes := make(map[types.NamespacedName]struct{}, len(routeObjs))
	seenKeys := make(map[userGatewayKey]struct{})
	var reqs []reconcile.Request
	var routes []v1.SSHRoute
	list := &v1.SSHRouteList{}
	for _, obj := range routeObjs {
		route, ok := obj.(*v1.SSHRoute)
		if !ok || route == nil {
			continue
		}
		seenRoutes[client.ObjectKeyFromObject(route)] = struct{}{}
		routes = append(routes, *route)
	}
	var extra []v1.SSHRoute
	reqs = appendSameNamespaceQuotaSiblings(ctx, c, gatewayNamespace, routes, seenRoutes, list, reqs, &extra)
	for i := range routes {
		reqs = appendConflictingUserRoutes(ctx, c, gatewayNamespace, &routes[i], seenRoutes, seenKeys, list, reqs)
	}
	for i := range extra {
		reqs = appendConflictingUserRoutes(ctx, c, gatewayNamespace, &extra[i], seenRoutes, seenKeys, list, reqs)
	}
	return reqs
}

func requestsWithConflictingRoutesScoped(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	items []v1.SSHRoute,
) []reconcile.Request {
	if len(items) == 0 {
		return nil
	}
	seenRoutes := make(map[types.NamespacedName]struct{}, len(items))
	seenKeys := make(map[userGatewayKey]struct{}, len(items))
	reqs := make([]reconcile.Request, 0, len(items))
	for i := range items {
		k := client.ObjectKeyFromObject(&items[i])
		if _, ok := seenRoutes[k]; !ok {
			seenRoutes[k] = struct{}{}
			reqs = append(reqs, reconcile.Request{NamespacedName: k})
		}
	}
	list := &v1.SSHRouteList{}
	var extra []v1.SSHRoute
	reqs = appendSameNamespaceQuotaSiblings(ctx, c, gatewayNamespace, items, seenRoutes, list, reqs, &extra)
	for i := range items {
		reqs = appendConflictingUserRoutes(ctx, c, gatewayNamespace, &items[i], seenRoutes, seenKeys, list, reqs)
	}
	for i := range extra {
		reqs = appendConflictingUserRoutes(ctx, c, gatewayNamespace, &extra[i], seenRoutes, seenKeys, list, reqs)
	}
	return reqs
}

// appendSameNamespaceQuotaSiblings enqueues other SSHRoutes in the same
// namespace sharing a quota-limited SSHGateway so freeing or claiming quota
// re-evaluates sibling routes promptly.
func appendSameNamespaceQuotaSiblings(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	items []v1.SSHRoute,
	seenRoutes map[types.NamespacedName]struct{},
	list *v1.SSHRouteList,
	reqs []reconcile.Request,
	extraRoutes *[]v1.SSHRoute,
) []reconcile.Request {
	gwQuota := make(map[types.NamespacedName]bool, 2)
	expandedNS := make(map[string]map[types.NamespacedName]struct{}, 2)
	for i := range items {
		r := &items[i]
		var targetGWs []types.NamespacedName
		for _, ref := range r.Spec.ParentRefs {
			gwKey := parentGateway(ref, gatewayNamespace)
			if gwKey.Namespace == "" || gwKey.Name == "" || (gatewayNamespace != "" && gwKey.Namespace != gatewayNamespace) {
				continue
			}
			hasQuota, known := gwQuota[gwKey]
			if !known {
				var gw v1.SSHGateway
				if err := c.Get(ctx, gwKey, &gw); err == nil && maxUsernamesPerNamespace(&gw) > 0 {
					hasQuota = true
				}
				gwQuota[gwKey] = hasQuota
			}
			if !hasQuota {
				continue
			}
			if expandedNS[r.Namespace] == nil {
				expandedNS[r.Namespace] = make(map[types.NamespacedName]struct{}, 2)
			}
			if _, done := expandedNS[r.Namespace][gwKey]; !done {
				expandedNS[r.Namespace][gwKey] = struct{}{}
				targetGWs = append(targetGWs, gwKey)
			}
		}
		if len(targetGWs) == 0 {
			continue
		}
		if err := c.List(ctx, list, client.InNamespace(r.Namespace)); err != nil {
			logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for namespace quota check", "namespace", r.Namespace)
			continue
		}
		for j := range list.Items {
			sib := &list.Items[j]
			matches := false
			for _, gwKey := range targetGWs {
				if routeReferencesGateway(sib, gatewayNamespace, gwKey) {
					matches = true
					break
				}
			}
			if !matches {
				continue
			}
			k := client.ObjectKeyFromObject(sib)
			if _, exists := seenRoutes[k]; !exists {
				seenRoutes[k] = struct{}{}
				reqs = append(reqs, reconcile.Request{NamespacedName: k})
				*extraRoutes = append(*extraRoutes, *sib)
			}
		}
	}
	return reqs
}

type userGatewayKey struct {
	username string
	gateway  types.NamespacedName
}

func routeReferencesGateway(route *v1.SSHRoute, gatewayNamespace string, gwKey types.NamespacedName) bool {
	for _, ref := range route.Spec.ParentRefs {
		if parentGateway(ref, gatewayNamespace) == gwKey {
			return true
		}
	}
	return false
}

// appendConflictingUserRoutes traverses the full username-overlap connected
// component via BFS so transitive multi-hop conflict chains (e.g. R1{u1} ->
// R2{u1,u2} -> R3{u2}) always reconcile together when an upstream route changes.
// When gatewayNamespace is non-empty, edges are scoped to shared parentRef
// gateways so independent gateways using identical usernames never wake each other.
func appendConflictingUserRoutes(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	route *v1.SSHRoute,
	seenRoutes map[types.NamespacedName]struct{},
	seenKeys map[userGatewayKey]struct{},
	list *v1.SSHRouteList,
	reqs []reconcile.Request,
) []reconcile.Request {
	var queue []userGatewayKey
	enqueueRoute := func(r *v1.SSHRoute) {
		for i := range r.Spec.Rules {
			for _, m := range r.Spec.Rules[i].Matches {
				if m.Username == "" {
					continue
				}
				if gatewayNamespace == "" {
					k := userGatewayKey{username: m.Username}
					if _, visited := seenKeys[k]; !visited {
						seenKeys[k] = struct{}{}
						queue = append(queue, k)
					}
					continue
				}
				for _, ref := range r.Spec.ParentRefs {
					k := userGatewayKey{
						username: m.Username,
						gateway:  parentGateway(ref, gatewayNamespace),
					}
					if _, visited := seenKeys[k]; !visited {
						seenKeys[k] = struct{}{}
						queue = append(queue, k)
					}
				}
			}
		}
	}
	enqueueRoute(route)

	for len(queue) > 0 {
		item := queue[0]
		queue = queue[1:]
		if err := c.List(ctx, list, client.MatchingFields{indexRouteUsername: item.username}); err != nil {
			logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for username", "username", item.username)
			return reqs
		}
		for j := range list.Items {
			other := &list.Items[j]
			if gatewayNamespace != "" && !routeReferencesGateway(other, gatewayNamespace, item.gateway) {
				continue
			}
			k := client.ObjectKeyFromObject(other)
			if _, exists := seenRoutes[k]; !exists {
				seenRoutes[k] = struct{}{}
				reqs = append(reqs, reconcile.Request{NamespacedName: k})
				enqueueRoute(other)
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
