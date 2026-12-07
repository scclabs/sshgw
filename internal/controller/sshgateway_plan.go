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
	"cmp"
	"context"
	"fmt"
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
	expiryRequeueCushion = 100 * time.Millisecond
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
	addr    string
	hostKey ssh.PublicKey
}

type resolvedAuthKeys struct {
	keys      []string
	sourceErr string
	parseErr  string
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
	v := parentVerdict{gateway: parentGateway(ref, gatewayNamespace), managed: true}
	gw := &v1.SSHGateway{}
	if err := c.Get(ctx, v.gateway, gw); err != nil {
		if apierrors.IsNotFound(err) {
			v.reason, v.message = v1.SSHReasonNoMatchingParent, "the SSHGateway does not exist"
			return v, nil
		}
		return parentVerdict{}, err
	}
	ours, err := ownsClass(ctx, c, gw.Spec.GatewayClassName)
	if err != nil {
		return parentVerdict{}, err
	}
	if !ours {
		return parentVerdict{}, nil
	}
	v.gw = gw
	if gw.Namespace != gatewayNamespace {
		v.reason, v.message = v1.SSHReasonNoMatchingParent, "SSHGateways are served in the gateway namespace only"
		return v, nil
	}
	if len(gw.Spec.Listeners) == 0 {
		v.reason, v.message = v1.SSHReasonNoMatchingParent, "the SSHGateway has no listener"
		return v, nil
	}
	listener := gw.Spec.Listeners[0]
	if ref.SectionName != nil && *ref.SectionName != listener.Name {
		v.reason = v1.SSHReasonNoMatchingParent
		v.message = fmt.Sprintf("the SSHGateway has no listener %q", *ref.SectionName)
		return v, nil
	}
	ok, err := admits(ctx, c, listener, gw.Namespace, route.Namespace)
	if err != nil {
		return parentVerdict{}, err
	}
	if !ok {
		v.reason = v1.SSHReasonNotAllowedByListeners
		v.message = fmt.Sprintf("the listener does not admit routes from namespace %q", route.Namespace)
	}
	return v, nil
}

// admits reports whether listener accepts routes from routeNS to a gateway in
// gwNS. The default is Same: only routes of the gateway's namespace.
func admits(ctx context.Context, c client.Reader, listener v1.SSHListener, gwNS, routeNS string) (bool, error) {
	return admitsCached(ctx, c, listener, gwNS, routeNS, nil, nil)
}

func admitsCached(
	ctx context.Context,
	c client.Reader,
	listener v1.SSHListener,
	gwNS, routeNS string,
	parsedSelector labels.Selector,
	nsCache map[string]bool,
) (bool, error) {
	if listener.AllowedRoutes == nil || listener.AllowedRoutes.Namespaces == nil {
		return routeNS == gwNS, nil
	}
	namespaces := listener.AllowedRoutes.Namespaces
	switch namespaces.From {
	case v1.RouteNamespacesAll:
		return true, nil
	case v1.RouteNamespacesSelector:
		if namespaces.Selector == nil {
			return false, nil
		}
		if nsCache != nil {
			if ok, cached := nsCache[routeNS]; cached {
				return ok, nil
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
		if err := c.Get(ctx, types.NamespacedName{Name: routeNS}, ns); err != nil {
			if apierrors.IsNotFound(err) {
				if nsCache != nil {
					nsCache[routeNS] = false
				}
				return false, nil
			}
			return false, err
		}
		matched := selector.Matches(labels.Set(ns.Labels))
		if nsCache != nil {
			nsCache[routeNS] = matched
		}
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
	return max(expiry.Sub(now), 0) + expiryRequeueCushion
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

// planSSHGateway plans the configuration of gw from the SSHRoutes attached to
// it. Caller must have verified that gw is in the gateway namespace with a
// valid listener.
func planSSHGateway(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	gw *v1.SSHGateway,
	now time.Time,
) (gatewayPlanResult, error) {
	if len(gw.Spec.Listeners) == 0 {
		return gatewayPlanResult{
			plan: sshgateway.Build(sshpiperIdentityDir+"/"+sshpiperIdentityFile, nil),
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
			plan: sshgateway.Build(sshpiperIdentityDir+"/"+sshpiperIdentityFile, nil),
		}, nil
	}

	nsCache := make(map[string]bool, 16)
	backendCache := make(map[string]resolvedBackend, len(routes.Items))
	grantCache := make(map[string][]v1.SSHReferenceGrant)
	authKeysCache := make(map[string]resolvedAuthKeys)
	attached := make([]sshgateway.Route, 0, len(routes.Items))
	var nextExpiry time.Time

	for i := range routes.Items {
		route := &routes.Items[i]
		if !routeMatchesGateway(route, gatewayNamespace, gwKey, listener.Name) {
			continue
		}
		ok, err := admitsCached(ctx, c, listener, gw.Namespace, route.Namespace, parsedSelector, nsCache)
		if err != nil {
			return gatewayPlanResult{}, err
		}
		if !ok {
			continue
		}
		expired, expiredAt, futureExp := routeExpiryState(route, now)
		if !futureExp.IsZero() && (nextExpiry.IsZero() || futureExp.Before(nextExpiry)) {
			nextExpiry = futureExp
		}
		gwRoute := sshgateway.Route{
			Namespace: route.Namespace,
			Name:      route.Name,
			Created:   route.CreationTimestamp.Time,
			Disabled:  route.Spec.Disabled,
			Expired:   expired,
			ExpiredAt: expiredAt,
		}
		if !route.Spec.Disabled && !expired {
			rules, err := resolveRulesCached(ctx, c, route, backendCache, grantCache, authKeysCache)
			if err != nil {
				return gatewayPlanResult{}, err
			}
			gwRoute.Rules = rules
		}
		attached = append(attached, gwRoute)
	}

	plan := sshgateway.Build(sshpiperIdentityDir+"/"+sshpiperIdentityFile, attached)
	backendNS := collectAcceptedBackendNamespaces(attached, plan)
	return gatewayPlanResult{
		plan:              plan,
		nextExpiry:        nextExpiry,
		backendNamespaces: backendNS,
	}, nil
}

func collectAcceptedBackendNamespaces(routes []sshgateway.Route, plan sshgateway.Plan) []string {
	seen := make(map[string]struct{})
	for _, route := range routes {
		if _, rejected := plan.Problems[route.Namespace+"/"+route.Name]; rejected {
			continue
		}
		for _, rule := range route.Rules {
			if rule.Disabled || rule.BackendRef == "" {
				continue
			}
			if ns, _, ok := strings.Cut(rule.BackendRef, "/"); ok && ns != "" {
				seen[ns] = struct{}{}
			}
		}
	}
	if len(seen) == 0 {
		return nil
	}
	out := make([]string, 0, len(seen))
	for ns := range seen {
		out = append(out, ns)
	}
	slices.Sort(out)
	return out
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

// resolveRouteForGateway computes route's Problem on an admitted gateway in
// O(1) when no older route contends for the same username, falling back to
// full planSSHGateway only on username collisions. It also returns the earliest
// future expiry among route and any older contending routes.
func resolveRouteForGateway(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	route *v1.SSHRoute,
	gw *v1.SSHGateway,
	now time.Time,
	plans map[types.NamespacedName]sshgateway.Plan,
) (sshgateway.Problem, time.Time, error) {
	expired, expiredAt, nextExpiry := routeExpiryState(route, now)
	gwRoute := sshgateway.Route{
		Namespace: route.Namespace,
		Name:      route.Name,
		Created:   route.CreationTimestamp.Time,
		Disabled:  route.Spec.Disabled,
		Expired:   expired,
		ExpiredAt: expiredAt,
	}
	if !route.Spec.Disabled && !expired {
		rules, err := resolveRulesCached(ctx, c, route, nil, nil, nil)
		if err != nil {
			return sshgateway.Problem{}, time.Time{}, err
		}
		gwRoute.Rules = rules
	}
	if p, bad := sshgateway.ValidateRoute(gwRoute); bad {
		return p, nextExpiry, nil
	}

	gwKey := client.ObjectKeyFromObject(gw)
	listenerName := gw.Spec.Listeners[0].Name
	routeKey := route.Namespace + "/" + route.Name

	needFullPlan, contenderExpiry, err := checkOlderContenders(
		ctx, c, gatewayNamespace, route, gwRoute.Rules, gwKey, listenerName, now,
	)
	if err != nil {
		return sshgateway.Problem{}, time.Time{}, err
	}
	if !contenderExpiry.IsZero() && (nextExpiry.IsZero() || contenderExpiry.Before(nextExpiry)) {
		nextExpiry = contenderExpiry
	}

	if !needFullPlan {
		return sshgateway.Problem{}, nextExpiry, nil
	}

	plan, ok := plans[gwKey]
	if !ok {
		res, err := planSSHGateway(ctx, c, gatewayNamespace, gw, now)
		if err != nil {
			return sshgateway.Problem{}, time.Time{}, err
		}
		plan = res.plan
		plans[gwKey] = plan
	}
	return plan.Problems[routeKey], nextExpiry, nil
}

func checkOlderContenders(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	route *v1.SSHRoute,
	rules []sshgateway.Rule,
	gwKey types.NamespacedName,
	listenerName string,
	now time.Time,
) (bool, time.Time, error) {
	needFullPlan := false
	var earliestExpiry time.Time
	seenUsers := make(map[string]struct{}, len(rules))
	candidates := &v1.SSHRouteList{}
	for _, rule := range rules {
		if rule.Disabled {
			continue
		}
		for _, u := range rule.Usernames {
			if _, ok := seenUsers[u]; ok {
				continue
			}
			seenUsers[u] = struct{}{}
			if err := c.List(ctx, candidates, client.MatchingFields{indexRouteUsername: u}); err != nil {
				return false, time.Time{}, err
			}
			for i := range candidates.Items {
				other := &candidates.Items[i]
				if other.Namespace == route.Namespace && other.Name == route.Name {
					continue
				}
				if !routeMatchesGateway(other, gatewayNamespace, gwKey, listenerName) {
					continue
				}
				if routeSortsBefore(other, route) {
					needFullPlan = true
					if _, _, exp := routeExpiryState(other, now); !exp.IsZero() {
						if earliestExpiry.IsZero() || exp.Before(earliestExpiry) {
							earliestExpiry = exp
						}
					}
				}
			}
		}
	}
	return needFullPlan, earliestExpiry, nil
}

func routeSortsBefore(a, b *v1.SSHRoute) bool {
	return cmp.Or(
		a.CreationTimestamp.Compare(b.CreationTimestamp.Time),
		strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name),
	) < 0
}

// resolveRulesCached resolves the backend, host key, cross-namespace grants,
// and authorizedKeysFrom sources of each rule of route.
func resolveRulesCached(
	ctx context.Context,
	c client.Reader,
	route *v1.SSHRoute,
	backendCache map[string]resolvedBackend,
	grantCache map[string][]v1.SSHReferenceGrant,
	authKeysCache map[string]resolvedAuthKeys,
) ([]sshgateway.Rule, error) {
	rules := make([]sshgateway.Rule, 0, len(route.Spec.Rules))
	for _, r := range route.Spec.Rules {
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
			addr, key, refNotPermitted, err := resolveRuleBackend(ctx, c, route.Namespace, bNS, ref, backendCache, grantCache)
			if err != nil {
				return nil, err
			}
			rule.RefNotPermitted = refNotPermitted
			rule.Backend, rule.BackendUser, rule.HostKey = addr, ref.Username, key
		}
		if len(r.AuthorizedKeys) > 0 {
			rule.AuthorizedKeys = slices.Clone(r.AuthorizedKeys)
		}
		if !rule.RefNotPermitted && len(r.AuthorizedKeysFrom) > 0 {
			fromKeys, srcErr, parseErr, err := resolveAuthorizedKeysFrom(ctx, c, route.Namespace, r.AuthorizedKeysFrom, authKeysCache)
			if err != nil {
				return nil, err
			}
			rule.AuthKeysSourceError = srcErr
			rule.AuthKeysParseError = parseErr
			if len(fromKeys) > 0 {
				rule.AuthorizedKeys = append(rule.AuthorizedKeys, fromKeys...)
			}
		}
		rules = append(rules, rule)
	}
	return rules, nil
}

func resolveRuleBackend(
	ctx context.Context,
	c client.Reader,
	routeNS, targetNS string,
	ref v1.SSHBackendRef,
	cache map[string]resolvedBackend,
	grantCache map[string][]v1.SSHReferenceGrant,
) (string, ssh.PublicKey, bool, error) {
	if targetNS != routeNS {
		permitted, err := isReferencePermitted(ctx, c, routeNS, targetNS, ref.Name, grantCache)
		if err != nil {
			return "", nil, false, err
		}
		if !permitted {
			// Do not probe the target Service or Secret when unpermitted to prevent existence oracles.
			return "", nil, true, nil
		}
	}
	port := ref.Port
	if port == 0 {
		port = sshPort
	}
	if ref.HostKey == "" && cache != nil {
		cacheKey := fmt.Sprintf("%s/%s:%d", targetNS, ref.Name, port)
		if rb, hit := cache[cacheKey]; hit {
			return rb.addr, rb.hostKey, false, nil
		}
		addr, key, err := resolveBackend(ctx, c, targetNS, ref)
		if err != nil {
			return "", nil, false, err
		}
		cache[cacheKey] = resolvedBackend{addr: addr, hostKey: key}
		return addr, key, false, nil
	}
	addr, key, err := resolveBackend(ctx, c, targetNS, ref)
	if err != nil {
		return "", nil, false, err
	}
	return addr, key, false, nil
}

func isReferencePermitted(
	ctx context.Context,
	c client.Reader,
	fromNS, toNS, svcName string,
	grantCache map[string][]v1.SSHReferenceGrant,
) (bool, error) {
	if fromNS == toNS {
		return true, nil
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
	for i := range grants {
		if grantMatches(&grants[i], fromNS, svcName) {
			return true, nil
		}
	}
	return false, nil
}

func grantMatches(grant *v1.SSHReferenceGrant, fromNS, svcName string) bool {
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
		if t.Group == "" && t.Kind == kindService && (t.Name == nil || *t.Name == "" || *t.Name == svcName) {
			return true
		}
	}
	return false
}

func resolveAuthorizedKeysFrom(
	ctx context.Context,
	c client.Reader,
	routeNS string,
	sources []v1.SSHAuthorizedKeysSource,
	authKeysCache map[string]resolvedAuthKeys,
) ([]string, string, string, error) {
	var allKeys []string
	for _, src := range sources {
		res, err := loadAuthorizedKeysSource(ctx, c, routeNS, src, authKeysCache)
		if err != nil {
			return nil, "", "", err
		}
		if res.sourceErr != "" || res.parseErr != "" {
			return nil, res.sourceErr, res.parseErr, nil
		}
		allKeys = append(allKeys, res.keys...)
	}
	return allKeys, "", "", nil
}

func loadAuthorizedKeysSource(
	ctx context.Context,
	c client.Reader,
	routeNS string,
	src v1.SSHAuthorizedKeysSource,
	authKeysCache map[string]resolvedAuthKeys,
) (resolvedAuthKeys, error) {
	hasCM := src.ConfigMapRef != nil
	hasSec := src.SecretRef != nil
	if hasCM == hasSec {
		return resolvedAuthKeys{
			sourceErr: "authorizedKeysFrom source must specify exactly one of configMapRef or secretRef",
		}, nil
	}

	var kind, name, dataKey string
	if hasCM {
		kind, name, dataKey = "ConfigMap", src.ConfigMapRef.Name, src.ConfigMapRef.Key
	} else {
		kind, name, dataKey = "Secret", src.SecretRef.Name, src.SecretRef.Key
	}
	if name == "" {
		return resolvedAuthKeys{sourceErr: fmt.Sprintf("%s name must not be empty", kind)}, nil
	}
	if dataKey == "" {
		dataKey = sshgateway.DefaultAuthorizedKeysDataKey
	}

	cacheKey := kind + "/" + routeNS + "/" + name + "/" + dataKey
	if authKeysCache != nil {
		if cached, ok := authKeysCache[cacheKey]; ok {
			return cached, nil
		}
	}

	raw, sourceErr, err := fetchAuthorizedKeysData(ctx, c, routeNS, name, dataKey, hasCM)
	if err != nil {
		return resolvedAuthKeys{}, err
	}
	res := resolvedAuthKeys{sourceErr: sourceErr}
	if res.sourceErr == "" {
		keys, parseErr := sshgateway.ParseAuthorizedKeysBlock(raw, sshgateway.MaxAuthorizedKeysPerRule)
		if parseErr != nil {
			res.parseErr = fmt.Sprintf("%s %q[%q]: %v", kind, name, dataKey, parseErr)
		} else {
			res.keys = keys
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
	routeNS, name, dataKey string,
	isConfigMap bool,
) (string, string, error) {
	key := types.NamespacedName{Namespace: routeNS, Name: name}
	if isConfigMap {
		cm := &corev1.ConfigMap{}
		err := c.Get(ctx, key, cm)
		if apierrors.IsNotFound(err) {
			return "", fmt.Sprintf("ConfigMap %q not found", name), nil
		}
		if err != nil {
			return "", "", err
		}
		val, ok := cm.Data[dataKey]
		if !ok {
			return "", fmt.Sprintf("key %q not found in ConfigMap %q", dataKey, name), nil
		}
		return val, "", nil
	}
	sec := &corev1.Secret{}
	err := c.Get(ctx, key, sec)
	if apierrors.IsNotFound(err) {
		return "", fmt.Sprintf("Secret %q not found", name), nil
	}
	if err != nil {
		return "", "", err
	}
	val, ok := sec.Data[dataKey]
	if !ok {
		return "", fmt.Sprintf("key %q not found in Secret %q", dataKey, name), nil
	}
	return string(val), "", nil
}

// resolveBackend finds the Service ref names, in namespace, and the host key of
// the sshd behind it. ExternalName Services are rejected to prevent CNAME/SSRF
// cross-namespace or external redirection. When ref.HostKey is provided, it is
// parsed directly as an OpenSSH public key without looking up <service>-hostkey.
func resolveBackend(
	ctx context.Context,
	c client.Reader,
	namespace string,
	ref v1.SSHBackendRef,
) (string, ssh.PublicKey, error) {
	svc := &corev1.Service{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: ref.Name}, svc); err != nil {
		return "", nil, client.IgnoreNotFound(err)
	}
	if svc.Spec.Type == corev1.ServiceTypeExternalName {
		return "", nil, nil
	}
	port := ref.Port
	if port == 0 {
		port = sshPort
	}
	addr := net.JoinHostPort(fmt.Sprintf("%s.%s.svc", svc.Name, namespace), strconv.Itoa(int(port)))

	if ref.HostKey != "" {
		key, err := sshgateway.ParsePublicKey(ref.HostKey)
		if err != nil {
			// An invalid inline host key reports HostKeyNotFound.
			return addr, nil, nil
		}
		return addr, key, nil
	}

	sec := &corev1.Secret{}
	if err := c.Get(ctx, types.NamespacedName{Namespace: namespace, Name: naming.SSHHostKeySecret(svc.Name)}, sec); err != nil {
		return addr, nil, client.IgnoreNotFound(err)
	}
	key, err := sshgateway.ParseHostKey(sec.Data[sshgateway.SSHHostKeyKey])
	if err != nil {
		// An unreadable host key is no host key: the route reports HostKeyNotFound.
		return addr, nil, nil
	}
	return addr, key, nil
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

// routesForBackend returns all SSHRoutes across all namespaces that reference
// obj (Service or <service>-hostkey Secret) via indexRouteBackend.
func routesForBackend(ctx context.Context, c client.Reader, obj client.Object) []v1.SSHRoute {
	svcName := obj.GetName()
	if _, isSecret := obj.(*corev1.Secret); isSecret {
		trimmed, ok := strings.CutSuffix(svcName, hostKeySecretSuffix)
		if !ok {
			return nil
		}
		svcName = trimmed
	}
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list,
		client.MatchingFields{indexRouteBackend: backendKey(obj.GetNamespace(), svcName)},
	); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for backend")
		return nil
	}
	return list.Items
}

// backendRequests requests a reconcile of every SSHRoute (same- or cross-namespace)
// that references obj as a backend via indexRouteBackend.
func backendRequests(ctx context.Context, c client.Reader, obj client.Object) []reconcile.Request {
	return requestsFromRoutes(routesForBackend(ctx, c, obj))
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
// obj (ConfigMap or Secret) via authorizedKeysFrom.
func authorizedKeysSourceRequests(ctx context.Context, c client.Reader, obj client.Object) []reconcile.Request {
	return requestsFromRoutes(routesForAuthorizedKeysSource(ctx, c, obj))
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
	return requestsFromRoutes(routesForSecret(ctx, c, obj))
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

// referenceGrantRequests requests reconciles for SSHRoutes targeting backends
// in the namespace of an SSHReferenceGrant.
func referenceGrantRequests(ctx context.Context, c client.Reader, obj client.Object) []reconcile.Request {
	return requestsFromRoutes(routesForReferenceGrant(ctx, c, obj))
}

// gatewayRequests requests a reconcile of every SSHGateway in gatewayNamespace.
func gatewayRequests(ctx context.Context, c client.Reader, gatewayNamespace string) []reconcile.Request {
	list := &v1.SSHGatewayList{}
	var opts []client.ListOption
	if gatewayNamespace != "" {
		opts = append(opts, client.InNamespace(gatewayNamespace))
	}
	if err := c.List(ctx, list, opts...); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHGateways")
		return nil
	}
	reqs := make([]reconcile.Request, 0, len(list.Items))
	for i := range list.Items {
		reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
	}
	return reqs
}

func gatewayRequestsForClass(ctx context.Context, c client.Reader, gatewayNamespace, className string) []reconcile.Request {
	list := &v1.SSHGatewayList{}
	var opts []client.ListOption
	if gatewayNamespace != "" {
		opts = append(opts, client.InNamespace(gatewayNamespace))
	}
	if err := c.List(ctx, list, opts...); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHGateways for SSHGatewayClass")
		return nil
	}
	var reqs []reconcile.Request
	for i := range list.Items {
		if list.Items[i].Spec.GatewayClassName == className {
			reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return reqs
}

func gatewayRequestsForExtraHostKey(ctx context.Context, c client.Reader, gatewayNamespace, secretName string) []reconcile.Request {
	list := &v1.SSHGatewayList{}
	var opts []client.ListOption
	if gatewayNamespace != "" {
		opts = append(opts, client.InNamespace(gatewayNamespace))
	}
	if err := c.List(ctx, list, opts...); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHGateways for extra host key Secret")
		return nil
	}
	var reqs []reconcile.Request
	for i := range list.Items {
		if list.Items[i].Spec.ExtraHostKeySecretName == secretName {
			reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(&list.Items[i])})
		}
	}
	return reqs
}

func gatewayRequestsForSelectorNamespaces(ctx context.Context, c client.Reader, gatewayNamespace string) []reconcile.Request {
	list := &v1.SSHGatewayList{}
	var opts []client.ListOption
	if gatewayNamespace != "" {
		opts = append(opts, client.InNamespace(gatewayNamespace))
	}
	if err := c.List(ctx, list, opts...); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHGateways for Namespace")
		return nil
	}
	var reqs []reconcile.Request
	for i := range list.Items {
		gw := &list.Items[i]
		if len(gw.Spec.Listeners) > 0 &&
			gw.Spec.Listeners[0].AllowedRoutes != nil &&
			gw.Spec.Listeners[0].AllowedRoutes.Namespaces != nil &&
			gw.Spec.Listeners[0].AllowedRoutes.Namespaces.From == v1.RouteNamespacesSelector {
			reqs = append(reqs, reconcile.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
		}
	}
	return reqs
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

// routesInNamespace requests reconciles for SSHRoutes inside nsObj.
func routesInNamespace(ctx context.Context, c client.Reader, nsObj client.Object) []reconcile.Request {
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list, client.InNamespace(nsObj.GetName())); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes in namespace")
		return nil
	}
	return requestsFromRoutes(list.Items)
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
		for _, rule := range route.Spec.Rules {
			for _, m := range rule.Matches {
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
				for i := range list.Items {
					k := client.ObjectKeyFromObject(&list.Items[i])
					if _, exists := seenRoutes[k]; !exists {
						seenRoutes[k] = struct{}{}
						reqs = append(reqs, reconcile.Request{NamespacedName: k})
					}
				}
			}
		}
	}
	return reqs
}

// routeRequests requests a reconcile of every SSHRoute.
func routeRequests(ctx context.Context, c client.Reader) []reconcile.Request {
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes")
		return nil
	}
	return requestsFromRoutes(list.Items)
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
