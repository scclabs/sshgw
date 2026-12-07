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

// parentGateway is the SSHGateway a parentRef names. Gateways live in the
// gateway namespace, which is the default.
func parentGateway(ref v1.ParentReference, gatewayNamespace string) types.NamespacedName {
	ns := gatewayNamespace
	if ref.Namespace != nil {
		ns = *ref.Namespace
	}
	return types.NamespacedName{Namespace: ns, Name: ref.Name}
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
	served, err := servedGateway(ctx, c, gatewayNamespace)
	if err != nil {
		return parentVerdict{}, err
	}
	if served == nil || served.Name != gw.Name {
		v.reason, v.message = v1.SSHReasonNoMatchingParent, "the gateway namespace is served by another SSHGateway"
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

// servedGateway is the SSHGateway that serves the gateway namespace: the first
// created of the gateways of this controller. One sshpiper serves the routes
// of its namespace, so a second gateway would also serve the first one's routes.
func servedGateway(ctx context.Context, c client.Reader, gatewayNamespace string) (*v1.SSHGateway, error) {
	list := &v1.SSHGatewayList{}
	if err := c.List(ctx, list, client.InNamespace(gatewayNamespace)); err != nil {
		return nil, err
	}
	slices.SortFunc(list.Items, func(a, b v1.SSHGateway) int {
		return cmp.Or(
			a.CreationTimestamp.Compare(b.CreationTimestamp.Time),
			strings.Compare(a.Name, b.Name),
		)
	})
	for i := range list.Items {
		gw := &list.Items[i]
		if !gw.DeletionTimestamp.IsZero() {
			continue
		}
		ours, err := ownsClass(ctx, c, gw.Spec.GatewayClassName)
		if err != nil {
			return nil, err
		}
		if ours {
			return gw, nil
		}
	}
	return nil, nil
}

// planSSHGateway plans the configuration of gw from the SSHRoutes attached to
// it. It also returns how many routes are attached. Caller must have verified
// that gw is the active served gateway with at least one listener.
func planSSHGateway(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	gw *v1.SSHGateway,
) (sshgateway.Plan, int32, error) {
	if len(gw.Spec.Listeners) == 0 {
		return sshgateway.Build(sshpiperIdentityDir+"/"+sshpiperIdentityFile, nil), 0, nil
	}
	gwKey := client.ObjectKeyFromObject(gw)
	routes := &v1.SSHRouteList{}
	if err := c.List(ctx, routes, client.MatchingFields{indexRouteParent: gwKey.String()}); err != nil {
		return sshgateway.Plan{}, 0, err
	}

	listener := gw.Spec.Listeners[0]
	var parsedSelector labels.Selector
	if listener.AllowedRoutes != nil &&
		listener.AllowedRoutes.Namespaces != nil &&
		listener.AllowedRoutes.Namespaces.From == v1.RouteNamespacesSelector &&
		listener.AllowedRoutes.Namespaces.Selector != nil {
		sel, err := metav1.LabelSelectorAsSelector(listener.AllowedRoutes.Namespaces.Selector)
		if err != nil {
			return sshgateway.Build(sshpiperIdentityDir+"/"+sshpiperIdentityFile, nil), 0, nil
		}
		parsedSelector = sel
	}

	nsCache := make(map[string]bool, 16)
	backendCache := make(map[string]resolvedBackend, len(routes.Items))
	attached := make([]sshgateway.Route, 0, len(routes.Items))

	for i := range routes.Items {
		route := &routes.Items[i]
		if !routeMatchesGateway(route, gatewayNamespace, gwKey, listener.Name) {
			continue
		}
		ok, err := admitsCached(ctx, c, listener, gw.Namespace, route.Namespace, parsedSelector, nsCache)
		if err != nil {
			return sshgateway.Plan{}, 0, err
		}
		if !ok {
			continue
		}
		rules, err := resolveRulesCached(ctx, c, route, backendCache)
		if err != nil {
			return sshgateway.Plan{}, 0, err
		}
		attached = append(attached, sshgateway.Route{
			Namespace: route.Namespace,
			Name:      route.Name,
			Created:   route.CreationTimestamp.Time,
			Rules:     rules,
		})
	}
	return sshgateway.Build(sshpiperIdentityDir+"/"+sshpiperIdentityFile, attached), int32(len(attached)), nil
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

// resolveRouteForGateway computes route's Problem on an admitted, served gateway
// in O(1) when no older route contends for the same username, falling back to
// full planSSHGateway only on username collisions.
func resolveRouteForGateway(
	ctx context.Context,
	c client.Reader,
	gatewayNamespace string,
	route *v1.SSHRoute,
	gw *v1.SSHGateway,
	plans map[types.NamespacedName]sshgateway.Plan,
) (sshgateway.Problem, error) {
	rules, err := resolveRulesCached(ctx, c, route, nil)
	if err != nil {
		return sshgateway.Problem{}, err
	}
	gwRoute := sshgateway.Route{
		Namespace: route.Namespace,
		Name:      route.Name,
		Created:   route.CreationTimestamp.Time,
		Rules:     rules,
	}
	if p, bad := sshgateway.ValidateRoute(gwRoute); bad {
		return p, nil
	}

	gwKey := client.ObjectKeyFromObject(gw)
	listenerName := gw.Spec.Listeners[0].Name
	routeKey := route.Namespace + "/" + route.Name

	needFullPlan := false
	seenUsers := make(map[string]struct{}, len(rules))
	candidates := &v1.SSHRouteList{}
	for _, rule := range rules {
		for _, u := range rule.Usernames {
			if _, ok := seenUsers[u]; ok {
				continue
			}
			seenUsers[u] = struct{}{}
			if err := c.List(ctx, candidates, client.MatchingFields{indexRouteUsername: u}); err != nil {
				return sshgateway.Problem{}, err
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
					break
				}
			}
			if needFullPlan {
				break
			}
		}
		if needFullPlan {
			break
		}
	}

	if !needFullPlan {
		return sshgateway.Problem{}, nil
	}

	plan, ok := plans[gwKey]
	if !ok {
		plan, _, err = planSSHGateway(ctx, c, gatewayNamespace, gw)
		if err != nil {
			return sshgateway.Problem{}, err
		}
		plans[gwKey] = plan
	}
	return plan.Problems[routeKey], nil
}

func routeSortsBefore(a, b *v1.SSHRoute) bool {
	return cmp.Or(
		a.CreationTimestamp.Compare(b.CreationTimestamp.Time),
		strings.Compare(a.Namespace+"/"+a.Name, b.Namespace+"/"+b.Name),
	) < 0
}

// resolveRulesCached resolves the backend and host key of each rule of route.
// A rule whose backend is missing keeps an empty backend, which sshgateway.Build reports.
func resolveRulesCached(
	ctx context.Context,
	c client.Reader,
	route *v1.SSHRoute,
	cache map[string]resolvedBackend,
) ([]sshgateway.Rule, error) {
	rules := make([]sshgateway.Rule, 0, len(route.Spec.Rules))
	for _, r := range route.Spec.Rules {
		rule := sshgateway.Rule{
			AuthorizedKeys: r.AuthorizedKeys,
			AllowedCIDRs:   r.AllowedCIDRs,
			DeniedCIDRs:    r.DeniedCIDRs,
		}
		if len(r.Matches) > 0 {
			rule.Usernames = make([]string, 0, len(r.Matches))
			for _, m := range r.Matches {
				rule.Usernames = append(rule.Usernames, m.Username)
			}
		}
		if len(r.BackendRefs) > 0 {
			ref := r.BackendRefs[0]
			port := ref.Port
			if port == 0 {
				port = sshPort
			}
			var rb resolvedBackend
			var hit bool
			if ref.HostKey == "" {
				cacheKey := fmt.Sprintf("%s/%s:%d", route.Namespace, ref.Name, port)
				if cache != nil {
					rb, hit = cache[cacheKey]
				}
				if !hit {
					addr, key, err := resolveBackend(ctx, c, route.Namespace, ref)
					if err != nil {
						return nil, err
					}
					rb = resolvedBackend{addr: addr, hostKey: key}
					if cache != nil {
						cache[cacheKey] = rb
					}
				}
			} else {
				addr, key, err := resolveBackend(ctx, c, route.Namespace, ref)
				if err != nil {
					return nil, err
				}
				rb = resolvedBackend{addr: addr, hostKey: key}
			}
			rule.Backend, rule.BackendUser, rule.HostKey = rb.addr, ref.Username, rb.hostKey
		}
		rules = append(rules, rule)
	}
	return rules, nil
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

// backendRequests requests a reconcile of the routes in the namespace of obj
// that name obj as a backend via the indexed field indexRouteBackend.
func backendRequests(ctx context.Context, c client.Reader, obj client.Object) []reconcile.Request {
	svcName := obj.GetName()
	if _, isSecret := obj.(*corev1.Secret); isSecret {
		if !strings.HasSuffix(svcName, "-hostkey") {
			return nil
		}
		svcName = strings.TrimSuffix(svcName, "-hostkey")
	}
	list := &v1.SSHRouteList{}
	if err := c.List(ctx, list,
		client.InNamespace(obj.GetNamespace()),
		client.MatchingFields{indexRouteBackend: backendKey(obj.GetNamespace(), svcName)},
	); err != nil {
		logf.FromContext(ctx).Error(err, "Failed to list SSHRoutes for backend")
		return nil
	}
	return requestsFromRoutes(list.Items)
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
