package controller

import (
	"bytes"
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	incrementalTestShardBytes = 768
	incTestLabel              = "tier"
)

var incrementalTestUsers = []string{"alice", "bob", "carol", "dave", "git", "Bad!"}

type incrementalHarness struct {
	t     *testing.T
	r     *rand.Rand
	cl    client.Client
	gw    *v1.SSHGateway
	pub   string
	now   time.Time
	cache *GatewayStateCache
	// refShards plans shards for the uncached reference plan with the
	// pre-existing full PlanShardsCached path.
	refShards *GatewayStateCache
	opts      sshgateway.ShardOptions
}

func newIncrementalHarness(t *testing.T, seed uint64, watchEpochs bool) *incrementalHarness {
	t.Helper()
	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	gw := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Name: sshGatewayName, Namespace: configNamespace},
		Spec: v1.SSHGatewaySpec{
			GatewayClassName: sshClassName,
			Listeners: []v1.SSHListener{{
				Name:          sshPortName,
				Port:          2222,
				AllowedRoutes: &v1.AllowedRoutes{Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesAll}},
			}},
		},
	}
	objs := []client.Object{
		&v1.SSHGatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: sshClassName},
			Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
		},
		gw,
	}
	for n := range 3 {
		ns := fmt.Sprintf("inc-ns-%d", n)
		labels := map[string]string{incTestLabel: "a"}
		if n == 2 {
			labels = map[string]string{incTestLabel: "b"}
		}
		objs = append(objs, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns, Labels: labels}})
		for s := range 3 {
			svc := fmt.Sprintf("svc-%d", s)
			objs = append(objs, &corev1.Service{
				ObjectMeta: metav1.ObjectMeta{Name: svc, Namespace: ns},
				Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: svc}},
			})
			if s == 2 {
				continue // svc-2 has no host key ConfigMap: HostKeyNotFound.
			}
			objs = append(objs, &corev1.ConfigMap{
				ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(svc), Namespace: ns},
				Data:       map[string]string{naming.HostPublicKeysDataKey: pub},
			})
		}
	}
	h := &incrementalHarness{
		t:         t,
		r:         rand.New(rand.NewPCG(seed, seed*31+7)),
		cl:        newTestFakeClient(t, objs...),
		gw:        gw,
		pub:       pub,
		now:       time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC),
		cache:     NewGatewayStateCache(),
		refShards: NewGatewayStateCache(),
	}
	if watchEpochs {
		h.cache.EnableWatchEpochs()
	}
	return h
}

func (h *incrementalHarness) randomRouteSpec() v1.SSHRouteSpec {
	r := h.r
	spec := v1.SSHRouteSpec{
		ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
		Disabled:   r.IntN(20) == 0,
	}
	if r.IntN(25) == 0 {
		exp := metav1.NewTime(h.now.Add(-time.Hour))
		spec.ExpiresAt = &exp
	}
	nRules := 1
	if r.IntN(4) == 0 {
		nRules = 2
	}
	for range nRules {
		user := fmt.Sprintf("user_%d", r.IntN(2000))
		if r.IntN(5) == 0 {
			user = incrementalTestUsers[r.IntN(len(incrementalTestUsers))]
		}
		rule := v1.SSHRouteRule{
			Matches:        []v1.SSHRouteMatch{{Username: user}},
			AuthorizedKeys: []string{h.pub},
			BackendRefs: []v1.SSHBackendRef{{
				Name:     incrementalTestBackend(r),
				Port:     22,
				Username: testLabelApp,
			}},
		}
		switch r.IntN(12) {
		case 0, 1:
			rule.AllowedCIDRs = []string{testCIDR10}
		case 2:
			rule.AllowedCIDRs = []string{"bogus/cidr"}
		case 3, 4:
			rule.DeniedCIDRs = []string{"192.168.0.0/16", "10.1.0.0/16"}
		}
		if r.IntN(20) == 0 {
			rule.Disabled = true
		}
		spec.Rules = append(spec.Rules, rule)
	}
	return spec
}

// incrementalTestBackend mostly picks resolvable Services; svc-2 has no host
// key Secret and svc-3 does not exist.
func incrementalTestBackend(r *rand.Rand) string {
	switch n := r.IntN(20); {
	case n < 17:
		return fmt.Sprintf("svc-%d", n%2)
	case n < 19:
		return "svc-2"
	default:
		return "svc-3"
	}
}

func (h *incrementalHarness) listRoutes() []v1.SSHRoute {
	list := &v1.SSHRouteList{}
	if err := h.cl.List(h.t.Context(), list); err != nil {
		h.t.Fatal(err)
	}
	return list.Items
}

func (h *incrementalHarness) mutate() {
	ctx := h.t.Context()
	r := h.r
	routes := h.listRoutes()
	switch op := r.IntN(20); {
	case op < 7 || len(routes) == 0:
		ns := fmt.Sprintf("inc-ns-%d", r.IntN(3))
		route := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{
				Name:              fmt.Sprintf("r-%d", r.Uint64()),
				Namespace:         ns,
				CreationTimestamp: metav1.NewTime(h.now.Add(time.Duration(r.IntN(50)) * time.Second)),
			},
			Spec: h.randomRouteSpec(),
		}
		if err := h.cl.Create(ctx, route); err != nil {
			h.t.Fatal(err)
		}
	case op < 10:
		route := routes[r.IntN(len(routes))]
		if err := h.cl.Delete(ctx, &route); err != nil {
			h.t.Fatal(err)
		}
	case op < 16:
		route := routes[r.IntN(len(routes))]
		if r.IntN(3) == 0 {
			route.Spec.Disabled = !route.Spec.Disabled
		} else {
			route.Spec = h.randomRouteSpec()
		}
		if err := h.cl.Update(ctx, &route); err != nil {
			h.t.Fatal(err)
		}
	case op < 18:
		h.mutatePolicy()
	case op < 19:
		h.opts = sshgateway.ShardOptions{}
		if r.IntN(2) == 0 {
			h.opts.GatewayAllowedCIDRs = []string{testCIDR10, fmt.Sprintf("192.168.%d.0/24", r.IntN(4))}
		}
		if r.IntN(2) == 0 {
			h.opts.GatewayRateLimit = &sshgateway.RateLimit{MaxConnections: 1 + r.IntN(5), WindowSeconds: 60}
		}
	default:
		// Toggle the listener namespace policy (listener-signature reset path).
		ns := h.gw.Spec.Listeners[0].AllowedRoutes.Namespaces
		if ns.From == v1.RouteNamespacesAll {
			ns.From = v1.RouteNamespacesSelector
			ns.Selector = &metav1.LabelSelector{MatchLabels: map[string]string{incTestLabel: "a"}}
		} else {
			ns.From = v1.RouteNamespacesAll
			ns.Selector = nil
		}
	}
}

func (h *incrementalHarness) mutatePolicy() {
	ctx := h.t.Context()
	ns := fmt.Sprintf("inc-ns-%d", h.r.IntN(3))
	pol := &v1.SSHAccessPolicy{}
	key := client.ObjectKey{Namespace: ns, Name: "pol"}
	err := h.cl.Get(ctx, key, pol)
	switch {
	case err != nil:
		pol = &v1.SSHAccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "pol", Namespace: ns},
			Spec: v1.SSHAccessPolicySpec{
				Mode:         v1.SSHAccessPolicyModeAllowList,
				AllowedCIDRs: []v1.SSHAccessPolicyCIDR{{CIDR: "203.0.113.0/24"}},
			},
		}
		if err := h.cl.Create(ctx, pol); err != nil {
			h.t.Fatal(err)
		}
	case h.r.IntN(2) == 0:
		if err := h.cl.Delete(ctx, pol); err != nil {
			h.t.Fatal(err)
		}
	default:
		pol.Spec.DeniedCIDRs = []v1.SSHAccessPolicyCIDR{{CIDR: fmt.Sprintf("198.51.100.%d/32", h.r.IntN(200))}}
		if err := h.cl.Update(ctx, pol); err != nil {
			h.t.Fatal(err)
		}
	}
	// Mirror the production watch handlers.
	h.cache.BumpEpoch(depKindAccessPolicyNamespace)
}

func (h *incrementalHarness) check(step int) {
	t := h.t
	ctx := t.Context()
	got, err := planSSHGatewayWithCache(ctx, h.cl, configNamespace, "", false, h.gw, h.now, h.cache)
	if err != nil {
		t.Fatal(err)
	}
	want, err := planSSHGatewayWithCache(ctx, h.cl, configNamespace, "", false, h.gw, h.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	want.plan.ClaimedUsernames = nil
	if !reflect.DeepEqual(got.plan, want.plan) {
		t.Fatalf("step %d: incremental plan differs from Build\n got: %+v\nwant: %+v", step, got.plan, want.plan)
	}
	if !slices.Equal(got.backendNamespaces, want.backendNamespaces) {
		t.Fatalf("step %d: backendNamespaces = %v, want %v", step, got.backendNamespaces, want.backendNamespaces)
	}

	gotPlan, wantPlan := got.plan, want.plan
	for _, p := range []*sshgateway.Plan{&gotPlan, &wantPlan} {
		p.GatewayAllowedCIDRs = h.opts.GatewayAllowedCIDRs
		p.GatewayDeniedCIDRs = h.opts.GatewayDeniedCIDRs
		p.GatewayRateLimit = h.opts.GatewayRateLimit
	}
	gotShards, gotErr := h.cache.planShardsHinted(h.gw.Name, gotPlan, got.shardHint, incrementalTestShardBytes)
	wantShards, wantErr := h.refShards.planShardsHinted(h.gw.Name, wantPlan, shardPlanHint{}, incrementalTestShardBytes)
	if (gotErr == nil) != (wantErr == nil) {
		t.Fatalf("step %d: shard errors differ: got %v, want %v", step, gotErr, wantErr)
	}
	if gotErr != nil {
		return
	}
	if len(gotShards) != len(wantShards) {
		t.Fatalf("step %d: %d shards, want %d", step, len(gotShards), len(wantShards))
	}
	for i := range gotShards {
		g, w := &gotShards[i], &wantShards[i]
		gData, err := g.Materialize()
		if err != nil {
			t.Fatal(err)
		}
		wData, err := w.Materialize()
		if err != nil {
			t.Fatal(err)
		}
		gRaw, err := sshgateway.DecompressShardEnvelope(gData)
		if err != nil {
			t.Fatalf("step %d: shard %d decompress failed: %v", step, i, err)
		}
		gBS, err := sshgateway.OpenBinaryShard(gRaw)
		if err != nil {
			t.Fatalf("step %d: shard %d OpenBinaryShard failed: %v", step, i, err)
		}
		wRaw, err := sshgateway.DecompressShardEnvelope(wData)
		if err != nil {
			t.Fatalf("step %d: want shard %d decompress failed: %v", step, i, err)
		}
		wBS, err := sshgateway.OpenBinaryShard(wRaw)
		if err != nil {
			t.Fatalf("step %d: want shard %d OpenBinaryShard failed: %v", step, i, err)
		}
		if gBS.RouteCount() != wBS.RouteCount() || g.FileName != w.FileName {
			t.Fatalf("step %d: shard %d route count %d != %d", step, i, gBS.RouteCount(), wBS.RouteCount())
		}
		if g.ConfigHash != hashSingleConfigMapEntry(g.FileName, gData) || g.SizeBytes != len(gData) {
			t.Fatalf("step %d: shard %d metadata does not describe its data", step, i)
		}
	}
	_ = bytes.Equal
}

func TestIncrementalGatewayPlanMatchesFullPlanRandomized(t *testing.T) {
	for seed := range uint64(6) {
		for _, epochs := range []bool{false, true} {
			t.Run(fmt.Sprintf("seed-%d-epochs-%t", seed, epochs), func(t *testing.T) {
				h := newIncrementalHarness(t, seed, epochs)
				for range 150 {
					h.mutate() // Seed an initial route table.
				}
				for step := range 80 {
					for range 1 + h.r.IntN(3) {
						h.mutate()
					}
					if epochs {
						// Route, Service and Secret edits in this test only touch
						// SSHRoutes; bump the route-independent kinds conservatively.
						h.cache.BumpEpoch(depKindNamespace)
					}
					h.check(step)
					if h.r.IntN(4) == 0 {
						// Unchanged re-plan must be a stable no-op.
						h.check(step)
					}
				}
			})
		}
	}
}
