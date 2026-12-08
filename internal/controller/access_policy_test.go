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
	"slices"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	testPolicyCIDR24     = "203.0.113.0/24"
	testPolicyDenyCIDR32 = "203.0.113.99/32"
	testPolicySvcOther   = "svc-other"
	testPolicyInvalid    = "invalid-policy"
	testPolicyIgnoreIP   = "10.9.0.5"
)

func TestSSHAccessPolicySameCrossAndServiceScoping(t *testing.T) {
	priv, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	const (
		nsA                 = "tenant-a"
		nsB                 = "tenant-b"
		testPolicySvcShared = "shared"
	)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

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

	cl := newTestFakeClient(t,
		&v1.SSHGatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: sshClassName},
			Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
		},
		gw,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: nsA}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: nsB}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testLabelApp, Namespace: nsA},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testLabelApp}},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testPolicySvcOther, Namespace: nsA},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testPolicySvcOther}},
		},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testPolicySvcShared, Namespace: nsB},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testPolicySvcShared}},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testLabelApp), Namespace: nsA},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testPolicySvcOther), Namespace: nsA},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testPolicySvcShared), Namespace: nsB},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
		// Cross-ns grant allowing nsA -> nsB/shared.
		&v1.SSHReferenceGrant{
			ObjectMeta: metav1.ObjectMeta{Name: "allow-a", Namespace: nsB},
			Spec: v1.SSHReferenceGrantSpec{
				From: []v1.SSHReferenceGrantFrom{{
					Group: v1.GroupVersion.Group, Kind: kindSSHRoute, Namespace: nsA,
				}},
				To: []v1.SSHReferenceGrantTo{{
					Group: "", Kind: kindService, Name: new(testPolicySvcShared),
				}},
			},
		},
		// Namespace-wide AllowList on nsA + Service-scoped DenyOnly on nsA/app + disabled policy.
		&v1.SSHAccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "01-ns-allow", Namespace: nsA},
			Spec: v1.SSHAccessPolicySpec{
				Mode: v1.SSHAccessPolicyModeAllowList,
				AllowedCIDRs: []v1.SSHAccessPolicyCIDR{
					{CIDR: testPolicyCIDR24},
				},
			},
		},
		&v1.SSHAccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "02-app-deny", Namespace: nsA},
			Spec: v1.SSHAccessPolicySpec{
				Mode:               v1.SSHAccessPolicyModeDenyOnly,
				TargetServiceNames: []string{testLabelApp},
				DeniedCIDRs:        []v1.SSHAccessPolicyCIDR{{CIDR: testPolicyDenyCIDR32}},
			},
		},
		&v1.SSHAccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "03-disabled", Namespace: nsA},
			Spec: v1.SSHAccessPolicySpec{
				Mode:     v1.SSHAccessPolicyModeAllowList,
				Disabled: true,
			},
		},
		// Target-namespace policy on nsB MUST apply to cross-ns route from nsA -> nsB/shared.
		&v1.SSHAccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "nsb-strict", Namespace: nsB},
			Spec: v1.SSHAccessPolicySpec{
				Mode:         v1.SSHAccessPolicyModeAllowList,
				AllowedCIDRs: []v1.SSHAccessPolicyCIDR{{CIDR: "198.51.100.0/24"}},
			},
		},
		&v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "r-app", Namespace: nsA, CreationTimestamp: metav1.NewTime(now)},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: "uapp"}},
					AuthorizedKeys: []string{pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: testLabelApp, Username: testLabelApp}},
				}},
			},
		},
		&v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "r-other", Namespace: nsA, CreationTimestamp: metav1.NewTime(now.Add(time.Second))},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: "uother"}},
					AuthorizedKeys: []string{pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: testPolicySvcOther, Username: testLabelApp}},
				}},
			},
		},
		&v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "r-cross", Namespace: nsA, CreationTimestamp: metav1.NewTime(now.Add(2 * time.Second))},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: "ucross"}},
					AuthorizedKeys: []string{pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: testPolicySvcShared, Namespace: new(nsB), Username: testLabelApp}},
				}},
			},
		},
	)

	res, err := planSSHGateway(t.Context(), cl, configNamespace, gw, now)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.plan.Routes) != 3 {
		t.Fatalf("Routes = %d, want 3 (problems=%+v)", len(res.plan.Routes), res.plan.Problems)
	}
	byUser := map[string]sshgateway.RouteEntry{}
	for _, r := range res.plan.Routes {
		byUser[r.Usernames[0]] = r
	}
	// uapp: gets both 01-ns-allow AND 02-app-deny (not 03-disabled).
	if got := byUser["uapp"].AccessPolicies; len(got) != 2 ||
		!got[0].AllowListMode || !slices.Equal(got[0].AllowedCIDRs, []string{testPolicyCIDR24}) ||
		got[1].AllowListMode || !slices.Equal(got[1].DeniedCIDRs, []string{testPolicyDenyCIDR32}) {
		t.Fatalf("uapp policies = %+v", got)
	}
	// uother: gets only 01-ns-allow (02-app-deny targets "app" only).
	if got := byUser["uother"].AccessPolicies; len(got) != 1 ||
		!got[0].AllowListMode || !slices.Equal(got[0].AllowedCIDRs, []string{testPolicyCIDR24}) {
		t.Fatalf("uother policies = %+v", got)
	}
	// ucross: backend is in nsB -> enforces nsB's nsb-strict, NOT nsA's policy!
	if got := byUser["ucross"].AccessPolicies; len(got) != 1 ||
		!got[0].AllowListMode || !slices.Equal(got[0].AllowedCIDRs, []string{"198.51.100.0/24"}) {
		t.Fatalf("ucross policies = %+v", got)
	}
}

func TestSSHAccessPolicyExpiryFailClosedAndCacheInvalidation(t *testing.T) {
	priv, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	const ns = "tenant-exp"
	t0 := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	expAt := t0.Add(30 * time.Second)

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
	pol := &v1.SSHAccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "temp-allow", Namespace: ns, ResourceVersion: "10"},
		Spec: v1.SSHAccessPolicySpec{
			Mode: v1.SSHAccessPolicyModeAllowList,
			AllowedCIDRs: []v1.SSHAccessPolicyCIDR{{
				CIDR:      "198.51.100.8/32",
				ExpiresAt: &metav1.Time{Time: expAt},
			}},
		},
	}
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{
			Name:              "r1",
			Namespace:         ns,
			ResourceVersion:   "20",
			Generation:        1,
			CreationTimestamp: metav1.NewTime(t0),
		},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: testAliceUser}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testLabelApp, Username: testLabelApp}},
			}},
		},
	}
	cl := newTestFakeClient(t,
		&v1.SSHGatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: sshClassName},
			Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
		},
		gw,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: ns, ResourceVersion: "1"}},
		&corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testLabelApp, Namespace: ns, ResourceVersion: "2"},
			Spec:       corev1.ServiceSpec{Selector: map[string]string{testLabelApp: testLabelApp}},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testLabelApp), Namespace: ns, ResourceVersion: "3"},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
		pol,
		route,
	)

	cache := NewGatewayStateCache()

	// Before expiry: active temporary CIDR present and nextExpiry recorded.
	res1, err := planSSHGatewayWithCache(t.Context(), cl, configNamespace, "", gw, t0, cache)
	if err != nil {
		t.Fatal(err)
	}
	if !res1.nextExpiry.Equal(expAt) {
		t.Fatalf("nextExpiry = %v, want %v", res1.nextExpiry, expAt)
	}
	shards1, err := cache.MarshalShardsCached(gw.Name, res1.plan, sshgateway.DefaultMaxShardBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(shards1[0].Data), "\nP\t0\t198.51.100.8/32\t\n") {
		t.Fatalf("before expiry shard missing active CIDR:\n%s", shards1[0].Data)
	}

	// Still before expiry (cache hit): nextExpiry MUST still be preserved!
	resHit, err := planSSHGatewayWithCache(t.Context(), cl, configNamespace, "", gw, t0.Add(10*time.Second), cache)
	if err != nil {
		t.Fatal(err)
	}
	if !resHit.nextExpiry.Equal(expAt) {
		t.Fatalf("cache-hit nextExpiry = %v, want %v", resHit.nextExpiry, expAt)
	}

	// After expiry (ResourceVersion unchanged!): cache MUST invalidate and emit fail-closed NONE!
	res2, err := planSSHGatewayWithCache(t.Context(), cl, configNamespace, "", gw, expAt.Add(time.Second), cache)
	if err != nil {
		t.Fatal(err)
	}
	if !res2.nextExpiry.IsZero() {
		t.Fatalf("after expiry nextExpiry = %v, want zero", res2.nextExpiry)
	}
	shards2, err := cache.MarshalShardsCached(gw.Name, res2.plan, sshgateway.DefaultMaxShardBytes)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(shards2[0].Data), "\nP\t0\tNONE\t\n") {
		t.Fatalf("after expiry shard must fail closed with NONE:\n%s", shards2[0].Data)
	}
}

func TestSSHAccessPolicyInvalidCIDRFailsClosedAndReconcilerStatus(t *testing.T) {
	const demoNS = "policy-demo"
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	badPol := &v1.SSHAccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: testPolicyInvalid, Namespace: demoNS, Generation: 2},
		Spec: v1.SSHAccessPolicySpec{
			Mode:         v1.SSHAccessPolicyModeAllowList,
			AllowedCIDRs: []v1.SSHAccessPolicyCIDR{{CIDR: "not-a-cidr"}},
		},
	}
	ev := evaluateAccessPolicy(badPol, now)
	if ev.invalidReason != v1.SSHReasonInvalidCIDR {
		t.Fatalf("invalidReason = %q, want %s", ev.invalidReason, v1.SSHReasonInvalidCIDR)
	}
	if !ev.policy.AllowListMode || len(ev.policy.AllowedCIDRs) != 0 {
		t.Fatalf("invalid policy must fail closed (AllowListMode=true, empty AllowedCIDRs), got %+v", ev.policy)
	}

	cl := newTestFakeClient(t, badPol)
	rec := &SSHAccessPolicyReconciler{Client: cl, Now: func() time.Time { return now }}
	if _, err := rec.Reconcile(t.Context(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: demoNS, Name: testPolicyInvalid},
	}); err != nil {
		t.Fatal(err)
	}
	got := &v1.SSHAccessPolicy{}
	if err := cl.Get(t.Context(), types.NamespacedName{Namespace: demoNS, Name: testPolicyInvalid}, got); err != nil {
		t.Fatal(err)
	}
	cond := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
	if cond == nil || cond.Status != metav1.ConditionFalse || cond.Reason != v1.SSHReasonInvalidCIDR {
		t.Fatalf("Accepted condition = %+v, want False/%s", cond, v1.SSHReasonInvalidCIDR)
	}
}

func TestSSHGatewayAllowedDeniedCIDRsAndRateLimitValidation(t *testing.T) {
	rec := &SSHGatewayReconciler{GatewayNamespace: configNamespace}
	validGW := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Name: "pub", Namespace: configNamespace},
		Spec: v1.SSHGatewaySpec{
			Listeners:    []v1.SSHListener{{Name: sshPortName, Port: 2222}},
			AllowedCIDRs: []string{"203.0.113.5/24"},
			DeniedCIDRs:  []string{testPolicyDenyCIDR32},
			RateLimit: &v1.SSHGatewayRateLimitSpec{
				Enabled:        true,
				MaxConnections: 15,
				Window:         &metav1.Duration{Duration: 30 * time.Second},
				MaxTrackedIPs:  4096,
				IgnoreIPs:      []string{"10.10.0.1", "10.20.0.0/16"},
			},
		},
	}
	cfg, reason, msg, err := rec.validateGatewaySpec(t.Context(), validGW)
	if err != nil || reason != "" {
		t.Fatalf("validateGatewaySpec(valid) = (%q, %q, %v)", reason, msg, err)
	}
	if !slices.Equal(cfg.allowedCIDRs, []string{testPolicyCIDR24}) ||
		!slices.Equal(cfg.deniedCIDRs, []string{testPolicyDenyCIDR32}) ||
		cfg.rateLimit == nil || cfg.rateLimit.MaxConnections != 15 ||
		cfg.rateLimit.WindowSeconds != 30 || cfg.rateLimit.MaxTrackedIPs != 4096 ||
		!slices.Equal(cfg.rateLimit.IgnoreCIDRs, []string{"10.10.0.1/32", "10.20.0.0/16"}) {
		t.Fatalf("unexpected validated cfg: %+v", cfg)
	}

	// Native proxy uses dedicated HTTP /healthz & /readyz probes, so no HOST_IP Downward API env is needed.
	deploy := proxyDeployment(validGW, naming.SSHGatewayName(validGW.Name), testGatewayImage, cfg, "hk", "hash")
	if len(deploy.Spec.Template.Spec.Containers[0].Env) != 0 {
		t.Fatalf("native proxy deployment should have no Env vars, got: %+v",
			deploy.Spec.Template.Spec.Containers[0].Env)
	}

	// Invalid cases.
	badCases := []struct {
		name       string
		mutate     func(*v1.SSHGateway)
		wantReason string
	}{
		{
			name:       "bad allowedCIDRs",
			mutate:     func(g *v1.SSHGateway) { g.Spec.AllowedCIDRs = []string{"bad-cidr"} },
			wantReason: v1.SSHReasonInvalidCIDR,
		},
		{
			name:       "bad deniedCIDRs",
			mutate:     func(g *v1.SSHGateway) { g.Spec.DeniedCIDRs = []string{"bad-cidr"} },
			wantReason: v1.SSHReasonInvalidCIDR,
		},
		{
			name: "rateLimit sub-second window",
			mutate: func(g *v1.SSHGateway) {
				g.Spec.RateLimit = &v1.SSHGatewayRateLimitSpec{
					Enabled: true,
					Window:  &metav1.Duration{Duration: 1500 * time.Millisecond},
				}
			},
			wantReason: v1.SSHReasonInvalid,
		},
		{
			name: "rateLimit window > 1h",
			mutate: func(g *v1.SSHGateway) {
				g.Spec.RateLimit = &v1.SSHGatewayRateLimitSpec{
					Enabled: true,
					Window:  &metav1.Duration{Duration: 2 * time.Hour},
				}
			},
			wantReason: v1.SSHReasonInvalid,
		},
		{
			name: "rateLimit bad ignoreIP",
			mutate: func(g *v1.SSHGateway) {
				g.Spec.RateLimit = &v1.SSHGatewayRateLimitSpec{
					Enabled:   true,
					IgnoreIPs: []string{"fe80::1%eth0"},
				}
			},
			wantReason: v1.SSHReasonInvalidCIDR,
		},
	}
	for _, tc := range badCases {
		t.Run(tc.name, func(t *testing.T) {
			g := validGW.DeepCopy()
			tc.mutate(g)
			_, gotReason, _, err := rec.validateGatewaySpec(t.Context(), g)
			if err != nil || gotReason != tc.wantReason {
				t.Fatalf("got (%q, %v), want %q", gotReason, err, tc.wantReason)
			}
		})
	}
}

var _ = Describe("SSHAccessPolicy and Gateway CIDR/RateLimit", func() {
	It("enforces CEL validation and hot-reloads policies, gateway CIDRs, and rateLimit into routes-00.dat", func() {
		const (
			gwName = "ap-gw"
			nsName = "ap-tenant"
		)
		Expect(k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: nsName}})).To(Succeed())

		// CEL must reject DenyOnly with allowedCIDRs.
		badPol := &v1.SSHAccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "cel-bad", Namespace: nsName},
			Spec: v1.SSHAccessPolicySpec{
				Mode:         v1.SSHAccessPolicyModeDenyOnly,
				AllowedCIDRs: []v1.SSHAccessPolicyCIDR{{CIDR: "10.0.0.0/8"}},
			},
		}
		Expect(k8sClient.Create(ctx, badPol)).NotTo(Succeed())

		priv, pub, err := sshgateway.GenerateEd25519()
		Expect(err).NotTo(HaveOccurred())

		gw := &v1.SSHGateway{
			ObjectMeta: metav1.ObjectMeta{Name: gwName, Namespace: configNamespace},
			Spec: v1.SSHGatewaySpec{
				Listeners: []v1.SSHListener{{
					Name:          sshPortName,
					Port:          2222,
					AllowedRoutes: &v1.AllowedRoutes{Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesAll}},
				}},
				ServiceType:  corev1.ServiceTypeClusterIP,
				AllowedCIDRs: []string{testPolicyCIDR24},
				DeniedCIDRs:  []string{"203.0.113.250/32"},
				RateLimit: &v1.SSHGatewayRateLimitSpec{
					Enabled:        true,
					MaxConnections: 12,
					Window:         &metav1.Duration{Duration: 45 * time.Second},
					MaxTrackedIPs:  2048,
					IgnoreIPs:      []string{testPolicyIgnoreIP},
				},
			},
		}
		Expect(k8sClient.Create(ctx, gw)).To(Succeed())
		DeferCleanup(func() { _ = k8sClient.Delete(ctx, gw) })

		Expect(k8sClient.Create(ctx, &corev1.Service{
			ObjectMeta: metav1.ObjectMeta{Name: testLabelApp, Namespace: nsName},
			Spec: corev1.ServiceSpec{
				Selector: map[string]string{testLabelApp: testLabelApp},
				Ports:    []corev1.ServicePort{{Port: 22}},
			},
		})).To(Succeed())
		Expect(k8sClient.Create(ctx, &corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testLabelApp), Namespace: nsName},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		})).To(Succeed())

		route := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: "app-route", Namespace: nsName},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: gwName}},
				Rules: []v1.SSHRouteRule{{
					Matches:        []v1.SSHRouteMatch{{Username: "apuser"}},
					AuthorizedKeys: []string{pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: testLabelApp, Username: testLabelApp}},
				}},
			},
		}
		Expect(k8sClient.Create(ctx, route)).To(Succeed())

		pol := &v1.SSHAccessPolicy{
			ObjectMeta: metav1.ObjectMeta{Name: "ns-lock", Namespace: nsName},
			Spec: v1.SSHAccessPolicySpec{
				Mode: v1.SSHAccessPolicyModeAllowList,
				AllowedCIDRs: []v1.SSHAccessPolicyCIDR{
					{CIDR: "203.0.113.10/32", Comment: "office"},
				},
				DeniedCIDRs: []v1.SSHAccessPolicyCIDR{
					{CIDR: testPolicyDenyCIDR32},
				},
			},
		}
		Expect(k8sClient.Create(ctx, pol)).To(Succeed())

		Eventually(func(g Gomega) {
			gotPol := &v1.SSHAccessPolicy{}
			g.Expect(k8sClient.Get(ctx, types.NamespacedName{Namespace: nsName, Name: "ns-lock"}, gotPol)).To(Succeed())
			g.Expect(gotPol.Status.ActiveAllowedCIDRs).To(Equal(int32(1)))
			g.Expect(gotPol.Status.ActiveDeniedCIDRs).To(Equal(int32(1)))
			cond := meta.FindStatusCondition(gotPol.Status.Conditions, v1.SSHConditionAccepted)
			g.Expect(cond).NotTo(BeNil())
			g.Expect(cond.Status).To(Equal(metav1.ConditionTrue))
		}, timeout, interval).Should(Succeed())

		gwCMKey := types.NamespacedName{Namespace: configNamespace, Name: naming.SSHGatewayName(gwName)}
		Eventually(func(g Gomega) {
			cm := &corev1.ConfigMap{}
			g.Expect(k8sClient.Get(ctx, gwCMKey, cm)).To(Succeed())
			dat := cm.Data[sshgateway.RouteShardFileName(0)]
			g.Expect(dat).To(ContainSubstring("\nG\t1\t" + testPolicyCIDR24 + "\t203.0.113.250/32\n"))
			g.Expect(dat).To(ContainSubstring("\nL\t12\t45\t2048\t" + testPolicyIgnoreIP + "/32\n"))
			g.Expect(dat).To(ContainSubstring("\nP\t0\t203.0.113.10/32\t" + testPolicyDenyCIDR32 + "\n"))
			g.Expect(dat).To(ContainSubstring("\nR\tapuser\tapp.ap-tenant.svc:22\tapp\t0\t0\t\t\t0\n"))
		}, timeout, interval).Should(Succeed())

		// Verify native proxy Deployment uses dedicated HTTP probes with zero Env vars.
		deploy := &appsv1.Deployment{}
		Expect(k8sClient.Get(ctx, gwCMKey, deploy)).To(Succeed())
		Expect(deploy.Spec.Template.Spec.Containers[0].Env).To(BeEmpty())
		Expect(deploy.Spec.Template.Spec.Containers[0].ReadinessProbe.HTTPGet).NotTo(BeNil())

		// Deleting SSHAccessPolicy removes P record without errors.
		Expect(k8sClient.Delete(ctx, pol)).To(Succeed())
		Eventually(func(g Gomega) {
			cm := &corev1.ConfigMap{}
			g.Expect(k8sClient.Get(ctx, gwCMKey, cm)).To(Succeed())
			dat := cm.Data[sshgateway.RouteShardFileName(0)]
			g.Expect(dat).NotTo(ContainSubstring("\nP\t"))
			g.Expect(dat).To(ContainSubstring("\nR\tapuser\tapp.ap-tenant.svc:22\tapp\t0\t0\t\t\n"))
		}, timeout, interval).Should(Succeed())
	})
})
