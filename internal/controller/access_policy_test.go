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
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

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
	apEnvtestGWName      = "ap-gw"
	apEnvtestNS          = "ap-tenant"
	apEnvtestPolName     = "ns-lock"
)

func TestSSHAccessPolicySameCrossAndServiceScoping(t *testing.T) {
	_, pub, err := sshgateway.GenerateEd25519()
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
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testLabelApp), Namespace: nsA},
			Data:       map[string]string{naming.HostPublicKeysDataKey: pub},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testPolicySvcOther), Namespace: nsA},
			Data:       map[string]string{naming.HostPublicKeysDataKey: pub},
		},
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testPolicySvcShared), Namespace: nsB},
			Data:       map[string]string{naming.HostPublicKeysDataKey: pub},
		},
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

	res, err := planSSHGatewayWithCache(t.Context(), cl, configNamespace, "", false, gw, now, nil)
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
	if got := byUser["uapp"].AccessPolicies; len(got) != 2 ||
		!got[0].AllowListMode || !slices.Equal(got[0].AllowedCIDRs, []string{testPolicyCIDR24}) ||
		got[1].AllowListMode || !slices.Equal(got[1].DeniedCIDRs, []string{testPolicyDenyCIDR32}) {
		t.Fatalf("uapp policies = %+v", got)
	}
	if got := byUser["uother"].AccessPolicies; len(got) != 1 ||
		!got[0].AllowListMode || !slices.Equal(got[0].AllowedCIDRs, []string{testPolicyCIDR24}) {
		t.Fatalf("uother policies = %+v", got)
	}
	if got := byUser["ucross"].AccessPolicies; len(got) != 1 ||
		!got[0].AllowListMode || !slices.Equal(got[0].AllowedCIDRs, []string{"198.51.100.0/24"}) {
		t.Fatalf("ucross policies = %+v", got)
	}
}

func TestSSHAccessPolicyExpiryFailClosedAndCacheInvalidation(t *testing.T) {
	_, pub, err := sshgateway.GenerateEd25519()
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
		&corev1.ConfigMap{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testLabelApp), Namespace: ns, ResourceVersion: "3"},
			Data:       map[string]string{naming.HostPublicKeysDataKey: pub},
		},
		pol,
		route,
	)

	cache := NewGatewayStateCache()

	res1, err := planSSHGatewayWithCache(t.Context(), cl, configNamespace, "", false, gw, t0, cache)
	if err != nil {
		t.Fatal(err)
	}
	if !res1.nextExpiry.Equal(expAt) {
		t.Fatalf("nextExpiry = %v, want %v", res1.nextExpiry, expAt)
	}
	shards1, err := cache.planShardsHinted(gw.Name, res1.plan, res1.shardHint, sshgateway.DefaultMaxShardBytes)
	if err != nil {
		t.Fatal(err)
	}
	raw1, err := shards1[0].Materialize()
	if err != nil {
		t.Fatal(err)
	}
	uncomp1, err := sshgateway.DecompressShardEnvelope(raw1)
	if err != nil {
		t.Fatal(err)
	}
	bs1, err := sshgateway.OpenBinaryShard(uncomp1)
	if err != nil {
		t.Fatal(err)
	}
	slot1, ok := bs1.LookupUser(testAliceUser)
	if !ok {
		t.Fatalf("before expiry expected %s in binary shard", testAliceUser)
	}
	if allowed, _ := bs1.CheckACL(slot1, netip.MustParseAddr("198.51.100.8"), t0.Unix()); !allowed {
		t.Fatalf("before expiry expected 198.51.100.8 allowed")
	}

	resHit, err := planSSHGatewayWithCache(t.Context(), cl, configNamespace, "", false, gw, t0.Add(10*time.Second), cache)
	if err != nil {
		t.Fatal(err)
	}
	if !resHit.nextExpiry.Equal(expAt) {
		t.Fatalf("cache-hit nextExpiry = %v, want %v", resHit.nextExpiry, expAt)
	}

	res2, err := planSSHGatewayWithCache(t.Context(), cl, configNamespace, "", false, gw, expAt.Add(time.Second), cache)
	if err != nil {
		t.Fatal(err)
	}
	if !res2.nextExpiry.IsZero() {
		t.Fatalf("after expiry nextExpiry = %v, want zero", res2.nextExpiry)
	}
	shards2, err := cache.planShardsHinted(gw.Name, res2.plan, res2.shardHint, sshgateway.DefaultMaxShardBytes)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := shards2[0].Materialize()
	if err != nil {
		t.Fatal(err)
	}
	uncomp2, err := sshgateway.DecompressShardEnvelope(raw2)
	if err != nil {
		t.Fatal(err)
	}
	bs2, err := sshgateway.OpenBinaryShard(uncomp2)
	if err != nil {
		t.Fatal(err)
	}
	slot2, ok := bs2.LookupUser(testAliceUser)
	if !ok {
		t.Fatalf("after expiry expected %s in binary shard", testAliceUser)
	}
	if allowed, _ := bs2.CheckACL(slot2, netip.MustParseAddr("198.51.100.8"), expAt.Add(time.Second).Unix()); allowed {
		t.Fatalf("after expiry expected 198.51.100.8 denied (fail closed)")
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

	deploy := proxyDeployment(validGW, naming.SSHGatewayName(validGW.Name), testGatewayImage, cfg, "hk", "hash")
	if len(deploy.Spec.Template.Spec.Containers[0].Env) != 0 {
		t.Fatalf("native proxy deployment should have no Env vars, got: %+v",
			deploy.Spec.Template.Spec.Containers[0].Env)
	}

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

func TestSSHAccessPolicyAndGatewayCIDRRateLimitEnvtest(t *testing.T) {
	ensureEnvTest(t)
	if err := k8sClient.Create(ctx, &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: apEnvtestNS}}); err != nil {
		t.Fatalf("create ns: %v", err)
	}

	badPol := &v1.SSHAccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: "cel-bad", Namespace: apEnvtestNS},
		Spec: v1.SSHAccessPolicySpec{
			Mode:         v1.SSHAccessPolicyModeDenyOnly,
			AllowedCIDRs: []v1.SSHAccessPolicyCIDR{{CIDR: "10.0.0.0/8"}},
		},
	}
	if err := k8sClient.Create(ctx, badPol); err == nil {
		t.Fatalf("expected CEL to reject DenyOnly with allowedCIDRs")
	}

	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}

	pol := setupAccessPolicyEnvtestResources(t, pub)
	waitAccessPolicyReady(t, types.NamespacedName{Namespace: pol.Namespace, Name: pol.Name})

	gwCMKey := types.NamespacedName{Namespace: configNamespace, Name: naming.SSHGatewayName(apEnvtestGWName)}
	verifyAccessPolicyShardAndDeployment(t, gwCMKey)
	verifyAccessPolicyDeletedRestoresACL(t, pol, gwCMKey)
}

func setupAccessPolicyEnvtestResources(t *testing.T, pub string) *v1.SSHAccessPolicy {
	t.Helper()
	gw := &v1.SSHGateway{
		ObjectMeta: metav1.ObjectMeta{Name: apEnvtestGWName, Namespace: configNamespace},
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
	if err := k8sClient.Create(ctx, gw); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = k8sClient.Delete(ctx, gw) })

	if err := k8sClient.Create(ctx, &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: testLabelApp, Namespace: apEnvtestNS},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{testLabelApp: testLabelApp},
			Ports:    []corev1.ServicePort{{Port: 22}},
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := k8sClient.Create(ctx, &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      naming.SSHHostKeySecret(testLabelApp),
			Namespace: apEnvtestNS,
			Labels:    map[string]string{naming.LabelHostKeys: boolTrueString},
		},
		Data: map[string]string{naming.HostPublicKeysDataKey: pub},
	}); err != nil {
		t.Fatal(err)
	}

	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "app-route", Namespace: apEnvtestNS},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: apEnvtestGWName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "apuser"}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testLabelApp, Username: testLabelApp}},
			}},
		},
	}
	if err := k8sClient.Create(ctx, route); err != nil {
		t.Fatal(err)
	}

	pol := &v1.SSHAccessPolicy{
		ObjectMeta: metav1.ObjectMeta{Name: apEnvtestPolName, Namespace: apEnvtestNS},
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
	if err := k8sClient.Create(ctx, pol); err != nil {
		t.Fatal(err)
	}
	return pol
}

func waitAccessPolicyReady(t *testing.T, polKey types.NamespacedName) {
	t.Helper()
	eventually(t, func() error {
		gotPol := &v1.SSHAccessPolicy{}
		if err := k8sClient.Get(ctx, polKey, gotPol); err != nil {
			return err
		}
		cond := meta.FindStatusCondition(gotPol.Status.Conditions, v1.SSHConditionAccepted)
		if gotPol.Status.ActiveAllowedCIDRs != 1 || gotPol.Status.ActiveDeniedCIDRs != 1 || cond == nil || cond.Status != metav1.ConditionTrue {
			return fmt.Errorf("policy status not ready: %+v", gotPol.Status)
		}
		return nil
	})
}

func verifyAccessPolicyShardAndDeployment(t *testing.T, gwCMKey types.NamespacedName) {
	t.Helper()
	eventually(t, func() error {
		cm := &corev1.ConfigMap{}
		if err := k8sClient.Get(ctx, gwCMKey, cm); err != nil {
			return err
		}
		bs, err := openBinaryShardFromConfigMap(cm)
		if err != nil {
			return err
		}
		return checkAccessPolicyShardACLAndRateLimit(bs)
	})

	eventually(t, func() error {
		deploy := &appsv1.Deployment{}
		if err := k8sClient.Get(ctx, gwCMKey, deploy); err != nil {
			return err
		}
		if len(deploy.Spec.Template.Spec.Containers) == 0 ||
			len(deploy.Spec.Template.Spec.Containers[0].Env) != 0 ||
			deploy.Spec.Template.Spec.Containers[0].ReadinessProbe == nil ||
			deploy.Spec.Template.Spec.Containers[0].ReadinessProbe.HTTPGet == nil {
			return fmt.Errorf("unexpected deployment container config")
		}
		return nil
	})
}

func checkAccessPolicyShardACLAndRateLimit(bs *sshgateway.BinaryShard) error {
	slot, ok := bs.LookupUser("apuser")
	if !ok {
		return fmt.Errorf("apuser not in shard yet")
	}
	nowUnix := time.Now().Unix()
	if allowed, _ := bs.CheckACL(slot, netip.MustParseAddr("203.0.113.10"), nowUnix); !allowed {
		return fmt.Errorf("expected 203.0.113.10 allowed")
	}
	if allowed, _ := bs.CheckACL(slot, netip.MustParseAddr("203.0.113.99"), nowUnix); allowed {
		return fmt.Errorf("expected 203.0.113.99 denied by policy")
	}
	if allowed, _ := bs.CheckACL(slot, netip.MustParseAddr("203.0.113.20"), nowUnix); allowed {
		return fmt.Errorf("expected 203.0.113.20 denied by AllowList policy")
	}
	rl := bs.RateLimitConfig()
	if rl == nil || rl.MaxConnections != 12 || rl.WindowSeconds != 45 || rl.MaxTrackedIPs != 2048 {
		return fmt.Errorf("unexpected rateLimit=%+v", rl)
	}
	if !bs.IsRateLimitIgnored(netip.MustParseAddr(testPolicyIgnoreIP)) {
		return fmt.Errorf("expected %s ignored by rateLimit", testPolicyIgnoreIP)
	}
	return nil
}

func verifyAccessPolicyDeletedRestoresACL(t *testing.T, pol *v1.SSHAccessPolicy, gwCMKey types.NamespacedName) {
	t.Helper()
	if err := k8sClient.Delete(ctx, pol); err != nil {
		t.Fatal(err)
	}
	eventually(t, func() error {
		cm := &corev1.ConfigMap{}
		if err := k8sClient.Get(ctx, gwCMKey, cm); err != nil {
			return err
		}
		bs, err := openBinaryShardFromConfigMap(cm)
		if err != nil {
			return err
		}
		slot, ok := bs.LookupUser("apuser")
		if !ok {
			return fmt.Errorf("apuser missing")
		}
		// Once policy is deleted, 203.0.113.20 is allowed by gateway 203.0.113.0/24.
		if allowed, _ := bs.CheckACL(slot, netip.MustParseAddr("203.0.113.20"), time.Now().Unix()); !allowed {
			return fmt.Errorf("expected 203.0.113.20 allowed after policy delete")
		}
		return nil
	})
}
