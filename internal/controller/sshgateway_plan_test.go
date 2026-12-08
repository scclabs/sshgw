package controller

import (
	"slices"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func TestAdmits(t *testing.T) {
	const envLabel = "env"
	all := v1.SSHListener{
		Name:          sshPortName,
		AllowedRoutes: &v1.AllowedRoutes{Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesAll}},
	}
	selListener := v1.SSHListener{
		Name: sshPortName,
		AllowedRoutes: &v1.AllowedRoutes{
			Namespaces: &v1.RouteNamespaces{
				From:     v1.RouteNamespacesSelector,
				Selector: &metav1.LabelSelector{MatchLabels: map[string]string{envLabel: testPhase2EnvProd}},
			},
		},
	}
	cl := newTestFakeClient(t,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-prod", Labels: map[string]string{envLabel: testPhase2EnvProd}}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: "ns-dev", Labels: map[string]string{envLabel: "dev"}}},
	)
	cases := []struct {
		name     string
		listener v1.SSHListener
		routeNS  string
		want     bool
	}{
		{"default admits the gateway namespace", v1.SSHListener{Name: sshPortName}, configNamespace, true},
		{"default refuses other namespaces", v1.SSHListener{Name: sshPortName}, "tenant-agents", false},
		{"all admits any namespace", all, "tenant-agents", true},
		{"selector admits matching namespace", selListener, "ns-prod", true},
		{"selector refuses non-matching namespace", selListener, "ns-dev", false},
		{"selector refuses missing namespace", selListener, "ns-absent", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := admitsCached(t.Context(), cl, tc.listener, configNamespace, tc.routeNS, "", nil, nil, nil, nil)
			if err != nil {
				t.Fatalf("admits: %v", err)
			}
			if got != tc.want {
				t.Errorf("admits(%s) = %v, want %v", tc.routeNS, got, tc.want)
			}
		})
	}
}

func TestValidateAllowedRoutes(t *testing.T) {
	cases := []struct {
		name     string
		listener v1.SSHListener
		wantErr  bool
	}{
		{
			name:     "default Same",
			listener: v1.SSHListener{Name: sshPortName},
		},
		{
			name: "All",
			listener: v1.SSHListener{
				Name:          sshPortName,
				AllowedRoutes: &v1.AllowedRoutes{Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesAll}},
			},
		},
		{
			name: "Selector valid",
			listener: v1.SSHListener{
				Name: sshPortName,
				AllowedRoutes: &v1.AllowedRoutes{
					Namespaces: &v1.RouteNamespaces{
						From:     v1.RouteNamespacesSelector,
						Selector: &metav1.LabelSelector{MatchLabels: map[string]string{incTestLabel: testLabelApp}},
					},
				},
			},
		},
		{
			name: "Selector nil fails",
			listener: v1.SSHListener{
				Name: sshPortName,
				AllowedRoutes: &v1.AllowedRoutes{
					Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesSelector},
				},
			},
			wantErr: true,
		},
		{
			name: "Selector invalid operator fails",
			listener: v1.SSHListener{
				Name: sshPortName,
				AllowedRoutes: &v1.AllowedRoutes{
					Namespaces: &v1.RouteNamespaces{
						From: v1.RouteNamespacesSelector,
						Selector: &metav1.LabelSelector{
							MatchExpressions: []metav1.LabelSelectorRequirement{{
								Key:      incTestLabel,
								Operator: metav1.LabelSelectorOperator("Bogus"),
								Values:   []string{testLabelApp},
							}},
						},
					},
				},
			},
			wantErr: true,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sel, err := validateAllowedRoutes(tc.listener)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("validateAllowedRoutes() succeeded (%v), want error", sel)
				}
				return
			}
			if err != nil {
				t.Fatalf("validateAllowedRoutes() error = %v", err)
			}
		})
	}
}

func TestRouteExpiryStateAndRequeueDuration(t *testing.T) {
	base := time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)

	noExp := &v1.SSHRoute{}
	if expired, expiredAt, nextExp := routeExpiryState(noExp, base); expired || !expiredAt.IsZero() || !nextExp.IsZero() {
		t.Fatalf("no expiry = (%v, %v, %v), want zero", expired, expiredAt, nextExp)
	}

	futureTime := base.Add(5 * time.Minute)
	futureRoute := &v1.SSHRoute{Spec: v1.SSHRouteSpec{ExpiresAt: new(metav1.NewTime(futureTime))}}
	expired, expiredAt, nextExp := routeExpiryState(futureRoute, base)
	if expired || !expiredAt.IsZero() || !nextExp.Equal(futureTime) {
		t.Fatalf("future = (%v, %v, %v), want (false, 0, %v)", expired, expiredAt, nextExp, futureTime)
	}
	if d := requeueDurationForExpiry(nextExp, base); d != 5*time.Minute+expiryRequeueCushion {
		t.Fatalf("requeueDurationForExpiry(future) = %v, want %v", d, 5*time.Minute+expiryRequeueCushion)
	}

	// Exact boundary (now == expiresAt) counts as expired.
	expired, expiredAt, nextExp = routeExpiryState(futureRoute, futureTime)
	if !expired || !expiredAt.Equal(futureTime) || !nextExp.IsZero() {
		t.Fatalf("boundary = (%v, %v, %v), want (true, %v, 0)", expired, expiredAt, nextExp, futureTime)
	}
	if d := requeueDurationForExpiry(time.Time{}, base); d != 0 {
		t.Fatalf("requeueDurationForExpiry(zero) = %v, want 0", d)
	}
	if d := requeueDurationForExpiry(base.Add(-time.Second), base); d != expiryRequeueCushion {
		t.Fatalf("requeueDurationForExpiry(past) = %v, want %v", d, expiryRequeueCushion)
	}
}

func TestGrantMatchesAndCollectAcceptedBackendNamespaces(t *testing.T) {
	const grantSvcA = "sshd-a"
	exactGrant := &v1.SSHReferenceGrant{
		Spec: v1.SSHReferenceGrantSpec{
			From: []v1.SSHReferenceGrantFrom{{
				Group:     v1.GroupVersion.Group,
				Kind:      kindSSHRoute,
				Namespace: testTenantNS,
			}},
			To: []v1.SSHReferenceGrantTo{{
				Group: "",
				Kind:  kindService,
				Name:  new(grantSvcA),
			}},
		},
	}
	if !grantMatchesRef(exactGrant, testTenantNS, grantSvcA, "", 0) {
		t.Fatal("grantMatchesRef(exact) = false, want true")
	}
	if grantMatchesRef(exactGrant, testTenantNS, "sshd-b", "", 0) {
		t.Fatal("grantMatchesRef(other svc) = true, want false")
	}
	if grantMatchesRef(exactGrant, "other-ns", grantSvcA, "", 0) {
		t.Fatal("grantMatchesRef(other ns) = true, want false")
	}

	wildGrant := exactGrant.DeepCopy()
	wildGrant.Spec.To[0].Name = nil
	if !grantMatchesRef(wildGrant, testTenantNS, "any-svc", "", 0) {
		t.Fatal("grantMatchesRef(wildcard) = false, want true")
	}

	deleting := wildGrant.DeepCopy()
	deleting.DeletionTimestamp = new(metav1.Now())
	if grantMatchesRef(deleting, testTenantNS, "any-svc", "", 0) {
		t.Fatal("grantMatchesRef(deleting) = true, want false")
	}

	routes := []sshgateway.Route{
		{
			Namespace: "ns-1", Name: "good",
			Rules: []sshgateway.Rule{
				{BackendRef: "ns-z/svc1"},
				{Disabled: true, BackendRef: "ns-disabled/svc2"},
				{BackendRef: "ns-a/svc3"},
				{BackendRef: "ns-z/svc4"},
			},
		},
		{
			Namespace: "ns-1", Name: "bad",
			Rules: []sshgateway.Rule{{BackendRef: "ns-rejected/svc5"}},
		},
	}
	plan := sshgateway.Plan{
		Problems: map[string]sshgateway.Problem{
			"ns-1/bad": {Reason: sshgateway.ReasonBackendNotFound},
		},
	}
	got := collectAcceptedBackendNamespaces(routes, plan)
	want := []string{"ns-a", "ns-z"}
	if !slices.Equal(got, want) {
		t.Fatalf("collectAcceptedBackendNamespaces() = %v, want %v", got, want)
	}
}
