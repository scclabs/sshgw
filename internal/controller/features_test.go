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
	"slices"
	"testing"
	"time"

	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
	"k8s.io/client-go/util/retry"
	"sigs.k8s.io/controller-runtime/pkg/client"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func ensureTestNamespace(t *testing.T, name string) {
	t.Helper()
	if err := client.IgnoreAlreadyExists(k8sClient.Create(ctx, &corev1.Namespace{
		ObjectMeta: metav1.ObjectMeta{Name: name},
	})); err != nil {
		t.Fatalf("create namespace %s: %v", name, err)
	}
}

func createBackendInNS(t *testing.T, ns, name string) {
	t.Helper()
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name},
		Spec: corev1.ServiceSpec{
			Selector: map[string]string{testLabelApp: name},
			Ports: []corev1.ServicePort{{
				Name: sshPortName, Port: 22, TargetPort: intstr.FromInt32(22), Protocol: corev1.ProtocolTCP,
			}},
		},
	}
	if err := client.IgnoreAlreadyExists(k8sClient.Create(ctx, svc)); err != nil {
		t.Fatalf("create Service %s/%s: %v", ns, name, err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(k8sClient.Delete(ctx, svc)) })

	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: ns,
			Name:      naming.SSHHostKeySecret(name),
			Labels:    map[string]string{naming.LabelHostKeys: boolTrueString},
		},
		Data: map[string]string{naming.HostPublicKeysDataKey: pub + "\n"},
	}
	if err := client.IgnoreAlreadyExists(k8sClient.Create(ctx, cm)); err != nil {
		t.Fatalf("create hostkey ConfigMap %s/%s: %v", ns, cm.Name, err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(k8sClient.Delete(ctx, cm)) })
}

func findRouteParentCondition(ns, name, typ string) *metav1.Condition {
	route := &v1.SSHRoute{}
	if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: ns, Name: name}, route); err != nil {
		return nil
	}
	for _, p := range route.Status.Parents {
		if p.ControllerName == v1.SSHGatewayControllerName {
			return meta.FindStatusCondition(p.Conditions, typ)
		}
	}
	return nil
}

func updateGatewaySpec(t *testing.T, gwName string, mutate func(*v1.SSHGatewaySpec)) {
	t.Helper()
	if err := retry.RetryOnConflict(retry.DefaultRetry, func() error {
		latest := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKey{Namespace: configNamespace, Name: gwName}, latest); err != nil {
			return err
		}
		mutate(&latest.Spec)
		return k8sClient.Update(ctx, latest)
	}); err != nil {
		t.Fatalf("updateGatewaySpec(%s): %v", gwName, err)
	}
}

const (
	featureBugfixGWName  = "feat-bugfix"
	featureBugfixNS      = "feat-ns-bugfix"
	featureBugfixSvcName = "bf-svc"
)

func TestSSHGatewayFeatures(t *testing.T) {
	ensureSSHGateway(t)

	t.Run("enforces CRD CEL admission validation on SSHGateway and SSHRoute", testFeatureCELAdmission)
	t.Run("tracks attachedRoutes, preserves foreign Service annotations, and creates PDB and NetworkPolicy",
		testFeatureAttachedRoutesAndDrift)
	t.Run("enforces cross-namespace SSHReferenceGrant and authorizedKeysFrom ConfigMap",
		testFeatureReferenceGrantAndAuthKeysFrom)
	t.Run("expires routes automatically and updates ExpiresAtUnix", testFeatureRouteExpiry)

	_ = updateGatewaySpec
}

func testFeatureCELAdmission(t *testing.T) {
	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	testFeatureCELGatewayCases(t)
	testFeatureCELRouteCases(t, pub)
}

func testFeatureCELGatewayCases(t *testing.T) {
	t.Helper()
	gwCases := []struct {
		name   string
		mutate func(*v1.SSHGatewaySpec)
	}{
		{
			name: "RouteNamespaces Selector without selector",
			mutate: func(s *v1.SSHGatewaySpec) {
				s.Listeners[0].AllowedRoutes = &v1.AllowedRoutes{
					Namespaces: &v1.RouteNamespaces{From: v1.RouteNamespacesSelector},
				}
			},
		},
		{
			name: "PDB with both minAvailable and maxUnavailable",
			mutate: func(s *v1.SSHGatewaySpec) {
				s.PodDisruptionBudget = &v1.SSHGatewayPDBSpec{
					Enabled:        true,
					MinAvailable:   new(intstr.FromInt32(1)),
					MaxUnavailable: new(intstr.FromInt32(1)),
				}
			},
		},
		{
			name: "ProxyProtocol enabled without allowedAddresses",
			mutate: func(s *v1.SSHGatewaySpec) {
				s.ProxyProtocol = &v1.SSHGatewayProxyProtocolSpec{Enabled: true}
			},
		},
		{
			name: "Audit enabled with neither PVC nor emptyDir",
			mutate: func(s *v1.SSHGatewaySpec) {
				s.Audit = &v1.SSHGatewayAuditSpec{Enabled: true}
			},
		},
		{
			name: "loadBalancerSourceRanges on ClusterIP",
			mutate: func(s *v1.SSHGatewaySpec) {
				s.ServiceType = corev1.ServiceTypeClusterIP
				s.LoadBalancerSourceRanges = []string{testCIDR10}
			},
		},
		{
			name: "metrics port equals listener port",
			mutate: func(s *v1.SSHGatewaySpec) {
				s.Listeners[0].Port = 9000
				s.Metrics = &v1.SSHGatewayMetricsSpec{Enabled: true}
			},
		},
		{
			name:   "externalHost with space",
			mutate: func(s *v1.SSHGatewaySpec) { s.ExternalHost = "ssh example.com" },
		},
	}

	for i, tc := range gwCases {
		cand := sshGatewayObject(fmt.Sprintf("cel-gw-%d", i))
		tc.mutate(&cand.Spec)
		createErr := k8sClient.Create(ctx, cand)
		if createErr == nil {
			_ = k8sClient.Delete(ctx, cand)
		}
		if !apierrors.IsInvalid(createErr) {
			t.Fatalf("expected CEL Invalid for %s, got: %v", tc.name, createErr)
		}
	}
}

func testFeatureCELRouteCases(t *testing.T, pub string) {
	t.Helper()
	const celNS = "feat-ns-cel"
	ensureTestNamespace(t, celNS)
	routeCases := []struct {
		name string
		rule v1.SSHRouteRule
	}{
		{
			name: "missing both authorizedKeys and authorizedKeysFrom",
			rule: v1.SSHRouteRule{
				Matches:     []v1.SSHRouteMatch{{Username: "cel-u1"}},
				BackendRefs: []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			},
		},
		{
			name: "duplicate usernames in single rule",
			rule: v1.SSHRouteRule{
				Matches:        []v1.SSHRouteMatch{{Username: "dup-u"}, {Username: "dup-u"}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			},
		},
	}

	for i, tc := range routeCases {
		cand := &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: fmt.Sprintf("cel-route-%d", i), Namespace: celNS},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
				Rules:      []v1.SSHRouteRule{tc.rule},
			},
		}
		createErr := k8sClient.Create(ctx, cand)
		if createErr == nil {
			_ = k8sClient.Delete(ctx, cand)
		}
		if !apierrors.IsInvalid(createErr) {
			t.Fatalf("expected CEL Invalid for %s, got: %v", tc.name, createErr)
		}
	}
}

func createFeatureBugfixRoute(t *testing.T, name, user, backend, pub string, disabled bool) {
	t.Helper()
	r := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: featureBugfixNS},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: featureBugfixGWName}},
			Disabled:   disabled,
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: user}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: backend, Username: testBackendUser}},
			}},
		},
	}
	if err := k8sClient.Create(ctx, r); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(k8sClient.Delete(ctx, r)) })
}

func testFeatureAttachedRoutesAndDrift(t *testing.T) {
	const annKeep = "custom.io/keep"
	ensureTestNamespace(t, featureBugfixNS)
	createBackendInNS(t, featureBugfixNS, featureBugfixSvcName)
	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}

	gw := sshGatewayObject(featureBugfixGWName)
	gw.Spec.Replicas = new(int32(2))
	gw.Spec.ServiceType = corev1.ServiceTypeNodePort
	gw.Spec.ServiceAnnotations = map[string]string{annKeep: "v1"}
	gw.Spec.ExternalHost = testExtHost
	gw.Spec.NetworkPolicy = &v1.SSHGatewayNetworkPolicySpec{Enabled: true}
	if err := k8sClient.Create(ctx, gw); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(k8sClient.Delete(ctx, gw)) })

	createFeatureBugfixRoute(t, "bf-a-ok", "bf-u1", featureBugfixSvcName, pub, false)
	eventually(t, func() error {
		c := findRouteParentCondition(featureBugfixNS, "bf-a-ok", v1.SSHConditionAccepted)
		if c == nil || c.Reason != v1.SSHReasonAccepted {
			return fmt.Errorf("bf-a-ok Accepted=%+v", c)
		}
		return nil
	})
	createFeatureBugfixRoute(t, "bf-z-conflict", "bf-u1", featureBugfixSvcName, pub, false)
	createFeatureBugfixRoute(t, "bf-missing", "bf-u-miss", "missing-svc", pub, false)
	createFeatureBugfixRoute(t, "bf-disabled", "bf-u-dis", featureBugfixSvcName, pub, true)

	gwResKey := client.ObjectKey{Namespace: configNamespace, Name: naming.SSHGatewayName(featureBugfixGWName)}
	assertFeatureGatewayPDBAndNetPol(t, gw, gwResKey)
	assertFeatureServiceAndDeploymentStable(t, gw, gwResKey, pub)
}

func assertFeatureGatewayPDBAndNetPol(t *testing.T, gw *v1.SSHGateway, gwResKey client.ObjectKey) {
	t.Helper()
	eventually(t, func() error {
		gotGW := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW); err != nil {
			return err
		}
		if len(gotGW.Status.Listeners) != 1 || gotGW.Status.Listeners[0].AttachedRoutes != 1 {
			return fmt.Errorf("listeners=%+v", gotGW.Status.Listeners)
		}
		if !slices.Contains(gotGW.Status.Addresses, testExtHostAddr) {
			return fmt.Errorf("addresses=%v", gotGW.Status.Addresses)
		}
		pdb := &policyv1.PodDisruptionBudget{}
		if err := k8sClient.Get(ctx, gwResKey, pdb); err != nil {
			return err
		}
		np := &networkingv1.NetworkPolicy{}
		if err := k8sClient.Get(ctx, gwResKey, np); err != nil {
			return err
		}
		return nil
	})
}

func assertFeatureServiceAndDeploymentStable(t *testing.T, gw *v1.SSHGateway, gwResKey client.ObjectKey, pub string) {
	t.Helper()
	svc := &corev1.Service{}
	if err := k8sClient.Get(ctx, gwResKey, svc); err != nil {
		t.Fatal(err)
	}
	origSvc := svc.DeepCopy()
	svc.Annotations[testForeignLBAnn] = testForeignLBPool
	if err := k8sClient.Patch(ctx, svc, client.MergeFrom(origSvc)); err != nil {
		t.Fatal(err)
	}
	if err := k8sClient.Get(ctx, gwResKey, svc); err != nil {
		t.Fatal(err)
	}
	stableRV := svc.ResourceVersion

	deploy := &appsv1.Deployment{}
	if err := k8sClient.Get(ctx, gwResKey, deploy); err != nil {
		t.Fatal(err)
	}
	stableDeployRV := deploy.ResourceVersion

	createFeatureBugfixRoute(t, "bf-ok-2", "bf-u2", featureBugfixSvcName, pub, false)
	eventually(t, func() error {
		gotGW := &v1.SSHGateway{}
		if err := k8sClient.Get(ctx, client.ObjectKeyFromObject(gw), gotGW); err != nil {
			return err
		}
		if len(gotGW.Status.Listeners) != 1 || gotGW.Status.Listeners[0].AttachedRoutes != 2 {
			return fmt.Errorf("attachedRoutes=%+v", gotGW.Status.Listeners)
		}
		return nil
	})

	if err := k8sClient.Get(ctx, gwResKey, svc); err != nil {
		t.Fatal(err)
	}
	if svc.ResourceVersion != stableRV || svc.Annotations[testForeignLBAnn] != testForeignLBPool {
		t.Fatalf("Service was unexpectedly rewritten or lost foreign annotation")
	}
	if err := k8sClient.Get(ctx, gwResKey, deploy); err != nil {
		t.Fatal(err)
	}
	if deploy.ResourceVersion != stableDeployRV {
		t.Fatalf("Deployment was unexpectedly rewritten on route-only change")
	}
}

func testFeatureReferenceGrantAndAuthKeysFrom(t *testing.T) {
	const (
		routeNS = "feat-grant-from"
		svcNS   = "feat-grant-to"
	)
	ensureTestNamespace(t, routeNS)
	ensureTestNamespace(t, svcNS)
	createBackendInNS(t, svcNS, "shared-sshd")
	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}

	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: routeNS,
			Name:      "team-keys",
			Labels:    map[string]string{naming.LabelAuthorizedKeys: boolTrueString},
		},
		Data: map[string]string{sshgateway.DefaultAuthorizedKeysDataKey: pub + "\n"},
	}
	if err := k8sClient.Create(ctx, cm); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(k8sClient.Delete(ctx, cm)) })

	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: routeNS, Name: "cross-route"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			Rules: []v1.SSHRouteRule{{
				Matches: []v1.SSHRouteMatch{{Username: "cross-alice"}},
				AuthorizedKeysFrom: []v1.SSHAuthorizedKeysSource{{
					ConfigMapRef: &v1.SSHObjectKeySelector{Name: cm.Name},
				}},
				BackendRefs: []v1.SSHBackendRef{{
					Name:      "shared-sshd",
					Namespace: new(svcNS),
					Username:  testBackendUser,
				}},
			}},
		},
	}
	if err := k8sClient.Create(ctx, route); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(k8sClient.Delete(ctx, route)) })

	eventually(t, func() error {
		c := findRouteParentCondition(routeNS, route.Name, v1.SSHConditionResolvedRefs)
		if c == nil || c.Reason != v1.SSHReasonRefNotPermitted {
			return fmt.Errorf("ResolvedRefs=%+v, want RefNotPermitted", c)
		}
		return nil
	})

	grant := &v1.SSHReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Namespace: svcNS, Name: "allow-from"},
		Spec: v1.SSHReferenceGrantSpec{
			From: []v1.SSHReferenceGrantFrom{{
				Group: v1.GroupVersion.Group, Kind: kindSSHRoute, Namespace: routeNS,
			}},
			To: []v1.SSHReferenceGrantTo{{
				Group: "", Kind: kindService, Name: new("shared-sshd"),
			}},
		},
	}
	if err := k8sClient.Create(ctx, grant); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(k8sClient.Delete(ctx, grant)) })

	eventually(t, func() error {
		c := findRouteParentCondition(routeNS, route.Name, v1.SSHConditionResolvedRefs)
		if c == nil || c.Reason != v1.SSHReasonResolvedRefs {
			return fmt.Errorf("ResolvedRefs=%+v, want ResolvedRefs", c)
		}
		_, _, found, err := lookupGatewayUser("cross-alice")
		if err != nil {
			return err
		}
		if !found {
			return fmt.Errorf("cross-alice not yet in binary shard")
		}
		return nil
	})
}

func testFeatureRouteExpiry(t *testing.T) {
	const expNS = "feat-expiry"
	ensureTestNamespace(t, expNS)
	createBackendInNS(t, expNS, "exp-svc")
	_, pub, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	expAt := time.Now().Add(3 * time.Second).UTC().Truncate(time.Second)
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Namespace: expNS, Name: "exp-route"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			ExpiresAt:  &metav1.Time{Time: expAt},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "exp-alice"}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: "exp-svc", Username: testBackendUser}},
			}},
		},
	}
	if err := k8sClient.Create(ctx, route); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.IgnoreNotFound(k8sClient.Delete(ctx, route)) })

	eventually(t, func() error {
		c := findRouteParentCondition(expNS, route.Name, v1.SSHConditionAccepted)
		if c == nil || c.Reason != v1.SSHReasonExpired {
			return fmt.Errorf("Accepted=%+v, want Expired", c)
		}
		return nil
	})
}
