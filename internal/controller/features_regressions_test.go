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
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	appsv1 "k8s.io/api/apps/v1"
	corev1 "k8s.io/api/core/v1"
	networkingv1 "k8s.io/api/networking/v1"
	policyv1 "k8s.io/api/policy/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/tools/events"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/interceptor"
	"sigs.k8s.io/controller-runtime/pkg/event"

	v1 "github.com/scclabs/sshgw/api/v1alpha1"
	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func generateECDSAP256() ([]byte, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, "", err
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, "", err
	}
	return pem.EncodeToMemory(block), sshgateway.AuthorizedKeyLine(pub), nil
}

func mustGenECDSAP256(t *testing.T) ([]byte, string) {
	t.Helper()
	priv, pub, err := generateECDSAP256()
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func assertPrepareRejectedWhilePromoted(t *testing.T, cl client.Client, priv1 []byte, pub2Line, pub1Line string) {
	t.Helper()
	annotateIdentitySecret(t, cl, rotateActionPrepare)
	res, err := ensureSSHIdentity(t.Context(), cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if !res.EventWarning || res.EventReason != eventReasonIdentityRotationRejected {
		t.Fatalf("prepare while promoted = (%v, %q), want Warning %s",
			res.EventWarning, res.EventReason, eventReasonIdentityRotationRejected)
	}
	if res.Secret.Annotations[naming.AnnotationRotateIdentity] != "" ||
		res.Secret.Annotations[naming.AnnotationIdentityRotationPhase] != rotationPhasePromoted {
		t.Fatalf("annotations after rejected prepare = %v", res.Secret.Annotations)
	}
	if !bytes.Equal(res.Secret.Data[sshgateway.SSHIdentityPrevPrivateKeyKey], priv1) ||
		len(res.Secret.Data[sshgateway.SSHIdentityNextPrivateKeyKey]) != 0 ||
		string(res.Secret.Data[sshgateway.SSHIdentityAuthorizedKeysKey]) != pub2Line+"\n"+pub1Line+"\n" {
		t.Fatalf("prepare while promoted corrupted Secret data: keys=%d auth=%q",
			len(res.Secret.Data), string(res.Secret.Data[sshgateway.SSHIdentityAuthorizedKeysKey]))
	}
}

func TestP1_OutOfNamespaceGatewayDoesNotCorruptMetrics(t *testing.T) {
	const (
		gwName       = "iso-metrics-gw"
		foreignClass = "foreign-iso-class"
		foreignNS    = "iso-foreign-ns"
		deletingNS   = "iso-deleting-ns"
	)
	defer clearGatewayMetrics(gwName)

	observeGatewayPlan(gwName, 10*time.Millisecond, 2, 0, 0, 2, 1, 512, true)

	assertServedMetricsIntact := func(step string) {
		t.Helper()
		if v, ok := gatherGatewayGauge(testMetricReady, gwName, nil); !ok || v != 1 {
			t.Fatalf("%s: ready = (%v, %v), want (1, true)", step, v, ok)
		}
		if v, ok := gatherGatewayGauge(testMetricPipes, gwName, nil); !ok || v != 2 {
			t.Fatalf("%s: pipes = (%v, %v), want (2, true)", step, v, ok)
		}
		if v, ok := gatherGatewayGauge(testMetricConfigBytes, gwName, nil); !ok || v != 512 {
			t.Fatalf("%s: config_bytes = (%v, %v), want (512, true)", step, v, ok)
		}
		if cnt, ok := gatherGatewayHistogramCount(gwName); !ok || cnt == 0 {
			t.Fatalf("%s: plan histogram = (%d, %v), want >= 1", step, cnt, ok)
		}
	}

	outRejected := makeUnitGateway(gwName)
	outRejected.Namespace = testTenantNS
	outRejected.Spec.GatewayClassName = sshClassName

	outForeign := makeUnitGateway(gwName)
	outForeign.Namespace = foreignNS
	outForeign.Spec.GatewayClassName = foreignClass

	outDeleting := makeUnitGateway(gwName)
	outDeleting.Namespace = deletingNS
	outDeleting.Spec.GatewayClassName = sshClassName
	outDeleting.Finalizers = []string{"test.io/keep"}

	cl := newTestFakeClient(t,
		&v1.SSHGatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: sshClassName},
			Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
		},
		&v1.SSHGatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: foreignClass},
			Spec:       v1.SSHGatewayClassSpec{ControllerName: "example.com/foreign-iso-controller"},
		},
		outRejected, outForeign, outDeleting,
	)
	if err := cl.Delete(t.Context(), outDeleting); err != nil {
		t.Fatal(err)
	}
	r := &SSHGatewayReconciler{
		Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace, GatewayImage: testGatewayImage,
	}

	// Out-of-namespace gateway with matching name rejected must not zero served gateway metrics.
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(outRejected)}); err != nil {
		t.Fatal(err)
	}
	got := &v1.SSHGateway{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(outRejected), got); err != nil {
		t.Fatal(err)
	}
	if cond := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted); cond == nil ||
		cond.Status != metav1.ConditionFalse || cond.Reason != v1.SSHReasonNotGatewayNamespace {
		t.Fatalf("outRejected Accepted = %+v, want False/NotGatewayNamespace", cond)
	}
	assertServedMetricsIntact("after out-of-namespace reject")

	// Out-of-namespace gateway with foreign class must not clear served gateway metrics.
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(outForeign)}); err != nil {
		t.Fatal(err)
	}
	assertServedMetricsIntact("after out-of-namespace foreign class")

	// Out-of-namespace gateway being deleted must not clear served gateway metrics.
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(outDeleting)}); err != nil {
		t.Fatal(err)
	}
	assertServedMetricsIntact("after out-of-namespace DeletionTimestamp")

	// Out-of-namespace NotFound must not clear served gateway metrics.
	if err := cl.Delete(t.Context(), outRejected); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(outRejected)}); err != nil {
		t.Fatal(err)
	}
	assertServedMetricsIntact("after out-of-namespace NotFound")

	// Deleting the served gateway in GatewayNamespace clears its metrics.
	if _, err := r.Reconcile(t.Context(), ctrl.Request{
		NamespacedName: types.NamespacedName{Namespace: configNamespace, Name: gwName},
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := gatherGatewayGauge(testMetricReady, gwName, nil); ok {
		t.Fatal("served gateway metric still present after deletion in GatewayNamespace")
	}
}

func TestP2_ReferenceGrantSpecChangedPredicate(t *testing.T) {
	p := referenceGrantSpecChangedPredicate()
	base := &v1.SSHReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Name: "g", Namespace: testTargetNS, Generation: 1, ResourceVersion: "1"},
		Spec: v1.SSHReferenceGrantSpec{
			From: []v1.SSHReferenceGrantFrom{{Group: v1.GroupVersion.Group, Kind: kindSSHRoute, Namespace: testCallerNS}},
			To:   []v1.SSHReferenceGrantTo{{Kind: kindService, Name: new(testOtherSvcName)}},
		},
	}
	if !p.Create(event.CreateEvent{Object: base}) ||
		!p.Delete(event.DeleteEvent{Object: base}) ||
		p.Generic(event.GenericEvent{Object: base}) {
		t.Fatal("unexpected Create/Delete/Generic predicate result")
	}

	// Metadata-only update with unchanged Spec must be ignored.
	metaOnly := base.DeepCopy()
	metaOnly.ResourceVersion = "2"
	if p.Update(event.UpdateEvent{ObjectOld: base, ObjectNew: metaOnly}) {
		t.Fatal("predicate fired on unchanged SSHReferenceGrant spec")
	}

	// In-place Spec update without Generation bump (no status subresource) must trigger.
	specChanged := base.DeepCopy()
	specChanged.Spec.To[0].Name = new(testTargetSvcName)
	if !p.Update(event.UpdateEvent{ObjectOld: base, ObjectNew: specChanged}) {
		t.Fatal("predicate dropped in-place SSHReferenceGrant Spec update")
	}

	// DeletionTimestamp transition with unchanged Spec must trigger.
	deleting := base.DeepCopy()
	deleting.DeletionTimestamp = new(metav1.Now())
	if !p.Update(event.UpdateEvent{ObjectOld: base, ObjectNew: deleting}) {
		t.Fatal("predicate dropped SSHReferenceGrant DeletionTimestamp transition")
	}
}

func TestReg_ReferenceGrantUsernamesAndPorts(t *testing.T) {
	const backendUser = "deploy"
	priv, pub := mustGenEd25519(t)
	gw := makeUnitGateway("rg-user-port-gw")
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "xns-port-route", Namespace: testCallerNS},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gw.Name}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "xns-deploy"}},
				AuthorizedKeys: []string{pub},
				BackendRefs: []v1.SSHBackendRef{{
					Name:      testTargetSvcName,
					Namespace: new(testTargetNS),
					Port:      2222,
					Username:  backendUser,
				}},
			}},
		},
	}
	defaultPortRoute := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "xns-default-port", Namespace: testCallerNS},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gw.Name}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "xns-default"}},
				AuthorizedKeys: []string{pub},
				BackendRefs: []v1.SSHBackendRef{{
					Name:      testTargetSvcName,
					Namespace: new(testTargetNS),
					Username:  backendUser,
				}},
			}},
		},
	}
	grant := &v1.SSHReferenceGrant{
		ObjectMeta: metav1.ObjectMeta{Name: "scoped-grant", Namespace: testTargetNS},
		Spec: v1.SSHReferenceGrantSpec{
			From: []v1.SSHReferenceGrantFrom{{Group: v1.GroupVersion.Group, Kind: kindSSHRoute, Namespace: testCallerNS}},
			To: []v1.SSHReferenceGrantTo{{
				Kind:      kindService,
				Name:      new(testTargetSvcName),
				Usernames: []string{"ops"},
				Ports:     []int32{2222},
			}},
		},
	}
	baseClient := newTestFakeClient(t,
		gw, route, defaultPortRoute, grant,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testCallerNS}},
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTargetNS}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: testTargetSvcName, Namespace: testTargetNS}},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testTargetSvcName), Namespace: testTargetNS},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
	)
	spy := &spyTargetGetClient{Client: baseClient, watchNS: testTargetNS}
	r := &SSHRouteReconciler{Client: spy, Scheme: baseClient.Scheme(), GatewayNamespace: configNamespace}
	req := ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}

	reconcileAndCheckRef := func(targetReq ctrl.Request, wantStatus metav1.ConditionStatus, wantReason string) {
		t.Helper()
		if _, err := r.Reconcile(t.Context(), targetReq); err != nil {
			t.Fatal(err)
		}
		got := &v1.SSHRoute{}
		if err := baseClient.Get(t.Context(), targetReq.NamespacedName, got); err != nil {
			t.Fatal(err)
		}
		cond := meta.FindStatusCondition(got.Status.Parents[0].Conditions, v1.SSHConditionResolvedRefs)
		if cond == nil || cond.Status != wantStatus || cond.Reason != wantReason {
			t.Fatalf("%s ResolvedRefs = %+v, want %s/%s", targetReq.Name, cond, wantStatus, wantReason)
		}
	}

	// Mismatched username denies without probing target namespace.
	reconcileAndCheckRef(req, metav1.ConditionFalse, v1.SSHReasonRefNotPermitted)
	if spy.targetGets != 0 {
		t.Fatalf("target probed %d times on username mismatch", spy.targetGets)
	}

	// Matching username but mismatched port denies without probing target namespace.
	grant.Spec.To[0].Usernames = []string{backendUser}
	grant.Spec.To[0].Ports = []int32{sshPort}
	if err := baseClient.Update(t.Context(), grant); err != nil {
		t.Fatal(err)
	}
	reconcileAndCheckRef(req, metav1.ConditionFalse, v1.SSHReasonRefNotPermitted)
	if spy.targetGets != 0 {
		t.Fatalf("target probed %d times on port mismatch", spy.targetGets)
	}

	// Default port (0 -> 22) matches Ports:[22] and resolves.
	reconcileAndCheckRef(
		ctrl.Request{NamespacedName: client.ObjectKeyFromObject(defaultPortRoute)},
		metav1.ConditionTrue, v1.SSHReasonResolvedRefs,
	)

	// Matching username and port 2222 permits resolution.
	grant.Spec.To[0].Ports = []int32{2222}
	if err := baseClient.Update(t.Context(), grant); err != nil {
		t.Fatal(err)
	}
	reconcileAndCheckRef(req, metav1.ConditionTrue, v1.SSHReasonResolvedRefs)
}

func TestReg_CrossTenantUsernameReservationSemantics(t *testing.T) {
	const (
		otherTenantNS = "tenant-b"
		contestedUser = "shared-user"
		noHostKeySvc  = "no-hostkey-svc"
	)
	priv, pub := mustGenEd25519(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	cases := []struct {
		name         string
		wantReserved bool
		mutateOlder  func(*v1.SSHRoute)
	}{
		{
			name:         "disabled older route reserves username",
			wantReserved: true,
			mutateOlder:  func(r *v1.SSHRoute) { r.Spec.Disabled = true },
		},
		{
			name:         "backend-not-found older route reserves username",
			wantReserved: true,
			mutateOlder:  func(r *v1.SSHRoute) { r.Spec.Rules[0].BackendRefs[0].Name = "absent-svc" },
		},
		{
			name:         "hostkey-not-found older route reserves username",
			wantReserved: true,
			mutateOlder:  func(r *v1.SSHRoute) { r.Spec.Rules[0].BackendRefs[0].Name = noHostKeySvc },
		},
		{
			name:         "authorizedKeysFrom-missing older route reserves username",
			wantReserved: true,
			mutateOlder: func(r *v1.SSHRoute) {
				r.Spec.Rules[0].AuthorizedKeys = nil
				r.Spec.Rules[0].AuthorizedKeysFrom = []v1.SSHAuthorizedKeysSource{{
					ConfigMapRef: &v1.SSHObjectKeySelector{Name: "missing-keys-cm"},
				}}
			},
		},
		{
			name:         "ref-not-permitted older route does NOT reserve username",
			wantReserved: false,
			mutateOlder: func(r *v1.SSHRoute) {
				r.Spec.Rules[0].BackendRefs[0].Namespace = new(otherTenantNS)
			},
		},
		{
			name:         "expired older route does NOT reserve username",
			wantReserved: false,
			mutateOlder: func(r *v1.SSHRoute) {
				r.Spec.ExpiresAt = new(metav1.NewTime(now.Add(-time.Minute)))
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw := makeUnitGateway("res-gw")
			older := &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:              testOlderRouteName,
					Namespace:         testTenantNS,
					CreationTimestamp: metav1.NewTime(time.Unix(10, 0)),
				},
				Spec: v1.SSHRouteSpec{
					ParentRefs: []v1.ParentReference{{Name: gw.Name}},
					Rules: []v1.SSHRouteRule{{
						Matches:        []v1.SSHRouteMatch{{Username: contestedUser}},
						AuthorizedKeys: []string{pub},
						BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
					}},
				},
			}
			tc.mutateOlder(older)

			younger := &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name:              "younger",
					Namespace:         otherTenantNS,
					CreationTimestamp: metav1.NewTime(time.Unix(20, 0)),
				},
				Spec: v1.SSHRouteSpec{
					ParentRefs: []v1.ParentReference{{Name: gw.Name}},
					Rules: []v1.SSHRouteRule{{
						Matches:        []v1.SSHRouteMatch{{Username: contestedUser}},
						AuthorizedKeys: []string{pub},
						BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
					}},
				},
			}

			cl := newTestFakeClient(t,
				gw, older, younger,
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: otherTenantNS}},
				&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS}},
				&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: noHostKeySvc, Namespace: testTenantNS}},
				&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: testTenantNS},
					Type:       corev1.SecretTypeOpaque,
					Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
				},
				&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: otherTenantNS}},
				&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: otherTenantNS},
					Type:       corev1.SecretTypeOpaque,
					Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
				},
			)

			planRes, err := planSSHGateway(t.Context(), cl, configNamespace, gw, now)
			if err != nil {
				t.Fatal(err)
			}
			r := &SSHRouteReconciler{
				Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace,
				Now: func() time.Time { return now },
			}
			if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(younger)}); err != nil {
				t.Fatal(err)
			}
			gotYounger := &v1.SSHRoute{}
			if err := cl.Get(t.Context(), client.ObjectKeyFromObject(younger), gotYounger); err != nil {
				t.Fatal(err)
			}
			acc := meta.FindStatusCondition(gotYounger.Status.Parents[0].Conditions, v1.SSHConditionAccepted)

			if tc.wantReserved {
				if planRes.plan.AcceptedRoutes != 0 || len(planRes.plan.Routes) != 0 {
					t.Fatalf("plan accepted younger despite older reservation: accepted=%d routes=%d",
						planRes.plan.AcceptedRoutes, len(planRes.plan.Routes))
				}
				if p := planRes.plan.Problems[otherTenantNS+"/younger"]; p.Reason != sshgateway.ReasonUsernameConflict {
					t.Fatalf("plan problem for younger = %+v, want UsernameConflict", p)
				}
				if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != v1.SSHReasonUsernameConflict {
					t.Fatalf("route reconciler younger Accepted = %+v, want False/UsernameConflict", acc)
				}
			} else {
				if planRes.plan.AcceptedRoutes != 1 || len(planRes.plan.Routes) != 1 {
					t.Fatalf("plan blocked younger when older should not reserve: accepted=%d routes=%d problems=%+v",
						planRes.plan.AcceptedRoutes, len(planRes.plan.Routes), planRes.plan.Problems)
				}
				if acc == nil || acc.Status != metav1.ConditionTrue {
					t.Fatalf("route reconciler younger Accepted = %+v, want True", acc)
				}
			}
		})
	}
}

func TestReg_ParentNotAcceptedOnRejectedGateway(t *testing.T) {
	priv, pub := mustGenEd25519(t)
	gw := makeUnitGateway("rejected-parent-gw")
	gw.Status = v1.SSHGatewayStatus{
		Conditions: []metav1.Condition{{
			Type:    v1.SSHConditionAccepted,
			Status:  metav1.ConditionFalse,
			Reason:  v1.SSHReasonInvalid,
			Message: "invalid externalHost",
		}},
	}
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "attached-to-rejected", Namespace: testTenantNS, Generation: 1},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gw.Name}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: testAliceUser}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}},
		},
	}
	cl := newTestFakeClient(t,
		gw, route,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS}},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: testTenantNS},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
	)
	r := &SSHRouteReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(route)}); err != nil {
		t.Fatal(err)
	}
	got := &v1.SSHRoute{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(route), got); err != nil {
		t.Fatal(err)
	}
	acc := meta.FindStatusCondition(got.Status.Parents[0].Conditions, v1.SSHConditionAccepted)
	if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != v1.SSHReasonParentNotAccepted ||
		!strings.Contains(acc.Message, "invalid externalHost") {
		t.Fatalf("Accepted = %+v, want False/ParentNotAccepted referencing parent reason", acc)
	}
	if ref := meta.FindStatusCondition(got.Status.Parents[0].Conditions, v1.SSHConditionResolvedRefs); ref != nil {
		t.Fatalf("ResolvedRefs = %+v, want omitted when parent not accepted", ref)
	}
	if got.Status.Endpoint != "" {
		t.Fatalf("Endpoint = %q, want empty", got.Status.Endpoint)
	}
}

func TestReg_SameNamespaceAuthorizedKeysSecretNoExistenceOracle(t *testing.T) {
	priv, _ := mustGenEd25519(t)
	gw := makeUnitGateway("sec-oracle-gw")

	mkRoute := func(name, user, secName, key string) *v1.SSHRoute {
		return &v1.SSHRoute{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: testTenantNS},
			Spec: v1.SSHRouteSpec{
				ParentRefs: []v1.ParentReference{{Name: gw.Name}},
				Rules: []v1.SSHRouteRule{{
					Matches: []v1.SSHRouteMatch{{Username: user}},
					AuthorizedKeysFrom: []v1.SSHAuthorizedKeysSource{{
						SecretRef: &v1.SSHObjectKeySelector{Name: secName, Key: key},
					}},
					BackendRefs: []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
				}},
			},
		}
	}
	missingSecRoute := mkRoute("missing-sec-route", "oracle-u1", "absent-secret", "authorized_keys")
	missingKeyRoute := mkRoute("missing-key-route", "oracle-u2", "existing-secret", "missing-key")

	cl := newTestFakeClient(t,
		gw, missingSecRoute, missingKeyRoute,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS}},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: testTenantNS},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: "existing-secret", Namespace: testTenantNS},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{"other": []byte("value")},
		},
	)
	r := &SSHRouteReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}
	for _, rt := range []*v1.SSHRoute{missingSecRoute, missingKeyRoute} {
		if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(rt)}); err != nil {
			t.Fatal(err)
		}
		got := &v1.SSHRoute{}
		if err := cl.Get(t.Context(), client.ObjectKeyFromObject(rt), got); err != nil {
			t.Fatal(err)
		}
		cond := meta.FindStatusCondition(got.Status.Parents[0].Conditions, v1.SSHConditionResolvedRefs)
		if cond == nil || cond.Status != metav1.ConditionFalse ||
			cond.Reason != v1.SSHReasonAuthorizedKeysSourceNotFound ||
			cond.Message != secretAuthKeysNotFoundMsg {
			t.Fatalf("%s ResolvedRefs = %+v, want unified message %q", rt.Name, cond, secretAuthKeysNotFoundMsg)
		}
	}
}

func TestReg_IdentityRotationPreservesFinalizersExtraKeysAndRejectsDoublePromote(t *testing.T) {
	const (
		extraDataKey = "custom-note"
		extraDataVal = "keep-me"
		extraAnnKey  = "custom.io/owner"
		extraAnnVal  = "secops"
	)
	cl := newTestFakeClient(t)
	testCtx := t.Context()
	idKey := types.NamespacedName{Namespace: configNamespace, Name: naming.SSHIdentitySecretName}

	if _, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace); err != nil {
		t.Fatal(err)
	}
	sec := &corev1.Secret{}
	if err := cl.Get(testCtx, idKey, sec); err != nil {
		t.Fatal(err)
	}
	sec.Finalizers = []string{testKeepFinalizer}
	sec.Data[extraDataKey] = []byte(extraDataVal)
	sec.Annotations = map[string]string{extraAnnKey: extraAnnVal}
	if err := cl.Update(testCtx, sec); err != nil {
		t.Fatal(err)
	}

	assertPreserved := func(step string) *corev1.Secret {
		t.Helper()
		got := &corev1.Secret{}
		if err := cl.Get(testCtx, idKey, got); err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(got.Finalizers, testKeepFinalizer) {
			t.Fatalf("%s: Finalizers = %v, want %q preserved", step, got.Finalizers, testKeepFinalizer)
		}
		if string(got.Data[extraDataKey]) != extraDataVal {
			t.Fatalf("%s: extra Data[%q] = %q, want %q", step, extraDataKey, string(got.Data[extraDataKey]), extraDataVal)
		}
		if got.Annotations[extraAnnKey] != extraAnnVal {
			t.Fatalf("%s: extra Annotation[%q] = %q, want %q", step, extraAnnKey, got.Annotations[extraAnnKey], extraAnnVal)
		}
		return got
	}

	annotateIdentitySecret(t, cl, rotateActionPrepare)
	if _, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace); err != nil {
		t.Fatal(err)
	}
	assertPreserved("prepare")

	annotateIdentitySecret(t, cl, rotateActionPromote)
	if _, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace); err != nil {
		t.Fatal(err)
	}
	promoted := assertPreserved("promote")
	activePriv := slices.Clone(promoted.Data[sshgateway.SSHIdentityPrivateKeyKey])
	prevPriv := slices.Clone(promoted.Data[sshgateway.SSHIdentityPrevPrivateKeyKey])

	// Second promote while already promoted must be rejected without mutating active/previous keys.
	annotateIdentitySecret(t, cl, rotateActionPromote)
	doubleProm, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if !doubleProm.EventWarning || doubleProm.EventReason != eventReasonIdentityRotationRejected {
		t.Fatalf("double promote = (%v, %q), want Warning %s",
			doubleProm.EventWarning, doubleProm.EventReason, eventReasonIdentityRotationRejected)
	}
	afterDouble := assertPreserved("double-promote")
	if !bytes.Equal(afterDouble.Data[sshgateway.SSHIdentityPrivateKeyKey], activePriv) ||
		!bytes.Equal(afterDouble.Data[sshgateway.SSHIdentityPrevPrivateKeyKey], prevPriv) ||
		afterDouble.Annotations[naming.AnnotationIdentityRotationPhase] != rotationPhasePromoted {
		t.Fatalf("double promote mutated promoted state: ann=%v", afterDouble.Annotations)
	}

	annotateIdentitySecret(t, cl, rotateActionFinalize)
	if _, err := ensureSSHIdentity(testCtx, cl, nil, configNamespace); err != nil {
		t.Fatal(err)
	}
	finalized := assertPreserved("finalize")
	if len(finalized.Data[sshgateway.SSHIdentityPrevPrivateKeyKey]) != 0 ||
		finalized.Annotations[naming.AnnotationIdentityRotationPhase] != "" {
		t.Fatalf("finalize did not clean previous rotation state: ann=%v", finalized.Annotations)
	}
}

func TestReg_RequeueDurationForExpiryFarFutureNoOverflow(t *testing.T) {
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	if d := requeueDurationForExpiry(time.Time{}, now); d != 0 {
		t.Fatalf("zero expiry = %v, want 0", d)
	}
	if d := requeueDurationForExpiry(now.Add(-time.Second), now); d != expiryRequeueCushion {
		t.Fatalf("past expiry = %v, want %v", d, expiryRequeueCushion)
	}
	if d := requeueDurationForExpiry(now.Add(5*time.Minute), now); d != 5*time.Minute+expiryRequeueCushion {
		t.Fatalf("normal future expiry = %v, want %v", d, 5*time.Minute+expiryRequeueCushion)
	}
	const wantMax = time.Duration(math.MaxInt64) - expiryRequeueCushion
	for _, far := range []time.Time{
		now.AddDate(500, 0, 0),
		time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	} {
		d := requeueDurationForExpiry(far, now)
		if d <= 0 || d != wantMax {
			t.Fatalf("far-future expiry %v = %v, want positive clamped %v", far, d, wantMax)
		}
	}
}

func TestReg_GatewayNameLengthAndDNS1035Validation(t *testing.T) {
	maxValid := "a" + strings.Repeat("b", 48)
	tooLong := "a" + strings.Repeat("b", 49)
	defer clearGatewayMetrics(tooLong)

	for _, valid := range []string{"a", "main", "edge-gw-1", "0main", "123-gw", maxValid} {
		if !isValidGatewayName(valid) {
			t.Fatalf("isValidGatewayName(%q) = false, want true", valid)
		}
	}
	for _, invalid := range []string{"", "-gw", "gw-", "Main", "gw_1", tooLong} {
		if isValidGatewayName(invalid) {
			t.Fatalf("isValidGatewayName(%q) = true, want false", invalid)
		}
	}

	gw := makeUnitGateway(tooLong)
	cl := newTestFakeClient(t, gw)
	r := &SSHGatewayReconciler{
		Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace, GatewayImage: testGatewayImage,
	}
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)}); err != nil {
		t.Fatal(err)
	}
	got := &v1.SSHGateway{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(gw), got); err != nil {
		t.Fatal(err)
	}
	acc := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted)
	if acc == nil || acc.Status != metav1.ConditionFalse || acc.Reason != v1.SSHReasonInvalid {
		t.Fatalf("50-char gateway Accepted = %+v, want False/Invalid", acc)
	}
	err := cl.Get(t.Context(), types.NamespacedName{
		Namespace: configNamespace, Name: naming.SSHGatewayName(tooLong),
	}, &appsv1.Deployment{})
	if !apierrors.IsNotFound(err) {
		t.Fatalf("expected no Deployment for rejected 50-char gateway, got err=%v", err)
	}
}

func TestReg_CacheOptionsSingleNamespaceAndConfigMapHashMatch(t *testing.T) {
	opts := CacheOptions(configNamespace, testTenantNS)
	if len(opts.ByObject) != 10 {
		t.Fatalf("single-namespace CacheOptions ByObject count = %d, want 10", len(opts.ByObject))
	}
	for obj, byObj := range opts.ByObject {
		switch obj.(type) {
		case *corev1.Namespace, *v1.SSHGatewayClass:
			t.Fatalf("single-namespace CacheOptions must omit cluster-scoped %T", obj)
		case *appsv1.Deployment, *policyv1.PodDisruptionBudget, *networkingv1.NetworkPolicy:
			if len(byObj.Namespaces) != 1 {
				t.Fatalf("%T Namespaces = %v, want only %s", obj, byObj.Namespaces, configNamespace)
			}
			if _, ok := byObj.Namespaces[configNamespace]; !ok {
				t.Fatalf("%T Namespaces missing %s: %v", obj, configNamespace, byObj.Namespaces)
			}
		case *corev1.ConfigMap, *corev1.Service, *corev1.Secret,
			*v1.SSHRoute, *v1.SSHGateway, *v1.SSHReferenceGrant, *v1.SSHAccessPolicy:
			if len(byObj.Namespaces) != 2 {
				t.Fatalf("%T Namespaces = %v, want {%s, %s}", obj, byObj.Namespaces, configNamespace, testTenantNS)
			}
			if _, ok := byObj.Namespaces[configNamespace]; !ok {
				t.Fatalf("%T Namespaces missing %s", obj, configNamespace)
			}
			if _, ok := byObj.Namespaces[testTenantNS]; !ok {
				t.Fatalf("%T Namespaces missing %s", obj, testTenantNS)
			}
		default:
			t.Fatalf("unexpected ByObject key %T", obj)
		}
	}

	// Hash-in-transform on managed sshgw-* ConfigMaps matches desired raw ConfigMaps and detects drift.
	_, pubLine := mustGenEd25519(t)
	pubKey, err := sshgateway.ParsePublicKey(pubLine)
	if err != nil {
		t.Fatal(err)
	}
	shard0File := sshgateway.RouteShardFileName(0)
	shard0Data, err := sshgateway.MarshalShard(0, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:    []string{testAliceUser},
		Backend:      "sshd.tenant-a.svc:22",
		BackendUser:  testBackendUser,
		WireKeysB64:  []string{base64.StdEncoding.EncodeToString(pubKey.Marshal())},
		HostKeyLine:  pubLine,
		AllowedCIDRs: []string{testCIDR10},
	}})
	if err != nil {
		t.Fatal(err)
	}
	gw := makeUnitGateway("hash-cm-gw")
	desired := proxyConfigShardMap(gw, sshgateway.ConfigShard{
		Index:    0,
		FileName: shard0File,
		Data:     shard0Data,
	})
	rawCopy := desired.DeepCopy()
	setControllerOwner(gw, rawCopy)

	cachedObj, err := transformConfigMap(configNamespace)(rawCopy)
	if err != nil {
		t.Fatal(err)
	}
	cached := cachedObj.(*corev1.ConfigMap)
	if v := cached.Data[shard0File]; len(v) != configMapDigestLen || !strings.HasPrefix(v, configMapDigestPrefix) {
		t.Fatalf("cached.Data[%q] = %q, want %d-char sha256 digest", shard0File, v, configMapDigestLen)
	}
	if !configMapMatches(gw, cached, desired) {
		t.Fatal("configMapMatches() = false for hashed cached ConfigMap matching desired")
	}

	emptyShardData, err := sshgateway.MarshalShard(0, 1, sshgateway.ShardOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	driftedShard := proxyConfigShardMap(gw, sshgateway.ConfigShard{
		Index:    0,
		FileName: shard0File,
		Data:     emptyShardData,
	})
	if configMapMatches(gw, cached, driftedShard) {
		t.Fatal("configMapMatches() missed routes-00.dat change against hashed cache")
	}

	driftedRaw := desired.DeepCopy()
	driftedRaw.Data[shard0File] = string(emptyShardData)
	if configMapMatches(gw, cached, driftedRaw) {
		t.Fatal("configMapMatches() missed raw shard drift with matching AnnotationConfigHash")
	}
}

type rejectUnwatchedNSClient struct {
	client.Client
	allowed map[string]struct{}
}

func (c *rejectUnwatchedNSClient) Get(
	ctx context.Context,
	key client.ObjectKey,
	obj client.Object,
	opts ...client.GetOption,
) error {
	if key.Namespace != "" {
		if _, ok := c.allowed[key.Namespace]; !ok {
			return fmt.Errorf("unexpected cache Get in unwatched namespace %q", key.Namespace)
		}
	}
	return c.Client.Get(ctx, key, obj, opts...)
}

func (c *rejectUnwatchedNSClient) List(
	ctx context.Context,
	list client.ObjectList,
	opts ...client.ListOption,
) error {
	var lo client.ListOptions
	for _, opt := range opts {
		opt.ApplyToList(&lo)
	}
	if lo.Namespace != "" {
		if _, ok := c.allowed[lo.Namespace]; !ok {
			return fmt.Errorf("unexpected cache List in unwatched namespace %q", lo.Namespace)
		}
	}
	return c.Client.List(ctx, list, opts...)
}

func TestReg_SingleNamespaceRejectsCrossNamespaceRefsWithoutCacheErrors(t *testing.T) {
	const unwatchedNS = "unwatched-other-ns"
	priv, pub := mustGenEd25519(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	gw := makeUnitGateway("scoped-gw")
	badParentRoute := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "bad-parent", Namespace: testTenantNS, Generation: 1},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: "foreign-gw", Namespace: new(unwatchedNS)}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "scoped-u1"}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}},
		},
	}
	badBackendRoute := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "bad-backend", Namespace: testTenantNS, Generation: 1},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gw.Name}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "scoped-u2"}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: "secret-svc", Namespace: new(unwatchedNS), Username: testBackendUser}},
			}},
		},
	}
	goodLocalRoute := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "good-local", Namespace: testTenantNS, Generation: 1, ResourceVersion: "1"},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gw.Name}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "scoped-u3"}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}},
		},
	}

	baseClient := newTestFakeClient(t,
		gw, badParentRoute, badBackendRoute, goodLocalRoute,
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS, ResourceVersion: "1"}},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: testTenantNS, ResourceVersion: "1"},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
	)
	guard := &rejectUnwatchedNSClient{
		Client: baseClient,
		allowed: map[string]struct{}{
			configNamespace: {},
			testTenantNS:    {},
		},
	}
	routeRec := &SSHRouteReconciler{
		Client:           guard,
		Scheme:           baseClient.Scheme(),
		GatewayNamespace: configNamespace,
		WatchNamespace:   testTenantNS,
	}

	// Cross-namespace parentRef fails cleanly with NoMatchingParent and zero unwatched-namespace reads.
	if _, err := routeRec.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(badParentRoute)}); err != nil {
		t.Fatalf("badParentRoute Reconcile() error = %v", err)
	}
	gotParent := &v1.SSHRoute{}
	if err := baseClient.Get(t.Context(), client.ObjectKeyFromObject(badParentRoute), gotParent); err != nil {
		t.Fatal(err)
	}
	if acc := meta.FindStatusCondition(gotParent.Status.Parents[0].Conditions, v1.SSHConditionAccepted); acc == nil ||
		acc.Status != metav1.ConditionFalse || acc.Reason != v1.SSHReasonNoMatchingParent {
		t.Fatalf("badParentRoute Accepted = %+v, want False/NoMatchingParent", acc)
	}

	// Cross-namespace backendRef fails cleanly with RefNotPermitted and zero unwatched-namespace reads.
	if _, err := routeRec.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(badBackendRoute)}); err != nil {
		t.Fatalf("badBackendRoute Reconcile() error = %v", err)
	}
	gotBackend := &v1.SSHRoute{}
	if err := baseClient.Get(t.Context(), client.ObjectKeyFromObject(badBackendRoute), gotBackend); err != nil {
		t.Fatal(err)
	}
	if ref := meta.FindStatusCondition(gotBackend.Status.Parents[0].Conditions, v1.SSHConditionResolvedRefs); ref == nil ||
		ref.Status != metav1.ConditionFalse || ref.Reason != v1.SSHReasonRefNotPermitted {
		t.Fatalf("badBackendRoute ResolvedRefs = %+v, want False/RefNotPermitted", ref)
	}

	// Gateway planning in single-namespace mode accepts valid local routes without stalling on cross-ns routes.
	planRes, err := planSSHGatewayWithCache(
		t.Context(), guard, configNamespace, testTenantNS, gw, now, NewGatewayStateCache(),
	)
	if err != nil {
		t.Fatalf("planSSHGatewayWithCache(single-ns) error = %v", err)
	}
	if planRes.plan.AcceptedRoutes != 1 || len(planRes.plan.Routes) != 1 {
		t.Fatalf("plan accepted=%d routes=%d, want 1", planRes.plan.AcceptedRoutes, len(planRes.plan.Routes))
	}
	if p := planRes.plan.Problems[testTenantNS+"/bad-backend"]; p.Reason != sshgateway.ReasonRefNotPermitted {
		t.Fatalf("bad-backend problem = %+v, want RefNotPermitted", p)
	}
}

func TestReg_ReconcileConfigMapRefusesForeignOwnership(t *testing.T) {
	const (
		foreignKey = "important"
		foreignVal = "do-not-clobber"
	)
	gw := makeUnitGateway("cm-owner-gw")
	otherGW := makeUnitGateway("other-owner-gw")

	unmanagedCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: configNamespace,
			Name:      naming.SSHGatewayConfigShardName(gw.Name, 0),
		},
		Data: map[string]string{foreignKey: foreignVal},
	}
	otherOwnedCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: configNamespace,
			Name:      naming.SSHGatewayConfigShardName(gw.Name, 1),
			Labels:    map[string]string{naming.LabelManagedBy: naming.ManagedBy},
		},
		Data: map[string]string{foreignKey: foreignVal},
	}
	setControllerOwner(otherGW, otherOwnedCM)

	cl := newTestFakeClient(t, gw, unmanagedCM, otherOwnedCM)
	r := &SSHGatewayReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace}

	shard0Data, err := sshgateway.MarshalShard(0, 2, sshgateway.ShardOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	desired0 := proxyConfigShardMap(gw, sshgateway.ConfigShard{
		Index: 0, FileName: sshgateway.RouteShardFileName(0), Data: shard0Data,
	})
	if err := r.reconcileConfigMap(t.Context(), gw, desired0); err == nil {
		t.Fatal("reconcileConfigMap() overwrote pre-existing unmanaged ConfigMap")
	}
	got0 := &corev1.ConfigMap{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(unmanagedCM), got0); err != nil {
		t.Fatal(err)
	}
	if got0.Data[foreignKey] != foreignVal || len(got0.OwnerReferences) != 0 {
		t.Fatalf("unmanaged ConfigMap was mutated: data=%v owners=%v", got0.Data, got0.OwnerReferences)
	}

	shard1Data, err := sshgateway.MarshalShard(1, 2, sshgateway.ShardOptions{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	desired1 := proxyConfigShardMap(gw, sshgateway.ConfigShard{
		Index: 1, FileName: sshgateway.RouteShardFileName(1), Data: shard1Data,
	})
	if err := r.reconcileConfigMap(t.Context(), gw, desired1); err == nil {
		t.Fatal("reconcileConfigMap() overwrote ConfigMap owned by another SSHGateway")
	}
	got1 := &corev1.ConfigMap{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(otherOwnedCM), got1); err != nil {
		t.Fatal(err)
	}
	if got1.Data[foreignKey] != foreignVal || !metav1.IsControlledBy(got1, otherGW) {
		t.Fatalf("other-owned ConfigMap was mutated: data=%v owners=%v", got1.Data, got1.OwnerReferences)
	}
}

func TestReg_TransformConfigMapDoesNotHashUnlabeledUserSSHGGWConfigMap(t *testing.T) {
	_, pub := mustGenEd25519(t)
	cmTransform := transformConfigMap(configNamespace)

	userCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Name:      "sshgw-user-keys",
			Namespace: configNamespace,
			Labels:    map[string]string{naming.LabelAuthorizedKeys: testAuthorizedKeysVal},
		},
		Data: map[string]string{sshgateway.DefaultAuthorizedKeysDataKey: pub},
	}
	outObj, err := cmTransform(userCM)
	if err != nil {
		t.Fatal(err)
	}
	outCM := outObj.(*corev1.ConfigMap)
	if outCM.Data[sshgateway.DefaultAuthorizedKeysDataKey] != pub {
		t.Fatalf("unlabeled sshgw-* user ConfigMap was hashed or stripped: got %q, want raw key %q",
			outCM.Data[sshgateway.DefaultAuthorizedKeysDataKey], pub)
	}
}

func TestReg_ForeignNamespaceGatewayDoesNotEvictStateCache(t *testing.T) {
	const gwName = "cache-iso-gw"
	defer clearGatewayMetrics(gwName)

	priv, pub := mustGenEd25519(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)

	mainGW := makeUnitGateway(gwName)
	foreignGW := makeUnitGateway(gwName)
	foreignGW.Namespace = testTenantNS
	route := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "cached-rt", Namespace: testTenantNS, ResourceVersion: "1", Generation: 1},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: gwName}},
			Rules: []v1.SSHRouteRule{{
				Matches:        []v1.SSHRouteMatch{{Username: "cached-u1"}},
				AuthorizedKeys: []string{pub},
				BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
			}},
		},
	}
	cl := newTestFakeClient(t,
		mainGW, foreignGW, route,
		&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS, ResourceVersion: "1"}},
		&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS, ResourceVersion: "1"}},
		&corev1.Secret{
			ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: testTenantNS, ResourceVersion: "1"},
			Type:       corev1.SecretTypeOpaque,
			Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
		},
	)

	stateCache := NewGatewayStateCache()
	planRes, err := planSSHGatewayWithCache(t.Context(), cl, configNamespace, "", mainGW, now, stateCache)
	if err != nil || planRes.plan.AcceptedRoutes != 1 {
		t.Fatalf("warmup planSSHGatewayWithCache = (%d, %v), want 1", planRes.plan.AcceptedRoutes, err)
	}

	r := &SSHGatewayReconciler{
		Client:           cl,
		Scheme:           cl.Scheme(),
		GatewayNamespace: configNamespace,
		GatewayImage:     testGatewayImage,
		StateCache:       stateCache,
	}
	if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(foreignGW)}); err != nil {
		t.Fatal(err)
	}
	gotForeign := &v1.SSHGateway{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(foreignGW), gotForeign); err != nil {
		t.Fatal(err)
	}
	if acc := meta.FindStatusCondition(gotForeign.Status.Conditions, v1.SSHConditionAccepted); acc == nil ||
		acc.Status != metav1.ConditionFalse || acc.Reason != v1.SSHReasonNotGatewayNamespace {
		t.Fatalf("foreignGW Accepted = %+v, want False/NotGatewayNamespace", acc)
	}

	stateCache.mu.Lock()
	cachedState, ok := stateCache.gateways[gwName]
	hasPlan := ok && cachedState.hasLastPlan && len(cachedState.routes) == 1
	stateCache.mu.Unlock()
	if !hasPlan {
		t.Fatalf("foreign-namespace SSHGateway evicted serving gateway %q from GatewayStateCache", gwName)
	}
}

func TestReg_TransitiveMultiHopUsernameConflictBFS(t *testing.T) {
	const ns = testTenantNS
	r1 := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "r1", Namespace: ns},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			Rules:      []v1.SSHRouteRule{{Matches: []v1.SSHRouteMatch{{Username: "u1"}}}},
		},
	}
	r2 := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "r2", Namespace: ns},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			Rules: []v1.SSHRouteRule{{
				Matches: []v1.SSHRouteMatch{{Username: "u1"}, {Username: "u2"}},
			}},
		},
	}
	r3 := &v1.SSHRoute{
		ObjectMeta: metav1.ObjectMeta{Name: "r3", Namespace: ns},
		Spec: v1.SSHRouteSpec{
			ParentRefs: []v1.ParentReference{{Name: sshGatewayName}},
			Rules:      []v1.SSHRouteRule{{Matches: []v1.SSHRouteMatch{{Username: "u2"}}}},
		},
	}
	cl := newTestFakeClient(t, r1, r2, r3)

	reqs := conflictingRoutes(t.Context(), cl, r1)
	wantR2 := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "r2"}}
	wantR3 := ctrl.Request{NamespacedName: types.NamespacedName{Namespace: ns, Name: "r3"}}
	if !slices.Contains(reqs, wantR2) || !slices.Contains(reqs, wantR3) {
		t.Fatalf("conflictingRoutes(r1) = %v, want both r2 and 2-hop transitive r3", reqs)
	}
}

func TestReg_MultiRuleRefNotPermittedAndInvalidInlineHostKeyDoNotReserve(t *testing.T) {
	priv, pub := mustGenEd25519(t)
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	const otherNS = "other-ns"

	cases := []struct {
		name       string
		olderRules []v1.SSHRouteRule
	}{
		{
			name: "rule1_missing_backend_rule2_ref_not_permitted",
			olderRules: []v1.SSHRouteRule{
				{
					Matches:        []v1.SSHRouteMatch{{Username: testUserContested}},
					AuthorizedKeys: []string{pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: "missing-svc", Username: testBackendUser}},
				},
				{
					Matches:        []v1.SSHRouteMatch{{Username: "other-u"}},
					AuthorizedKeys: []string{pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Namespace: new(otherNS), Username: testBackendUser}},
				},
			},
		},
		{
			name: "invalid_inline_hostkey",
			olderRules: []v1.SSHRouteRule{
				{
					Matches:        []v1.SSHRouteMatch{{Username: testUserContested}},
					AuthorizedKeys: []string{pub},
					BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser, HostKey: "not-a-key"}},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gw := makeUnitGateway("reserve-gw")
			older := &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name: "older", Namespace: testTenantNS,
					CreationTimestamp: metav1.NewTime(now.Add(-time.Minute)),
				},
				Spec: v1.SSHRouteSpec{
					ParentRefs: []v1.ParentReference{{Name: gw.Name}},
					Rules:      tc.olderRules,
				},
			}
			younger := &v1.SSHRoute{
				ObjectMeta: metav1.ObjectMeta{
					Name: "younger", Namespace: otherNS,
					CreationTimestamp: metav1.NewTime(now),
				},
				Spec: v1.SSHRouteSpec{
					ParentRefs: []v1.ParentReference{{Name: gw.Name}},
					Rules: []v1.SSHRouteRule{{
						Matches:        []v1.SSHRouteMatch{{Username: testUserContested}},
						AuthorizedKeys: []string{pub},
						BackendRefs:    []v1.SSHBackendRef{{Name: testBackendSvc, Username: testBackendUser}},
					}},
				},
			}
			cl := newTestFakeClient(t,
				gw, older, younger,
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: testTenantNS}},
				&corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: otherNS}},
				&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: testTenantNS}},
				&corev1.Service{ObjectMeta: metav1.ObjectMeta{Name: testBackendSvc, Namespace: otherNS}},
				&corev1.Secret{
					ObjectMeta: metav1.ObjectMeta{Name: naming.SSHHostKeySecret(testBackendSvc), Namespace: otherNS},
					Type:       corev1.SecretTypeOpaque,
					Data:       map[string][]byte{sshgateway.SSHHostKeyKey: priv},
				},
			)

			planRes, err := planSSHGateway(t.Context(), cl, configNamespace, gw, now)
			if err != nil {
				t.Fatal(err)
			}
			if planRes.plan.AcceptedRoutes != 1 || len(planRes.plan.Routes) != 1 {
				t.Fatalf("plan blocked younger: accepted=%d routes=%d problems=%+v",
					planRes.plan.AcceptedRoutes, len(planRes.plan.Routes), planRes.plan.Problems)
			}

			r := &SSHRouteReconciler{Client: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace, Now: func() time.Time { return now }}
			if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(younger)}); err != nil {
				t.Fatal(err)
			}
			gotYounger := &v1.SSHRoute{}
			if err := cl.Get(t.Context(), client.ObjectKeyFromObject(younger), gotYounger); err != nil {
				t.Fatal(err)
			}
			acc := meta.FindStatusCondition(gotYounger.Status.Parents[0].Conditions, v1.SSHConditionAccepted)
			if acc == nil || acc.Status != metav1.ConditionTrue {
				t.Fatalf("route reconciler younger Accepted = %+v, want True", acc)
			}
		})
	}
}

func TestReg_SingleNamespaceModeDoesNotHijackForeignGatewayClass(t *testing.T) {
	cl := newTestFakeClient(t)
	ok, err := ownsClassScoped(t.Context(), cl, testTenantNS, "")
	if err != nil || !ok {
		t.Fatalf("ownsClassScoped(watchNS, '') = (%v, %v), want (true, nil)", ok, err)
	}
	ok, err = ownsClassScoped(t.Context(), cl, testTenantNS, "foreign-class")
	if err != nil || ok {
		t.Fatalf("ownsClassScoped(watchNS, 'foreign-class') = (%v, %v), want (false, nil)", ok, err)
	}
}

func TestReg_ResourceReconcileErrorSurfacesProgrammedFalseStatus(t *testing.T) {
	gw := makeUnitGateway("err-status-gw")
	defer clearGatewayMetrics(gw.Name)

	// Pre-create an unmanaged ConfigMap with the gateway's shard-0 name to force a reconcile error.
	unmanagedCM := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{
			Namespace: configNamespace,
			Name:      naming.SSHGatewayConfigShardName(gw.Name, 0),
		},
		Data: map[string]string{"foreign": "keep"},
	}
	cl := newTestFakeClient(t, gw, unmanagedCM)
	rec := events.NewFakeRecorder(16)
	r := &SSHGatewayReconciler{
		Client:           cl,
		Scheme:           cl.Scheme(),
		GatewayNamespace: configNamespace,
		GatewayImage:     testGatewayImage,
		Recorder:         rec,
	}

	_, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)})
	if err == nil {
		t.Fatal("Reconcile() succeeded despite unmanaged ConfigMap collision, want error")
	}

	got := &v1.SSHGateway{}
	if getErr := cl.Get(t.Context(), client.ObjectKeyFromObject(gw), got); getErr != nil {
		t.Fatal(getErr)
	}
	prog := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionProgrammed)
	if prog == nil || prog.Status != metav1.ConditionFalse || !strings.Contains(prog.Message, "failed to reconcile gateway resources") {
		t.Fatalf("Programmed condition = %+v, want False with resource reconcile error", prog)
	}
	if evs := drainEvents(rec); !hasEvent(evs, corev1.EventTypeWarning, v1.SSHReasonInvalid) {
		t.Fatalf("events = %v, want Warning Invalid", evs)
	}
}

func assertDeploymentReplicas(t *testing.T, cl client.Reader, key types.NamespacedName, want int32) {
	t.Helper()
	dep := &appsv1.Deployment{}
	if err := cl.Get(t.Context(), key, dep); err != nil {
		t.Fatal(err)
	}
	if dep.Spec.Replicas == nil || *dep.Spec.Replicas != want {
		t.Fatalf("Deployment %s replicas = %v, want %d", key, dep.Spec.Replicas, want)
	}
}

func assertGatewayCond(t *testing.T, conds []metav1.Condition, condType string, status metav1.ConditionStatus, reason string) {
	t.Helper()
	cond := meta.FindStatusCondition(conds, condType)
	if cond == nil || cond.Status != status || (reason != "" && cond.Reason != reason) {
		t.Fatalf("condition %s = %+v, want %s/%s", condType, cond, status, reason)
	}
}

func TestReg_GatewayNamespaceChangeSuspendsLeftoverGateway(t *testing.T) {
	const (
		oldNS  = "old-gw-ns"
		newNS  = "new-gw-ns"
		gwName = "shared-name-gw"
	)
	defer clearGatewayMetrics(gwName)

	oldGW := makeUnitGateway(gwName)
	oldGW.Namespace = oldNS
	oldGW.UID = types.UID("uid-old-gw")
	oldGW.Spec.GatewayClassName = sshClassName
	oldGW.Spec.Replicas = new(int32(2))

	newGW := makeUnitGateway(gwName)
	newGW.Namespace = newNS
	newGW.UID = types.UID("uid-new-gw")
	newGW.Spec.GatewayClassName = sshClassName
	newGW.Spec.Replicas = new(int32(1))

	cl := newTestFakeClient(t,
		&v1.SSHGatewayClass{
			ObjectMeta: metav1.ObjectMeta{Name: sshClassName},
			Spec:       v1.SSHGatewayClassSpec{ControllerName: v1.SSHGatewayControllerName},
		},
		oldGW, newGW,
	)

	// Step 1: Serve oldNS/gw when GatewayNamespace == oldNS.
	oldReconciler := &SSHGatewayReconciler{
		Client:           cl,
		APIReader:        cl,
		Scheme:           cl.Scheme(),
		GatewayNamespace: oldNS,
		GatewayImage:     testGatewayImage,
	}
	if _, err := oldReconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(oldGW)}); err != nil {
		t.Fatalf("initial reconcile in oldNS error = %v", err)
	}

	resName := naming.SSHGatewayName(gwName)
	oldDepKey := types.NamespacedName{Namespace: oldNS, Name: resName}
	assertDeploymentReplicas(t, cl, oldDepKey, 2)
	hostKeyKey := types.NamespacedName{Namespace: oldNS, Name: naming.SSHHostKeySecret(resName)}
	origHostKeySec := &corev1.Secret{}
	if err := cl.Get(t.Context(), hostKeyKey, origHostKeySec); err != nil {
		t.Fatal(err)
	}
	origHostKeyPriv := slices.Clone(origHostKeySec.Data[sshgateway.SSHHostKeyKey])

	// Step 2: Switch GatewayNamespace -> newNS, populate same-named StateCache & metrics.
	stateCache := NewGatewayStateCache()
	var scaleUpdates int
	scopedClient := interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
		Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
			if _, ok := obj.(*appsv1.Deployment); ok && key.Namespace != newNS {
				return fmt.Errorf("scoped Deployment cache does not watch namespace %q", key.Namespace)
			}
			return c.Get(ctx, key, obj, opts...)
		},
		SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
			if subResourceName == "scale" {
				scaleUpdates++
			}
			return c.SubResource(subResourceName).Update(ctx, obj, opts...)
		},
	})
	newReconciler := &SSHGatewayReconciler{
		Client:           scopedClient,
		APIReader:        cl,
		Scheme:           cl.Scheme(),
		GatewayNamespace: newNS,
		GatewayImage:     testGatewayImage,
		StateCache:       stateCache,
	}
	if _, err := newReconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(newGW)}); err != nil {
		t.Fatalf("reconcile newNS/gw error = %v", err)
	}

	// Reconciling oldNS/gw under newNS must scale its Deployment to 0 via APIReader + scale subresource,
	// without evicting same-named newNS/gw StateCache or metrics, and preserving Service/ConfigMap/Secret.
	if _, err := newReconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(oldGW)}); err != nil {
		t.Fatalf("reconcile oldNS/gw under newNS error = %v", err)
	}
	if scaleUpdates != 1 {
		t.Fatalf("scale subresource updates = %d, want 1", scaleUpdates)
	}
	assertDeploymentReplicas(t, cl, oldDepKey, 0)
	for _, preserved := range []struct {
		key types.NamespacedName
		obj client.Object
	}{
		{oldDepKey, &corev1.Service{}},
		{oldDepKey, &corev1.ConfigMap{}},
		{hostKeyKey, &corev1.Secret{}},
	} {
		if err := cl.Get(t.Context(), preserved.key, preserved.obj); err != nil {
			t.Fatalf("expected %T %s to be preserved: %v", preserved.obj, preserved.key, err)
		}
	}

	gotOldGW := &v1.SSHGateway{}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(oldGW), gotOldGW); err != nil {
		t.Fatal(err)
	}
	assertGatewayCond(t, gotOldGW.Status.Conditions, v1.SSHConditionAccepted, metav1.ConditionFalse, v1.SSHReasonNotGatewayNamespace)
	assertGatewayCond(t, gotOldGW.Status.Conditions, v1.SSHConditionProgrammed, metav1.ConditionFalse, "")
	assertGatewayCond(t, gotOldGW.Status.Conditions, v1.SSHConditionReady, metav1.ConditionFalse, "")
	if len(gotOldGW.Status.Addresses) != 0 || gotOldGW.Status.HostKeyFingerprint != "" || gotOldGW.Status.ConfigShards != 0 {
		t.Fatalf("expected cleared status fields on rejected oldGW, got %+v", gotOldGW.Status)
	}

	// Same-named serving gateway in newNS keeps its StateCache and Ready=1 metric.
	stateCache.mu.Lock()
	_, stillHasNewState := stateCache.gateways[gwName]
	stateCache.mu.Unlock()
	if !stillHasNewState {
		t.Fatalf("out-of-namespace suspend evicted serving gateway %q from StateCache", gwName)
	}
	if v, ok := gatherGatewayGauge(testMetricReady, gwName, nil); !ok {
		t.Fatalf("serving gateway metric %q was cleared by out-of-namespace suspend (v=%v, ok=%v)", testMetricReady, v, ok)
	}

	// Idempotent: re-reconciling an already scaled-to-zero gateway issues no extra scale update.
	if _, err := newReconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(oldGW)}); err != nil {
		t.Fatalf("second reconcile oldNS/gw error = %v", err)
	}
	if scaleUpdates != 1 {
		t.Fatalf("scale subresource updates after idempotent reconcile = %d, want 1", scaleUpdates)
	}

	// Step 3: Rollback GatewayNamespace -> oldNS restores replicas=2 and keeps original host key.
	if _, err := oldReconciler.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(oldGW)}); err != nil {
		t.Fatalf("rollback reconcile oldNS/gw error = %v", err)
	}
	assertDeploymentReplicas(t, cl, oldDepKey, 2)
	restoredSec := &corev1.Secret{}
	if err := cl.Get(t.Context(), hostKeyKey, restoredSec); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(restoredSec.Data[sshgateway.SSHHostKeyKey], origHostKeyPriv) {
		t.Fatal("host key Secret changed after rollback")
	}
	if err := cl.Get(t.Context(), client.ObjectKeyFromObject(oldGW), gotOldGW); err != nil {
		t.Fatal(err)
	}
	assertGatewayCond(t, gotOldGW.Status.Conditions, v1.SSHConditionAccepted, metav1.ConditionTrue, "")
	assertGatewayCond(t, gotOldGW.Status.Conditions, v1.SSHConditionProgrammed, metav1.ConditionTrue, "")
}

func TestReg_OutOfNamespaceSuspendEdgeCases(t *testing.T) {
	const oldNS = "old-edge-ns"

	t.Run("nil replicas scaled to zero", func(t *testing.T) {
		gw := makeUnitGateway("nil-rep-gw")
		gw.Namespace = oldNS
		dep := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: oldNS,
				Name:      naming.SSHGatewayName(gw.Name),
				Labels:    proxyLabels(gw),
			},
		}
		setControllerOwner(gw, dep)
		cl := newTestFakeClient(t, gw, dep)
		r := &SSHGatewayReconciler{
			Client: cl, APIReader: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace,
		}
		if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)}); err != nil {
			t.Fatal(err)
		}
		got := &appsv1.Deployment{}
		if err := cl.Get(t.Context(), client.ObjectKeyFromObject(dep), got); err != nil {
			t.Fatal(err)
		}
		if got.Spec.Replicas == nil || *got.Spec.Replicas != 0 {
			t.Fatalf("replicas = %v, want 0", got.Spec.Replicas)
		}
	})

	t.Run("unowned or mismatched label deployments untouched", func(t *testing.T) {
		gwNoOwner := makeUnitGateway("no-owner-gw")
		gwNoOwner.Namespace = oldNS
		depNoOwner := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: oldNS,
				Name:      naming.SSHGatewayName(gwNoOwner.Name),
				Labels:    proxyLabels(gwNoOwner),
			},
			Spec: appsv1.DeploymentSpec{Replicas: new(int32(2))},
		}

		gwWrongManaged := makeUnitGateway("wrong-managed-gw")
		gwWrongManaged.Namespace = oldNS
		lblWrongManaged := proxyLabels(gwWrongManaged)
		lblWrongManaged[naming.LabelManagedBy] = "someone-else"
		depWrongManaged := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: oldNS,
				Name:      naming.SSHGatewayName(gwWrongManaged.Name),
				Labels:    lblWrongManaged,
			},
			Spec: appsv1.DeploymentSpec{Replicas: new(int32(2))},
		}
		setControllerOwner(gwWrongManaged, depWrongManaged)

		gwWrongNameLbl := makeUnitGateway("wrong-gwlbl-gw")
		gwWrongNameLbl.Namespace = oldNS
		lblWrongGW := proxyLabels(gwWrongNameLbl)
		lblWrongGW[naming.LabelSSHGateway] = "other-gw"
		depWrongGW := &appsv1.Deployment{
			ObjectMeta: metav1.ObjectMeta{
				Namespace: oldNS,
				Name:      naming.SSHGatewayName(gwWrongNameLbl.Name),
				Labels:    lblWrongGW,
			},
			Spec: appsv1.DeploymentSpec{Replicas: new(int32(2))},
		}
		setControllerOwner(gwWrongNameLbl, depWrongGW)

		cl := newTestFakeClient(t,
			gwNoOwner, depNoOwner,
			gwWrongManaged, depWrongManaged,
			gwWrongNameLbl, depWrongGW,
		)
		r := &SSHGatewayReconciler{
			Client: cl, APIReader: cl, Scheme: cl.Scheme(), GatewayNamespace: configNamespace,
		}
		for _, tc := range []struct {
			gw  *v1.SSHGateway
			dep *appsv1.Deployment
		}{
			{gwNoOwner, depNoOwner},
			{gwWrongManaged, depWrongManaged},
			{gwWrongNameLbl, depWrongGW},
		} {
			if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(tc.gw)}); err != nil {
				t.Fatalf("%s reconcile error = %v", tc.gw.Name, err)
			}
			got := &appsv1.Deployment{}
			if err := cl.Get(t.Context(), client.ObjectKeyFromObject(tc.dep), got); err != nil {
				t.Fatal(err)
			}
			if got.Spec.Replicas == nil || *got.Spec.Replicas != 2 {
				t.Fatalf("%s deployment replicas = %v, want untouched 2", tc.gw.Name, got.Spec.Replicas)
			}
		}
	})

	t.Run("invalid gateway name skips deployment lookup", func(t *testing.T) {
		longName := strings.Repeat("a", maxGatewayNameLength+1)
		gw := makeUnitGateway(longName)
		gw.Namespace = oldNS
		cl := newTestFakeClient(t, gw)
		var deployGets int
		spyClient := interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
			Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
				if _, ok := obj.(*appsv1.Deployment); ok {
					deployGets++
				}
				return c.Get(ctx, key, obj, opts...)
			},
		})
		r := &SSHGatewayReconciler{
			Client: spyClient, APIReader: spyClient, Scheme: cl.Scheme(), GatewayNamespace: configNamespace,
		}
		if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)}); err != nil {
			t.Fatal(err)
		}
		if deployGets != 0 {
			t.Fatalf("expected 0 Deployment Gets for invalid gateway name, got %d", deployGets)
		}
		got := &v1.SSHGateway{}
		if err := cl.Get(t.Context(), client.ObjectKeyFromObject(gw), got); err != nil {
			t.Fatal(err)
		}
		if acc := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted); acc == nil ||
			acc.Status != metav1.ConditionFalse || acc.Reason != v1.SSHReasonNotGatewayNamespace {
			t.Fatalf("Accepted = %+v, want False/NotGatewayNamespace", acc)
		}
	})

	t.Run("forbidden errors still patch status and return error for retry", func(t *testing.T) {
		for _, tc := range []struct {
			name      string
			failGet   bool
			failScale bool
			gwName    string
		}{
			{name: "APIReader Get 403", failGet: true, gwName: "forbid-get-gw"},
			{name: "Scale Update 403", failScale: true, gwName: "forbid-scale-gw"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				gw := makeUnitGateway(tc.gwName)
				gw.Namespace = oldNS
				dep := &appsv1.Deployment{
					ObjectMeta: metav1.ObjectMeta{
						Namespace: oldNS,
						Name:      naming.SSHGatewayName(gw.Name),
						Labels:    proxyLabels(gw),
					},
					Spec: appsv1.DeploymentSpec{Replicas: new(int32(1))},
				}
				setControllerOwner(gw, dep)
				cl := newTestFakeClient(t, gw, dep)
				forbiddenErr := apierrors.NewForbidden(
					schema.GroupResource{Group: appsv1.GroupName, Resource: "deployments"},
					dep.Name,
					fmt.Errorf("rbac denied"),
				)
				wrapped := interceptor.NewClient(cl.(client.WithWatch), interceptor.Funcs{
					Get: func(ctx context.Context, c client.WithWatch, key client.ObjectKey, obj client.Object, opts ...client.GetOption) error {
						if tc.failGet {
							if _, ok := obj.(*appsv1.Deployment); ok {
								return forbiddenErr
							}
						}
						return c.Get(ctx, key, obj, opts...)
					},
					SubResourceUpdate: func(ctx context.Context, c client.Client, subResourceName string, obj client.Object, opts ...client.SubResourceUpdateOption) error {
						if tc.failScale && subResourceName == "scale" {
							return forbiddenErr
						}
						return c.SubResource(subResourceName).Update(ctx, obj, opts...)
					},
				})
				r := &SSHGatewayReconciler{
					Client: wrapped, APIReader: wrapped, Scheme: cl.Scheme(), GatewayNamespace: configNamespace,
				}
				if _, err := r.Reconcile(t.Context(), ctrl.Request{NamespacedName: client.ObjectKeyFromObject(gw)}); !apierrors.IsForbidden(err) {
					t.Fatalf("Reconcile() error = %v, want Forbidden", err)
				}
				got := &v1.SSHGateway{}
				if err := cl.Get(t.Context(), client.ObjectKeyFromObject(gw), got); err != nil {
					t.Fatal(err)
				}
				if acc := meta.FindStatusCondition(got.Status.Conditions, v1.SSHConditionAccepted); acc == nil ||
					acc.Status != metav1.ConditionFalse || acc.Reason != v1.SSHReasonNotGatewayNamespace {
					t.Fatalf("Accepted = %+v, want False/NotGatewayNamespace even when suspend returns error", acc)
				}
			})
		}
	})
}
