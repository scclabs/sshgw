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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/client"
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
	res, err := ensureSSHIdentity(t.Context(), cl, configNamespace)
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
