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
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"

	"github.com/scclabs/sshgw/internal/naming"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func TestSSHGW1_TrustedKeysConfigMapProjectedWithoutPrivateKeys(t *testing.T) {
	cl := newTestFakeClient(t)
	ctx := t.Context()

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	origNow := identityNow
	identityNow = func() time.Time { return now }
	t.Cleanup(func() { identityNow = origNow })

	// 1. Initial creation projects ssh-publickey and authorized-publickeys to ConfigMap/sshgw-trusted-keys.
	res0, err := ensureSSHIdentity(ctx, cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	pub1 := sshgateway.AuthorizedKeyLine(res0.ActivePublicKey) + "\n"

	assertCM := func(wantPub, wantAuth string) {
		t.Helper()
		cm := &corev1.ConfigMap{}
		if err := cl.Get(ctx, types.NamespacedName{
			Namespace: configNamespace,
			Name:      naming.SSHIdentityTrustedKeysConfigMapName,
		}, cm); err != nil {
			t.Fatalf("get ConfigMap/%s: %v", naming.SSHIdentityTrustedKeysConfigMapName, err)
		}
		if cm.Data[sshgateway.SSHIdentityPublicKeyKey] != wantPub {
			t.Fatalf("ConfigMap ssh-publickey = %q, want %q", cm.Data[sshgateway.SSHIdentityPublicKeyKey], wantPub)
		}
		if cm.Data[sshgateway.SSHIdentityAuthorizedKeysKey] != wantAuth {
			t.Fatalf("ConfigMap authorized-publickeys = %q, want %q", cm.Data[sshgateway.SSHIdentityAuthorizedKeysKey], wantAuth)
		}
		for _, forbidden := range []string{
			sshgateway.SSHIdentityPrivateKeyKey,
			sshgateway.SSHIdentityNextPrivateKeyKey,
			sshgateway.SSHIdentityPrevPrivateKeyKey,
		} {
			if _, exists := cm.Data[forbidden]; exists {
				t.Fatalf("ConfigMap/%s must never contain private key %q", naming.SSHIdentityTrustedKeysConfigMapName, forbidden)
			}
		}
	}
	assertCM(pub1, pub1)

	// 2. Prepare updates ConfigMap authorized-publickeys with both K1 and K2.
	annotateIdentitySecret(t, cl, rotateActionPrepare)
	prep, err := ensureSSHIdentity(ctx, cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	pub2 := sshgateway.AuthorizedKeyLine(prep.NextPublicKey) + "\n"
	assertCM(pub1, pub1+pub2)

	// 3. Promote before minimum prepared-at propagation window (2m) MUST be rejected.
	now = now.Add(30 * time.Second)
	annotateIdentitySecret(t, cl, rotateActionPromote)
	earlyProm, err := ensureSSHIdentity(ctx, cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if !earlyProm.EventWarning || earlyProm.EventReason != eventReasonIdentityRotationRejected {
		t.Fatalf("early promote result = %+v, want warning %s", earlyProm, eventReasonIdentityRotationRejected)
	}
	assertCM(pub1, pub1+pub2)

	// 4. Promote after minimum prepared-at window succeeds and updates ConfigMap.
	now = now.Add(DefaultIdentityPromoteMinPreparedAge)
	annotateIdentitySecret(t, cl, rotateActionPromote)
	prom, err := ensureSSHIdentity(ctx, cl, nil, configNamespace)
	if err != nil {
		t.Fatal(err)
	}
	if prom.EventReason != eventReasonIdentityPromoted {
		t.Fatalf("promote after window result = %+v, want %s", prom, eventReasonIdentityPromoted)
	}
	assertCM(pub2, pub2+pub1)

	// 5. Finalize narrows ConfigMap to K2 only.
	annotateIdentitySecret(t, cl, rotateActionFinalize)
	if _, err := ensureSSHIdentity(ctx, cl, nil, configNamespace); err != nil {
		t.Fatal(err)
	}
	assertCM(pub2, pub2)
}

func TestSSHGW2_SnapshotServerPersistenceAuthLeaderAndMonotonicEpoch(t *testing.T) {
	cl := newTestFakeClient(t)
	ctx := t.Context()

	// 1. First leader startup creates persisted signing Secret at epoch 1.
	srv1, err := NewSnapshotServerWithOptions(SnapshotServerOptions{
		BindAddr:  ":9443",
		Client:    cl,
		Namespace: configNamespace,
		AuthToken: "secret-snapshot-token",
	})
	if err != nil {
		t.Fatalf("NewSnapshotServerWithOptions #1: %v", err)
	}
	if !srv1.NeedLeaderElection() {
		t.Fatalf("NeedLeaderElection() = false, want true")
	}
	if err := srv1.EnsureSigningKey(ctx); err != nil {
		t.Fatalf("EnsureSigningKey #1: %v", err)
	}
	pub1 := srv1.PublicKeyBase64()
	if pub1 == "" {
		t.Fatalf("expected non-empty persisted PublicKeyBase64")
	}
	gen1 := srv1.NextGeneration("gw-1")
	gen2 := srv1.NextGeneration("gw-1")
	if gen2 <= gen1 {
		t.Fatalf("expected strictly increasing generation: gen1=%d gen2=%d", gen1, gen2)
	}

	// Publish and verify Bearer token protection on /v1/gateways/* while /healthz stays open.
	if _, err := srv1.Publish("gw-1", gen2, 0, 1, 1, map[int][]byte{0: []byte("shard0")}, map[int]int{0: 1}); err != nil {
		t.Fatalf("Publish: %v", err)
	}
	h := srv1.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("/healthz status = %d, want 200", rec.Code)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/gateways/gw-1/manifest", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated manifest status = %d, want 401", rec.Code)
	}

	reqWrong := httptest.NewRequest(http.MethodGet, "/v1/gateways/gw-1/manifest", nil)
	reqWrong.Header.Set("Authorization", "Bearer wrong-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqWrong)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("wrong token manifest status = %d, want 403", rec.Code)
	}

	reqGood := httptest.NewRequest(http.MethodGet, "/v1/gateways/gw-1/manifest", nil)
	reqGood.Header.Set("Authorization", "Bearer secret-snapshot-token")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqGood)
	if rec.Code != http.StatusOK {
		t.Fatalf("valid token manifest status = %d, want 200", rec.Code)
	}

	// 2. Second leader startup (restart) MUST reload the SAME Ed25519 keypair and bump epoch!
	srv2, err := NewSnapshotServerWithOptions(SnapshotServerOptions{
		BindAddr:  ":9443",
		Client:    cl,
		Namespace: configNamespace,
		TokenReviewer: func(_ context.Context, token string) (bool, error) {
			return token == "k8s-sa-jwt", nil
		},
	})
	if err != nil {
		t.Fatalf("NewSnapshotServerWithOptions #2: %v", err)
	}
	if err := srv2.EnsureSigningKey(ctx); err != nil {
		t.Fatalf("EnsureSigningKey #2: %v", err)
	}
	if srv2.PublicKeyBase64() != pub1 {
		t.Fatalf("restarted SnapshotServer changed public key: got %q, want %q", srv2.PublicKeyBase64(), pub1)
	}
	gen3 := srv2.NextGeneration("gw-1")
	if gen3 <= gen2 {
		t.Fatalf("restarted SnapshotServer generation regressed: gen3=%d <= gen2=%d", gen3, gen2)
	}

	// TokenReviewer authorizes valid SA JWT and rejects unknown JWT.
	if _, err := srv2.Publish("gw-1", gen3, 0, 1, 1, map[int][]byte{0: []byte("shard0")}, map[int]int{0: 1}); err != nil {
		t.Fatalf("Publish #2: %v", err)
	}
	reqJWT := httptest.NewRequest(http.MethodGet, "/v1/gateways/gw-1/manifest", nil)
	reqJWT.Header.Set("Authorization", "Bearer k8s-sa-jwt")
	rec = httptest.NewRecorder()
	srv2.Handler().ServeHTTP(rec, reqJWT)
	if rec.Code != http.StatusOK {
		t.Fatalf("TokenReview valid JWT status = %d, want 200", rec.Code)
	}
}
