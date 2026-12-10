package proxy

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func TestSSHGW3_TSVRequireHardwareKeyEnforced(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519: %v", err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatalf("signer: %v", err)
	}
	wireKey := signer.PublicKey().Marshal()
	keyDigest := sha256.Sum256(wireKey)

	keySet := sshgateway.NewKeySetFromDigests([][32]byte{keyDigest})
	snap := &RouteSnapshot{
		ShardUsers: []map[string]*sshgateway.CompiledRoute{
			{
				"fido-user": {
					Backend:            "box.team-a.svc.cluster.local:2222",
					BackendUser:        "devbox",
					RequireHardwareKey: true,
					Keys:               keySet,
				},
			},
		},
	}
	clientIP := netip.MustParseAddr("203.0.113.10")

	// 1. authorizeTSVSnapshotAttempt MUST reject software ed25519 key when RequireHardwareKey is true.
	if _, reason, err := authorizeTSVSnapshotAttempt(snap, "fido-user", clientIP, keyDigest, wireKey); err == nil || reason != authResultHardwareKeyRequired {
		t.Fatalf("authorizeTSVSnapshotAttempt software key = (%q, %v), want (%q, error)", reason, err, authResultHardwareKeyRequired)
	}

	// 2. authorizeSnapshotAttempt (digest-only path) MUST fail closed when RequireHardwareKey is true.
	if _, reason, err := authorizeSnapshotAttempt(snap, "fido-user", clientIP, keyDigest); err == nil || reason != authResultHardwareKeyRequired {
		t.Fatalf("authorizeSnapshotAttempt digest-only = (%q, %v), want (%q, error)", reason, err, authResultHardwareKeyRequired)
	}
}

func TestSSHGW4_PostAuthWakeBoundedAndAuthenticated(t *testing.T) {
	var wakeCalls atomic.Int32
	wakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Authorization") != "Bearer wake-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/wake/team-a/mybox" || r.URL.Query().Get("wait") != "true" {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		wakeCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer wakeSrv.Close()

	srv := &Server{
		wakeEndpoint:  wakeSrv.URL,
		wakeAuthToken: "wake-secret",
		wakeSem:       make(chan struct{}, 1),
		wakeClient:    &http.Client{Timeout: 5 * time.Second},
	}

	if err := srv.triggerPostAuthWake("mybox.team-a.svc.cluster.local:2222"); err != nil {
		t.Fatalf("triggerPostAuthWake: %v", err)
	}
	if wakeCalls.Load() != 1 {
		t.Fatalf("wakeCalls = %d, want 1", wakeCalls.Load())
	}

	// Saturated wake semaphore fails fast without blocking.
	srv.wakeSem <- struct{}{}
	if err := srv.triggerPostAuthWake("mybox.team-a.svc.cluster.local:2222"); err == nil {
		t.Fatalf("expected error when wake semaphore is saturated")
	}
	<-srv.wakeSem
}
