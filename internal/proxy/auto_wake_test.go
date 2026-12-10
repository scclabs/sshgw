package proxy

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func TestAutoWakeBinaryShardRoundTripAndDial(t *testing.T) {
	t.Parallel()

	// 1. Verify BinaryShard encodes and decodes WakeTarget in reserved bytes [56..64].
	rawPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	sshPub, err := ssh.NewPublicKey(rawPub)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	wireB64 := base64.StdEncoding.EncodeToString(sshPub.Marshal())
	authLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	raw, err := sshgateway.MarshalBinaryShard(0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{"devbox-team-a"},
		Backend:     "10.0.0.10:22",
		BackendUser: "root",
		WireKeysB64: []string{wireB64},
		HostKeyLine: authLine,
		WakeTarget:  "team-a/mybox",
	}})
	if err != nil {
		t.Fatalf("MarshalBinaryShard: %v", err)
	}
	bs, err := sshgateway.OpenBinaryShard(raw)
	if err != nil {
		t.Fatalf("OpenBinaryShard: %v", err)
	}
	ref, ok := bs.LookupUser("devbox-team-a")
	if !ok {
		t.Fatal("LookupUser(devbox-team-a) = false, want true")
	}
	if got := bs.WakeTarget(ref); got != "team-a/mybox" {
		t.Fatalf("BinaryShard.WakeTarget = %q, want team-a/mybox", got)
	}

	// 2. Verify triggerAutoWake sends POST with Bearer token and dialUpstreamWithRetry connects once backend comes up.
	var wakeCalls atomic.Int32
	var gotAuth atomic.Value
	var gotPath atomic.Value
	wakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		wakeCalls.Add(1)
		gotAuth.Store(r.Header.Get("Authorization"))
		gotPath.Store(r.URL.Path)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ready":true}`))
	}))
	defer wakeSrv.Close()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr == nil {
			_ = conn.Close()
		}
	}()

	srv := &Server{
		cfg: ServerConfig{
			AutoWakeURL:     wakeSrv.URL,
			AutoWakeToken:   "secret-tok",
			AutoWakeTimeout: 10 * time.Second,
		},
		hardCtx: context.Background(),
		dialer:  net.Dialer{Timeout: 2 * time.Second},
	}
	srv.logger = slog.New(slog.NewTextHandler(io.Discard, nil))

	if err := srv.triggerAutoWake("team-a/mybox"); err != nil {
		t.Fatalf("triggerAutoWake error = %v", err)
	}
	if wakeCalls.Load() != 1 || gotAuth.Load() != "Bearer secret-tok" || gotPath.Load() != "/wake/team-a/mybox" {
		t.Fatalf("unexpected wake call: calls=%d auth=%v path=%v", wakeCalls.Load(), gotAuth.Load(), gotPath.Load())
	}

	conn, err := srv.dialUpstreamWithRetry(ln.Addr().String(), 3*time.Second)
	if err != nil {
		t.Fatalf("dialUpstreamWithRetry error = %v", err)
	}
	_ = conn.Close()
}
