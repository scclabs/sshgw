package proxy

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func runExecOutput(t *testing.T, client *ssh.Client, cmd string) string {
	t.Helper()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer func() { _ = sess.Close() }()
	out, err := sess.Output(cmd)
	if err != nil {
		t.Fatalf("exec %q: %v", cmd, err)
	}
	return string(out)
}

func TestUpstreamMux_SharesBoundedConnectionsAcrossClients(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{{
			Usernames:   []string{testUserAlice},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{aliceKey.wireB64},
			HostKeyLine: backendHost.pubLine,
		}},
	})
	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.UpstreamMux = UpstreamMuxConfig{Enabled: true, MaxSessionsPerConn: 2, IdleTimeout: time.Minute}
	})

	// 1. Sequential short-lived clients reuse a single upstream connection.
	for i := range 5 {
		client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
		if err != nil {
			t.Fatalf("dial proxy #%d: %v", i, err)
		}
		if got := runExecOutput(t, client, "hello"); got != "ok:hello\n" {
			t.Fatalf("exec output #%d = %q", i, got)
		}
		_ = client.Close()
	}
	if got := backend.handshakes.Load(); got != 1 {
		t.Fatalf("backend handshakes after 5 sequential clients = %d, want 1", got)
	}
	if got := metricValue(t, srv.metrics.upstreamOpenReused); got != 4 {
		t.Fatalf("reused opens = %v, want 4", got)
	}

	// 2. Concurrent sessions are bounded per upstream connection (2), so 3
	//    concurrent slow sessions require exactly one extra upstream connection.
	clients := make([]*ssh.Client, 0, 3)
	var wg sync.WaitGroup
	outputs := make([]string, 3)
	for i := range 3 {
		client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
		if err != nil {
			t.Fatalf("dial concurrent #%d: %v", i, err)
		}
		clients = append(clients, client)
		wg.Go(func() {
			sess, err := client.NewSession()
			if err != nil {
				return
			}
			defer func() { _ = sess.Close() }()
			out, _ := sess.Output("slow-drain")
			outputs[i] = string(out)
		})
	}
	for range 3 {
		select {
		case <-backend.slowStarted:
		case <-time.After(5 * time.Second):
			t.Fatal("timed out waiting for concurrent slow sessions")
		}
	}
	if got := backend.handshakes.Load(); got != 2 {
		t.Fatalf("backend handshakes with 3 concurrent sessions at cap 2 = %d, want 2", got)
	}

	// 3. Closing one downstream client must not disturb sessions of other
	//    clients sharing the same upstream connection.
	_ = clients[0].Close()
	close(backend.slowRelease)
	wg.Wait()
	for i := 1; i < 3; i++ {
		if outputs[i] != "drained-ok\n" {
			t.Fatalf("concurrent session #%d output = %q, want drained-ok", i, outputs[i])
		}
	}
	for _, c := range clients[1:] {
		_ = c.Close()
	}

	// 4. Hardening still applies in multiplexed mode.
	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = client.Close() }()
	if _, err := client.Dial("tcp", backend.Addr()); err == nil {
		t.Fatal("expected direct-tcpip to be rejected in multiplexed mode")
	}
	if ok, _, err := client.SendRequest("tcpip-forward", true, ssh.Marshal(struct {
		Addr string
		Port uint32
	}{"127.0.0.1", 0})); err != nil || ok {
		t.Fatalf("tcpip-forward = (ok=%v, err=%v), want rejected", ok, err)
	}
	// no-more-sessions is enforced locally and never forwarded to the shared upstream.
	if ok, _, err := client.SendRequest(sshReqNoMoreSessions, true, nil); err != nil || !ok {
		t.Fatalf("no-more-sessions = (ok=%v, err=%v)", ok, err)
	}
	if _, _, err := client.OpenChannel(sshChannelSession, nil); err == nil {
		t.Fatal("expected session after no-more-sessions to be rejected")
	}
	other, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial other: %v", err)
	}
	defer func() { _ = other.Close() }()
	if got := runExecOutput(t, other, "still-ok"); got != "ok:still-ok\n" {
		t.Fatalf("shared upstream unusable after peer no-more-sessions: %q", got)
	}
}

func TestUpstreamMux_IdleEvictionAndShutdown(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)
	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{{
			Usernames:   []string{testUserAlice},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{aliceKey.wireB64},
			HostKeyLine: backendHost.pubLine,
		}},
	})
	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.UpstreamMux = UpstreamMuxConfig{Enabled: true, IdleTimeout: 100 * time.Millisecond}
	})

	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = client.Close() }()
	_ = runExecOutput(t, client, "a")
	if got := metricValue(t, srv.metrics.UpstreamPoolConnections); got != 1 {
		t.Fatalf("pool connections = %v, want 1", got)
	}
	deadline := time.Now().Add(3 * time.Second)
	for metricValue(t, srv.metrics.UpstreamPoolConnections) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("idle pooled upstream connection was not evicted")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// A new session after eviction transparently dials a fresh connection.
	if got := runExecOutput(t, client, "b"); got != "ok:b\n" {
		t.Fatalf("exec after eviction = %q", got)
	}
	if got := backend.handshakes.Load(); got != 2 {
		t.Fatalf("backend handshakes = %d, want 2", got)
	}
	// Identity rotation keys a separate pool entry; the old backend identity is
	// no longer accepted, so a stale pooled connection must never be reused.
	if srv.upstreams == nil {
		t.Fatal("expected upstream pool to be enabled")
	}
	srv.upstreams.closeAll()
	if got := metricValue(t, srv.metrics.UpstreamPoolConnections); got != 0 {
		t.Fatalf("pool connections after closeAll = %v, want 0", got)
	}
	sess, err := client.NewSession()
	if err == nil {
		_, err = sess.Output("c")
		_ = sess.Close()
	}
	if err == nil {
		t.Fatal("expected session open to fail after pool closed")
	}
}

func TestCoalescingPipe_BatchesUnderBackpressureAndPreservesOrder(t *testing.T) {
	src, srcW := io.Pipe()
	var want bytes.Buffer
	for i := range 2000 {
		want.WriteByte(byte('a' + i%26))
	}
	go func() {
		for _, b := range want.Bytes() {
			_, _ = srcW.Write([]byte{b})
		}
		_ = srcW.Close()
	}()

	fw := &countingRecorderFile{}
	rec, err := newSessionRecorder(AuditFormatTypescript, fw, time.Now(), nil)
	if err != nil {
		t.Fatalf("newSessionRecorder: %v", err)
	}
	slow := &slowWriter{delay: time.Millisecond}
	if err := copyAuditedCoalesced(slow, src, rec); err != nil {
		t.Fatalf("copyAuditedCoalesced: %v", err)
	}
	if slow.buf.String() != want.String() {
		t.Fatalf("forwarded output mismatch: got %d bytes want %d", slow.buf.Len(), want.Len())
	}
	recorded := fw.buf.String()
	if !strings.Contains(recorded, want.String()) {
		t.Fatal("recording does not contain every forwarded byte in order")
	}
	// 2000 single-byte upstream reads must be coalesced into far fewer
	// recording writes because the downstream writer is slow.
	if fw.writes.Load() >= 1000 {
		t.Fatalf("recording writes = %d, expected coalescing to cut them well below 2000", fw.writes.Load())
	}
}

func TestCoalescingPipe_FailClosedNeverForwardsUnrecordedBytes(t *testing.T) {
	src, srcW := io.Pipe()
	go func() {
		for range 100 {
			if _, err := srcW.Write([]byte("secret-output\n")); err != nil {
				return
			}
		}
		_ = srcW.Close()
	}()
	diskErr := errors.New("no space left on device")
	fw := &failingAuditWriter{failAfter: 1, err: diskErr}
	rec, err := newSessionRecorder(AuditFormatTypescript, fw, time.Now(), nil)
	if err != nil {
		t.Fatalf("newSessionRecorder: %v", err)
	}
	var dst bytes.Buffer
	err = copyAuditedCoalesced(&dst, src, rec)
	if !errors.Is(err, diskErr) {
		t.Fatalf("copy error = %v, want disk error", err)
	}
	if dst.Len() != 0 {
		t.Fatalf("forwarded %d unrecorded bytes after audit failure", dst.Len())
	}
	_ = src.Close()
}

type countingRecorderFile struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	writes atomic.Int32
}

func (c *countingRecorderFile) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.writes.Add(1)
	return c.buf.Write(p)
}

func (c *countingRecorderFile) Close() error { return nil }

type slowWriter struct {
	delay time.Duration
	buf   bytes.Buffer
}

func (s *slowWriter) Write(p []byte) (int, error) {
	time.Sleep(s.delay)
	return s.buf.Write(p)
}

func metricValue(t *testing.T, c prometheus.Metric) float64 {
	t.Helper()
	var m dto.Metric
	if err := c.Write(&m); err != nil {
		t.Fatalf("read metric: %v", err)
	}
	switch {
	case m.Gauge != nil:
		return m.Gauge.GetValue()
	case m.Counter != nil:
		return m.Counter.GetValue()
	}
	t.Fatal("unsupported metric type")
	return 0
}
