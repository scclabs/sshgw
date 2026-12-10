package proxy

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func scrapeProxyMetrics(t *testing.T, metricsAddr string) string {
	t.Helper()
	resp, err := http.Get(fmt.Sprintf("http://%s/metrics", metricsAddr))
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /metrics: %v", err)
	}
	return string(body)
}

func mustNewSession(t *testing.T, client *ssh.Client) *ssh.Session {
	t.Helper()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("open session: %v", err)
	}
	return sess
}

func mustStdinPipe(t *testing.T, sess *ssh.Session) io.WriteCloser {
	t.Helper()
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("open stdin pipe: %v", err)
	}
	return stdin
}

func TestProxyIdleTimeout_ClosesIdleConnectionEvenWithKeepalives(t *testing.T) {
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

	var logBuf syncLogBuffer
	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.IdleTimeout = 100 * time.Millisecond
		c.Logger = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	})

	// 1. Authenticated connection with no open session + passive keepalive@openssh.com heartbeats.
	c1, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial idle proxy 1: %v", err)
	}
	defer func() { _ = c1.Close() }()

	closed1 := make(chan struct{})
	go func() {
		_ = c1.Wait()
		close(closed1)
	}()

	keepaliveDone := make(chan struct{})
	go func() {
		defer close(keepaliveDone)
		ticker := time.NewTicker(25 * time.Millisecond)
		defer ticker.Stop()
		for {
			select {
			case <-closed1:
				return
			case <-ticker.C:
				if _, _, kaErr := c1.SendRequest(sshReqKeepalive, true, nil); kaErr != nil {
					return
				}
			}
		}
	}()

	select {
	case <-closed1:
	case <-time.After(2 * time.Second):
		t.Fatal("idle connection 1 was not closed promptly despite keepalive heartbeats")
	}
	<-keepaliveDone

	// 2. Authenticated connection with an idle shell session must also time out cleanly.
	c2, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial idle proxy 2: %v", err)
	}
	defer func() { _ = c2.Close() }()

	sess := mustNewSession(t, c2)
	sess.Stdout = io.Discard
	_ = mustStdinPipe(t, sess)
	if err := sess.Shell(); err != nil {
		t.Fatalf("start idle shell: %v", err)
	}

	closed2 := make(chan struct{})
	go func() {
		_ = c2.Wait()
		close(closed2)
	}()
	select {
	case <-closed2:
	case <-time.After(2 * time.Second):
		t.Fatal("idle shell connection 2 was not closed promptly")
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		metricsText := scrapeProxyMetrics(t, srv.MetricsAddr())
		if strings.Contains(metricsText, "sshgw_proxy_idle_timeouts_total 2") &&
			strings.Contains(metricsText, "sshgw_proxy_active_sessions 0") {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("unexpected metrics after idle timeouts:\n%s", metricsText)
		}
		time.Sleep(15 * time.Millisecond)
	}

	logs := logBuf.String()
	for _, want := range []string{
		"Closing idle SSH connection",
		"user=" + testUserAlice,
		"clientIP=" + testLoopbackIP,
		"idleTimeout=100ms",
	} {
		if !strings.Contains(logs, want) {
			t.Fatalf("expected %q in logs:\n%s", want, logs)
		}
	}
}

func TestProxyIdleTimeout_ActiveSessionIOAndChannelReqsKeepAlive(t *testing.T) {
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
		c.IdleTimeout = 180 * time.Millisecond
	})

	t.Run("active_payload_io", func(t *testing.T) {
		client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub,
			ssh.PublicKeys(aliceKey.signer))
		if err != nil {
			t.Fatalf("dial active-io proxy: %v", err)
		}
		defer func() { _ = client.Close() }()

		sess := mustNewSession(t, client)
		stdin := mustStdinPipe(t, sess)
		stdout, err := sess.StdoutPipe()
		if err != nil {
			t.Fatalf("open stdout pipe: %v", err)
		}
		if err := sess.Start("echo-stream"); err != nil {
			t.Fatalf("start echo-stream: %v", err)
		}

		var buf [5]byte
		for range 8 {
			time.Sleep(50 * time.Millisecond)
			if _, err := stdin.Write([]byte("ping\n")); err != nil {
				t.Fatalf("write stdin: %v", err)
			}
			if _, err := io.ReadFull(stdout, buf[:]); err != nil {
				t.Fatalf("read stdout: %v", err)
			}
			if string(buf[:]) != "ping\n" {
				t.Fatalf("unexpected echoed payload: %q", string(buf[:]))
			}
		}
		if err := stdin.Close(); err != nil {
			t.Fatalf("close stdin: %v", err)
		}
		if err := sess.Wait(); err != nil {
			t.Fatalf("wait echo-stream: %v", err)
		}

		// Verify transport remains open for a subsequent session after >2x IdleTimeout elapsed.
		sess2 := mustNewSession(t, client)
		out, err := sess2.CombinedOutput("active-ok")
		if err != nil || string(out) != "ok:active-ok\n" {
			t.Fatalf("post-active exec = (%q, %v), want ok:active-ok", string(out), err)
		}
	})

	t.Run("active_channel_request", func(t *testing.T) {
		client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub,
			ssh.PublicKeys(aliceKey.signer))
		if err != nil {
			t.Fatalf("dial active-req proxy: %v", err)
		}
		defer func() { _ = client.Close() }()

		sess := mustNewSession(t, client)
		if err := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
			t.Fatalf("request pty: %v", err)
		}
		sess.Stdout = io.Discard
		stdin := mustStdinPipe(t, sess)
		if err := sess.Shell(); err != nil {
			t.Fatalf("start active shell: %v", err)
		}

		for i := range 8 {
			time.Sleep(50 * time.Millisecond)
			if err := sess.WindowChange(30, 80+i); err != nil {
				t.Fatalf("WindowChange(%d): %v", i, err)
			}
		}
		_ = stdin.Close()
		if err := sess.Wait(); err != nil {
			t.Fatalf("wait active shell: %v", err)
		}
	})

	if metricsText := scrapeProxyMetrics(t, srv.MetricsAddr()); !strings.Contains(
		metricsText, "sshgw_proxy_idle_timeouts_total 0",
	) {
		t.Fatalf("expected 0 idle timeouts for active sessions:\n%s", metricsText)
	}
}

func TestProxyIdleTimeout_ZeroDisablesTimeout(t *testing.T) {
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
		c.IdleTimeout = 0
	})

	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial zero-idle proxy: %v", err)
	}
	defer func() { _ = client.Close() }()

	sess := mustNewSession(t, client)
	var out bytes.Buffer
	sess.Stdout = &out
	if err := sess.Start(testCmdSlowDrain); err != nil {
		t.Fatalf("start slow-drain: %v", err)
	}
	select {
	case <-backend.slowStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for slow-drain start")
	}

	time.Sleep(150 * time.Millisecond)
	close(backend.slowRelease)
	if err := sess.Wait(); err != nil {
		t.Fatalf("wait slow-drain: %v", err)
	}
	if out.String() != testOutDrainedOK {
		t.Fatalf("unexpected slow-drain output: %q", out.String())
	}
	if metricsText := scrapeProxyMetrics(t, srv.MetricsAddr()); !strings.Contains(
		metricsText, "sshgw_proxy_idle_timeouts_total 0",
	) {
		t.Fatalf("expected 0 idle timeouts when disabled:\n%s", metricsText)
	}
}

func TestProxyRateLimit_PreHandshakeEnforcement(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		GatewayRateLimit: &sshgateway.RateLimit{
			MaxConnections: 2,
			WindowSeconds:  60,
			MaxTrackedIPs:  64,
		},
		Routes: []sshgateway.RouteEntry{{
			Usernames:   []string{testUserAlice},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{aliceKey.wireB64},
			HostKeyLine: backendHost.pubLine,
		}},
	})

	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.ProxyProtocol = ProxyProtocolConfig{
			Enabled:           true,
			AllowedPrefixes:   []netip.Prefix{netip.MustParsePrefix(testLoopbackCIDR)},
			ReadHeaderTimeout: 300 * time.Millisecond,
		}
	})

	hdr := []byte("PROXY TCP4 198.51.100.50 10.0.0.1 47000 2222\r\n")
	for i := range 2 {
		c, err := dialWithProxyHeader(srv.Addr(), testUserAlice, env.gwHostKey.pub, aliceKey.signer, hdr)
		if err != nil {
			t.Fatalf("connection %d failed: %v", i+1, err)
		}
		_ = c.Close()
	}

	// 3rd connection from the same source IP must be rejected pre-handshake by rateLimit.
	if c, err := dialWithProxyHeader(srv.Addr(), testUserAlice, env.gwHostKey.pub, aliceKey.signer, hdr); err == nil {
		_ = c.Close()
		t.Fatal("expected 3rd connection to be rate-limited pre-handshake")
	}

	wants := []string{
		`sshgw_proxy_connections_total{result="accepted"} 2`,
		`sshgw_proxy_connections_total{result="rate_limited"} 1`,
		`sshgw_proxy_auth_total{result="success"} 2`,
	}
	var metricsText string
	deadline := time.Now().Add(2 * time.Second)
	for {
		metricsText = scrapeProxyMetrics(t, srv.MetricsAddr())
		allPresent := true
		for _, want := range wants {
			if !strings.Contains(metricsText, want) {
				allPresent = false
				break
			}
		}
		if allPresent || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	for _, want := range wants {
		if !strings.Contains(metricsText, want) {
			t.Fatalf("expected %q in metrics:\n%s", want, metricsText)
		}
	}
}

func TestProxyIdleTimeout_UpstreamMuxKeepsSharedConnAlive(t *testing.T) {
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
		c.IdleTimeout = 150 * time.Millisecond
		c.UpstreamMux = UpstreamMuxConfig{
			Enabled:            true,
			MaxSessionsPerConn: 4,
			IdleTimeout:        time.Minute,
		}
	})

	// Idle client holds an open shell session on the shared upstream pool.
	idleClient, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub,
		ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial idle mux proxy: %v", err)
	}
	defer func() { _ = idleClient.Close() }()

	idleSess := mustNewSession(t, idleClient)
	idleSess.Stdout = io.Discard
	_ = mustStdinPipe(t, idleSess)
	if err := idleSess.Shell(); err != nil {
		t.Fatalf("start idle mux shell: %v", err)
	}

	// Active client shares the same pooled upstream connection and keeps running commands.
	activeClient, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub,
		ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial active mux proxy: %v", err)
	}
	defer func() { _ = activeClient.Close() }()

	idleClosed := make(chan struct{})
	go func() {
		_ = idleClient.Wait()
		close(idleClosed)
	}()

	for i := range 6 {
		time.Sleep(50 * time.Millisecond)
		if got := runExecOutput(t, activeClient, "mux-keepalive"); got != "ok:mux-keepalive\n" {
			t.Fatalf("active exec #%d = %q, want ok:mux-keepalive", i, got)
		}
	}

	select {
	case <-idleClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("idle mux client was not closed after idleTimeout")
	}

	if got := backend.handshakes.Load(); got != 1 {
		t.Fatalf("expected 1 shared upstream handshake despite idle client timeout, got %d", got)
	}
	if got := runExecOutput(t, activeClient, "after-idle"); got != "ok:after-idle\n" {
		t.Fatalf("post-idle active exec = %q, want ok:after-idle", got)
	}
	if metricsText := scrapeProxyMetrics(t, srv.MetricsAddr()); !strings.Contains(
		metricsText, "sshgw_proxy_idle_timeouts_total 1",
	) {
		t.Fatalf("expected exactly 1 idle timeout in metrics:\n%s", metricsText)
	}
}
