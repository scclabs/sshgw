package proxy

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

// forwardingMockBackend is an in-process SSH backend that implements:
// - direct-tcpip (dials loopback targets)
// - tcpip-forward / cancel-tcpip-forward / forwarded-tcpip (binds loopback TCP)
// - auth-agent-req@openssh.com / auth-agent@openssh.com (round-trips a probe over agent channel)
type forwardingMockBackend struct {
	ln           net.Listener
	expectedUser string
	acceptedPub  []byte
	handshakes   atomic.Int32
	lastBindAddr atomic.Value
	wg           sync.WaitGroup
}

func startForwardingMockBackend(t *testing.T, addr string, identityPub ssh.PublicKey, hostKey ssh.Signer) *forwardingMockBackend {
	t.Helper()
	if addr == "" {
		addr = testListenAddr
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen forwarding mock backend: %v", err)
	}
	b := &forwardingMockBackend{
		ln:           ln,
		expectedUser: testBackendUser,
		acceptedPub:  identityPub.Marshal(),
	}
	b.wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			b.wg.Add(1)
			go func(conn net.Conn) {
				defer b.wg.Done()
				b.handleConn(conn, hostKey)
			}(c)
		}
	})
	t.Cleanup(func() {
		_ = ln.Close()
		b.wg.Wait()
	})
	return b
}

func (b *forwardingMockBackend) Addr() string {
	return b.ln.Addr().String()
}

func (b *forwardingMockBackend) handleConn(raw net.Conn, hostKey ssh.Signer) {
	defer func() { _ = raw.Close() }()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if meta.User() == b.expectedUser && bytes.Equal(key.Marshal(), b.acceptedPub) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized")
		},
	}
	cfg.AddHostKey(hostKey)
	sshConn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	defer func() { _ = sshConn.Close() }()
	b.handshakes.Add(1)

	var (
		revMu     sync.Mutex
		revListen = make(map[string]net.Listener)
		connWG    sync.WaitGroup
	)
	defer func() {
		revMu.Lock()
		for _, l := range revListen {
			_ = l.Close()
		}
		clear(revListen)
		revMu.Unlock()
		connWG.Wait()
	}()

	connWG.Go(func() {
		b.serveGlobalRequests(sshConn, reqs, &revMu, revListen, &connWG)
	})

	for newCh := range chans {
		b.handleBackendChannel(sshConn, newCh, &connWG)
	}
}

func (b *forwardingMockBackend) serveGlobalRequests(
	sshConn *ssh.ServerConn,
	reqs <-chan *ssh.Request,
	revMu *sync.Mutex,
	revListen map[string]net.Listener,
	connWG *sync.WaitGroup,
) {
	for req := range reqs {
		switch req.Type {
		case sshReqTCPIPForward:
			b.handleBackendReverseStart(sshConn, req, revMu, revListen, connWG)
		case sshReqCancelTCPIPForward:
			b.handleBackendReverseCancel(req, revMu, revListen)
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (b *forwardingMockBackend) handleBackendReverseStart(
	sshConn *ssh.ServerConn,
	req *ssh.Request,
	revMu *sync.Mutex,
	revListen map[string]net.Listener,
	connWG *sync.WaitGroup,
) {
	var p tcpipForwardPayload
	if err := ssh.Unmarshal(req.Payload, &p); err != nil {
		_ = req.Reply(false, nil)
		return
	}
	b.lastBindAddr.Store(p.BindAddr)
	ln, err := net.Listen("tcp", net.JoinHostPort(p.BindAddr, strconv.Itoa(int(p.BindPort))))
	if err != nil {
		_ = req.Reply(false, nil)
		return
	}
	port := uint32(ln.Addr().(*net.TCPAddr).Port)
	key := net.JoinHostPort(p.BindAddr, strconv.Itoa(int(port)))
	revMu.Lock()
	revListen[key] = ln
	revMu.Unlock()
	var reply []byte
	if p.BindPort == 0 {
		reply = ssh.Marshal(struct{ Port uint32 }{port})
	}
	_ = req.Reply(true, reply)

	connWG.Go(func() {
		b.acceptReverseLoop(sshConn, ln, p.BindAddr, port, connWG)
	})
}

func (b *forwardingMockBackend) acceptReverseLoop(
	sshConn *ssh.ServerConn,
	ln net.Listener,
	bindAddr string,
	port uint32,
	connWG *sync.WaitGroup,
) {
	for {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		connWG.Go(func() {
			defer func() { _ = c.Close() }()
			fp := ssh.Marshal(forwardedTCPIPPayload{
				DestAddr:   bindAddr,
				DestPort:   port,
				OriginAddr: loopbackIPv4,
				OriginPort: uint32(c.RemoteAddr().(*net.TCPAddr).Port),
			})
			ch, chReqs, err := sshConn.OpenChannel(sshChannelForwardedTCPIP, fp)
			if err != nil {
				return
			}
			go ssh.DiscardRequests(chReqs)
			var bw sync.WaitGroup
			bw.Go(func() { _, _ = io.Copy(ch, c); _ = ch.CloseWrite() })
			_, _ = io.Copy(c, ch)
			if tc, ok := c.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
			bw.Wait()
			_ = ch.Close()
		})
	}
}

func (b *forwardingMockBackend) handleBackendReverseCancel(
	req *ssh.Request,
	revMu *sync.Mutex,
	revListen map[string]net.Listener,
) {
	var p tcpipForwardPayload
	if err := ssh.Unmarshal(req.Payload, &p); err != nil {
		_ = req.Reply(false, nil)
		return
	}
	key := net.JoinHostPort(p.BindAddr, strconv.Itoa(int(p.BindPort)))
	revMu.Lock()
	ln, ok := revListen[key]
	delete(revListen, key)
	revMu.Unlock()
	if ok {
		_ = ln.Close()
	}
	_ = req.Reply(ok, nil)
}

func (b *forwardingMockBackend) handleBackendChannel(
	sshConn *ssh.ServerConn,
	newCh ssh.NewChannel,
	connWG *sync.WaitGroup,
) {
	switch newCh.ChannelType() {
	case sshChannelDirectTCPIP:
		b.handleBackendDirectTCPIP(newCh, connWG)
	case "session":
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			return
		}
		connWG.Go(func() {
			b.handleBackendSession(sshConn, ch, chReqs)
		})
	default:
		_ = newCh.Reject(ssh.UnknownChannelType, "unsupported")
	}
}

func (b *forwardingMockBackend) handleBackendDirectTCPIP(newCh ssh.NewChannel, connWG *sync.WaitGroup) {
	var p directTCPIPPayload
	if err := ssh.Unmarshal(newCh.ExtraData(), &p); err != nil {
		_ = newCh.Reject(ssh.ConnectionFailed, "bad payload")
		return
	}
	dialHost := p.Host
	if strings.EqualFold(dialHost, "localhost") {
		dialHost = loopbackIPv4
	}
	target, err := net.DialTimeout("tcp", net.JoinHostPort(dialHost, strconv.Itoa(int(p.Port))), 2*time.Second)
	if err != nil {
		_ = newCh.Reject(ssh.ConnectionFailed, err.Error())
		return
	}
	ch, chReqs, err := newCh.Accept()
	if err != nil {
		_ = target.Close()
		return
	}
	go ssh.DiscardRequests(chReqs)
	connWG.Go(func() {
		defer func() { _ = ch.Close(); _ = target.Close() }()
		var bw sync.WaitGroup
		bw.Go(func() {
			_, _ = io.Copy(target, ch)
			if tc, ok := target.(*net.TCPConn); ok {
				_ = tc.CloseWrite()
			}
		})
		_, _ = io.Copy(ch, target)
		_ = ch.CloseWrite()
		bw.Wait()
	})
}

func (b *forwardingMockBackend) handleBackendSession(
	sshConn *ssh.ServerConn,
	ch ssh.Channel,
	chReqs <-chan *ssh.Request,
) {
	defer func() { _ = ch.Close() }()
	agentRequested := false
	for req := range chReqs {
		switch req.Type {
		case sshSessionReqAuthAgent:
			agentRequested = true
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "exec":
			var payload struct{ Cmd string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			if payload.Cmd == "agent-probe" {
				b.runAgentProbe(sshConn, ch, agentRequested)
				return
			}
			_, _ = ch.Write([]byte("ok:" + payload.Cmd + "\n"))
			_ = ch.CloseWrite()
			sendExitStatus(ch, 0)
			return
		default:
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

func (b *forwardingMockBackend) runAgentProbe(sshConn *ssh.ServerConn, ch ssh.Channel, agentRequested bool) {
	if !agentRequested {
		_, _ = ch.Stderr().Write([]byte("no-agent\n"))
		sendExitStatus(ch, 1)
		return
	}
	ach, areqs, err := sshConn.OpenChannel(sshChannelAuthAgent, nil)
	if err != nil {
		_, _ = ch.Stderr().Write([]byte("agent-open-failed:" + err.Error() + "\n"))
		sendExitStatus(ch, 2)
		return
	}
	go ssh.DiscardRequests(areqs)
	_, _ = ach.Write([]byte("ping-agent"))
	_ = ach.CloseWrite()
	resp, _ := io.ReadAll(ach)
	_ = ach.Close()
	_, _ = ch.Write(resp)
	_ = ch.CloseWrite()
	sendExitStatus(ch, 0)
}

func startLoopbackEchoServer(t *testing.T) (addr string, port uint32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln.Addr().String(), uint32(ln.Addr().(*net.TCPAddr).Port)
}

func TestLocalPortForwardingPolicyLoopbackNoMoreSessionsAndAuditBypass(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	clientKey := genEd25519Key(t)
	backend := startForwardingMockBackend(t, "", env.identity.pub, backendHost.signer)
	echoAddr, echoPort := startLoopbackEchoServer(t)

	auditDir := t.TempDir()
	writeBinaryShardFile(t, env.configDir, 0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{
		{
			Usernames:   []string{testUserAlice},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{clientKey.wireB64},
			HostKeyLine: backendHost.pubLine,
			Forwarding:  sshgateway.ForwardingPolicy{LocalLoopback: true},
		},
		{
			Usernames:   []string{"bob"},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{clientKey.wireB64},
			HostKeyLine: backendHost.pubLine,
			// Route disables forwarding even though gateway allows it.
			Forwarding: sshgateway.ForwardingPolicy{},
		},
	}, false)

	srv := startTestProxy(t, env, func(cfg *ServerConfig) {
		cfg.Forwarding = sshgateway.ForwardingPolicy{LocalLoopback: true}
		cfg.MaxForwardsPerConn = 2
		cfg.Audit = AuditConfig{
			Enabled:         true,
			Dir:             auditDir,
			Format:          AuditFormatAsciicast,
			MaxSessionBytes: 1024, // tiny cap: forwarding must bypass session recorder!
		}
		cfg.UpstreamMux = UpstreamMuxConfig{Enabled: true, MaxSessionsPerConn: 8, IdleTimeout: 10 * time.Second}
	})

	// 1. Route with LocalLoopback=false must fail closed.
	bobCli, err := dialProxyClient(t, srv.Addr(), "bob", env.gwHostKey.pub, ssh.PublicKeys(clientKey.signer))
	if err != nil {
		t.Fatalf("dial bob: %v", err)
	}
	defer func() { _ = bobCli.Close() }()
	if _, err := bobCli.Dial("tcp", echoAddr); err == nil {
		t.Fatal("expected bob local port forwarding to be rejected")
	}

	// 2. Alice can forward to 127.0.0.1 and localhost, even after no-more-sessions@openssh.com.
	aliceCli, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(clientKey.signer))
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = aliceCli.Close() }()

	if _, _, err := aliceCli.SendRequest("no-more-sessions@openssh.com", true, nil); err != nil {
		t.Fatalf("send no-more-sessions: %v", err)
	}
	// Session channel must now be rejected, while direct-tcpip still works!
	if _, err := aliceCli.NewSession(); err == nil {
		t.Fatal("expected session to be rejected after no-more-sessions@openssh.com")
	}

	// Forward payload larger than AuditMaxSessionBytes (1024) to verify audit bypass.
	conn, err := aliceCli.Dial("tcp", "localhost:"+strconv.Itoa(int(echoPort)))
	if err != nil {
		t.Fatalf("alice Dial localhost: %v", err)
	}
	payload := bytes.Repeat([]byte("A"), 8192)
	doneWrite := make(chan error, 1)
	go func() {
		_, wErr := conn.Write(payload)
		if cw, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		}
		doneWrite <- wErr
	}()
	got, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || <-doneWrite != nil {
		t.Fatalf("local forward echo failed: readErr=%v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("echoed %d bytes, want %d", len(got), len(payload))
	}

	// 3. Non-loopback destinations must be rejected with ssh.Prohibited.
	for _, bad := range []string{"169.254.169.254:80", "10.0.0.1:22", "example.com:443"} {
		_, err := aliceCli.Dial("tcp", bad)
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.Prohibited {
			t.Fatalf("Dial(%s) err = %v, want ssh.Prohibited", bad, err)
		}
	}

	// 4. Concurrency limit MaxForwardsPerConn=2 must reject the 3rd concurrent forward.
	c1, err := aliceCli.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("c1 dial: %v", err)
	}
	defer func() { _ = c1.Close() }()
	c2, err := aliceCli.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("c2 dial: %v", err)
	}
	defer func() { _ = c2.Close() }()
	_, err = aliceCli.Dial("tcp", echoAddr)
	var openErr *ssh.OpenChannelError
	if !errors.As(err, &openErr) || openErr.Reason != ssh.ResourceShortage {
		t.Fatalf("3rd concurrent forward err = %v, want ssh.ResourceShortage", err)
	}

	if srv.metrics.AuditWriteErrors.Value() != 0 {
		t.Fatalf("AuditWriteErrors = %v, want 0", srv.metrics.AuditWriteErrors.Value())
	}
	if srv.metrics.fwdLocalAccepted.Value() < 3 || srv.metrics.fwdLocalRejected.Value() < 4 || srv.metrics.fwdLimitExceeded.Value() < 1 {
		t.Fatalf("unexpected forwarding metrics: accepted=%v rejected=%v limit=%v",
			srv.metrics.fwdLocalAccepted.Value(), srv.metrics.fwdLocalRejected.Value(), srv.metrics.fwdLimitExceeded.Value())
	}
}

func TestReverseAndAgentForwardingDedicatedUpstreamAndX11Denied(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	clientKey := genEd25519Key(t)
	backend := startForwardingMockBackend(t, "", env.identity.pub, backendHost.signer)

	writeBinaryShardFile(t, env.configDir, 0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     backend.Addr(),
		BackendUser: testBackendUser,
		WireKeysB64: []string{clientKey.wireB64},
		HostKeyLine: backendHost.pubLine,
		Forwarding:  sshgateway.ForwardingPolicy{LocalLoopback: true, RemoteLoopback: true, Agent: true},
	}}, false)

	srv := startTestProxy(t, env, func(cfg *ServerConfig) {
		cfg.Forwarding = sshgateway.ForwardingPolicy{LocalLoopback: true, RemoteLoopback: true, Agent: true}
		cfg.MaxReverseForwardsPerConn = 1
		// Enable mux to verify Remote/Agent force dedicated upstream connections.
		cfg.UpstreamMux = UpstreamMuxConfig{Enabled: true, MaxSessionsPerConn: 8, IdleTimeout: 10 * time.Second}
	})

	cli1, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(clientKey.signer))
	if err != nil {
		t.Fatalf("dial cli1: %v", err)
	}
	defer func() { _ = cli1.Close() }()
	cli2, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(clientKey.signer))
	if err != nil {
		t.Fatalf("dial cli2: %v", err)
	}
	defer func() { _ = cli2.Close() }()

	// Synchronize both downstream connections with keepalive before asserting
	// upstream handshake count (upstream dialing completes right after auth).
	_, _, _ = cli1.SendRequest("keepalive@openssh.com", true, nil)
	_, _, _ = cli2.SendRequest("keepalive@openssh.com", true, nil)

	// Dedicated upstream means 2 independent backend handshakes despite UpstreamMux.Enabled=true.
	if got := backend.handshakes.Load(); got != 2 {
		t.Fatalf("backend handshakes = %d, want 2 (dedicated upstream)", got)
	}

	// 1. Reverse forward with "localhost:0" must bind 127.0.0.1 upstream and deliver forwarded-tcpip back.
	revLn, err := cli1.Listen("tcp", "localhost:0")
	if err != nil {
		t.Fatalf("cli1.Listen(localhost:0): %v", err)
	}
	if gotBind, _ := backend.lastBindAddr.Load().(string); gotBind != loopbackIPv4 {
		t.Fatalf("upstream bind addr = %q, want canonical %s", gotBind, loopbackIPv4)
	}
	// Wildcard and non-loopback reverse binds must be rejected.
	for _, bad := range []string{"0.0.0.0:0", "[::]:0", "10.0.0.1:0"} {
		if _, err := cli1.Listen("tcp", bad); err == nil {
			t.Fatalf("expected reverse bind %s to be rejected", bad)
		}
	}
	// Second loopback reverse forward exceeds MaxReverseForwardsPerConn=1.
	if _, err := cli1.Listen("tcp", "127.0.0.1:0"); err == nil {
		t.Fatal("expected 2nd reverse bind to exceed MaxReverseForwardsPerConn=1")
	}

	// Dial the bound reverse listener on the mock backend and exchange data through cli1.
	revPort := revLn.Addr().(*net.TCPAddr).Port
	accepted := make(chan string, 1)
	go func() {
		c, err := revLn.Accept()
		if err != nil {
			accepted <- "accept-err:" + err.Error()
			return
		}
		defer func() { _ = c.Close() }()
		buf := make([]byte, 16)
		n, _ := c.Read(buf)
		_, _ = c.Write([]byte("pong:" + string(buf[:n])))
		accepted <- string(buf[:n])
	}()

	dialerConn, err := net.DialTimeout("tcp", net.JoinHostPort(loopbackIPv4, strconv.Itoa(revPort)), 2*time.Second)
	if err != nil {
		t.Fatalf("dial reverse listener: %v", err)
	}
	_, _ = dialerConn.Write([]byte("hello"))
	resp := make([]byte, 32)
	n, err := dialerConn.Read(resp)
	_ = dialerConn.Close()
	if err != nil || string(resp[:n]) != "pong:hello" {
		t.Fatalf("reverse forward data = %q (err=%v), want pong:hello", string(resp[:n]), err)
	}
	if got := <-accepted; got != "hello" {
		t.Fatalf("reverse accept got %q, want hello", got)
	}
	if err := revLn.Close(); err != nil {
		t.Fatalf("revLn.Close (cancel-tcpip-forward): %v", err)
	}

	// 2. Agent forwarding round-trip + X11 still forbidden.
	agentChans := cli2.HandleChannelOpen(sshChannelAuthAgent)
	go func() {
		for newCh := range agentChans {
			ch, reqs, err := newCh.Accept()
			if err != nil {
				return
			}
			go ssh.DiscardRequests(reqs)
			go func(c ssh.Channel) {
				defer func() { _ = c.Close() }()
				in, _ := io.ReadAll(c)
				_, _ = c.Write([]byte("agent-reply:" + string(in)))
				_ = c.CloseWrite()
			}(ch)
		}
	}()

	sess, err := cli2.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	// X11 request must remain strictly rejected.
	x11OK, err := sess.SendRequest("x11-req", true, nil)
	if err != nil || x11OK {
		t.Fatalf("x11-req = (%v, %v), want (false, nil)", x11OK, err)
	}
	// Agent request succeeds and backend probes back via auth-agent@openssh.com.
	agentOK, err := sess.SendRequest(sshSessionReqAuthAgent, true, nil)
	if err != nil || !agentOK {
		t.Fatalf("auth-agent-req = (%v, %v), want (true, nil)", agentOK, err)
	}
	out, err := sess.Output("agent-probe")
	if err != nil {
		t.Fatalf("agent-probe output err = %v", err)
	}
	if string(out) != "agent-reply:ping-agent" {
		t.Fatalf("agent-probe output = %q, want agent-reply:ping-agent", string(out))
	}
}

func TestForwardingHotReloadRevocationClosesConnection(t *testing.T) {
	t.Parallel()

	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	clientKey := genEd25519Key(t)
	backend := startForwardingMockBackend(t, "", env.identity.pub, backendHost.signer)

	writeBinaryShardFile(t, env.configDir, 0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     backend.Addr(),
		BackendUser: testBackendUser,
		WireKeysB64: []string{clientKey.wireB64},
		HostKeyLine: backendHost.pubLine,
		Forwarding:  sshgateway.ForwardingPolicy{LocalLoopback: true},
	}}, false)

	srv := startTestProxy(t, env, func(cfg *ServerConfig) {
		cfg.Forwarding = sshgateway.ForwardingPolicy{LocalLoopback: true}
	})

	cli, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(clientKey.signer))
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = cli.Close() }()

	closed := make(chan error, 1)
	go func() { closed <- cli.Wait() }()

	// Revoke local forwarding on the route.
	writeBinaryShardFile(t, env.configDir, 0, 1, 2, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     backend.Addr(),
		BackendUser: testBackendUser,
		WireKeysB64: []string{clientKey.wireB64},
		HostKeyLine: backendHost.pubLine,
		Forwarding:  sshgateway.ForwardingPolicy{},
	}}, false)

	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("expected active forwarding connection to be closed when forwarding was revoked")
	}
	if srv.metrics.RevokedSessions.Value() < 1 {
		t.Fatalf("RevokedSessions = %v, want >= 1", srv.metrics.RevokedSessions.Value())
	}
}

func TestAutoWakeTriggeredByDirectTCPIP(t *testing.T) {
	t.Parallel()

	backendAddr := reserveFreeAddr(t)
	echoAddr, _ := startLoopbackEchoServer(t)

	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	clientKey := genEd25519Key(t)

	var wakeCalls atomic.Int32
	var startOnce sync.Once
	wakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wakeCalls.Add(1)
		startOnce.Do(func() {
			startForwardingMockBackend(t, backendAddr, env.identity.pub, backendHost.signer)
		})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ready":true}`))
	}))
	defer wakeSrv.Close()

	writeBinaryShardFile(t, env.configDir, 0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     backendAddr,
		BackendUser: testBackendUser,
		WireKeysB64: []string{clientKey.wireB64},
		HostKeyLine: backendHost.pubLine,
		WakeTarget:  testWakeTarget,
		Forwarding:  sshgateway.ForwardingPolicy{LocalLoopback: true},
	}}, false)

	srv := startTestProxy(t, env, func(cfg *ServerConfig) {
		cfg.UpstreamDialTimeout = 400 * time.Millisecond
		cfg.AutoWakeURL = wakeSrv.URL
		cfg.AutoWakeTimeout = 5 * time.Second
		cfg.Forwarding = sshgateway.ForwardingPolicy{LocalLoopback: true}
	})

	cli, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(clientKey.signer))
	if err != nil {
		t.Fatalf("dial alice: %v", err)
	}
	defer func() { _ = cli.Close() }()

	// Opening direct-tcpip as the very first channel must trigger auto-wake and succeed!
	conn, err := cli.Dial("tcp", echoAddr)
	if err != nil {
		t.Fatalf("direct-tcpip auto-wake Dial failed: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if _, err := conn.Write([]byte("wake-tcp")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 8)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read: %v", err)
	}
	if string(buf) != "wake-tcp" {
		t.Fatalf("got %q, want wake-tcp", string(buf))
	}
	if wakeCalls.Load() != 1 {
		t.Fatalf("wakeCalls = %d, want 1", wakeCalls.Load())
	}
}

func TestParseCLIForwardingFlags(t *testing.T) {
	t.Parallel()

	const (
		flagMaxFwd = "--max-forwards-per-connection"
		flagMaxRev = "--max-reverse-forwards-per-connection"
	)

	cfg, _, err := ParseCLIArgs([]string{
		"--forwarding-local", "loopback-only",
		"--forwarding-remote", "loopback-only",
		"--forwarding-agent",
		flagMaxFwd, "64",
		flagMaxRev, "24",
	}, io.Discard)
	if err != nil {
		t.Fatalf("ParseCLIArgs valid forwarding flags: %v", err)
	}
	want := sshgateway.ForwardingPolicy{LocalLoopback: true, RemoteLoopback: true, Agent: true}
	if cfg.Forwarding != want || cfg.MaxForwardsPerConn != 64 || cfg.MaxReverseForwardsPerConn != 24 {
		t.Fatalf("parsed cfg mismatch: fwd=%+v maxFwd=%d maxRev=%d",
			cfg.Forwarding, cfg.MaxForwardsPerConn, cfg.MaxReverseForwardsPerConn)
	}

	for _, badArgs := range [][]string{
		{"--forwarding-local", "any"},
		{"--forwarding-remote", "wildcard"},
		{flagMaxFwd, "0"},
		{flagMaxFwd, "300"},
		{flagMaxRev, "0"},
		{flagMaxRev, "100"},
	} {
		if _, _, err := ParseCLIArgs(badArgs, io.Discard); err == nil {
			t.Fatalf("ParseCLIArgs(%v) expected error, got nil", badArgs)
		}
	}
}
