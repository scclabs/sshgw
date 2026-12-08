package proxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	testListenAddr      = "127.0.0.1:0"
	testLoopbackIP      = "127.0.0.1"
	testLoopbackCIDR    = "127.0.0.0/8"
	testUserAlice       = "alice"
	testBackendUser     = "root"
	testBackendUserApp  = "app"
	testMetadataAddr    = "169.254.169.254:80"
	testGWAllowCIDR     = "10.0.0.0/8"
	testGWAllowCIDRv6   = "2001:db8::/32"
	testGWDenyCIDR      = "10.99.0.0/16"
	testPolicyAllowCIDR = "10.1.0.0/16"
	testRouteAllowCIDR  = "10.1.2.0/24"
	testCmdEchoIO       = "echo-io"
	testCmdSlowDrain    = "slow-drain"
	testOutDrainedOK    = "drained-ok\n"
)

// --- Key generation helpers ---

type testKeyPair struct {
	privPEM []byte
	signer  ssh.Signer
	pub     ssh.PublicKey
	pubLine string
	wireB64 string
}

func genEd25519Key(t *testing.T) testKeyPair {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ed25519 pkcs8: %v", err)
	}
	return buildTestKeyPair(t, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func genECDSAKey(t *testing.T) testKeyPair {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal ecdsa pkcs8: %v", err)
	}
	return buildTestKeyPair(t, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func genRSAKey(t *testing.T) testKeyPair {
	t.Helper()
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key: %v", err)
	}
	der := x509.MarshalPKCS1PrivateKey(priv)
	return buildTestKeyPair(t, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}))
}

func buildTestKeyPair(t *testing.T, privPEM []byte) testKeyPair {
	t.Helper()
	signer, err := ssh.ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	pub := signer.PublicKey()
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	fields := strings.Fields(line)
	return testKeyPair{
		privPEM: privPEM,
		signer:  signer,
		pub:     pub,
		pubLine: line,
		wireB64: fields[1],
	}
}

// --- In-process mock SSH backend ---

type mockSSHBackend struct {
	ln           net.Listener
	mu           sync.RWMutex
	expectedUser string
	acceptedPubs map[string]struct{}
	slowStarted  chan struct{}
	slowRelease  chan struct{}
	handshakes   atomic.Int32
	wg           sync.WaitGroup
}

func startMockBackend(t *testing.T, identityPub ssh.PublicKey, hostKeys ...ssh.Signer) *mockSSHBackend {
	t.Helper()
	ln, err := net.Listen("tcp", testListenAddr)
	if err != nil {
		t.Fatalf("listen mock backend: %v", err)
	}
	b := &mockSSHBackend{
		ln:           ln,
		expectedUser: testBackendUser,
		acceptedPubs: map[string]struct{}{string(identityPub.Marshal()): {}},
		slowStarted:  make(chan struct{}, 4),
		slowRelease:  make(chan struct{}),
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
				b.handleConn(conn, hostKeys)
			}(c)
		}
	})

	t.Cleanup(func() {
		_ = ln.Close()
		b.wg.Wait()
	})
	return b
}

func (b *mockSSHBackend) Addr() string {
	return b.ln.Addr().String()
}

func (b *mockSSHBackend) SetAcceptedIdentity(pub ssh.PublicKey) {
	b.mu.Lock()
	b.acceptedPubs = map[string]struct{}{string(pub.Marshal()): {}}
	b.mu.Unlock()
}

func (b *mockSSHBackend) handleConn(raw net.Conn, hostKeys []ssh.Signer) {
	defer func() { _ = raw.Close() }()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			b.mu.RLock()
			userOK := meta.User() == b.expectedUser
			_, keyOK := b.acceptedPubs[string(key.Marshal())]
			b.mu.RUnlock()
			if !userOK || !keyOK {
				return nil, errors.New("backend auth denied")
			}
			return &ssh.Permissions{}, nil
		},
	}
	for _, hk := range hostKeys {
		cfg.AddHostKey(hk)
	}

	sconn, chans, reqs, err := ssh.NewServerConn(raw, cfg)
	if err != nil {
		return
	}
	b.handshakes.Add(1)
	defer func() { _ = sconn.Close() }()

	// Simulate OpenSSH sending hostkeys-00@openssh.com and keepalive right after auth.
	_, _, _ = sconn.SendRequest(sshReqHostkeys, false, hostKeys[0].PublicKey().Marshal())
	_, _, _ = sconn.SendRequest(sshReqKeepalive, true, nil)

	go ssh.DiscardRequests(reqs)

	for newCh := range chans {
		if newCh.ChannelType() != sshChannelSession {
			_ = newCh.Reject(ssh.Prohibited, "only session")
			continue
		}
		ch, chReqs, err := newCh.Accept()
		if err != nil {
			continue
		}
		go b.handleSession(ch, chReqs)
	}
}

func (b *mockSSHBackend) handleSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	for req := range reqs {
		switch req.Type {
		case "pty-req", "window-change", "env":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
		case "exec":
			var payload struct{ Cmd string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			b.runExec(ch, payload.Cmd)
			return
		case "shell":
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			// Emit multi-byte UTF-8 split byte-by-byte to test UTF-8 preservation in asciicast v2.
			msg := []byte("你好世界\r\n")
			for i := range msg {
				_, _ = ch.Write(msg[i : i+1])
			}
			_, _ = io.Copy(io.Discard, ch)
			sendExitStatus(ch, 0)
			return
		case "subsystem":
			var payload struct{ Name string }
			_ = ssh.Unmarshal(req.Payload, &payload)
			if payload.Name != "sftp" {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			if req.WantReply {
				_ = req.Reply(true, nil)
			}
			_, _ = ch.Write([]byte("sftp-ok"))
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

func (b *mockSSHBackend) runExec(ch ssh.Channel, cmd string) {
	switch cmd {
	case testCmdEchoIO:
		in, _ := io.ReadAll(ch)
		_, _ = ch.Write(append([]byte("out:"), in...))
		_, _ = ch.Stderr().Write([]byte("err:warn\n"))
		_ = ch.CloseWrite()
		sendExitStatus(ch, 0)
	case "exit-42":
		_, _ = ch.Stderr().Write([]byte("fail\n"))
		_ = ch.CloseWrite()
		sendExitStatus(ch, 42)
	case testCmdSlowDrain:
		select {
		case b.slowStarted <- struct{}{}:
		default:
		}
		<-b.slowRelease
		_, _ = ch.Write([]byte(testOutDrainedOK))
		_ = ch.CloseWrite()
		sendExitStatus(ch, 0)
	case "echo-stream":
		_, _ = io.Copy(ch, ch)
		_ = ch.CloseWrite()
		sendExitStatus(ch, 0)
	default:
		_, _ = ch.Write([]byte("ok:" + cmd + "\n"))
		_ = ch.CloseWrite()
		sendExitStatus(ch, 0)
	}
}

func sendExitStatus(ch ssh.Channel, code uint32) {
	var buf [4]byte
	binary.BigEndian.PutUint32(buf[:], code)
	_, _ = ch.SendRequest("exit-status", false, buf[:])
}

// --- Test harness for proxy Server ---

type testEnv struct {
	dir        string
	configDir  string
	hostKeyDir string
	idKeyPath  string
	gwHostKey  testKeyPair
	identity   testKeyPair
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	cfgDir := filepath.Join(dir, "config")
	hkDir := filepath.Join(dir, "hostkeys")
	idDir := filepath.Join(dir, "identity")
	for _, d := range []string{cfgDir, hkDir, idDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatalf("mkdir %s: %v", d, err)
		}
	}
	gwHost := genEd25519Key(t)
	identity := genEd25519Key(t)
	if err := os.WriteFile(filepath.Join(hkDir, "ssh_host_ed25519_key"), gwHost.privPEM, 0o600); err != nil {
		t.Fatalf("write gw host key: %v", err)
	}
	idPath := filepath.Join(idDir, "id_ed25519")
	if err := os.WriteFile(idPath, identity.privPEM, 0o600); err != nil {
		t.Fatalf("write identity key: %v", err)
	}
	return &testEnv{
		dir:        dir,
		configDir:  cfgDir,
		hostKeyDir: hkDir,
		idKeyPath:  idPath,
		gwHostKey:  gwHost,
		identity:   identity,
	}
}

func (e *testEnv) writeSingleShard(t *testing.T, plan sshgateway.Plan) {
	t.Helper()
	opts := sshgateway.ShardOptions{
		GatewayAllowedCIDRs: plan.GatewayAllowedCIDRs,
		GatewayDeniedCIDRs:  plan.GatewayDeniedCIDRs,
		GatewayRateLimit:    plan.GatewayRateLimit,
	}
	data, err := sshgateway.MarshalShard(0, 1, opts, plan.Routes)
	if err != nil {
		t.Fatalf("marshal shard 0: %v", err)
	}
	p := filepath.Join(e.configDir, sshgateway.RouteShardFileName(0))
	tmp := filepath.Join(e.configDir, "."+sshgateway.RouteShardFileName(0)+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		t.Fatalf("write shard 0 tmp: %v", err)
	}
	if err := os.Rename(tmp, p); err != nil {
		t.Fatalf("rename shard 0: %v", err)
	}
}

func quietLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func startTestProxy(t *testing.T, env *testEnv, mutate func(*ServerConfig)) *Server {
	t.Helper()
	cfg := ServerConfig{
		ListenAddr:            testListenAddr,
		ProbeAddr:             testListenAddr,
		MetricsAddr:           testListenAddr,
		ConfigDir:             env.configDir,
		HostKeyDir:            env.hostKeyDir,
		IdentityKeyPath:       env.idKeyPath,
		ConfigPollInterval:    50 * time.Millisecond,
		SecretPollInterval:    50 * time.Millisecond,
		ShardSyncGrace:        5 * time.Second,
		LoginGraceTime:        5 * time.Second,
		UpstreamDialTimeout:   5 * time.Second,
		ShutdownDrainTimeout:  5 * time.Second,
		AllowLoopbackUpstream: true,
		Logger:                quietLogger(),
	}
	if mutate != nil {
		mutate(&cfg)
	}
	srv, err := NewServer(cfg)
	if err != nil {
		t.Fatalf("NewServer: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	})
	return srv
}

func dialProxyClient(t *testing.T, addr, user string, gwPub ssh.PublicKey, auth ...ssh.AuthMethod) (*ssh.Client, error) {
	t.Helper()
	cfg := &ssh.ClientConfig{
		User:            user,
		Auth:            auth,
		HostKeyCallback: ssh.FixedHostKey(gwPub),
		Timeout:         3 * time.Second,
	}
	return ssh.Dial("tcp", addr, cfg)
}

// --- End-to-end tests ---

func TestProxyEndToEnd_AuthAndExecAndHalfClose(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)

	clientEd := genEd25519Key(t)
	clientRSA := genRSAKey(t)
	clientECDSA := genECDSAKey(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:   []string{testUserAlice, "alice-alt"},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{clientEd.wireB64, clientRSA.wireB64, clientECDSA.wireB64},
				HostKeyLine: backendHost.pubLine,
			},
		},
	})

	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.BannerText = "Welcome to sshgw"
	})

	// 1. Verify Ed25519, RSA-2048, and ECDSA-256 keys all authenticate, banner is delivered,
	//    and backend hostkeys-00@openssh.com is NEVER leaked to the client.
	for _, tc := range []struct {
		name string
		user string
		key  testKeyPair
	}{
		{"ed25519", testUserAlice, clientEd},
		{"rsa", "alice-alt", clientRSA},
		{"ecdsa", testUserAlice, clientECDSA},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var bannerSeen string
			rawConn, err := net.DialTimeout("tcp", srv.Addr(), 3*time.Second)
			if err != nil {
				t.Fatalf("dial tcp: %v", err)
			}
			cConn, chans, reqs, err := ssh.NewClientConn(rawConn, srv.Addr(), &ssh.ClientConfig{
				User:            tc.user,
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(tc.key.signer)},
				HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
				BannerCallback: func(msg string) error {
					bannerSeen = msg
					return nil
				},
				Timeout: 3 * time.Second,
			})
			if err != nil {
				t.Fatalf("ssh client handshake: %v", err)
			}

			var leakedHostkeys sync.WaitGroup
			var gotHostkeys bool
			var mu sync.Mutex
			leakedHostkeys.Go(func() {
				for req := range reqs {
					if req.Type == sshReqHostkeys || req.Type == sshReqHostkeysProve {
						mu.Lock()
						gotHostkeys = true
						mu.Unlock()
					}
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			})

			client := ssh.NewClient(cConn, chans, nil)
			defer func() { _ = client.Close() }()
			if bannerSeen != "Welcome to sshgw\n" {
				t.Fatalf("unexpected banner: %q", bannerSeen)
			}

			// Test keepalive@openssh.com.
			ok, _, err := client.SendRequest(sshReqKeepalive, true, nil)
			if err != nil || !ok {
				t.Fatalf("keepalive failed: ok=%v err=%v", ok, err)
			}

			// Test stdin half-close (CloseWrite) + stdout + stderr + exit-status 0.
			sess, err := client.NewSession()
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			var stdout, stderr bytes.Buffer
			sess.Stdout = &stdout
			sess.Stderr = &stderr
			stdin, err := sess.StdinPipe()
			if err != nil {
				t.Fatalf("StdinPipe: %v", err)
			}
			if err := sess.Start(testCmdEchoIO); err != nil {
				t.Fatalf("Start echo-io: %v", err)
			}
			if _, err := stdin.Write([]byte("hello-halfclose")); err != nil {
				t.Fatalf("write stdin: %v", err)
			}
			if err := stdin.Close(); err != nil {
				t.Fatalf("close stdin: %v", err)
			}
			if err := sess.Wait(); err != nil {
				t.Fatalf("Wait echo-io: %v", err)
			}
			if stdout.String() != "out:hello-halfclose" {
				t.Fatalf("unexpected stdout: %q", stdout.String())
			}
			if stderr.String() != "err:warn\n" {
				t.Fatalf("unexpected stderr: %q", stderr.String())
			}

			// Test non-zero exit-status propagation.
			sess2, err := client.NewSession()
			if err != nil {
				t.Fatalf("NewSession 2: %v", err)
			}
			var stderr2 bytes.Buffer
			sess2.Stderr = &stderr2
			err = sess2.Run("exit-42")
			var exitErr *ssh.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 42 {
				t.Fatalf("expected ExitError(42), got %v", err)
			}
			if stderr2.String() != "fail\n" {
				t.Fatalf("unexpected stderr2: %q", stderr2.String())
			}

			// Test subsystem ("sftp").
			sess3, err := client.NewSession()
			if err != nil {
				t.Fatalf("NewSession 3: %v", err)
			}
			subOutPipe, err := sess3.StdoutPipe()
			if err != nil {
				t.Fatalf("StdoutPipe subsystem: %v", err)
			}
			if err := sess3.RequestSubsystem("sftp"); err != nil {
				t.Fatalf("RequestSubsystem: %v", err)
			}
			subOut, err := io.ReadAll(subOutPipe)
			if err != nil {
				t.Fatalf("ReadAll subsystem: %v", err)
			}
			_ = sess3.Close()
			if string(subOut) != "sftp-ok" {
				t.Fatalf("unexpected subsystem output: %q", string(subOut))
			}

			_ = client.Close()
			leakedHostkeys.Wait()
			mu.Lock()
			leaked := gotHostkeys
			mu.Unlock()
			if leaked {
				t.Fatal("backend hostkeys-00@openssh.com leaked to downstream client")
			}
		})
	}
}

func TestProxySecurity_PurePublicKeyOnly(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)
	wrongKey := genEd25519Key(t)
	caKey := genEd25519Key(t)

	// Sign an SSH user certificate wrapping alice's authorized public key.
	cert := &ssh.Certificate{
		Key:             aliceKey.pub,
		CertType:        ssh.UserCert,
		KeyId:           "alice-cert",
		ValidPrincipals: []string{testUserAlice},
		ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore:     uint64(time.Now().Add(time.Hour).Unix()),
	}
	if err := cert.SignCert(rand.Reader, caKey.signer); err != nil {
		t.Fatalf("sign cert: %v", err)
	}
	certSigner, err := ssh.NewCertSigner(cert, aliceKey.signer)
	if err != nil {
		t.Fatalf("NewCertSigner: %v", err)
	}

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:   []string{testUserAlice},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			},
			{
				Usernames:   []string{"badhost"},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: wrongKey.pubLine, // mismatched backend host key
			},
		},
	})

	srv := startTestProxy(t, env, nil)

	cases := []struct {
		name string
		user string
		auth []ssh.AuthMethod
	}{
		{"password_rejected", testUserAlice, []ssh.AuthMethod{ssh.Password("secret")}},
		{"keyboard_interactive_rejected", testUserAlice, []ssh.AuthMethod{
			ssh.KeyboardInteractive(func(_, _ string, q []string, _ []bool) ([]string, error) {
				return make([]string, len(q)), nil
			}),
		}},
		{"none_rejected", testUserAlice, nil},
		{"certificate_rejected", testUserAlice, []ssh.AuthMethod{ssh.PublicKeys(certSigner)}},
		{"wrong_key_rejected", testUserAlice, []ssh.AuthMethod{ssh.PublicKeys(wrongKey.signer)}},
		{"unknown_user_rejected", hardeningUserBob, []ssh.AuthMethod{ssh.PublicKeys(aliceKey.signer)}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := dialProxyClient(t, srv.Addr(), tc.user, env.gwHostKey.pub, tc.auth...)
			if err == nil {
				_ = c.Close()
				t.Fatalf("expected %s to fail authentication", tc.name)
			}
		})
	}

	// Upstream host key mismatch must fail closed (downstream auth succeeds, then upstream fails and closes conn).
	t.Run("upstream_hostkey_mismatch", func(t *testing.T) {
		c, err := dialProxyClient(t, srv.Addr(), "badhost", env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
		if err != nil {
			return // already closed before client finished
		}
		defer func() { _ = c.Close() }()
		if _, sessErr := c.NewSession(); sessErr == nil {
			t.Fatal("expected session creation to fail on upstream host key mismatch")
		}
	})
}

func TestProxySecurity_ChannelAndForwardingHardening(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:   []string{testUserAlice},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			},
		},
	})

	srv := startTestProxy(t, env, nil)
	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = client.Close() }()

	// 1. Local port forwarding (direct-tcpip) must be rejected with Prohibited.
	if _, _, err := client.OpenChannel("direct-tcpip", nil); err == nil {
		t.Fatal("expected direct-tcpip channel to be rejected")
	} else {
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.Prohibited {
			t.Fatalf("expected ssh.Prohibited for direct-tcpip, got %v", err)
		}
	}

	// 2. Unix socket forwarding (direct-streamlocal@openssh.com) must be rejected.
	if _, _, err := client.OpenChannel("direct-streamlocal@openssh.com", nil); err == nil {
		t.Fatal("expected direct-streamlocal channel to be rejected")
	}

	// 3. Remote port forwarding (tcpip-forward & streamlocal-forward) global requests must be rejected.
	ok, _, err := client.SendRequest("tcpip-forward", true, ssh.Marshal(struct {
		Addr string
		Port uint32
	}{testLoopbackIP, 9999}))
	if err != nil || ok {
		t.Fatalf("expected tcpip-forward rejected, got ok=%v err=%v", ok, err)
	}
	ok, _, err = client.SendRequest("streamlocal-forward@openssh.com", true, nil)
	if err != nil || ok {
		t.Fatalf("expected streamlocal-forward rejected, got ok=%v err=%v", ok, err)
	}

	// 4. Inside a session channel, x11-req and auth-agent-req@openssh.com must be rejected.
	ch, reqs, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatalf("open session channel: %v", err)
	}
	defer func() { _ = ch.Close() }()
	go ssh.DiscardRequests(reqs)

	for _, reqType := range []string{"x11-req", "auth-agent-req@openssh.com"} {
		reqOK, reqErr := ch.SendRequest(reqType, true, nil)
		if reqErr != nil || reqOK {
			t.Fatalf("expected %s rejected, got ok=%v err=%v", reqType, reqOK, reqErr)
		}
	}
}

func TestProxyMultiKeyBackend_HostKeyAlgorithmsPinning(t *testing.T) {
	env := newTestEnv(t)
	ecdsaHost := genECDSAKey(t)
	edHost := genEd25519Key(t)
	rsaHost := genRSAKey(t)
	aliceKey := genEd25519Key(t)

	// Backend advertises ECDSA first, then Ed25519, then RSA.
	backend := startMockBackend(t, env.identity.pub, ecdsaHost.signer, edHost.signer, rsaHost.signer)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:   []string{"pin-ed25519"},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: edHost.pubLine,
			},
			{
				Usernames:   []string{"pin-rsa"},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: rsaHost.pubLine,
			},
		},
	})

	srv := startTestProxy(t, env, nil)
	for _, user := range []string{"pin-ed25519", "pin-rsa"} {
		t.Run(user, func(t *testing.T) {
			client, err := dialProxyClient(t, srv.Addr(), user, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
			if err != nil {
				t.Fatalf("dial %s: %v", user, err)
			}
			defer func() { _ = client.Close() }()
			sess, err := client.NewSession()
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			out, err := sess.CombinedOutput("ping")
			if err != nil || string(out) != "ok:ping\n" {
				t.Fatalf("unexpected exec result: out=%q err=%v", string(out), err)
			}
		})
	}
}

func buildProxyV2HeaderIPv4(srcIP [4]byte, srcPort uint16) []byte {
	var buf bytes.Buffer
	buf.Write(proxyV2Sig)
	buf.WriteByte(0x21) // version 2, command PROXY
	buf.WriteByte(0x11) // AF_INET + STREAM
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], 12)
	buf.Write(extLen[:])
	buf.Write(srcIP[:])
	buf.Write([]byte{10, 0, 0, 1}) // dst IP
	var ports [4]byte
	binary.BigEndian.PutUint16(ports[0:2], srcPort)
	binary.BigEndian.PutUint16(ports[2:4], 2222)
	buf.Write(ports[:])
	return buf.Bytes()
}

func buildProxyV2HeaderIPv6(srcIP [16]byte, srcPort uint16) []byte {
	var buf bytes.Buffer
	buf.Write(proxyV2Sig)
	buf.WriteByte(0x21) // version 2, command PROXY
	buf.WriteByte(0x21) // AF_INET6 + STREAM
	var extLen [2]byte
	binary.BigEndian.PutUint16(extLen[:], 36)
	buf.Write(extLen[:])
	buf.Write(srcIP[:])
	buf.Write(make([]byte, 16)) // dst IP
	var ports [4]byte
	binary.BigEndian.PutUint16(ports[0:2], srcPort)
	binary.BigEndian.PutUint16(ports[2:4], 2222)
	buf.Write(ports[:])
	return buf.Bytes()
}

func dialWithProxyHeader(addr, user string, gwPub ssh.PublicKey, key ssh.Signer, header []byte) (*ssh.Client, error) {
	raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		return nil, err
	}
	if len(header) > 0 {
		if _, err := raw.Write(header); err != nil {
			_ = raw.Close()
			return nil, err
		}
	}
	cConn, chans, reqs, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(key)},
		HostKeyCallback: ssh.FixedHostKey(gwPub),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		_ = raw.Close()
		return nil, err
	}
	return ssh.NewClient(cConn, chans, reqs), nil
}

func TestProxyAccessControl_ThreeLayerCIDRAndProxyProtocol(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		GatewayAllowedCIDRs: []string{testGWAllowCIDR, testGWAllowCIDRv6},
		GatewayDeniedCIDRs:  []string{testGWDenyCIDR},
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:    []string{testUserAlice},
				Backend:      backend.Addr(),
				BackendUser:  testBackendUser,
				WireKeysB64:  []string{aliceKey.wireB64},
				HostKeyLine:  backendHost.pubLine,
				AllowedCIDRs: []string{testPolicyAllowCIDR, "2001:db8:1::/48"},
				DeniedCIDRs:  []string{"10.1.9.9/32"},
				AccessPolicies: []sshgateway.AccessPolicy{
					{AllowedCIDRs: []string{testRouteAllowCIDR, "2001:db8:1::/48"}, DeniedCIDRs: []string{"10.1.2.99/32"}},
				},
			},
			{
				Usernames:   []string{"locked"},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
				AccessPolicies: []sshgateway.AccessPolicy{
					{AllowListMode: true},
				},
			},
		},
	})

	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.ProxyProtocol = ProxyProtocolConfig{
			Enabled:           true,
			AllowedPrefixes:   []netip.Prefix{netip.MustParsePrefix(testLoopbackCIDR)},
			ReadHeaderTimeout: 300 * time.Millisecond,
		}
	})

	// Allowed via PROXY v1 (passes GW + AccessPolicy + Route CIDR).
	v1Allow := []byte("PROXY TCP4 10.1.2.10 10.0.0.1 40001 2222\r\n")
	c, err := dialWithProxyHeader(srv.Addr(), testUserAlice, env.gwHostKey.pub, aliceKey.signer, v1Allow)
	if err != nil {
		t.Fatalf("expected v1 allowed IP to succeed: %v", err)
	}
	_ = c.Close()

	// Allowed via PROXY v2 IPv4.
	c, err = dialWithProxyHeader(srv.Addr(), testUserAlice, env.gwHostKey.pub, aliceKey.signer, buildProxyV2HeaderIPv4([4]byte{10, 1, 2, 11}, 40002))
	if err != nil {
		t.Fatalf("expected v2 IPv4 allowed IP to succeed: %v", err)
	}
	_ = c.Close()

	// Allowed via PROXY v2 IPv6.
	v6IP := netip.MustParseAddr("2001:db8:1::42").As16()
	c, err = dialWithProxyHeader(srv.Addr(), testUserAlice, env.gwHostKey.pub, aliceKey.signer, buildProxyV2HeaderIPv6(v6IP, 40003))
	if err != nil {
		t.Fatalf("expected v2 IPv6 allowed IP to succeed: %v", err)
	}
	_ = c.Close()

	// Denied cases: GW allow miss, GW deny hit, AccessPolicy allow miss, AccessPolicy deny hit,
	// AccessPolicy DenyAll (NONE), Route deny hit, missing/garbage PROXY header.
	deniedHeaders := []struct {
		name string
		user string
		hdr  []byte
	}{
		{"gw_allow_miss", testUserAlice, []byte("PROXY TCP4 192.168.1.10 10.0.0.1 40010 2222\r\n")},
		{"gw_deny_hit", testUserAlice, []byte("PROXY TCP4 10.99.1.1 10.0.0.1 40011 2222\r\n")},
		{"policy_allow_miss", testUserAlice, []byte("PROXY TCP4 10.1.3.10 10.0.0.1 40012 2222\r\n")},
		{"policy_deny_hit", testUserAlice, []byte("PROXY TCP4 10.1.2.99 10.0.0.1 40013 2222\r\n")},
		{"policy_deny_all", "locked", []byte("PROXY TCP4 10.1.2.10 10.0.0.1 40014 2222\r\n")},
		{"route_deny_hit", testUserAlice, []byte("PROXY TCP4 10.1.9.9 10.0.0.1 40015 2222\r\n")},
		{"missing_proxy_hdr", testUserAlice, nil},
		{"garbage_proxy_hdr", testUserAlice, []byte("NOTPROXY garbage\r\n")},
	}
	for _, tc := range deniedHeaders {
		t.Run(tc.name, func(t *testing.T) {
			cli, err := dialWithProxyHeader(srv.Addr(), tc.user, env.gwHostKey.pub, aliceKey.signer, tc.hdr)
			if err == nil {
				_ = cli.Close()
				t.Fatalf("expected %s to be rejected", tc.name)
			}
		})
	}

	// Untrusted peer rejection: new proxy allowing only 192.0.2.0/24 must reject loopback peer fail-closed.
	t.Run("untrusted_proxy_peer_rejected", func(t *testing.T) {
		srvUntrusted := startTestProxy(t, env, func(c *ServerConfig) {
			c.ProxyProtocol = ProxyProtocolConfig{
				Enabled:           true,
				AllowedPrefixes:   []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
				ReadHeaderTimeout: 300 * time.Millisecond,
			}
		})
		cli, err := dialWithProxyHeader(srvUntrusted.Addr(), testUserAlice, env.gwHostKey.pub, aliceKey.signer, v1Allow)
		if err == nil {
			_ = cli.Close()
			t.Fatal("expected untrusted peer to be rejected fail-closed")
		}
	})
}

func TestRateLimiterAndFailToBan_BoundedMemoryAndIPv6Grouping(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }

	t.Run("rate_limiter_ipv6_and_smart_eviction", func(t *testing.T) {
		rl := NewRateLimiter(clock)
		rl.Configure(&sshgateway.CompiledRateLimit{
			MaxConnections: 2,
			WindowSeconds:  60,
			MaxTrackedIPs:  4,
			IgnoreCIDRs:    sshgateway.NewCIDRSet([]netip.Prefix{netip.MustParsePrefix("10.10.0.0/16")}),
		})

		// Only IgnoreCIDRs is exempt; loopback is rate-limited unless explicitly ignored.
		for range 5 {
			if !rl.Allow(netip.MustParseAddr("10.10.5.5")) {
				t.Fatal("ignored CIDR must be exempt")
			}
		}
		loopAddr := netip.MustParseAddr(testLoopbackIP)
		for range 2 {
			if !rl.Allow(loopAddr) {
				t.Fatal("first two loopback connections should be allowed")
			}
		}
		if rl.Allow(loopAddr) {
			t.Fatal("3rd loopback connection must be rate-limited when not in IgnoreCIDRs")
		}
		rlLoopIgnored := NewRateLimiter(clock)
		rlLoopIgnored.Configure(&sshgateway.CompiledRateLimit{
			MaxConnections: 1,
			WindowSeconds:  60,
			MaxTrackedIPs:  64,
			IgnoreCIDRs:    sshgateway.NewCIDRSet([]netip.Prefix{netip.MustParsePrefix(testLoopbackCIDR)}),
		})
		for range 4 {
			if !rlLoopIgnored.Allow(loopAddr) {
				t.Fatal("loopback must be exempt when explicitly configured in IgnoreCIDRs")
			}
		}

		// Two distinct IPv6 hosts in the same /64 share one bucket!
		v6a := netip.MustParseAddr("2001:db8:abcd:1::1")
		v6b := netip.MustParseAddr("2001:db8:abcd:1::ffff:9999")
		if !rl.Allow(v6a) || !rl.Allow(v6b) {
			t.Fatal("first two connections in /64 should be allowed")
		}
		if rl.Allow(v6a) {
			t.Fatal("3rd connection in same IPv6 /64 should be rate-limited")
		}

		// Flood with 1-shot scanner IPs beyond MaxTrackedIPs=4; throttled /64 must survive eviction!
		for i := 1; i <= 10; i++ {
			_ = rl.Allow(netip.AddrFrom4([4]byte{198, 51, 100, byte(i)}))
		}
		if rl.Len() > 4 {
			t.Fatalf("bucket table exceeded cap: %d", rl.Len())
		}
		if rl.Allow(v6a) {
			t.Fatal("throttled IPv6 /64 should have been preserved during 1-shot scanner eviction")
		}

		// Advance clock past window -> allowed again.
		now = now.Add(61 * time.Second)
		if !rl.Allow(v6a) {
			t.Fatal("expected bucket to reset after window expiry")
		}
	})

	t.Run("failtoban_ipv6_logonly_and_bounded", func(t *testing.T) {
		f := NewFailToBan(FailToBanConfig{
			Enabled:       true,
			MaxFailures:   2,
			BanDuration:   10 * time.Minute,
			MaxTrackedIPs: 4,
			IgnoreCIDRs:   []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")},
		}, quietLogger(), clock)

		ignored := netip.MustParseAddr("192.0.2.55")
		f.RecordFailure(ignored)
		f.RecordFailure(ignored)
		if !f.Allow(ignored) {
			t.Fatal("ignored IP must not be banned")
		}

		// Loopback must be enforced by FailToBan unless explicitly listed in IgnoreCIDRs.
		loopIP := netip.MustParseAddr(testLoopbackIP)
		f.RecordFailure(loopIP)
		f.RecordFailure(loopIP)
		if f.Allow(loopIP) {
			t.Fatal("loopback must be banned when not in IgnoreCIDRs")
		}
		f.RecordSuccess(loopIP)
		if f.Allow(loopIP) {
			t.Fatal("RecordSuccess must not unban loopback once banned")
		}
		fLoopIgnored := NewFailToBan(FailToBanConfig{
			Enabled:     true,
			MaxFailures: 1,
			BanDuration: 10 * time.Minute,
			IgnoreCIDRs: []netip.Prefix{netip.MustParsePrefix(testLoopbackCIDR)},
		}, quietLogger(), clock)
		fLoopIgnored.RecordFailure(loopIP)
		if !fLoopIgnored.Allow(loopIP) {
			t.Fatal("loopback must be exempt when explicitly listed in IgnoreCIDRs")
		}

		v6a := netip.MustParseAddr("2001:db8:9:1::1")
		v6b := netip.MustParseAddr("2001:db8:9:1::2")
		f.RecordFailure(v6a)
		if !f.Allow(v6b) {
			t.Fatal("single failure should not ban yet")
		}
		f.RecordFailure(v6b)
		if f.Allow(v6a) {
			t.Fatal("2nd failure in same /64 must ban the /64")
		}

		// Flood non-banned single failures beyond cap=4 -> banned entry must be preserved.
		for i := 1; i <= 10; i++ {
			f.RecordFailure(netip.AddrFrom4([4]byte{203, 0, 113, byte(i)}))
		}
		if f.Len() > 4 {
			t.Fatalf("failtoban entries exceeded cap: %d", f.Len())
		}
		if f.Allow(v6a) {
			t.Fatal("banned IPv6 /64 should be preserved during eviction of non-banned entries")
		}

		// RecordSuccess must NOT unban an already-banned IP, but MUST reset non-banned failure streaks.
		f.RecordSuccess(v6a)
		if f.Allow(v6a) {
			t.Fatal("RecordSuccess must not clear an active ban")
		}
		goodIP := netip.MustParseAddr("198.51.100.88")
		f.RecordFailure(goodIP)
		f.RecordSuccess(goodIP)
		f.RecordFailure(goodIP)
		if !f.Allow(goodIP) {
			t.Fatal("RecordSuccess should have reset non-banned failure counter")
		}

		// Expiry unbans.
		now = now.Add(11 * time.Minute)
		if !f.Allow(v6a) {
			t.Fatal("expected ban to expire")
		}

		// LogOnly mode logs but permits connection.
		fLogOnly := NewFailToBan(FailToBanConfig{
			Enabled:     true,
			MaxFailures: 1,
			BanDuration: time.Minute,
			LogOnly:     true,
		}, quietLogger(), clock)
		ip := netip.MustParseAddr("198.51.100.77")
		fLogOnly.RecordFailure(ip)
		if !fLogOnly.Allow(ip) {
			t.Fatal("LogOnly FailToBan must still allow connections")
		}
	})
}

func TestFailToBan_LogOnlyThrottledWarnings(t *testing.T) {
	now := time.Unix(1700000000, 0)
	clock := func() time.Time { return now }

	var logBuf bytes.Buffer
	logOnlyLogger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	fLogOnly := NewFailToBan(FailToBanConfig{
		Enabled:     true,
		MaxFailures: 1,
		BanDuration: 5 * time.Minute,
		LogOnly:     true,
	}, logOnlyLogger, clock)

	ip := netip.MustParseAddr("198.51.100.77")
	fLogOnly.RecordFailure(ip)
	for range 5 {
		if !fLogOnly.Allow(ip) {
			t.Fatal("LogOnly FailToBan must still allow connections")
		}
	}
	if got := strings.Count(logBuf.String(), "FailToBan log-only would reject banned source"); got != 1 {
		t.Fatalf("expected 1 throttled log-only warning, got %d:\n%s", got, logBuf.String())
	}

	now = now.Add(failToBanLogOnlyWarnInterval)
	if !fLogOnly.Allow(ip) {
		t.Fatal("LogOnly FailToBan must still allow connections after warn interval")
	}
	if got := strings.Count(logBuf.String(), "FailToBan log-only would reject banned source"); got != 2 {
		t.Fatalf("expected 2 log-only warnings after interval, got %d:\n%s", got, logBuf.String())
	}
}

func TestStoreHotReload_MultiShardGraceWindowAndKeyRotation(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:   []string{testUserAlice},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			},
		},
	})

	now := time.Now()
	var nowMu sync.Mutex
	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.ConfigPollInterval = time.Hour // drive reloads synchronously in this test
		c.SecretPollInterval = time.Hour
		c.ShardSyncGrace = 2 * time.Second
	})
	srv.Store().SetNow(func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	})

	// Verify /healthz and /readyz return 200 initially.
	resp, err := http.Get("http://" + srv.ProbeAddr() + "/readyz")
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("expected /readyz 200, got resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	// Scale shard 0 to report shardCount=2 while routes-01.dat does not exist yet (kubelet sync skew).
	shard0For2, err := sshgateway.MarshalShard(0, 2, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{
		{
			Usernames:   []string{testUserAlice},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{aliceKey.wireB64},
			HostKeyLine: backendHost.pubLine,
		},
	})
	if err != nil {
		t.Fatalf("marshal shard0: %v", err)
	}
	if err := os.WriteFile(filepath.Join(env.configDir, "routes-00.dat"), shard0For2, 0o600); err != nil {
		t.Fatalf("write shard0: %v", err)
	}

	srv.Store().ReloadConfig()
	if ready, reason := srv.Ready(); !ready {
		t.Fatalf("expected LKG preserved during shard sync grace window, got not ready: %s", reason)
	}

	// Now write routes-01.dat -> completes 2-shard transition cleanly!
	shard1For2, err := sshgateway.MarshalShard(1, 2, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{
		{
			Usernames:   []string{hardeningUserBob},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{aliceKey.wireB64},
			HostKeyLine: backendHost.pubLine,
		},
	})
	if err != nil {
		t.Fatalf("marshal shard1: %v", err)
	}
	if err := os.WriteFile(filepath.Join(env.configDir, "routes-01.dat"), shard1For2, 0o600); err != nil {
		t.Fatalf("write shard1: %v", err)
	}
	srv.Store().ReloadConfig()
	if snap := srv.Store().Snapshot(); snap == nil || snap.ShardCount != 2 {
		t.Fatalf("expected 2-shard snapshot, got %+v", snap)
	} else if r, ok := snap.LookupUser(hardeningUserBob); !ok || r == nil {
		t.Fatalf("expected bob in 2-shard snapshot, got %+v", snap)
	}

	// Verify bob works end-to-end.
	cli, err := dialProxyClient(t, srv.Addr(), hardeningUserBob, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial bob after 2-shard reload: %v", err)
	}
	_ = cli.Close()

	// Rotate identity key on disk + backend, reload without restart -> must succeed!
	newID := genEd25519Key(t)
	if err := os.WriteFile(env.idKeyPath, newID.privPEM, 0o600); err != nil {
		t.Fatalf("write rotated identity key: %v", err)
	}
	backend.SetAcceptedIdentity(newID.pub)
	srv.Store().ReloadIdentity()
	cli, err = dialProxyClient(t, srv.Addr(), hardeningUserBob, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial bob after identity key rotation: %v", err)
	}
	_ = cli.Close()

	// Remove routes-01.dat and advance beyond ShardSyncGrace -> must fail closed and flip /readyz to 503!
	if err := os.Remove(filepath.Join(env.configDir, "routes-01.dat")); err != nil {
		t.Fatalf("remove shard1: %v", err)
	}
	srv.Store().ReloadConfig() // starts grace timer
	nowMu.Lock()
	now = now.Add(3 * time.Second)
	nowMu.Unlock()
	srv.Store().ReloadConfig() // exceeds grace window -> fail closed

	if srv.Store().Snapshot() != nil {
		t.Fatal("expected nil snapshot after exceeding shard sync grace window")
	}
	resp, err = http.Get("http://" + srv.ProbeAddr() + "/readyz")
	if err != nil || resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("expected /readyz 503 after fail-closed, got resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()
}

func TestProxyGracefulShutdownDrain(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:   []string{testUserAlice},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			},
		},
	})

	srv := startTestProxy(t, env, nil)
	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = client.Close() }()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	var out bytes.Buffer
	sess.Stdout = &out
	if err := sess.Start(testCmdSlowDrain); err != nil {
		t.Fatalf("Start slow-drain: %v", err)
	}
	select {
	case <-backend.slowStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for slow-drain session to start")
	}

	// Begin graceful shutdown while session is running.
	shutDone := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutDone <- srv.Shutdown(ctx)
	}()

	// Wait briefly for /readyz to flip to 503 (draining) and verify Shutdown is still waiting.
	deadline := time.Now().Add(2 * time.Second)
	for {
		resp, err := http.Get("http://" + srv.ProbeAddr() + "/readyz")
		if err == nil {
			code := resp.StatusCode
			_ = resp.Body.Close()
			if code == http.StatusServiceUnavailable {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for /readyz to report 503 draining")
		}
		time.Sleep(15 * time.Millisecond)
	}

	select {
	case err := <-shutDone:
		t.Fatalf("Shutdown returned early while active session was still running: %v", err)
	case <-time.After(100 * time.Millisecond):
	}

	// Release backend command and close client -> session completes intact and Shutdown returns.
	close(backend.slowRelease)
	if err := sess.Wait(); err != nil {
		t.Fatalf("slow-drain session failed during drain: %v", err)
	}
	if out.String() != testOutDrainedOK {
		t.Fatalf("unexpected output from drained session: %q", out.String())
	}
	_ = client.Close()

	select {
	case err := <-shutDone:
		if err != nil {
			t.Fatalf("Shutdown returned error: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Shutdown did not finish after active session completed")
	}
}

func TestProxyAuditRecording_AsciicastV2(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:   []string{testUserAlice},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			},
		},
	})

	auditDir := filepath.Join(t.TempDir(), "recordings")
	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.Audit = AuditConfig{
			Enabled:          true,
			Dir:              auditDir,
			Format:           AuditFormatAsciicast,
			UsernameAsSubdir: true,
		}
	})

	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = client.Close() }()

	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if err := sess.RequestPty("xterm-256color", 40, 120, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	if err := sess.WindowChange(30, 100); err != nil {
		t.Fatalf("WindowChange: %v", err)
	}
	var out bytes.Buffer
	sess.Stdout = &out
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}
	_ = stdin.Close()
	if err := sess.Wait(); err != nil {
		t.Fatalf("Wait shell: %v", err)
	}
	_ = client.Close()

	// Allow recorder Close() defer to flush.
	time.Sleep(50 * time.Millisecond)

	matches, err := filepath.Glob(filepath.Join(auditDir, testUserAlice, "*.cast"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 .cast file under alice/, got %v (err=%v)", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatalf("read cast file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 3 {
		t.Fatalf("expected header + resize + output events, got %d lines:\n%s", len(lines), string(raw))
	}

	var hdr struct {
		Version int `json:"version"`
		Width   int `json:"width"`
		Height  int `json:"height"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &hdr); err != nil {
		t.Fatalf("parse cast header: %v", err)
	}
	if hdr.Version != 2 || hdr.Width != 120 || hdr.Height != 40 {
		t.Fatalf("unexpected asciicast header: %+v", hdr)
	}

	var joinedOut strings.Builder
	sawResize := false
	for _, line := range lines[1:] {
		var ev []any
		if err := json.Unmarshal([]byte(line), &ev); err != nil || len(ev) != 3 {
			t.Fatalf("invalid cast event %q: %v", line, err)
		}
		switch ev[1] {
		case "r":
			if ev[2] == "100x30" {
				sawResize = true
			}
		case "o":
			if s, ok := ev[2].(string); ok {
				joinedOut.WriteString(s)
			}
		}
	}
	if !sawResize {
		t.Fatalf("expected 100x30 resize event in cast file:\n%s", string(raw))
	}
	if !strings.Contains(joinedOut.String(), "你好世界") {
		t.Fatalf("expected intact UTF-8 output in cast file, got %q", joinedOut.String())
	}
}

func TestProxyAuditRecording_TypescriptAndFailClosed(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:   []string{testUserAlice},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			},
		},
	})

	auditDir := filepath.Join(t.TempDir(), "ts-recordings")
	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.Audit = AuditConfig{
			Enabled:          true,
			Dir:              auditDir,
			Format:           AuditFormatTypescript,
			UsernameAsSubdir: true,
		}
	})

	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if _, err := sess.CombinedOutput("ts-test"); err != nil {
		t.Fatalf("exec ts-test: %v", err)
	}
	_ = client.Close()
	time.Sleep(50 * time.Millisecond)

	matches, err := filepath.Glob(filepath.Join(auditDir, testUserAlice, "*.typescript"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 typescript file, got %v (err=%v)", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatalf("read typescript: %v", err)
	}
	if !strings.Contains(string(raw), "Script started on ") || !strings.Contains(string(raw), "ok:ts-test") {
		t.Fatalf("unexpected typescript content: %q", string(raw))
	}

	// Replace alice subdir with a regular file to trigger audit OpenSession error -> must fail closed!
	if err := os.RemoveAll(filepath.Join(auditDir, testUserAlice)); err != nil {
		t.Fatalf("remove alice dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(auditDir, testUserAlice), []byte("blocker"), 0o600); err != nil {
		t.Fatalf("write blocker file: %v", err)
	}
	client2, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy 2: %v", err)
	}
	defer func() { _ = client2.Close() }()
	if _, err := client2.NewSession(); err == nil {
		t.Fatal("expected session channel to be rejected fail-closed when audit recording fails")
	}
}

func TestProxyMetrics_LowCardinality(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:   []string{testUserAlice},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			},
		},
	})

	srv := startTestProxy(t, env, nil)
	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	_ = client.Close()

	resp, err := http.Get(fmt.Sprintf("http://%s/metrics", srv.MetricsAddr()))
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatalf("read /metrics: %v", err)
	}
	text := string(body)

	for _, metric := range []string{
		"sshgw_proxy_active_connections",
		"sshgw_proxy_active_sessions",
		"sshgw_proxy_connections_total",
		"sshgw_proxy_auth_total",
		"sshgw_proxy_config_ready 1",
		"sshgw_proxy_config_routes 1",
		"sshgw_proxy_config_shards 1",
		"sshgw_proxy_idle_timeouts_total",
		"sshgw_proxy_revoked_sessions_total",
		"sshgw_proxy_handshake_duration_seconds",
	} {
		if !strings.Contains(text, metric) {
			t.Fatalf("expected metric %q in /metrics output:\n%s", metric, text)
		}
	}
	if strings.Contains(text, testLoopbackIP) {
		t.Fatalf("metrics output must not contain client IP labels:\n%s", text)
	}
}

func TestProxyEndToEnd_FailToBanAndHostKeyReload(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)
	wrongKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			{
				Usernames:   []string{testUserAlice},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			},
		},
	})

	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.ConfigPollInterval = time.Hour
		c.SecretPollInterval = time.Hour
		c.ProxyProtocol = ProxyProtocolConfig{
			Enabled:           true,
			AllowedPrefixes:   []netip.Prefix{netip.MustParsePrefix(testLoopbackCIDR)},
			ReadHeaderTimeout: 300 * time.Millisecond,
		}
		c.FailToBan = FailToBanConfig{
			Enabled:     true,
			MaxFailures: 2,
			BanDuration: time.Minute,
		}
	})

	attackerHdr := []byte("PROXY TCP4 198.51.100.10 10.0.0.1 45000 2222\r\n")
	attackerIP := netip.MustParseAddr("198.51.100.10")

	// Handshake-only errors (e.g. port scans or client disconnects before auth)
	// must NOT count toward FailToBan.
	for range 3 {
		raw, err := net.DialTimeout("tcp", srv.Addr(), 2*time.Second)
		if err != nil {
			t.Fatalf("dial for handshake probe: %v", err)
		}
		_, _ = raw.Write(attackerHdr)
		_, _ = raw.Write([]byte("SSH-2.0-scanner\r\n"))
		_ = raw.Close()
	}
	probeDeadline := time.Now().Add(2 * time.Second)
	for {
		resp, err := http.Get(fmt.Sprintf("http://%s/metrics", srv.MetricsAddr()))
		if err == nil {
			b, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if strings.Contains(string(b), `sshgw_proxy_auth_total{result="handshake_error"} 3`) {
				break
			}
		}
		if time.Now().After(probeDeadline) {
			t.Fatal("timed out waiting for handshake_error metrics")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !srv.failToBan.Allow(attackerIP) {
		t.Fatal("handshake_error probes must not trigger FailToBan")
	}

	for range 2 {
		cli, err := dialWithProxyHeader(srv.Addr(), testUserAlice, env.gwHostKey.pub, wrongKey.signer, attackerHdr)
		if err == nil {
			_ = cli.Close()
			t.Fatal("expected wrong key to fail")
		}
	}
	// Under -race load, the client can see EOF before the server's post-handshake
	// RecordFailure finishes on the 2nd connection; wait briefly for the ban.
	banDeadline := time.Now().Add(2 * time.Second)
	for srv.failToBan.Allow(attackerIP) {
		if time.Now().After(banDeadline) {
			t.Fatal("timed out waiting for fail-to-ban to record 2nd failure")
		}
		time.Sleep(5 * time.Millisecond)
	}
	// 3rd attempt even with the RIGHT key from the banned IP must be rejected pre-handshake!
	if cli, err := dialWithProxyHeader(srv.Addr(), testUserAlice, env.gwHostKey.pub, aliceKey.signer, attackerHdr); err == nil {
		_ = cli.Close()
		t.Fatal("expected banned IP to be rejected even with valid key")
	}

	// Verify failtoban_denied counter incremented in /metrics.
	resp, err := http.Get(fmt.Sprintf("http://%s/metrics", srv.MetricsAddr()))
	if err != nil {
		t.Fatalf("GET /metrics: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), `sshgw_proxy_connections_total{result="failtoban_denied"} 1`) {
		t.Fatalf("expected failtoban_denied metric, got:\n%s", string(body))
	}

	// Host key hot-reload from a different non-banned IP.
	newGWHost := genEd25519Key(t)
	if err := os.WriteFile(filepath.Join(env.hostKeyDir, "ssh_host_ed25519_key"), newGWHost.privPEM, 0o600); err != nil {
		t.Fatalf("write rotated gateway host key: %v", err)
	}
	srv.Store().ReloadHostKeys()

	goodHdr := []byte("PROXY TCP4 198.51.100.20 10.0.0.1 45001 2222\r\n")
	cli, err := dialWithProxyHeader(srv.Addr(), testUserAlice, newGWHost.pub, aliceKey.signer, goodHdr)
	if err != nil {
		t.Fatalf("expected connection with rotated gateway host key to succeed: %v", err)
	}
	_ = cli.Close()
}

type hookSigner struct {
	ssh.Signer
	onSign func()
}

func (h hookSigner) Sign(r io.Reader, data []byte) (*ssh.Signature, error) {
	if h.onSign != nil {
		h.onSign()
	}
	return h.Signer.Sign(r, data)
}

func TestProxyAuth_MultiKeyAndMidHandshakeRevocation(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)
	wrongKey := genEd25519Key(t)

	writeAlice := func() {
		env.writeSingleShard(t, sshgateway.Plan{
			Routes: []sshgateway.RouteEntry{{
				Usernames:   []string{testUserAlice},
				Backend:     backend.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			}},
		})
	}
	writeAlice()

	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.ConfigPollInterval = time.Hour
		c.SecretPollInterval = time.Hour
		c.ProxyProtocol = ProxyProtocolConfig{
			Enabled:           true,
			AllowedPrefixes:   []netip.Prefix{netip.MustParsePrefix(testLoopbackCIDR)},
			ReadHeaderTimeout: 300 * time.Millisecond,
		}
		c.FailToBan = FailToBanConfig{
			Enabled:     true,
			MaxFailures: 2,
			BanDuration: time.Minute,
		}
	})

	// 1. Multi-key offer (wrongKey then aliceKey) succeeds and resets FailToBan streak.
	hdr := []byte("PROXY TCP4 198.51.100.31 10.0.0.1 46001 2222\r\n")
	if c, err := dialWithProxyHeader(srv.Addr(), testUserAlice, env.gwHostKey.pub, wrongKey.signer, hdr); err == nil {
		_ = c.Close()
		t.Fatal("expected wrongKey to fail")
	}
	raw, err := net.DialTimeout("tcp", srv.Addr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	if _, err := raw.Write(hdr); err != nil {
		_ = raw.Close()
		t.Fatalf("write proxy header: %v", err)
	}
	cConn, chans, reqs, err := ssh.NewClientConn(raw, srv.Addr(), &ssh.ClientConfig{
		User:            testUserAlice,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(wrongKey.signer, aliceKey.signer)},
		HostKeyCallback: ssh.FixedHostKey(env.gwHostKey.pub),
		Timeout:         3 * time.Second,
	})
	if err != nil {
		_ = raw.Close()
		t.Fatalf("multi-key auth failed: %v", err)
	}
	_ = ssh.NewClient(cConn, chans, reqs).Close()

	// Another single wrongKey attempt must NOT trigger ban because previous success reset failure count.
	if c, err := dialWithProxyHeader(srv.Addr(), testUserAlice, env.gwHostKey.pub, wrongKey.signer, hdr); err == nil {
		_ = c.Close()
		t.Fatal("expected second wrongKey to fail")
	}
	if c, err := dialWithProxyHeader(srv.Addr(), testUserAlice, env.gwHostKey.pub, aliceKey.signer, hdr); err != nil {
		t.Fatalf("expected IP not banned after success reset, got: %v", err)
	} else {
		_ = c.Close()
	}

	// 2. Mid-handshake revocation: aliceKey passes initial publickey probe, then alice is removed
	//    before signing -> post-auth re-verification must reject fail-closed despite x/crypto/ssh pubKeyCache.
	var revoked atomic.Bool
	revokingSigner := hookSigner{
		Signer: aliceKey.signer,
		onSign: func() {
			revoked.Store(true)
			env.writeSingleShard(t, sshgateway.Plan{})
			srv.Store().ReloadConfig()
		},
	}
	hdrRevoke := []byte("PROXY TCP4 198.51.100.32 10.0.0.1 46002 2222\r\n")
	if cli, err := dialWithProxyHeader(srv.Addr(), testUserAlice, env.gwHostKey.pub, revokingSigner, hdrRevoke); err == nil {
		defer func() { _ = cli.Close() }()
		if _, sessErr := cli.NewSession(); sessErr == nil {
			t.Fatal("expected mid-handshake revoked user to fail post-auth re-verification")
		}
	}
	if !revoked.Load() {
		t.Fatal("expected hookSigner.Sign to be invoked during public-key auth")
	}
}

func TestGuards_DynamicShardingAtSmallCap(t *testing.T) {
	// Verify dynamic power-of-two sharding keeps >= 16 slots/shard at small MaxTrackedIPs.
	for _, tc := range []struct {
		maxIPs int
		want   int
	}{
		{4, 1},
		{16, 1},
		{32, 2},
		{64, 4},
		{128, 8},
		{512, 32},
		{1024, 64},
		{8192, 64},
	} {
		if got := guardShardCount(tc.maxIPs); got != tc.want {
			t.Fatalf("guardShardCount(%d) = %d, want %d", tc.maxIPs, got, tc.want)
		}
	}

	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)

	// At CRD minimum MaxTrackedIPs=64 (4 shards x 16 slots), throttled/banned IPs must survive
	// a burst of 1-shot scanner IPs without direct-mapped birthday-collision eviction.
	rl64 := NewRateLimiter(func() time.Time { return now })
	rl64.Configure(&sshgateway.CompiledRateLimit{
		MaxConnections: 2,
		WindowSeconds:  60,
		MaxTrackedIPs:  64,
	})
	attacker := netip.MustParseAddr("198.51.100.200")
	if !rl64.Allow(attacker) {
		t.Fatal("1st connection from attacker should be allowed")
	}
	if !rl64.Allow(attacker) {
		t.Fatal("2nd connection from attacker should be allowed")
	}
	if rl64.Allow(attacker) {
		t.Fatal("attacker should be throttled after 2 connections")
	}
	for i := range 30 {
		_ = rl64.Allow(netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}))
	}
	if rl64.Len() > 64 {
		t.Fatalf("RateLimiter(64) exceeded cap: %d", rl64.Len())
	}
	if rl64.Allow(attacker) {
		t.Fatal("throttled attacker was prematurely evicted at MaxTrackedIPs=64")
	}

	ftb64 := NewFailToBan(FailToBanConfig{
		Enabled:       true,
		MaxFailures:   2,
		BanDuration:   10 * time.Minute,
		MaxTrackedIPs: 64,
	}, quietLogger(), func() time.Time { return now })
	ftb64.RecordFailure(attacker)
	ftb64.RecordFailure(attacker)
	if ftb64.Allow(attacker) {
		t.Fatal("attacker should be banned")
	}
	for i := range 30 {
		ftb64.RecordFailure(netip.AddrFrom4([4]byte{203, 0, 113, byte(i + 1)}))
	}
	if ftb64.Len() > 64 {
		t.Fatalf("FailToBan(64) exceeded cap: %d", ftb64.Len())
	}
	if ftb64.Allow(attacker) {
		t.Fatal("banned attacker was prematurely evicted at MaxTrackedIPs=64")
	}
}

func TestGuards_SaturatedRateLimitEvictionAndUnauthPerIP(t *testing.T) {
	now := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(func() time.Time { return now })
	rl.Configure(&sshgateway.CompiledRateLimit{
		MaxConnections: 2,
		WindowSeconds:  60,
		MaxTrackedIPs:  128,
	})
	// Saturate every shard with throttled entries, then flood additional IPs.
	for i := range 256 {
		ip := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		_ = rl.Allow(ip)
		_ = rl.Allow(ip)
		_ = rl.Allow(ip)
	}
	for i := range 256 {
		_ = rl.Allow(netip.AddrFrom4([4]byte{198, 19, byte(i >> 8), byte(i)}))
	}
	if rl.Len() > 128 {
		t.Fatalf("saturated RateLimiter exceeded MaxTrackedIPs=128: got %d", rl.Len())
	}

	ul := NewUnauthLimiter(2)
	ipA := netip.MustParseAddr("198.51.100.40")
	ipB := netip.MustParseAddr("198.51.100.41")
	v6A := netip.MustParseAddr("2001:db8:42:1::1")
	v6B := netip.MustParseAddr("2001:db8:42:1::99")
	loop := netip.MustParseAddr(testLoopbackIP)
	loopV6 := netip.MustParseAddr("::1")

	for range 2 {
		if !ul.Acquire(loop) {
			t.Fatal("first two loopback acquires should succeed")
		}
	}
	if ul.Acquire(loop) {
		t.Fatal("3rd concurrent loopback acquire must be rejected")
	}
	ul.Release(loop)
	if !ul.Acquire(loop) {
		t.Fatal("loopback acquire after Release should succeed")
	}
	for range 2 {
		if !ul.Acquire(loopV6) {
			t.Fatal("IPv6 loopback ::1 must allow up to limit in UnauthLimiter")
		}
	}
	if ul.Acquire(loopV6) {
		t.Fatal("IPv6 loopback ::1 must be enforced by UnauthLimiter")
	}
	if !ul.Acquire(ipA) {
		t.Fatal("1st acquire for ipA should succeed")
	}
	if !ul.Acquire(ipA) {
		t.Fatal("2nd acquire for ipA should succeed")
	}
	if ul.Acquire(ipA) {
		t.Fatal("3rd concurrent acquire for ipA should be rejected")
	}
	if !ul.Acquire(ipB) {
		t.Fatal("distinct ipB should not be blocked by ipA")
	}
	ul.Release(ipA)
	if !ul.Acquire(ipA) {
		t.Fatal("acquire after Release should succeed")
	}
	if !ul.Acquire(v6A) || !ul.Acquire(v6B) || ul.Acquire(v6A) {
		t.Fatal("IPv6 addresses in same /64 must share UnauthLimiter bucket")
	}
}

func TestProxyProtocol_StrictFailClosedAndPipelines(t *testing.T) {
	cfg := ProxyProtocolConfig{
		Enabled:           true,
		AllowedPrefixes:   []netip.Prefix{netip.MustParsePrefix(testLoopbackCIDR)},
		ReadHeaderTimeout: 300 * time.Millisecond,
	}
	runUnwrap := func(payload []byte) (net.Conn, []byte, error) {
		cli, srv := net.Pipe()
		release := make(chan struct{})
		writerDone := make(chan struct{})
		go func() {
			defer close(writerDone)
			_, _ = cli.Write(payload)
			<-release
			_ = cli.Close()
		}()
		wrappedPeer := &remoteAddrConn{
			Conn:       srv,
			remoteAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 54321},
		}
		unwrapped, err := unwrapProxyProtocolCompiled(wrappedPeer, compileProxyProtocol(cfg))
		if err != nil {
			_ = srv.Close()
			close(release)
			<-writerDone
			return nil, nil, err
		}
		close(release)
		tail, _ := io.ReadAll(unwrapped)
		_ = unwrapped.Close()
		<-writerDone
		return unwrapped, tail, nil
	}

	// Build rejected v2 headers: LOCAL (0x20), AF_UNSPEC (0x00), DGRAM (0x12), oversized extLen (4097).
	makeV2 := func(verCmd, famProto byte, extLen uint16, body []byte) []byte {
		var buf bytes.Buffer
		buf.Write(proxyV2Sig)
		buf.WriteByte(verCmd)
		buf.WriteByte(famProto)
		var lb [2]byte
		binary.BigEndian.PutUint16(lb[:], extLen)
		buf.Write(lb[:])
		buf.Write(body)
		return buf.Bytes()
	}

	rejected := []struct {
		name string
		raw  []byte
	}{
		{"v1_unknown", []byte("PROXY UNKNOWN\r\n")},
		{"v1_bare_cr", []byte("PROXY TCP4 10.0.0.1\r 10.0.0.2 1234 22\r\n")},
		{"v1_lf_only", []byte("PROXY TCP4 10.0.0.1 10.0.0.2 1234 22\n")},
		{"v2_local", makeV2(0x20, 0x00, 0, nil)},
		{"v2_af_unspec", makeV2(0x21, 0x00, 0, nil)},
		{"v2_dgram_non_stream", makeV2(0x21, 0x12, 12, make([]byte, 12))},
		{"v2_oversized_extlen", makeV2(0x21, 0x11, proxyV2MaxExtLen+1, nil)},
	}
	for _, tc := range rejected {
		t.Run(tc.name, func(t *testing.T) {
			if c, _, err := runUnwrap(tc.raw); err == nil {
				t.Fatalf("expected %s rejected fail-closed, got addr=%v", tc.name, c.RemoteAddr())
			}
		})
	}

	// v2 IPv4 with trailing 16-byte TLV + pipelined SSH banner must drain TLV and preserve banner.
	var addrAndTLV bytes.Buffer
	addrAndTLV.Write([]byte{203, 0, 113, 77, 10, 0, 0, 1})
	addrAndTLV.Write([]byte{0x9c, 0x40, 0x08, 0xae}) // ports 40000 -> 2222
	addrAndTLV.Write(bytes.Repeat([]byte{0xEE}, 16))
	pipelined := append(makeV2(0x21, 0x11, 28, addrAndTLV.Bytes()), []byte("SSH-2.0-client\r\n")...)
	c, tail, err := runUnwrap(pipelined)
	if err != nil {
		t.Fatalf("v2 with TLV + pipeline failed: %v", err)
	}
	if ip, ok := extractRemoteAddrIP(c.RemoteAddr()); !ok || ip.String() != "203.0.113.77" {
		t.Fatalf("extracted IP = %v, want 203.0.113.77", ip)
	}
	if string(tail) != "SSH-2.0-client\r\n" {
		t.Fatalf("pipelined tail = %q, want SSH-2.0-client\\r\\n", string(tail))
	}

	// v2 IPv6 carrying IPv4-mapped address must unmap cleanly to IPv4.
	v4Mapped := netip.MustParseAddr("::ffff:198.51.100.7").As16()
	c6, _, err := runUnwrap(buildProxyV2HeaderIPv6(v4Mapped, 41234))
	if err != nil {
		t.Fatalf("v2 4-in-6 failed: %v", err)
	}
	if ip, ok := extractRemoteAddrIP(c6.RemoteAddr()); !ok || !ip.Is4() || ip.String() != "198.51.100.7" {
		t.Fatalf("4-in-6 unmapped IP = %v (is4=%v), want 198.51.100.7", ip, ip.Is4())
	}
}

type failingAuditWriter struct {
	failAfter int
	writes    int
	err       error
}

func (w *failingAuditWriter) Write(p []byte) (int, error) {
	w.writes++
	if w.writes > w.failAfter {
		return 0, w.err
	}
	return len(p), nil
}

func (w *failingAuditWriter) Close() error { return nil }

type bufWriteCloser struct {
	bytes.Buffer
}

func (*bufWriteCloser) Close() error { return nil }

func TestProxySecurity_SessionHardeningAndAuditFailClosed(t *testing.T) {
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

	auditDir := filepath.Join(t.TempDir(), "stderr-audit")
	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.Audit = AuditConfig{
			Enabled:          true,
			Dir:              auditDir,
			Format:           AuditFormatAsciicast,
			UsernameAsSubdir: true,
		}
	})

	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = client.Close() }()

	// 1. Non-empty ExtraData on session channel open must be rejected with ssh.Prohibited.
	if _, _, err := client.OpenChannel(sshChannelSession, []byte("extra")); err == nil {
		t.Fatal("expected session open with non-empty ExtraData to be rejected")
	} else if openErr, ok := errors.AsType[*ssh.OpenChannelError](err); !ok || openErr.Reason != ssh.Prohibited {
		t.Fatalf("expected ssh.Prohibited, got %v", err)
	}

	// 2. Run echo-io to verify stderr is ALSO captured in asciicast audit logs with non-negative timestamps.
	sess, err := client.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	stdin, err := sess.StdinPipe()
	if err != nil {
		t.Fatalf("StdinPipe: %v", err)
	}
	if err := sess.Start(testCmdEchoIO); err != nil {
		t.Fatalf("Start echo-io: %v", err)
	}
	_, _ = stdin.Write([]byte("hi"))
	_ = stdin.Close()
	if err := sess.Wait(); err != nil {
		t.Fatalf("Wait echo-io: %v", err)
	}

	// 3. no-more-sessions@openssh.com rejects non-empty payload, accepts empty payload,
	//    and then locally blocks all subsequent session channel opens.
	if ok, _, err := client.SendRequest(sshReqNoMoreSessions, true, []byte("bad")); err != nil || ok {
		t.Fatalf("no-more-sessions with payload = (ok=%v, err=%v), want ok=false", ok, err)
	}
	if ok, _, err := client.SendRequest(sshReqNoMoreSessions, true, nil); err != nil || !ok {
		t.Fatalf("no-more-sessions empty payload = (ok=%v, err=%v), want ok=true", ok, err)
	}
	if _, _, err := client.OpenChannel(sshChannelSession, nil); err == nil {
		t.Fatal("expected session channel after no-more-sessions to be rejected")
	}

	_ = client.Close()
	time.Sleep(50 * time.Millisecond)

	matches, err := filepath.Glob(filepath.Join(auditDir, testUserAlice, "*.cast"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 .cast file, got %v (err=%v)", matches, err)
	}
	raw, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatalf("read cast: %v", err)
	}
	if !strings.Contains(string(raw), "out:hi") || !strings.Contains(string(raw), "err:warn") {
		t.Fatalf("expected both stdout and stderr in cast file:\n%s", string(raw))
	}
}

func TestSessionRecorder_FailClosedAndIndependentUTF8Tails(t *testing.T) {
	// 1. Deterministic ENOSPC fail-closed recorder & auditFirstWriter unit check.
	var errCount atomic.Int32
	fw := &failingAuditWriter{failAfter: 1, err: errors.New("no space left on device")}
	rec, err := newSessionRecorderWithMeta(AuditFormatAsciicast, fw, time.Now(), SessionMetadata{}, func(error) {
		errCount.Add(1)
	})
	if err != nil {
		t.Fatalf("newSessionRecorderWithMeta: %v", err)
	}
	rec.SetWindowSize(999999, 888888)
	if rec.width != maxTermDim || rec.height != maxTermDim {
		t.Fatalf("window dims not clamped: %dx%d", rec.width, rec.height)
	}
	var downstream bytes.Buffer
	afw := &auditFirstWriter{dst: &downstream, rec: rec}
	if _, err := afw.Write([]byte("secret-output")); err == nil {
		t.Fatal("expected auditFirstWriter to fail closed on ENOSPC")
	}
	if downstream.Len() != 0 {
		t.Fatalf("downstream received %d un-audited bytes after audit write failure", downstream.Len())
	}
	if rec.WriteError() == nil || errCount.Load() != 1 {
		t.Fatalf("expected WriteError set and callback fired once, count=%d err=%v", errCount.Load(), rec.WriteError())
	}

	// 2. Independent stdout/stderr UTF-8 pending tails must not splice interleaved split runes.
	var utf8Buf bufWriteCloser
	utf8Rec, err := newSessionRecorderWithMeta(AuditFormatAsciicast, &utf8Buf, time.Now(), SessionMetadata{}, nil)
	if err != nil {
		t.Fatalf("newSessionRecorderWithMeta(utf8): %v", err)
	}
	ni := []byte("你")
	hao := []byte("好")
	if _, err := utf8Rec.Write(ni[:1]); err != nil {
		t.Fatalf("stdout part 1: %v", err)
	}
	if _, err := utf8Rec.WriteStderr(hao[:2]); err != nil {
		t.Fatalf("stderr part 1: %v", err)
	}
	if _, err := utf8Rec.Write(ni[1:]); err != nil {
		t.Fatalf("stdout part 2: %v", err)
	}
	if _, err := utf8Rec.WriteStderr(hao[2:]); err != nil {
		t.Fatalf("stderr part 2: %v", err)
	}
	if err := utf8Rec.Close(); err != nil {
		t.Fatalf("close utf8Rec: %v", err)
	}
	castText := utf8Buf.String()
	if !strings.Contains(castText, "你") || !strings.Contains(castText, "好") || strings.Contains(castText, `\ufffd`) {
		t.Fatalf("interleaved stdout/stderr UTF-8 was spliced:\n%s", castText)
	}
}

func TestStoreHardening_PubSkipCrossShardDupSecretGraceAndReadyz(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	// Place a companion .pub file alongside the private host key -> ReloadHostKeys must skip it cleanly.
	if err := os.WriteFile(filepath.Join(env.hostKeyDir, "ssh_host_ed25519_key.pub"),
		[]byte(env.gwHostKey.pubLine+"\n"), 0o600); err != nil {
		t.Fatalf("write .pub hostkey: %v", err)
	}

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{{
			Usernames:   []string{testUserAlice},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{aliceKey.wireB64},
			HostKeyLine: backendHost.pubLine,
		}},
	})

	now := time.Now()
	var nowMu sync.Mutex
	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.ConfigPollInterval = time.Hour
		c.SecretPollInterval = time.Hour
		c.ShardSyncGrace = 2 * time.Second
		c.SecretSyncGrace = 2 * time.Second
	})
	srv.Store().SetNow(func() time.Time {
		nowMu.Lock()
		defer nowMu.Unlock()
		return now
	})
	srv.Store().ReloadHostKeys()
	if ready, reason := srv.Ready(); !ready {
		t.Fatalf("expected Ready=true with companion .pub file, got false: %s", reason)
	}

	// Cross-shard duplicate username across routes-00.dat and routes-01.dat must fail closed after ShardSyncGrace.
	dupRoute := []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     backend.Addr(),
		BackendUser: testBackendUser,
		WireKeysB64: []string{aliceKey.wireB64},
		HostKeyLine: backendHost.pubLine,
	}}
	s0, err := sshgateway.MarshalShard(0, 2, sshgateway.ShardOptions{}, dupRoute)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := sshgateway.MarshalShard(1, 2, sshgateway.ShardOptions{}, dupRoute)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(env.configDir, sshgateway.RouteShardFileName(0)), s0, 0o600)
	_ = os.WriteFile(filepath.Join(env.configDir, sshgateway.RouteShardFileName(1)), s1, 0o600)
	srv.Store().ReloadConfig()
	nowMu.Lock()
	now = now.Add(3 * time.Second)
	nowMu.Unlock()
	srv.Store().ReloadConfig()
	if srv.Store().Snapshot() != nil {
		t.Fatal("expected cross-shard duplicate username to fail closed after grace window")
	}

	// Restore valid single shard, then remove identity key -> LKG preserved within SecretSyncGrace,
	// fails closed after grace expiry, and /readyz body must NOT leak internal filesystem paths.
	_ = os.Remove(filepath.Join(env.configDir, sshgateway.RouteShardFileName(1)))
	env.writeSingleShard(t, sshgateway.Plan{Routes: dupRoute})
	srv.Store().ReloadConfig()
	if ready, reason := srv.Ready(); !ready {
		t.Fatalf("expected recovery to Ready=true, got: %s", reason)
	}

	if err := os.Remove(env.idKeyPath); err != nil {
		t.Fatal(err)
	}
	srv.Store().ReloadIdentity()
	if ready, reason := srv.Ready(); !ready {
		t.Fatalf("expected identity LKG preserved during SecretSyncGrace, got: %s", reason)
	}
	nowMu.Lock()
	now = now.Add(3 * time.Second)
	nowMu.Unlock()
	srv.Store().ReloadIdentity()
	if ready, _ := srv.Ready(); ready {
		t.Fatal("expected Ready=false after SecretSyncGrace expired")
	}

	resp, err := http.Get("http://" + srv.ProbeAddr() + "/readyz")
	if err != nil {
		t.Fatalf("GET /readyz: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("/readyz status = %d, want 503", resp.StatusCode)
	}
	if strings.TrimSpace(string(body)) != "not ready" || strings.Contains(string(body), env.idKeyPath) {
		t.Fatalf("/readyz body = %q, want static \"not ready\" without internal paths", string(body))
	}

	// Oversized identity key (> MaxPrivateKeyPEMBytes) must fail closed immediately without grace.
	if err := os.WriteFile(env.idKeyPath, env.identity.privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	srv.Store().ReloadIdentity()
	if ready, reason := srv.Ready(); !ready {
		t.Fatalf("expected identity reload recovery, got: %s", reason)
	}
	oversized := bytes.Repeat([]byte("A"), sshgateway.MaxPrivateKeyPEMBytes+16)
	if err := os.WriteFile(env.idKeyPath, oversized, 0o600); err != nil {
		t.Fatal(err)
	}
	srv.Store().ReloadIdentity()
	if ready, _ := srv.Ready(); ready {
		t.Fatal("expected oversized identity key to fail closed immediately")
	}
}

func TestProxyShutdown_CancelsInFlightUpstreamDial(t *testing.T) {
	env := newTestEnv(t)
	aliceKey := genEd25519Key(t)
	backendHost := genEd25519Key(t)

	// Blackhole TCP listener accepts connections and never sends an SSH banner.
	blackhole, err := net.Listen("tcp", testListenAddr)
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan struct{}, 1)
	var bhMu sync.Mutex
	var bhConns []net.Conn
	go func() {
		for {
			c, acceptErr := blackhole.Accept()
			if acceptErr != nil {
				return
			}
			bhMu.Lock()
			bhConns = append(bhConns, c)
			bhMu.Unlock()
			select {
			case accepted <- struct{}{}:
			default:
			}
		}
	}()
	t.Cleanup(func() {
		_ = blackhole.Close()
		bhMu.Lock()
		for _, c := range bhConns {
			_ = c.Close()
		}
		bhMu.Unlock()
	})

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{{
			Usernames:   []string{testUserAlice},
			Backend:     blackhole.Addr().String(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{aliceKey.wireB64},
			HostKeyLine: backendHost.pubLine,
		}},
	})

	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.UpstreamDialTimeout = 30 * time.Second
		c.ShutdownDrainTimeout = 5 * time.Second
	})

	cli, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = cli.Close() }()

	select {
	case <-accepted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for proxy to dial blackhole upstream")
	}

	start := time.Now()
	shutCtx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Fatalf("Shutdown blocked %s on blackholed upstream dial, want rapid hard cancellation", elapsed)
	}
}
