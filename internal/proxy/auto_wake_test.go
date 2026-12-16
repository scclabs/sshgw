package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const testWakeTarget = "team-a/mybox"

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
		WakeTarget:  testWakeTarget,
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
	if got := bs.WakeTarget(ref); got != testWakeTarget {
		t.Fatalf("BinaryShard.WakeTarget = %q, want %s", got, testWakeTarget)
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

	if err := srv.triggerAutoWake(testWakeTarget); err != nil {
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

func TestAutoWakeErrorParsingAndSanitization(t *testing.T) {
	t.Parallel()

	wakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusConflict)
		_, _ = w.Write([]byte(`{"namespace":"default","name":"box1","phase":"Stopped","message":"devbox was manually stopped;\n\x1b[31mstart it explicitly"}`))
	}))
	defer wakeSrv.Close()

	srv := &Server{
		cfg:     ServerConfig{AutoWakeURL: wakeSrv.URL, AutoWakeTimeout: 5 * time.Second},
		hardCtx: context.Background(),
		logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	err := srv.triggerAutoWake("default/box1")
	if err == nil {
		t.Fatal("triggerAutoWake expected error, got nil")
	}
	var awErr *autoWakeError
	if !errors.As(err, &awErr) {
		t.Fatalf("error type = %T, want *autoWakeError", err)
	}
	if awErr.StatusCode != http.StatusConflict {
		t.Fatalf("StatusCode = %d, want 409", awErr.StatusCode)
	}
	gotMsg := awErr.UserMessage()
	if strings.ContainsAny(gotMsg, "\r\n\x1b") {
		t.Fatalf("UserMessage contains control characters: %q", gotMsg)
	}
	if !strings.Contains(gotMsg, "devbox was manually stopped;") {
		t.Fatalf("UserMessage = %q, want manually stopped hint", gotMsg)
	}
}

func reserveFreeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", testListenAddr)
	if err != nil {
		t.Fatalf("reserveFreeAddr: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func startMockBackendAt(t *testing.T, addr string, identityPub ssh.PublicKey, hostKeys ...ssh.Signer) {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("listen mock backend at %s: %v", addr, err)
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
}

type autoWakeTestEnv struct {
	proxyAddr   string
	clientKey   testKeyPair
	proxyHost   testKeyPair
	backendHost testKeyPair
	identityKey testKeyPair
}

func startAutoWakeTestProxy(t *testing.T, backendAddr, wakeURL string) autoWakeTestEnv {
	t.Helper()
	te := newTestEnv(t)
	backendHost := genEd25519Key(t)
	clientKey := genEd25519Key(t)

	writeBinaryShardFile(t, te.configDir, 0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     backendAddr,
		BackendUser: testBackendUser,
		WireKeysB64: []string{clientKey.wireB64},
		HostKeyLine: backendHost.pubLine,
		WakeTarget:  testWakeTarget,
	}}, false)

	srv := startTestProxy(t, te, func(cfg *ServerConfig) {
		cfg.UpstreamDialTimeout = 400 * time.Millisecond
		cfg.AutoWakeURL = wakeURL
		cfg.AutoWakeToken = "wake-secret"
		cfg.AutoWakeTimeout = 5 * time.Second
	})

	return autoWakeTestEnv{
		proxyAddr:   srv.Addr(),
		clientKey:   clientKey,
		proxyHost:   te.gwHostKey,
		backendHost: backendHost,
		identityKey: te.identity,
	}
}

func dialAutoWakeSSHClient(t *testing.T, env autoWakeTestEnv) *ssh.Client {
	t.Helper()
	cli, err := ssh.Dial("tcp", env.proxyAddr, &ssh.ClientConfig{
		User:            testUserAlice,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(env.clientKey.signer)},
		HostKeyCallback: ssh.FixedHostKey(env.proxyHost.pub),
		Timeout:         5 * time.Second,
	})
	if err != nil {
		t.Fatalf("ssh.Dial: %v", err)
	}
	t.Cleanup(func() { _ = cli.Close() })
	return cli
}

func TestAutoWakeInteractiveShellStatusMessages(t *testing.T) {
	t.Parallel()

	backendAddr := reserveFreeAddr(t)
	var env autoWakeTestEnv
	var startOnce sync.Once
	wakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer wake-secret" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		startOnce.Do(func() {
			startMockBackendAt(t, backendAddr, env.identityKey.pub, env.backendHost.signer)
		})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ready":true}`))
	}))
	defer wakeSrv.Close()

	env = startAutoWakeTestProxy(t, backendAddr, wakeSrv.URL)
	cli := dialAutoWakeSSHClient(t, env)
	defer func() { _ = cli.Close() }()

	sess, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	var stdoutBuf, stderrBuf bytes.Buffer
	sess.Stdout = &stdoutBuf
	sess.Stderr = &stderrBuf

	if err := sess.RequestPty("xterm-256color", 24, 80, ssh.TerminalModes{}); err != nil {
		t.Fatalf("RequestPty: %v", err)
	}
	if err := sess.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}
	if err := sess.Wait(); err != nil {
		t.Fatalf("Wait: %v", err)
	}

	stderrStr := stderrBuf.String()
	if !strings.Contains(stderrStr, "[devbox] Instance team-a/mybox is stopped, waking up...\r\n") {
		t.Fatalf("stderr = %q, want waking up message with CRLF", stderrStr)
	}
	if !strings.Contains(stderrStr, "[devbox] Instance is ready, connecting...\r\n") {
		t.Fatalf("stderr = %q, want ready message with CRLF", stderrStr)
	}
	if !strings.Contains(stdoutBuf.String(), "你好世界") {
		t.Fatalf("stdout = %q, want backend shell output", stdoutBuf.String())
	}
}

func TestAutoWakeNonInteractiveExecSilentDuringWake(t *testing.T) {
	t.Parallel()

	backendAddr := reserveFreeAddr(t)
	var env autoWakeTestEnv
	var startOnce sync.Once
	wakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		startOnce.Do(func() {
			startMockBackendAt(t, backendAddr, env.identityKey.pub, env.backendHost.signer)
		})
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ready":true}`))
	}))
	defer wakeSrv.Close()

	env = startAutoWakeTestProxy(t, backendAddr, wakeSrv.URL)
	cli := dialAutoWakeSSHClient(t, env)
	defer func() { _ = cli.Close() }()

	sess, err := cli.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer func() { _ = sess.Close() }()

	var stdoutBuf, stderrBuf bytes.Buffer
	sess.Stdout = &stdoutBuf
	sess.Stderr = &stderrBuf

	if err := sess.Run("hello"); err != nil {
		t.Fatalf("Run(hello): %v", err)
	}
	if stderrBuf.Len() != 0 {
		t.Fatalf("non-interactive exec stderr = %q, want empty during successful wake", stderrBuf.String())
	}
	if stdoutBuf.String() != testExecHelloOutput {
		t.Fatalf("stdout = %q, want %q", stdoutBuf.String(), testExecHelloOutput)
	}
}

func TestAutoWakeFailurePrintsStatusToStderr(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name       string
		statusCode int
		body       string
		wantStderr string
	}{
		{
			name:       "manually stopped 409",
			statusCode: http.StatusConflict,
			body:       `{"namespace":"team-a","name":"mybox","phase":"Stopped","message":"devbox was manually stopped; start it explicitly to resume"}`,
			wantStderr: "[devbox] devbox was manually stopped; start it explicitly to resume\n",
		},
		{
			name:       "cooldown 503",
			statusCode: http.StatusServiceUnavailable,
			body:       `{"namespace":"team-a","name":"mybox","phase":"Stopped","message":"devbox recently stopped; retry auto-wake in 25s"}`,
			wantStderr: "[devbox] devbox recently stopped; retry auto-wake in 25s\n",
		},
		{
			name:       "auto-wake disabled 403",
			statusCode: http.StatusForbidden,
			body:       `{"namespace":"team-a","name":"mybox","phase":"Stopped","message":"auto-wake is disabled for this devbox"}`,
			wantStderr: "[devbox] auto-wake is disabled for this devbox\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			backendAddr := reserveFreeAddr(t)
			wakeSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tc.statusCode)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer wakeSrv.Close()

			env := startAutoWakeTestProxy(t, backendAddr, wakeSrv.URL)
			cli := dialAutoWakeSSHClient(t, env)

			sess, err := cli.NewSession()
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			defer func() { _ = sess.Close() }()

			var stdoutBuf, stderrBuf bytes.Buffer
			sess.Stdout = &stdoutBuf
			sess.Stderr = &stderrBuf

			err = sess.Run("echo should-not-run")
			var exitErr *ssh.ExitError
			if !errors.As(err, &exitErr) || exitErr.ExitStatus() != 1 {
				t.Fatalf("Run error = %v, want *ssh.ExitError with status 1", err)
			}
			if stdoutBuf.Len() != 0 {
				t.Fatalf("stdout = %q, want empty", stdoutBuf.String())
			}
			if stderrBuf.String() != tc.wantStderr {
				t.Fatalf("stderr = %q, want %q", stderrBuf.String(), tc.wantStderr)
			}
		})
	}
}
