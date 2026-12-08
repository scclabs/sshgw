package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestKeyFingerprintAndTypeInLogsAndAudit(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	keyA := genEd25519Key(t)
	keyB := genEd25519Key(t)
	wantFP := ssh.FingerprintSHA256(keyB.pub)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{{
			Usernames:   []string{testUserAlice},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{keyA.wireB64, keyB.wireB64},
			HostKeyLine: backendHost.pubLine,
		}},
	})

	for _, format := range []string{AuditFormatAsciicast, AuditFormatTypescript} {
		t.Run(format, func(t *testing.T) {
			auditDir := t.TempDir()
			var logBuf lockedBuffer
			srv := startTestProxy(t, env, func(cfg *ServerConfig) {
				cfg.Logger = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
				cfg.Audit = AuditConfig{
					Enabled:          true,
					Dir:              auditDir,
					Format:           format,
					GatewaySubdir:    "main",
					UsernameAsSubdir: true,
				}
			})

			client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(keyB.signer))
			if err != nil {
				t.Fatalf("dialProxyClient: %v", err)
			}
			sess, err := client.NewSession()
			if err != nil {
				t.Fatalf("NewSession: %v", err)
			}
			if _, err := sess.CombinedOutput("hello-audit"); err != nil {
				t.Fatalf("CombinedOutput: %v", err)
			}
			_ = sess.Close()
			_ = client.Close()

			// Verify JSON log contains exact keyFingerprint and keyType for key B.
			logs := logBuf.String()
			if !strings.Contains(logs, `"msg":"Established proxied SSH session"`) {
				t.Fatalf("missing session establish log: %s", logs)
			}
			if !strings.Contains(logs, `"keyFingerprint":"`+wantFP+`"`) {
				t.Fatalf("log missing expected keyFingerprint %s:\n%s", wantFP, logs)
			}
			if !strings.Contains(logs, `"keyType":"ssh-ed25519"`) {
				t.Fatalf("log missing expected keyType:\n%s", logs)
			}

			// Verify audit file header contains keyFingerprint and keyType.
			entries, err := os.ReadDir(filepath.Join(auditDir, "main", testUserAlice))
			if err != nil || len(entries) == 0 {
				t.Fatalf("expected audit recording file, err=%v entries=%d", err, len(entries))
			}
			raw, err := os.ReadFile(filepath.Join(auditDir, "main", testUserAlice, entries[0].Name()))
			if err != nil {
				t.Fatalf("read audit file: %v", err)
			}
			firstLine, _, _ := strings.Cut(string(raw), "\n")
			if format == AuditFormatAsciicast {
				var hdr struct {
					Env map[string]string `json:"env"`
				}
				if err := json.Unmarshal([]byte(firstLine), &hdr); err != nil {
					t.Fatalf("unmarshal asciicast header %q: %v", firstLine, err)
				}
				if hdr.Env["SSHGW_KEY_FINGERPRINT"] != wantFP {
					t.Fatalf("SSHGW_KEY_FINGERPRINT = %q, want %q", hdr.Env["SSHGW_KEY_FINGERPRINT"], wantFP)
				}
				if hdr.Env["SSHGW_KEY_TYPE"] != ssh.KeyAlgoED25519 {
					t.Fatalf("SSHGW_KEY_TYPE = %q, want %q", hdr.Env["SSHGW_KEY_TYPE"], ssh.KeyAlgoED25519)
				}
			} else {
				content := string(raw)
				if !strings.Contains(content, "key_fp="+wantFP) || !strings.Contains(content, "key_type=ssh-ed25519") {
					t.Fatalf("typescript header missing key_fp/key_type:\n%s", content)
				}
			}
		})
	}
}

func TestProxyEnforcesRequireHardwareKeyFailClosed(t *testing.T) {
	softKey := genEd25519Key(t)
	_, hkLine, err := sshgateway.GenerateEd25519()
	if err != nil {
		t.Fatalf("GenerateEd25519: %v", err)
	}
	wireKey := softKey.pub.Marshal()
	keyDigest := sha256.Sum256(wireKey)

	raw, err := sshgateway.MarshalBinaryShard(0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:          []string{testUserAlice},
		Backend:            "10.0.0.10:22",
		BackendUser:        "app",
		WireKeysB64:        []string{base64.StdEncoding.EncodeToString(wireKey)},
		HostKeyLine:        hkLine,
		RequireHardwareKey: true,
	}})
	if err != nil {
		t.Fatalf("MarshalBinaryShard: %v", err)
	}
	bs, err := sshgateway.OpenBinaryShard(raw)
	if err != nil {
		t.Fatalf("OpenBinaryShard: %v", err)
	}
	snap := &RouteSnapshot{BinaryShards: []*sshgateway.BinaryShard{bs}}
	_, _, reason, evalErr := authorizeBinarySnapshotAttempt(
		snap, testUserAlice, netip.MustParseAddr("192.0.2.10"), keyDigest, wireKey, time.Now().Unix(),
	)
	if evalErr == nil || reason != authResultHardwareKeyRequired {
		t.Fatalf("authorizeBinarySnapshotAttempt = (%q, %v), want (%q, error)", reason, evalErr, authResultHardwareKeyRequired)
	}
}

func TestProxyMaxSessionDurationTerminatesActiveSession(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	clientKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{{
			Usernames:   []string{testUserAlice},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{clientKey.wireB64},
			HostKeyLine: backendHost.pubLine,
		}},
	})

	var logBuf lockedBuffer
	srv := startTestProxy(t, env, func(cfg *ServerConfig) {
		cfg.Logger = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
		cfg.MaxSessionDuration = 1 * time.Second
	})

	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(clientKey.signer))
	if err != nil {
		t.Fatalf("dialProxyClient: %v", err)
	}
	defer func() { _ = client.Close() }()

	done := make(chan error, 1)
	go func() {
		done <- client.Wait()
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatalf("session was not closed after MaxSessionDuration; logs:\n%s", logBuf.String())
	}

	if got := srv.metrics.MaxSessionDurationTimeouts.Value(); got < 1 {
		t.Fatalf("MaxSessionDurationTimeouts = %v, want >= 1", got)
	}
	if !strings.Contains(logBuf.String(), "Closing active SSH connection after reaching maximum session duration") {
		t.Fatalf("missing maxSessionDuration close log:\n%s", logBuf.String())
	}
}

func TestProxyMaxConcurrentSessionsPerUser(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	clientKey := genEd25519Key(t)

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{{
			Usernames:   []string{testUserAlice},
			Backend:     backend.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{clientKey.wireB64},
			HostKeyLine: backendHost.pubLine,
		}},
	})

	var logBuf lockedBuffer
	srv := startTestProxy(t, env, func(cfg *ServerConfig) {
		cfg.Logger = slog.New(slog.NewJSONHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
		cfg.MaxConcurrentSessionsPerUser = 1
	})

	// First connection succeeds and stays open.
	c1, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(clientKey.signer))
	if err != nil {
		t.Fatalf("first dialProxyClient: %v", err)
	}
	s1, err := c1.NewSession()
	if err != nil {
		t.Fatalf("first NewSession: %v", err)
	}
	if _, err := s1.CombinedOutput("ping"); err != nil {
		t.Fatalf("first CombinedOutput: %v", err)
	}
	_ = s1.Close()

	// Second concurrent connection for alice is rejected after auth.
	c2, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(clientKey.signer))
	if err == nil {
		waitCh := make(chan error, 1)
		go func() { waitCh <- c2.Wait() }()
		select {
		case <-waitCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("second concurrent connection for alice was not closed")
		}
		_ = c2.Close()
	}

	deadline := time.Now().Add(2 * time.Second)
	for srv.metrics.UserSessionLimitRejects.Value() < 1 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if got := srv.metrics.UserSessionLimitRejects.Value(); got < 1 {
		t.Fatalf("UserSessionLimitRejects = %v, want >= 1", got)
	}

	// Close first connection; a subsequent connection for alice must succeed.
	_ = c1.Close()
	deadline = time.Now().Add(2 * time.Second)
	for srv.metrics.ActiveSessions.Value() > 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}

	c3, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(clientKey.signer))
	if err != nil {
		t.Fatalf("third dialProxyClient after closing c1: %v", err)
	}
	s3, err := c3.NewSession()
	if err != nil {
		t.Fatalf("third NewSession: %v", err)
	}
	if _, err := s3.CombinedOutput("ping-after-close"); err != nil {
		t.Fatalf("third CombinedOutput: %v", err)
	}
	_ = s3.Close()
	_ = c3.Close()
}

func TestCLIFlagsMaxSessionDurationAndMaxConcurrentSessionsPerUser(t *testing.T) {
	cfg, _, err := ParseCLIArgs([]string{
		"--max-session-duration", "8h",
		"--max-concurrent-sessions-per-user", "4",
	}, nil)
	if err != nil {
		t.Fatalf("ParseCLIArgs valid flags: %v", err)
	}
	if cfg.MaxSessionDuration != 8*time.Hour || cfg.MaxConcurrentSessionsPerUser != 4 {
		t.Fatalf("got (%v, %d), want (8h, 4)", cfg.MaxSessionDuration, cfg.MaxConcurrentSessionsPerUser)
	}
	if _, _, err := ParseCLIArgs([]string{"--max-session-duration", "-1m"}, nil); err == nil {
		t.Fatalf("expected error for negative --max-session-duration")
	}
	if _, _, err := ParseCLIArgs([]string{"--max-concurrent-sessions-per-user", "-1"}, nil); err == nil {
		t.Fatalf("expected error for negative --max-concurrent-sessions-per-user")
	}
}
