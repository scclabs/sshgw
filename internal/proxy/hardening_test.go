package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	hardeningSecretEnvVal1     = "super-secret-env-token-9991"
	hardeningSecretEnvVal2     = "never-leak-db-password-8882"
	hardeningSecretEnvVal3     = "rejected-secret-value-7773"
	hardeningClientIP          = "10.1.2.3"
	hardeningUserBob           = "bob"
	hardeningUserCarol         = "carol"
	hardeningReqExec           = "exec"
	hardeningReqSubsystem      = "subsystem"
	hardeningReqEnv            = "env"
	hardeningSubsysSFTP        = "sftp"
	hardeningSubsysBad         = "badsub"
	hardeningCmdWhoami         = "whoami"
	hardeningEnvToken          = "MY_SECRET_TOKEN"
	hardeningEnvDBPass         = "DB_PASSWORD"
	hardeningTestBackend       = "10.0.0.10:22"
	hardeningLoopBackend       = "127.0.0.1:22"
	hardeningCastGlob          = "*.cast"
	hardeningTSGlob            = "*.typescript"
	hardeningAuditBackend      = "sshd.ns:22"
	hardeningAuditBackendUser  = "hardening-app"
	hardeningScriptStartedPref = "Script started on "
)

func TestStore_OnSnapshotChangeCallbacks(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	aliceKey := genEd25519Key(t)

	writeShard := func(users ...string) {
		entries := make([]sshgateway.RouteEntry, 0, len(users))
		for _, u := range users {
			entries = append(entries, sshgateway.RouteEntry{
				Usernames:   []string{u},
				Backend:     hardeningTestBackend,
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			})
		}
		env.writeSingleShard(t, sshgateway.Plan{Routes: entries})
	}

	now := time.Now()
	var nowMu sync.Mutex
	var events []*RouteSnapshot
	var evMu sync.Mutex

	store := NewStore(StoreConfig{
		ConfigDir:       env.configDir,
		HostKeyDir:      env.hostKeyDir,
		IdentityKeyPath: env.idKeyPath,
		ShardSyncGrace:  2 * time.Second,
		Logger:          quietLogger(),
		Now: func() time.Time {
			nowMu.Lock()
			defer nowMu.Unlock()
			return now
		},
		OnSnapshotChange: func(snap *RouteSnapshot) {
			evMu.Lock()
			events = append(events, snap)
			evMu.Unlock()
		},
	})

	writeShard(testUserAlice)
	store.ReloadConfig()

	// Unchanged reload must not trigger OnSnapshotChange.
	store.ReloadConfig()

	// Updated config must trigger OnSnapshotChange with the new snapshot.
	writeShard(testUserAlice, hardeningUserBob)
	store.ReloadConfig()

	// Multi-shard skew within grace preserves LKG and must not emit nil.
	s0For2, err := sshgateway.MarshalShard(0, 2, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     hardeningTestBackend,
		BackendUser: testBackendUser,
		WireKeysB64: []string{aliceKey.wireB64},
		HostKeyLine: backendHost.pubLine,
	}})
	if err != nil {
		t.Fatalf("marshal shard0: %v", err)
	}
	if err := os.WriteFile(filepath.Join(env.configDir, sshgateway.RouteShardFileName(0)), s0For2, 0o600); err != nil {
		t.Fatalf("write shard0: %v", err)
	}
	store.ReloadConfig()

	// Exceeding ShardSyncGrace fails closed and invokes OnSnapshotChange(nil).
	nowMu.Lock()
	now = now.Add(3 * time.Second)
	nowMu.Unlock()
	store.ReloadConfig()

	evMu.Lock()
	defer evMu.Unlock()
	if len(events) != 3 {
		t.Fatalf("OnSnapshotChange call count = %d, want 3", len(events))
	}
	if events[0] == nil || events[0].UserCount != 1 {
		t.Fatalf("events[0] = %+v, want non-nil with 1 user", events[0])
	}
	if events[1] == nil || events[1].UserCount != 2 {
		t.Fatalf("events[1] = %+v, want non-nil with 2 users", events[1])
	}
	if events[2] != nil {
		t.Fatalf("events[2] = %+v, want nil on fail-closed", events[2])
	}
}

func activeSessionsLen(s *Server) int {
	total := 0
	for i := range s.activeSessions.shards {
		sh := &s.activeSessions.shards[i]
		sh.mu.Lock()
		total += len(sh.sessions)
		sh.mu.Unlock()
	}
	return total
}

func waitClientClosed(t *testing.T, client *ssh.Client, msg string) {
	t.Helper()
	closed := make(chan struct{})
	go func() {
		_ = client.Wait()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal(msg)
	}
}

func TestActiveSessions_RevocationSweepOnSnapshotChange(t *testing.T) {
	for _, muxEnabled := range []bool{false, true} {
		name := "dedicated_1to1"
		if muxEnabled {
			name = "upstream_mux"
		}
		t.Run(name, func(t *testing.T) {
			runActiveSessionRevocationSweep(t, muxEnabled)
		})
	}
}

func runActiveSessionRevocationSweep(t *testing.T, muxEnabled bool) {
	t.Helper()
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend1 := startMockBackend(t, env.identity.pub, backendHost.signer)
	backend2 := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)
	aliceKey2 := genEd25519Key(t)
	bobKey := genEd25519Key(t)
	otherHost := genEd25519Key(t)

	makeAlice := func(backendAddr, backendUser string, key testKeyPair, hostLine string, denyAll bool, deniedCIDRs []string) sshgateway.RouteEntry {
		var pols []sshgateway.AccessPolicy
		if denyAll {
			pols = []sshgateway.AccessPolicy{{AllowListMode: true}}
		}
		return sshgateway.RouteEntry{
			Usernames:      []string{testUserAlice},
			Backend:        backendAddr,
			BackendUser:    backendUser,
			WireKeysB64:    []string{key.wireB64},
			HostKeyLine:    hostLine,
			DeniedCIDRs:    deniedCIDRs,
			AccessPolicies: pols,
		}
	}
	bobEntry := sshgateway.RouteEntry{
		Usernames:   []string{hardeningUserBob},
		Backend:     backend1.Addr(),
		BackendUser: testBackendUser,
		WireKeysB64: []string{bobKey.wireB64},
		HostKeyLine: backendHost.pubLine,
	}
	carolEntry := sshgateway.RouteEntry{
		Usernames:   []string{hardeningUserCarol},
		Backend:     backend1.Addr(),
		BackendUser: testBackendUser,
		WireKeysB64: []string{aliceKey.wireB64},
		HostKeyLine: backendHost.pubLine,
	}

	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			makeAlice(backend1.Addr(), testBackendUser, aliceKey, backendHost.pubLine, false, nil),
			bobEntry,
			carolEntry,
		},
	})

	var logBuf syncLogBuffer
	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.ConfigPollInterval = time.Hour
		c.SecretPollInterval = time.Hour
		c.ShardSyncGrace = time.Millisecond
		c.UpstreamMux = UpstreamMuxConfig{
			Enabled:            muxEnabled,
			MaxSessionsPerConn: 4,
			IdleTimeout:        time.Minute,
		}
		c.Logger = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	})

	dialAlice := func() *ssh.Client {
		t.Helper()
		cli, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
		if err != nil {
			t.Fatalf("dial alice: %v", err)
		}
		return cli
	}

	aliceCli := dialAlice()
	defer func() { _ = aliceCli.Close() }()
	if got := runExecOutput(t, aliceCli, "init"); got != "ok:init\n" {
		t.Fatalf("alice init exec = %q", got)
	}

	bobCli, err := dialProxyClient(t, srv.Addr(), hardeningUserBob, env.gwHostKey.pub, ssh.PublicKeys(bobKey.signer))
	if err != nil {
		t.Fatalf("dial bob: %v", err)
	}
	defer func() { _ = bobCli.Close() }()
	if got := runExecOutput(t, bobCli, "init"); got != "ok:init\n" {
		t.Fatalf("bob init exec = %q", got)
	}

	// 1. Unrelated route removal (carol) must keep alice and bob alive.
	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			makeAlice(backend1.Addr(), testBackendUser, aliceKey, backendHost.pubLine, false, nil),
			bobEntry,
		},
	})
	srv.Store().ReloadConfig()
	if got := runExecOutput(t, aliceCli, "still-ok"); got != "ok:still-ok\n" {
		t.Fatalf("alice exec after unrelated change = %q", got)
	}
	if got := metricValue(t, srv.metrics.RevokedSessions); got != 0 {
		t.Fatalf("RevokedSessions = %v, want 0 after unrelated change", got)
	}

	// 2. Removing alice revokes alice's active connection while bob remains connected.
	env.writeSingleShard(t, sshgateway.Plan{Routes: []sshgateway.RouteEntry{bobEntry}})
	srv.Store().ReloadConfig()
	waitClientClosed(t, aliceCli, "alice connection was not closed after route removal")
	if got := runExecOutput(t, bobCli, "bob-alive"); got != "ok:bob-alive\n" {
		t.Fatalf("bob exec after alice revocation = %q", got)
	}
	if got := metricValue(t, srv.metrics.RevokedSessions); got != 1 {
		t.Fatalf("RevokedSessions = %v, want 1", got)
	}
	_ = bobCli.Close()
	clearDeadline := time.Now().Add(2 * time.Second)
	for activeSessionsLen(srv) != 0 {
		if time.Now().After(clearDeadline) {
			t.Fatalf("timed out waiting for bobCli disconnect cleanup; activeSessions=%d", activeSessionsLen(srv))
		}
		time.Sleep(5 * time.Millisecond)
	}

	triggers := []struct {
		name string
		plan sshgateway.Plan
	}{
		{
			name: "key_revoked",
			plan: sshgateway.Plan{Routes: []sshgateway.RouteEntry{
				makeAlice(backend1.Addr(), testBackendUser, aliceKey2, backendHost.pubLine, false, nil),
				bobEntry,
			}},
		},
		{
			name: "gateway_cidr_denied",
			plan: sshgateway.Plan{
				GatewayDeniedCIDRs: []string{testLoopbackCIDR},
				Routes: []sshgateway.RouteEntry{
					makeAlice(backend1.Addr(), testBackendUser, aliceKey, backendHost.pubLine, false, nil),
					bobEntry,
				},
			},
		},
		{
			name: "route_cidr_denied",
			plan: sshgateway.Plan{Routes: []sshgateway.RouteEntry{
				makeAlice(backend1.Addr(), testBackendUser, aliceKey, backendHost.pubLine, false, []string{testLoopbackCIDR}),
				bobEntry,
			}},
		},
		{
			name: "policy_deny_all",
			plan: sshgateway.Plan{Routes: []sshgateway.RouteEntry{
				makeAlice(backend1.Addr(), testBackendUser, aliceKey, backendHost.pubLine, true, nil),
				bobEntry,
			}},
		},
		{
			name: "backend_changed",
			plan: sshgateway.Plan{Routes: []sshgateway.RouteEntry{
				makeAlice(backend2.Addr(), testBackendUser, aliceKey, backendHost.pubLine, false, nil),
				bobEntry,
			}},
		},
		{
			name: "backend_user_changed",
			plan: sshgateway.Plan{Routes: []sshgateway.RouteEntry{
				makeAlice(backend1.Addr(), "otheruser", aliceKey, backendHost.pubLine, false, nil),
				bobEntry,
			}},
		},
		{
			name: "hostkey_changed",
			plan: sshgateway.Plan{Routes: []sshgateway.RouteEntry{
				makeAlice(backend1.Addr(), testBackendUser, aliceKey, otherHost.pubLine, false, nil),
				bobEntry,
			}},
		},
	}

	for _, tc := range triggers {
		env.writeSingleShard(t, sshgateway.Plan{
			Routes: []sshgateway.RouteEntry{
				makeAlice(backend1.Addr(), testBackendUser, aliceKey, backendHost.pubLine, false, nil),
				bobEntry,
			},
		})
		srv.Store().ReloadConfig()

		cli := dialAlice()
		if got := runExecOutput(t, cli, "pre-"+tc.name); got != "ok:pre-"+tc.name+"\n" {
			_ = cli.Close()
			t.Fatalf("%s pre-exec = %q", tc.name, got)
		}
		before := metricValue(t, srv.metrics.RevokedSessions)
		env.writeSingleShard(t, tc.plan)
		srv.Store().ReloadConfig()
		waitClientClosed(t, cli, tc.name+": alice connection was not closed on snapshot change")
		_ = cli.Close()
		if after := metricValue(t, srv.metrics.RevokedSessions); after != before+1 {
			t.Fatalf("%s: RevokedSessions = %v, want %v", tc.name, after, before+1)
		}
	}

	// Snapshot fail-closed (nil).
	env.writeSingleShard(t, sshgateway.Plan{
		Routes: []sshgateway.RouteEntry{
			makeAlice(backend1.Addr(), testBackendUser, aliceKey, backendHost.pubLine, false, nil),
			bobEntry,
		},
	})
	srv.Store().ReloadConfig()
	aliceFail := dialAlice()
	defer func() { _ = aliceFail.Close() }()
	if got := runExecOutput(t, aliceFail, "pre-nil"); got != "ok:pre-nil\n" {
		t.Fatalf("pre-nil exec = %q", got)
	}
	if err := os.Remove(filepath.Join(env.configDir, sshgateway.RouteShardFileName(0))); err != nil {
		t.Fatalf("remove shard 0: %v", err)
	}
	srv.Store().ReloadConfig()
	waitClientClosed(t, aliceFail, "alice connection was not closed on nil fail-closed snapshot")

	if !strings.Contains(logBuf.String(), "Closing active SSH connection after authorization or route change") {
		t.Fatalf("expected revocation log message, got:\n%s", logBuf.String())
	}
}

func compileTestSingleShardSnapshot(t *testing.T, entries []sshgateway.RouteEntry) *RouteSnapshot {
	t.Helper()
	raw, err := sshgateway.MarshalShard(0, 1, sshgateway.ShardOptions{}, entries)
	if err != nil {
		t.Fatalf("marshal shard: %v", err)
	}
	compiled, err := sshgateway.CompileShard(raw, 0)
	if err != nil {
		t.Fatalf("compile shard: %v", err)
	}
	return &RouteSnapshot{
		ShardCount:      1,
		RouteCount:      compiled.RouteCount,
		UserCount:       compiled.UserCount,
		ShardUsers:      []map[string]*sshgateway.CompiledRoute{compiled.PrimaryUsers},
		CrossShardUsers: compiled.CrossShardUsers,
	}
}

func TestControlMaster_PerSessionChannelReauthorization(t *testing.T) {
	t.Run("dedicated_1to1_blocks_revoked_and_changed_target", func(t *testing.T) {
		env := newTestEnv(t)
		backendHost := genEd25519Key(t)
		backend1 := startMockBackend(t, env.identity.pub, backendHost.signer)
		backend2 := startMockBackend(t, env.identity.pub, backendHost.signer)
		aliceKey := genEd25519Key(t)

		env.writeSingleShard(t, sshgateway.Plan{
			Routes: []sshgateway.RouteEntry{{
				Usernames:   []string{testUserAlice},
				Backend:     backend1.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			}},
		})
		srv := startTestProxy(t, env, func(c *ServerConfig) {
			c.ConfigPollInterval = time.Hour
			c.SecretPollInterval = time.Hour
		})

		cli1, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
		if err != nil {
			t.Fatalf("dial cli1: %v", err)
		}
		defer func() { _ = cli1.Close() }()
		if got := runExecOutput(t, cli1, "first"); got != "ok:first\n" {
			t.Fatalf("first session output = %q", got)
		}

		origSnap := srv.Store().Snapshot()
		srv.Store().snapshot.Store(nil)
		if _, _, err := cli1.OpenChannel(sshChannelSession, nil); err == nil {
			t.Fatal("expected 2nd session channel to be rejected when snapshot revoked")
		} else if openErr, ok := errors.AsType[*ssh.OpenChannelError](err); !ok ||
			openErr.Reason != ssh.Prohibited || !strings.Contains(openErr.Message, "session authorization revoked") {
			t.Fatalf("unexpected reject error: %v", err)
		}
		waitClientClosed(t, cli1, "cli1 was not closed after ControlMaster channel revocation")

		// Restore snapshot and connect cli2; change backend directly -> 2nd session channel must reject.
		srv.Store().snapshot.Store(origSnap)
		cli2, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
		if err != nil {
			t.Fatalf("dial cli2: %v", err)
		}
		defer func() { _ = cli2.Close() }()
		if got := runExecOutput(t, cli2, "before-change"); got != "ok:before-change\n" {
			t.Fatalf("cli2 pre-change = %q", got)
		}

		srv.Store().snapshot.Store(compileTestSingleShardSnapshot(t, []sshgateway.RouteEntry{{
			Usernames:   []string{testUserAlice},
			Backend:     backend2.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{aliceKey.wireB64},
			HostKeyLine: backendHost.pubLine,
		}}))

		if _, _, err := cli2.OpenChannel(sshChannelSession, nil); err == nil {
			t.Fatal("expected 2nd session channel to be rejected in 1:1 mode after backend changed")
		} else if openErr, ok := errors.AsType[*ssh.OpenChannelError](err); !ok || openErr.Reason != ssh.Prohibited {
			t.Fatalf("expected ssh.Prohibited on backend change, got %v", err)
		}
		waitClientClosed(t, cli2, "cli2 was not closed after 1:1 route target change")
	})

	t.Run("upstream_mux_uses_freshly_reauthorized_route", func(t *testing.T) {
		env := newTestEnv(t)
		backendHost := genEd25519Key(t)
		backend1 := startMockBackend(t, env.identity.pub, backendHost.signer)
		backend2 := startMockBackend(t, env.identity.pub, backendHost.signer)
		aliceKey := genEd25519Key(t)

		env.writeSingleShard(t, sshgateway.Plan{
			Routes: []sshgateway.RouteEntry{{
				Usernames:   []string{testUserAlice},
				Backend:     backend1.Addr(),
				BackendUser: testBackendUser,
				WireKeysB64: []string{aliceKey.wireB64},
				HostKeyLine: backendHost.pubLine,
			}},
		})
		srv := startTestProxy(t, env, func(c *ServerConfig) {
			c.ConfigPollInterval = time.Hour
			c.SecretPollInterval = time.Hour
			c.UpstreamMux = UpstreamMuxConfig{Enabled: true, MaxSessionsPerConn: 4, IdleTimeout: time.Minute}
		})

		cli, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
		if err != nil {
			t.Fatalf("dial mux cli: %v", err)
		}
		defer func() { _ = cli.Close() }()

		if got := runExecOutput(t, cli, "on-b1"); got != "ok:on-b1\n" {
			t.Fatalf("exec on b1 = %q", got)
		}
		if backend1.handshakes.Load() != 1 || backend2.handshakes.Load() != 0 {
			t.Fatalf("unexpected handshakes b1=%d b2=%d", backend1.handshakes.Load(), backend2.handshakes.Load())
		}

		// Swap snapshot without OnSnapshotChange to verify routeOpener.openSession(curRoute) uses curRoute.
		srv.Store().snapshot.Store(compileTestSingleShardSnapshot(t, []sshgateway.RouteEntry{{
			Usernames:   []string{testUserAlice},
			Backend:     backend2.Addr(),
			BackendUser: testBackendUser,
			WireKeysB64: []string{aliceKey.wireB64},
			HostKeyLine: backendHost.pubLine,
		}}))

		if got := runExecOutput(t, cli, "on-b2"); got != "ok:on-b2\n" {
			t.Fatalf("exec on b2 = %q", got)
		}
		if backend2.handshakes.Load() != 1 {
			t.Fatalf("expected backend2 handshake count = 1, got %d", backend2.handshakes.Load())
		}

		srv.Store().snapshot.Store(nil)
		if _, _, err := cli.OpenChannel(sshChannelSession, nil); err == nil {
			t.Fatal("expected ControlMaster channel open to fail after snapshot cleared")
		} else if openErr, ok := errors.AsType[*ssh.OpenChannelError](err); !ok || openErr.Reason != ssh.Prohibited {
			t.Fatalf("expected ssh.Prohibited, got %v", err)
		}
		waitClientClosed(t, cli, "mux cli was not closed after channel revocation")
	})
}

func TestDialerSSRFGuard_ForbiddenAndAllowedIPs(t *testing.T) {
	forbidden := []string{
		"0.0.0.0:22",
		"[::]:22",
		"[::ffff:0.0.0.0]:22",
		"169.254.169.254:80",
		"169.254.0.1:22",
		"[fe80::1]:22",
		"[fe80::1%eth0]:22",
		"[::ffff:169.254.169.254]:80",
		"224.0.0.1:22",
		"239.255.255.250:22",
		"[ff02::1]:22",
		"[::ffff:224.0.0.1]:22",
	}
	for _, addr := range forbidden {
		for _, allowLoop := range []bool{false, true} {
			if err := validateUpstreamDialAddress(addr, allowLoop); !errors.Is(err, errUpstreamIPForbidden) {
				t.Fatalf("validateUpstreamDialAddress(%q, %v) = %v, want errUpstreamIPForbidden", addr, allowLoop, err)
			}
		}
	}

	loopback := []string{
		hardeningLoopBackend,
		"127.0.1.1:22",
		"[::1]:22",
		"[::ffff:127.0.0.1]:22",
	}
	for _, addr := range loopback {
		if err := validateUpstreamDialAddress(addr, false); !errors.Is(err, errUpstreamIPForbidden) {
			t.Fatalf("validateUpstreamDialAddress(%q, false) = %v, want errUpstreamIPForbidden", addr, err)
		}
		if err := validateUpstreamDialAddress(addr, true); err != nil {
			t.Fatalf("validateUpstreamDialAddress(%q, true) = %v, want nil", addr, err)
		}
	}

	allowed := []string{
		"10.96.0.10:22",
		"172.16.42.5:22",
		"192.168.100.20:2222",
		"[fd00::1234]:22",
		"203.0.113.10:22",
	}
	for _, addr := range allowed {
		if err := validateUpstreamDialAddress(addr, false); err != nil {
			t.Fatalf("validateUpstreamDialAddress(%q, false) = %v, want nil", addr, err)
		}
	}

	// End-to-end verification: ServerConfig with default AllowLoopbackUpstream=false blocks 127.0.0.1 upstream.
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
		c.AllowLoopbackUpstream = false
	})
	if c, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer)); err == nil {
		defer func() { _ = c.Close() }()
		if _, sessErr := c.NewSession(); sessErr == nil {
			t.Fatal("expected loopback upstream dial to be blocked when AllowLoopbackUpstream=false")
		}
	}
	if backend.handshakes.Load() != 0 {
		t.Fatalf("backend handshakes = %d, want 0 (SSRF guard must block before TCP connect)", backend.handshakes.Load())
	}
	if got := metricValue(t, srv.metrics.upstreamDialFailed); got != 1 {
		t.Fatalf("upstreamDialFailed = %v, want 1", got)
	}
}

func TestGuard_CryptoSeededShardsAndLoopbackEnforcement(t *testing.T) {
	seen := make(map[uint64]struct{}, 8)
	for range 8 {
		seed := randomHashSeed()
		if _, dup := seen[seed]; dup {
			t.Fatalf("duplicate randomHashSeed value %d", seed)
		}
		seen[seed] = struct{}{}
	}

	u1 := NewUnauthLimiter(2)
	u2 := NewUnauthLimiter(2)
	if u1.shardSeed == u2.shardSeed {
		t.Fatalf("expected distinct UnauthLimiter shard seeds, both got %d", u1.shardSeed)
	}

	f1 := NewFailToBan(FailToBanConfig{Enabled: true}, quietLogger(), nil)
	f2 := NewFailToBan(FailToBanConfig{Enabled: true}, quietLogger(), nil)
	if f1.shardSeed == f2.shardSeed {
		t.Fatalf("expected distinct FailToBan shard seeds, both got %d", f1.shardSeed)
	}

	mappedLoop := netip.MustParseAddr("::ffff:127.0.0.1")
	for range 2 {
		if !u1.Acquire(mappedLoop) {
			t.Fatal("expected ::ffff:127.0.0.1 to allow up to limit in UnauthLimiter")
		}
	}
	if u1.Acquire(mappedLoop) {
		t.Fatal("expected ::ffff:127.0.0.1 to be enforced by UnauthLimiter")
	}
}

func TestProxyProtocol_ExcludesWildcardCIDRs(t *testing.T) {
	compiledAllZero := compileProxyProtocol(ProxyProtocolConfig{
		Enabled: true,
		AllowedPrefixes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
			netip.MustParsePrefix("::ffff:0.0.0.0/96"),
		},
		ReadHeaderTimeout: 200 * time.Millisecond,
	})
	if !compiledAllZero.allowedSet.Empty() {
		t.Fatalf("expected all /0 prefixes excluded, got len=%d", compiledAllZero.allowedSet.Len())
	}

	cli, srvConn := net.Pipe()
	defer func() {
		_ = cli.Close()
		_ = srvConn.Close()
	}()
	wrapped := &remoteAddrConn{
		Conn:       srvConn,
		remoteAddr: &net.TCPAddr{IP: net.IPv4(192, 0, 2, 10), Port: 50000},
	}
	if _, err := unwrapProxyProtocolCompiled(wrapped, compiledAllZero); err == nil {
		t.Fatal("expected /0-only compiled PROXY protocol config to reject all peers")
	}

	compiledMixed := compileProxyProtocol(ProxyProtocolConfig{
		Enabled: true,
		AllowedPrefixes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("198.51.100.0/24"),
		},
	})
	if compiledMixed.allowedSet.Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("mixed config must exclude 0.0.0.0/0")
	}
	if !compiledMixed.allowedSet.Contains(netip.MustParseAddr("198.51.100.5")) {
		t.Fatal("mixed config must still match 198.51.100.0/24")
	}
}

func hardeningAuditSessionMeta() SessionMetadata {
	return SessionMetadata{
		User:        testUserAlice,
		ClientIP:    hardeningClientIP,
		Backend:     hardeningAuditBackend,
		BackendUser: hardeningAuditBackendUser,
	}
}

func assertRejectsInvalidAuditGatewaySubdirs(t *testing.T) {
	t.Helper()
	for _, bad := range []string{"../escape", "a/b", `a\b`, ".", "..", "-gw", "gw-", "GW", "gw_1", strings.Repeat("a", 64)} {
		if err := ValidateAuditGatewaySubdir(bad); err == nil {
			t.Fatalf("ValidateAuditGatewaySubdir(%q) = nil, want error", bad)
		}
		if _, err := NewAuditManager(AuditConfig{
			Enabled:       true,
			Dir:           t.TempDir(),
			GatewaySubdir: bad,
		}); err == nil {
			t.Fatalf("NewAuditManager(GatewaySubdir=%q) = nil, want error", bad)
		}
	}
}

func assertAuditAsciicastSubdirAndMeta(t *testing.T) {
	t.Helper()
	meta := hardeningAuditSessionMeta()
	dir1 := t.TempDir()
	mgr1, err := NewAuditManager(AuditConfig{
		Enabled:          true,
		Dir:              dir1,
		Format:           AuditFormatAsciicast,
		GatewaySubdir:    "gw-alpha",
		UsernameAsSubdir: true,
	})
	if err != nil {
		t.Fatalf("NewAuditManager(gw-alpha): %v", err)
	}
	defer func() { _ = mgr1.Close() }()

	rec1, err := mgr1.OpenSessionWithMeta(meta, nil)
	if err != nil {
		t.Fatalf("OpenSessionWithMeta: %v", err)
	}
	if err := rec1.RecordEvent(hardeningReqExec, "uname -a"); err != nil {
		t.Fatalf("RecordEvent(exec): %v", err)
	}
	if err := rec1.RecordEvent(hardeningReqExec, strings.Repeat("A", 10000)); err != nil {
		t.Fatalf("RecordEvent(long): %v", err)
	}
	if err := rec1.Close(); err != nil {
		t.Fatalf("Close rec1: %v", err)
	}

	castFiles, err := filepath.Glob(filepath.Join(dir1, "gw-alpha", testUserAlice, hardeningCastGlob))
	if err != nil || len(castFiles) != 1 {
		t.Fatalf("expected 1 .cast file under gw-alpha/alice/, got %v (err=%v)", castFiles, err)
	}
	rawCast, err := os.ReadFile(castFiles[0])
	if err != nil {
		t.Fatalf("read cast file: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(rawCast)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 cast lines (header + 2 events), got %d:\n%s", len(lines), string(rawCast))
	}

	var hdr struct {
		Version int               `json:"version"`
		Env     map[string]string `json:"env"`
	}
	if err := json.Unmarshal([]byte(lines[0]), &hdr); err != nil {
		t.Fatalf("unmarshal cast header: %v", err)
	}
	wantEnv := map[string]string{
		"SSHGW_USER":         testUserAlice,
		"SSHGW_CLIENT_IP":    hardeningClientIP,
		"SSHGW_BACKEND":      hardeningAuditBackend,
		"SSHGW_BACKEND_USER": hardeningAuditBackendUser,
	}
	for k, wantVal := range wantEnv {
		if hdr.Env[k] != wantVal {
			t.Fatalf("unexpected asciicast env metadata %s = %q, want %q (all=%+v)", k, hdr.Env[k], wantVal, hdr.Env)
		}
	}

	var ev1 []any
	if err := json.Unmarshal([]byte(lines[1]), &ev1); err != nil {
		t.Fatalf("unmarshal ev1: %v", err)
	}
	if ev1[1] != "m" || ev1[2] != "exec: uname -a" {
		t.Fatalf("unexpected ev1: %+v", ev1)
	}
	if len(lines[2])+1 > maxAuditEventBytes {
		t.Fatalf("oversized asciicast event line length = %d > %d", len(lines[2])+1, maxAuditEventBytes)
	}
	var ev2 []any
	if err := json.Unmarshal([]byte(lines[2]), &ev2); err != nil {
		t.Fatalf("oversized asciicast line must still be valid JSON: %v", err)
	}
	if !utf8.ValidString(lines[2]) {
		t.Fatal("oversized asciicast line must remain valid UTF-8")
	}
}

func assertAuditTypescriptSubdirAndSanitization(t *testing.T) {
	t.Helper()
	dir2 := t.TempDir()
	mgr2, err := NewAuditManager(AuditConfig{
		Enabled:          true,
		Dir:              dir2,
		Format:           AuditFormatTypescript,
		GatewaySubdir:    "gw-beta",
		UsernameAsSubdir: false,
	})
	if err != nil {
		t.Fatalf("NewAuditManager(gw-beta): %v", err)
	}
	defer func() { _ = mgr2.Close() }()

	metaDirty := SessionMetadata{
		User:        testUserAlice,
		ClientIP:    hardeningClientIP,
		Backend:     "10.0.0.5:22\nFAKE",
		BackendUser: "dirtyuser\x1b[31m",
	}
	rec2, err := mgr2.OpenSessionWithMeta(metaDirty, nil)
	if err != nil {
		t.Fatalf("OpenSessionWithMeta(ts): %v", err)
	}
	if err := rec2.RecordEvent(hardeningReqExec, "echo\nhi\x1b[2J"); err != nil {
		t.Fatalf("RecordEvent(ts sanitized): %v", err)
	}
	if err := rec2.RecordEvent(hardeningReqExec, strings.Repeat("A", 10000)); err != nil {
		t.Fatalf("RecordEvent(ts oversized): %v", err)
	}
	if err := rec2.Close(); err != nil {
		t.Fatalf("Close rec2: %v", err)
	}

	tsFiles, err := filepath.Glob(filepath.Join(dir2, "gw-beta", hardeningTSGlob))
	if err != nil || len(tsFiles) != 1 {
		t.Fatalf("expected 1 typescript file directly under gw-beta/, got %v (err=%v)", tsFiles, err)
	}
	rawTS, err := os.ReadFile(tsFiles[0])
	if err != nil {
		t.Fatalf("read typescript: %v", err)
	}
	tsText := string(rawTS)
	if !strings.HasPrefix(tsText, hardeningScriptStartedPref) {
		t.Fatalf("typescript header missing Script started prefix: %q", tsText)
	}
	if strings.Contains(tsText, "\nFAKE") || strings.Contains(tsText, "\x1b") {
		t.Fatalf("typescript output contains unsanitized newline or escape injection:\n%q", tsText)
	}
	if !strings.Contains(tsText, "[sshgw exec: echo\\nhi\\x1b[2J]\n") {
		t.Fatalf("expected sanitized typescript event line, got:\n%s", tsText)
	}
	for line := range strings.SplitSeq(tsText, "\n") {
		if strings.HasPrefix(line, "[sshgw exec: A") && len(line)+1 > maxAuditEventBytes {
			t.Fatalf("typescript bounded line length = %d > %d", len(line)+1, maxAuditEventBytes)
		}
	}
}

func assertAuditEventWriteErrAndRejectedEnv(t *testing.T) {
	t.Helper()
	meta := hardeningAuditSessionMeta()

	var cbCalls atomic.Int32
	fw := &failingAuditWriter{failAfter: 0, err: errors.New("disk full")}
	recFail, err := newSessionRecorderWithMeta(AuditFormatAsciicast, fw, time.Now(), meta, func(error) {
		cbCalls.Add(1)
	})
	if err != nil {
		t.Fatalf("newSessionRecorderWithMeta: %v", err)
	}
	if err := recFail.RecordEvent(hardeningReqExec, "id"); err == nil {
		t.Fatal("expected RecordEvent to return error on write failure")
	}
	if cbCalls.Load() != 1 || recFail.WriteError() == nil {
		t.Fatalf("expected onWriteErr called once and WriteError set, calls=%d err=%v", cbCalls.Load(), recFail.WriteError())
	}

	var directLogs syncLogBuffer
	directLogger := slog.New(slog.NewTextHandler(&directLogs, &slog.HandlerOptions{Level: slog.LevelInfo}))
	var envBuf bufWriteCloser
	envRec, err := newSessionRecorderWithMeta(AuditFormatTypescript, &envBuf, time.Now(), meta, nil)
	if err != nil {
		t.Fatal(err)
	}
	envReq := &ssh.Request{
		Type: hardeningReqEnv,
		Payload: ssh.Marshal(struct {
			Name  string
			Value string
		}{Name: "REJECTED_KEY", Value: hardeningSecretEnvVal3}),
	}
	if err := auditSessionChannelReq(directLogger, envRec, meta, envReq, false); err != nil {
		t.Fatalf("auditSessionChannelReq(rejected env): %v", err)
	}
	_ = envRec.Close()
	if !strings.Contains(directLogs.String(), "name=REJECTED_KEY") ||
		!strings.Contains(directLogs.String(), "accepted=false") ||
		strings.Contains(directLogs.String(), hardeningSecretEnvVal3) {
		t.Fatalf("unexpected rejected env slog output:\n%s", directLogs.String())
	}
	if !strings.Contains(envBuf.String(), "[sshgw env: REJECTED_KEY [rejected]]") ||
		strings.Contains(envBuf.String(), hardeningSecretEnvVal3) {
		t.Fatalf("unexpected rejected env recording output:\n%s", envBuf.String())
	}
}

func TestAudit_GatewaySubdirMetadataAndRecordEvent(t *testing.T) {
	assertRejectsInvalidAuditGatewaySubdirs(t)
	assertAuditAsciicastSubdirAndMeta(t)
	assertAuditTypescriptSubdirAndSanitization(t)
	assertAuditEventWriteErrAndRejectedEnv(t)
}

func assertNoAuditEnvSecrets(t *testing.T, where, content string) {
	t.Helper()
	for _, forbiddenSecret := range []string{hardeningSecretEnvVal1, hardeningSecretEnvVal2} {
		if strings.Contains(content, forbiddenSecret) {
			t.Fatalf("env secret value %q leaked into %s:\n%s", forbiddenSecret, where, content)
		}
	}
}

func exerciseProxyAuditChannelRequests(t *testing.T, client *ssh.Client) {
	t.Helper()

	// Session 1: env (accepted) + exec.
	s1 := mustNewSession(t, client)
	if err := s1.Setenv(hardeningEnvToken, hardeningSecretEnvVal1); err != nil {
		t.Fatalf("Setenv: %v", err)
	}
	if out, err := s1.CombinedOutput(hardeningCmdWhoami); err != nil || string(out) != "ok:whoami\n" {
		t.Fatalf("exec whoami = (%q, %v)", string(out), err)
	}
	_ = s1.Close()

	// Session 2: rejected subsystem.
	s2Reject := mustNewSession(t, client)
	if err := s2Reject.RequestSubsystem(hardeningSubsysBad); err == nil {
		t.Fatal("expected unknown subsystem to be rejected")
	}
	_ = s2Reject.Close()

	// Session 3: accepted subsystem ("sftp").
	s2Accept := mustNewSession(t, client)
	subPipe, err := s2Accept.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := s2Accept.RequestSubsystem(hardeningSubsysSFTP); err != nil {
		t.Fatalf("RequestSubsystem(sftp): %v", err)
	}
	if subOut, _ := io.ReadAll(subPipe); string(subOut) != "sftp-ok" {
		t.Fatalf("sftp output = %q", string(subOut))
	}
	_ = s2Accept.Close()

	// Session 4: env (with secret value) + shell.
	s3 := mustNewSession(t, client)
	if err := s3.Setenv(hardeningEnvDBPass, hardeningSecretEnvVal2); err != nil {
		t.Fatalf("Setenv DB_PASSWORD: %v", err)
	}
	s3.Stdout = io.Discard
	stdin3 := mustStdinPipe(t, s3)
	if err := s3.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}
	_ = stdin3.Close()
	if err := s3.Wait(); err != nil {
		t.Fatalf("Wait shell: %v", err)
	}
}

func assertProxyAuditLogs(t *testing.T, logs, backendAddr string) {
	t.Helper()
	for _, wantLog := range []string{
		msgAuditedSSHReq,
		"type=" + hardeningReqExec,
		"command=" + hardeningCmdWhoami,
		"type=" + hardeningReqSubsystem,
		"subsystem=" + hardeningSubsysBad,
		"subsystem=" + hardeningSubsysSFTP,
		"type=shell",
		"type=" + hardeningReqEnv,
		"name=" + hardeningEnvToken,
		"name=" + hardeningEnvDBPass,
		"user=" + testUserAlice,
		"clientIP=" + testLoopbackIP,
		"backend=" + backendAddr,
		"backendUser=" + testBackendUser,
		"accepted=true",
		"accepted=false",
	} {
		if !strings.Contains(logs, wantLog) {
			t.Fatalf("expected %q in logs:\n%s", wantLog, logs)
		}
	}
	assertNoAuditEnvSecrets(t, "slog logs", logs)
}

func verifyAuditRecordingFiles(t *testing.T, kind, dir, glob string, wants []string) {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(dir, glob))
	if err != nil || len(matches) != 4 {
		t.Fatalf("expected 4 %s files (%s) in %s, got %v (err=%v)", kind, glob, dir, matches, err)
	}
	var combined bytes.Buffer
	for _, m := range matches {
		raw, readErr := os.ReadFile(m)
		if readErr != nil {
			t.Fatal(readErr)
		}
		combined.Write(raw)
	}
	recText := combined.String()
	for _, want := range wants {
		if !strings.Contains(recText, want) {
			t.Fatalf("expected %q in %s recordings:\n%s", want, kind, recText)
		}
	}
	assertNoAuditEnvSecrets(t, kind+" recording", recText)
}

func assertProxyAuditRecordings(t *testing.T, expectedCastDir, expectedTSDir string) {
	t.Helper()
	if expectedCastDir != "" {
		verifyAuditRecordingFiles(t, "asciicast", expectedCastDir, hardeningCastGlob, []string{
			"SSHGW_USER", "SSHGW_CLIENT_IP", "SSHGW_BACKEND", "SSHGW_BACKEND_USER",
			"exec: " + hardeningCmdWhoami,
			"subsystem: " + hardeningSubsysSFTP,
			"subsystem: " + hardeningSubsysBad + " [rejected]",
			"env: " + hardeningEnvToken,
			"env: " + hardeningEnvDBPass,
			`"shell"`,
		})
	}
	if expectedTSDir != "" {
		verifyAuditRecordingFiles(t, "typescript", expectedTSDir, hardeningTSGlob, []string{
			hardeningScriptStartedPref,
			"[sshgw session user=" + testUserAlice,
			"[sshgw exec: " + hardeningCmdWhoami + "]",
			"[sshgw subsystem: " + hardeningSubsysSFTP + "]",
			"[sshgw subsystem: " + hardeningSubsysBad + " [rejected]]",
			"[sshgw env: " + hardeningEnvToken + "]",
			"[sshgw env: " + hardeningEnvDBPass + "]",
			"[sshgw shell]",
		})
	}
}

func runProxyAuditChannelScenario(t *testing.T, auditCfg AuditConfig, expectedCastDir, expectedTSDir string) {
	t.Helper()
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
		c.Audit = auditCfg
		c.Logger = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	})

	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = client.Close() }()

	exerciseProxyAuditChannelRequests(t, client)
	_ = client.Close()
	time.Sleep(60 * time.Millisecond)

	assertProxyAuditLogs(t, logBuf.String(), backend.Addr())
	assertProxyAuditRecordings(t, expectedCastDir, expectedTSDir)
}

func runProxyAuditWriteErrAbortsFailClosed(t *testing.T) {
	t.Helper()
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
		c.Audit = AuditConfig{
			Enabled:         true,
			Dir:             t.TempDir(),
			Format:          AuditFormatTypescript,
			GatewaySubdir:   "gw-cap",
			MaxSessionBytes: 220,
		}
	})

	client, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer func() { _ = client.Close() }()

	sess := mustNewSession(t, client)
	if _, err := sess.CombinedOutput(strings.Repeat("x", 150)); err == nil {
		t.Fatal("expected session to abort fail-closed when RecordEvent exceeds MaxSessionBytes")
	}
	if got := metricValue(t, srv.metrics.AuditWriteErrors); got < 1 {
		t.Fatalf("AuditWriteErrors = %v, want >= 1", got)
	}
}

func TestProxyAudit_ChannelRequestLoggingAndRecording_NoEnvValueLeak(t *testing.T) {
	t.Run("recording_disabled_still_logs", func(t *testing.T) {
		runProxyAuditChannelScenario(t, AuditConfig{Enabled: false}, "", "")
	})

	t.Run("asciicast_with_gateway_subdir", func(t *testing.T) {
		dir := t.TempDir()
		runProxyAuditChannelScenario(t, AuditConfig{
			Enabled:          true,
			Dir:              dir,
			Format:           AuditFormatAsciicast,
			GatewaySubdir:    "gw-cast",
			UsernameAsSubdir: true,
		}, filepath.Join(dir, "gw-cast", testUserAlice), "")
	})

	t.Run("typescript_with_gateway_subdir", func(t *testing.T) {
		dir := t.TempDir()
		runProxyAuditChannelScenario(t, AuditConfig{
			Enabled:          true,
			Dir:              dir,
			Format:           AuditFormatTypescript,
			GatewaySubdir:    "gw-ts",
			UsernameAsSubdir: true,
		}, "", filepath.Join(dir, "gw-ts", testUserAlice))
	})

	t.Run("record_event_write_error_aborts_fail_closed", func(t *testing.T) {
		runProxyAuditWriteErrAbortsFailClosed(t)
	})
}
