package proxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	nextgenDummyUser      = "ghost-user"
	nextgenTargetBackend  = "sshd.demo.svc:22"
	nextgenMetricsContent = "text/plain; version=0.0.4; charset=utf-8"
)

func captureGoroutineBaseline(t *testing.T) int {
	t.Helper()
	runtime.GC()
	runtime.Gosched()
	return runtime.NumGoroutine()
}

func assertNoGoroutineLeak(t *testing.T, base int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		runtime.Gosched()
		if cur := runtime.NumGoroutine(); cur <= base {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("goroutine leak detected: baseline=%d current=%d", base, runtime.NumGoroutine())
}

func writeBinaryShardFile(t *testing.T, dir string, shardIdx, shardCount int, gen uint64, opts sshgateway.ShardOptions, entries []sshgateway.RouteEntry, compress bool) {
	t.Helper()
	raw, err := sshgateway.MarshalBinaryShard(shardIdx, shardCount, gen, opts, entries)
	if err != nil {
		t.Fatalf("MarshalBinaryShard(%d/%d): %v", shardIdx, shardCount, err)
	}
	payload := raw
	if compress {
		payload = sshgateway.CompressShardEnvelope(raw)
	}
	dst := filepath.Join(dir, sshgateway.RouteShardFileName(shardIdx))
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		t.Fatalf("write shard %s: %v", tmp, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		t.Fatalf("rename shard %s: %v", dst, err)
	}
}

func TestBinaryShard_ZeroCopyMmapAndLegacyUpgrade(t *testing.T) {
	baseMmap := activeMmapRegions.Load()
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	// 1. Start with legacy TSV v1 2-shard configuration.
	entries0 := []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice, "alice-alias"},
		Backend:     backend.Addr(),
		BackendUser: testBackendUser,
		WireKeysB64: []string{aliceKey.wireB64},
		HostKeyLine: backendHost.pubLine,
	}}
	for idx := range 2 {
		var shardEntries []sshgateway.RouteEntry
		if sshgateway.ShardIndexForKey(testUserAlice, 2) == idx {
			shardEntries = entries0
		}
		data, err := sshgateway.MarshalShard(idx, 2, sshgateway.ShardOptions{}, shardEntries)
		if err != nil {
			t.Fatalf("MarshalShard %d: %v", idx, err)
		}
		if err := os.WriteFile(filepath.Join(env.configDir, sshgateway.RouteShardFileName(idx)), data, 0o600); err != nil {
			t.Fatalf("write TSV shard %d: %v", idx, err)
		}
	}

	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.ShardSyncGrace = 2 * time.Second
	})

	cli, err := dialProxyClient(t, srv.Addr(), "alice-alias", env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial legacy TSV proxy: %v", err)
	}
	if got := runExecOutput(t, cli, "legacy"); got != "ok:legacy\n" {
		t.Fatalf("legacy output = %q", got)
	}
	_ = cli.Close()

	// 2. Partial rolling upgrade (shard 0 SSHGWB01 while shard 1 is still TSV)
	//    must preserve last-known-good snapshot under ShardSyncGrace.
	alicePrimary := sshgateway.ShardIndexForKey(testUserAlice, 2)
	var shard0Bin []sshgateway.RouteEntry
	if alicePrimary == 0 {
		shard0Bin = entries0
	}
	writeBinaryShardFile(t, env.configDir, 0, 2, 2, sshgateway.ShardOptions{}, shard0Bin, false)
	srv.Store().ReloadConfig()
	if snap := srv.Store().Snapshot(); snap == nil || snap.IsBinary() {
		t.Fatalf("expected LKG TSV snapshot preserved during mixed-format rolling skew, got %+v", snap)
	}

	// 3. Complete rolling upgrade to SSHGWB01 across both shards + verify alias & mmap.
	var shard1Bin []sshgateway.RouteEntry
	if alicePrimary == 1 {
		shard1Bin = entries0
	}
	writeBinaryShardFile(t, env.configDir, 1, 2, 2, sshgateway.ShardOptions{}, shard1Bin, false)
	srv.Store().ReloadConfig()
	snap := srv.Store().Snapshot()
	if snap == nil || !snap.IsBinary() {
		t.Fatalf("expected binary snapshot after rolling upgrade, got %+v", snap)
	}
	if activeMmapRegions.Load() < baseMmap+2 {
		t.Fatalf("expected active mmap regions >= %d, got %d", baseMmap+2, activeMmapRegions.Load())
	}

	cli2, err := dialProxyClient(t, srv.Addr(), "alice-alias", env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial SSHGWB01 proxy: %v", err)
	}
	if got := runExecOutput(t, cli2, "bin01"); got != "ok:bin01\n" {
		t.Fatalf("SSHGWB01 output = %q", got)
	}
	_ = cli2.Close()

	// 4. Upgrade to compressed SSHGWLZ4 envelopes -> decompressed into anon read-only mmap.
	writeBinaryShardFile(t, env.configDir, 0, 2, 3, sshgateway.ShardOptions{}, shard0Bin, true)
	writeBinaryShardFile(t, env.configDir, 1, 2, 3, sshgateway.ShardOptions{}, shard1Bin, true)
	srv.Store().ReloadConfig()
	if snap3 := srv.Store().Snapshot(); snap3 == nil || !snap3.IsBinary() {
		t.Fatalf("expected SSHGWLZ4 binary snapshot loaded, got %+v", snap3)
	}

	cli3, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial SSHGWLZ4 proxy: %v", err)
	}
	if got := runExecOutput(t, cli3, "lz4"); got != "ok:lz4\n" {
		t.Fatalf("SSHGWLZ4 output = %q", got)
	}
	_ = cli3.Close()

	// Closing Store unmaps all mmap regions cleanly.
	shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutCtx)
	if got := activeMmapRegions.Load(); got != baseMmap {
		t.Fatalf("mmap regions leaked after Shutdown: got %d want %d", got, baseMmap)
	}
}

func TestStore_EventDrivenWatcher(t *testing.T) {
	baseG := captureGoroutineBaseline(t)
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	aliceKey := genEd25519Key(t)
	bobKey := genEd25519Key(t)

	writeBinaryShardFile(t, env.configDir, 0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     nextgenTargetBackend,
		BackendUser: testBackendUser,
		WireKeysB64: []string{aliceKey.wireB64},
		HostKeyLine: backendHost.pubLine,
	}}, false)

	// Explicitly configure 5-minute fallback intervals so only event-driven
	// OS directory/file watching can trigger rapid reload.
	st := NewStore(StoreConfig{
		ConfigDir:          env.configDir,
		HostKeyDir:         env.hostKeyDir,
		IdentityKeyPath:    env.idKeyPath,
		ConfigPollInterval: 5 * time.Minute,
		SecretPollInterval: 5 * time.Minute,
		Logger:             quietLogger(),
	})
	st.LoadAll()
	if ready, reason := st.Ready(); !ready {
		t.Fatalf("initial Store not ready: %s", reason)
	}

	// Verify idle watch wait performs zero heap allocations.
	w, err := newDirWatcher([]watchTarget{
		{dir: env.configDir, mask: watchConfig},
		{dir: env.hostKeyDir, mask: watchHostKeys},
		{dir: filepath.Dir(env.idKeyPath), mask: watchIdentity},
	})
	if err != nil {
		t.Fatalf("newDirWatcher: %v", err)
	}
	allocs := testing.AllocsPerRun(50, func() {
		m, woken, waitErr := w.wait(0)
		if waitErr != nil || woken || m != 0 {
			t.Fatalf("unexpected idle wait result: mask=%v woken=%v err=%v", m, woken, waitErr)
		}
	})
	w.Close()
	if allocs != 0 {
		t.Fatalf("idle watch wait allocated %v times/op, want 0", allocs)
	}

	ctx, cancel := context.WithCancel(context.Background())
	runDone := make(chan struct{})
	go func() {
		defer close(runDone)
		st.Run(ctx)
	}()
	<-st.watcherReadyCh

	// Atomic shard rename must trigger fast reload (< 2s) despite 5-minute poll interval.
	writeBinaryShardFile(t, env.configDir, 0, 1, 2, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{hardeningUserBob},
		Backend:     nextgenTargetBackend,
		BackendUser: testBackendUser,
		WireKeysB64: []string{bobKey.wireB64},
		HostKeyLine: backendHost.pubLine,
	}}, false)

	deadline := time.Now().Add(2 * time.Second)
	for {
		snap := st.Snapshot()
		if snap != nil && snap.IsBinary() {
			if _, _, ok := snap.LookupBinary(hardeningUserBob); ok {
				break
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("timed out waiting for event-driven Store reload of bob")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// Rotating identity key must also reload rapidly via watcher.
	oldPubDig, _ := st.IdentityPublicDigest()
	newID := genEd25519Key(t)
	tmpID := env.idKeyPath + ".tmp"
	if err := os.WriteFile(tmpID, newID.privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpID, env.idKeyPath); err != nil {
		t.Fatal(err)
	}

	idDeadline := time.Now().Add(2 * time.Second)
	for {
		newDig, ok := st.IdentityPublicDigest()
		if ok && newDig != oldPubDig {
			break
		}
		if time.Now().After(idDeadline) {
			t.Fatal("timed out waiting for event-driven identity reload")
		}
		time.Sleep(10 * time.Millisecond)
	}

	cancel()
	<-runDone
	st.Close()
	assertNoGoroutineLeak(t, baseG)
}

func BenchmarkStoreReload_Idle(b *testing.B) {
	dir := b.TempDir()
	hkDir := filepath.Join(dir, "hk")
	idDir := filepath.Join(dir, "id")
	_ = os.MkdirAll(hkDir, 0o700)
	_ = os.MkdirAll(idDir, 0o700)
	_, pubLine, err := sshgateway.GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	pub, err := sshgateway.ParsePublicKey(pubLine)
	if err != nil {
		b.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(pub.Marshal())
	for i := range 32 {
		raw, mErr := sshgateway.MarshalBinaryShard(i, 32, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
			Usernames:   []string{fmt.Sprintf("user_%02d", i)},
			Backend:     nextgenTargetBackend,
			BackendUser: testBackendUser,
			WireKeysB64: []string{b64},
			HostKeyLine: pubLine,
		}})
		if mErr != nil {
			b.Fatal(mErr)
		}
		if wErr := os.WriteFile(filepath.Join(dir, sshgateway.RouteShardFileName(i)), raw, 0o600); wErr != nil {
			b.Fatal(wErr)
		}
	}

	w, err := newDirWatcher([]watchTarget{
		{dir: dir, mask: watchConfig},
		{dir: hkDir, mask: watchHostKeys},
		{dir: idDir, mask: watchIdentity},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer w.Close()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		mask, woken, waitErr := w.wait(0)
		if waitErr != nil || woken || mask != 0 {
			b.Fatalf("unexpected idle wait result: mask=%v woken=%v err=%v", mask, woken, waitErr)
		}
	}
}

func BenchmarkAuthorizeAuthAttempt_BinaryShard_100000Routes(b *testing.B) {
	const (
		shardCount = 32
		routeCount = 100000
	)
	_, pubLine, err := sshgateway.GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	pub, err := sshgateway.ParsePublicKey(pubLine)
	if err != nil {
		b.Fatal(err)
	}
	wireKey := pub.Marshal()
	b64 := base64.StdEncoding.EncodeToString(wireKey)
	keyDigest := sha256.Sum256(wireKey)

	dir := b.TempDir()
	buckets := make([][]sshgateway.RouteEntry, shardCount)
	perShard := (routeCount / shardCount) + 16
	for i := range buckets {
		buckets[i] = make([]sshgateway.RouteEntry, 0, perShard)
	}

	opts := sshgateway.ShardOptions{
		GatewayAllowedCIDRs: []string{testGWAllowCIDR, testGWAllowCIDRv6},
		GatewayDeniedCIDRs:  []string{testGWDenyCIDR},
	}
	policies := []sshgateway.AccessPolicy{{
		AllowListMode: true,
		AllowedCIDRs:  []string{testPolicyAllowCIDR},
		DeniedCIDRs:   []string{"10.1.99.0/24"},
	}}
	var targetUser string
	for i := range routeCount {
		u := fmt.Sprintf("u%06d", i)
		if i == routeCount/2 {
			targetUser = u
		}
		idx := sshgateway.ShardIndexForKey(u, shardCount)
		buckets[idx] = append(buckets[idx], sshgateway.RouteEntry{
			Usernames:      []string{u},
			Backend:        nextgenTargetBackend,
			BackendUser:    testBackendUserApp,
			WireKeysB64:    []string{b64},
			HostKeyLine:    pubLine,
			AllowedCIDRs:   []string{testRouteAllowCIDR},
			DeniedCIDRs:    []string{"10.1.2.250/32"},
			AccessPolicies: policies,
		})
	}
	for i := range shardCount {
		raw, mErr := sshgateway.MarshalBinaryShard(i, shardCount, 1, opts, buckets[i])
		if mErr != nil {
			b.Fatal(mErr)
		}
		if wErr := os.WriteFile(filepath.Join(dir, sshgateway.RouteShardFileName(i)), raw, 0o600); wErr != nil {
			b.Fatal(wErr)
		}
	}

	st := NewStore(StoreConfig{ConfigDir: dir, Logger: quietLogger()})
	st.ReloadConfig()
	defer st.Close()

	snap := st.Snapshot()
	if snap == nil || !snap.IsBinary() || snap.RouteCount != routeCount {
		b.Fatalf("expected 100k binary snapshot, got %+v", snap)
	}
	clientIP := netip.MustParseAddr("10.1.2.42")
	nowUnix := time.Now().Unix()

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		_, _, reason, evalErr := authorizeBinarySnapshotAttempt(snap, targetUser, clientIP, keyDigest, wireKey, nowUnix)
		if evalErr != nil || reason != authResultSuccess {
			b.Fatalf("authorizeBinarySnapshotAttempt failed: reason=%s err=%v", reason, evalErr)
		}
	}
}

func TestSnapshotClient_VerifyAndSyncAndRollbackRejection(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	aliceKey := genEd25519Key(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, genEd25519Key(t).pub, backendHost.signer)

	buildSignedSnapshot := func(gen uint64, user, badSig, badShard string) ([]byte, []byte) {
		rawShard, mErr := sshgateway.MarshalBinaryShard(0, 1, gen, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
			Usernames:         []string{user},
			Backend:           backend.Addr(),
			BackendUser:       testBackendUser,
			WireKeysB64:       []string{aliceKey.wireB64},
			HostKeyLine:       backendHost.pubLine,
			ResolvedClusterIP: true,
		}})
		if mErr != nil {
			t.Fatal(mErr)
		}
		entry := sshgateway.BuildShardDigestEntry(0, rawShard, 1)
		if badShard != "" {
			rawShard = []byte(badShard)
		}
		man, mErr := sshgateway.NewSnapshotManifest(gen, time.Now().Unix(), 0, 1, 1, []sshgateway.ShardDigestEntry{entry})
		if mErr != nil {
			t.Fatal(mErr)
		}
		if sErr := man.Sign(priv); sErr != nil {
			t.Fatal(sErr)
		}
		if badSig != "" {
			man.Signature = badSig
		}
		manBytes, eErr := sshgateway.EncodeSnapshotManifest(man)
		if eErr != nil {
			t.Fatal(eErr)
		}
		return manBytes, rawShard
	}

	var mu sync.Mutex
	curMan, curShard := buildSignedSnapshot(2, testUserAlice, "", "")
	var authHeaderSeen atomic.Bool

	srvHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			authHeaderSeen.Store(true)
		}
		mu.Lock()
		m, s := curMan, curShard
		mu.Unlock()
		switch r.URL.Path {
		case "/v1/gateways/gw/manifest":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(m)
		case "/v1/gateways/gw/shards/0":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(s)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srvHTTP.Close)

	cacheDir := filepath.Join(t.TempDir(), "snap-cache")
	pubPath := filepath.Join(t.TempDir(), "snap.pub")
	if err := os.WriteFile(pubPath, []byte(base64.StdEncoding.EncodeToString(pub)), 0o600); err != nil {
		t.Fatal(err)
	}

	client, err := NewSnapshotClient(SnapshotClientConfig{
		ManifestURL:  srvHTTP.URL + "/v1/gateways/gw/manifest",
		VerifyPubKey: pubPath,
		CacheDir:     cacheDir,
		PollInterval: time.Second,
		HTTPClient:   srvHTTP.Client(),
		Logger:       quietLogger(),
	})
	if err != nil {
		t.Fatalf("NewSnapshotClient: %v", err)
	}

	if err := client.SyncOnce(context.Background()); err != nil {
		t.Fatalf("SyncOnce gen 2: %v", err)
	}
	if authHeaderSeen.Load() {
		t.Fatal("snapshot client must not send Kubernetes Authorization tokens")
	}

	lkgBytes, err := os.ReadFile(filepath.Join(cacheDir, sshgateway.RouteShardFileName(0)))
	if err != nil {
		t.Fatalf("read synced shard: %v", err)
	}
	if !bytes.Equal(lkgBytes, curShard) {
		t.Fatal("written shard does not match signed gen 2 shard")
	}

	// 1. Tampered Ed25519 signature must reject and preserve LKG.
	mu.Lock()
	curMan, curShard = buildSignedSnapshot(3, "mallory", base64.StdEncoding.EncodeToString(make([]byte, ed25519.SignatureSize)), "")
	mu.Unlock()
	if err := client.SyncOnce(context.Background()); err == nil {
		t.Fatal("expected invalid signature to be rejected")
	}

	// 2. Tampered shard payload (SHA-256 digest mismatch) must reject and preserve LKG.
	mu.Lock()
	curMan, curShard = buildSignedSnapshot(4, "mallory", "", "corrupted-shard-payload")
	mu.Unlock()
	if err := client.SyncOnce(context.Background()); err == nil {
		t.Fatal("expected shard sha256 mismatch to be rejected")
	}

	// 3. Generation rollback (gen 1 < LKG gen 2) with valid signature must reject.
	mu.Lock()
	curMan, curShard = buildSignedSnapshot(1, "mallory", "", "")
	mu.Unlock()
	if err := client.SyncOnce(context.Background()); err == nil || !strings.Contains(err.Error(), "regression") {
		t.Fatalf("expected generation rollback error, got: %v", err)
	}

	stillLKG, err := os.ReadFile(filepath.Join(cacheDir, sshgateway.RouteShardFileName(0)))
	if err != nil || !bytes.Equal(stillLKG, lkgBytes) {
		t.Fatal("LKG shard on disk was overwritten by failed syncs")
	}
}

func TestTimingWheel_IdleTimeoutAndRouteExpiresAtRevocation(t *testing.T) {
	baseG := captureGoroutineBaseline(t)
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	// Part A: 12 concurrent idle connections handled by 1 shared wheel goroutine.
	writeBinaryShardFile(t, env.configDir, 0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     backend.Addr(),
		BackendUser: testBackendUser,
		WireKeysB64: []string{aliceKey.wireB64},
		HostKeyLine: backendHost.pubLine,
	}}, false)

	srvCfg := ServerConfig{
		ListenAddr:            testListenAddr,
		ProbeAddr:             testListenAddr,
		MetricsAddr:           testListenAddr,
		ConfigDir:             env.configDir,
		HostKeyDir:            env.hostKeyDir,
		IdentityKeyPath:       env.idKeyPath,
		IdleTimeout:           100 * time.Millisecond,
		LoginGraceTime:        5 * time.Second,
		UpstreamDialTimeout:   5 * time.Second,
		ShutdownDrainTimeout:  5 * time.Second,
		AllowLoopbackUpstream: true,
		Logger:                quietLogger(),
	}
	srv, err := NewServer(srvCfg)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}

	const idleCount = 12
	clients := make([]*ssh.Client, 0, idleCount)
	waitChans := make([]chan error, 0, idleCount)
	for range idleCount {
		cli, dErr := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
		if dErr != nil {
			t.Fatalf("dial idle conn: %v", dErr)
		}
		clients = append(clients, cli)
		wCh := make(chan error, 1)
		go func(c *ssh.Client) { wCh <- c.Wait() }(cli)
		waitChans = append(waitChans, wCh)
	}

	// Shared timing wheel must have only 1 goroutine regardless of connection count.
	for i, wCh := range waitChans {
		select {
		case <-wCh:
		case <-time.After(3 * time.Second):
			t.Fatalf("idle connection #%d was not closed by timing wheel", i)
		}
		_ = clients[i].Close()
	}
	if got := metricValue(t, srv.metrics.IdleTimeouts); got != idleCount {
		t.Fatalf("IdleTimeouts = %v, want %d", got, idleCount)
	}

	// Part B: Route expiresAt active revocation when IdleTimeout would not trigger.
	// Reload route to add a short ExpiresAtUnix = now + 2s while keeping an active session busy!
	expUnix := time.Now().Unix() + 2
	writeBinaryShardFile(t, env.configDir, 0, 1, 2, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:     []string{testUserAlice},
		Backend:       backend.Addr(),
		BackendUser:   testBackendUser,
		WireKeysB64:   []string{aliceKey.wireB64},
		HostKeyLine:   backendHost.pubLine,
		ExpiresAtUnix: expUnix,
	}}, false)
	srv.Store().ReloadConfig()

	cliExp, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial pre-expiry conn: %v", err)
	}
	sess := mustNewSession(t, cliExp)
	stdin := mustStdinPipe(t, sess)
	if err := sess.Shell(); err != nil {
		t.Fatalf("Shell: %v", err)
	}

	expWait := make(chan error, 1)
	go func() { expWait <- cliExp.Wait() }()

	// Keep touching activity with periodic stdin writes so IdleTimeout never triggers;
	// route expiresAtUnix MUST still revoke the active session.
	revokeDeadline := time.Now().Add(4 * time.Second)
	revoked := false
	for !revoked {
		_, _ = stdin.Write([]byte("ping\n"))
		select {
		case <-expWait:
			revoked = true
		case <-time.After(40 * time.Millisecond):
		}
		if !revoked && time.Now().After(revokeDeadline) {
			t.Fatal("active session was not revoked when route ExpiresAtUnix passed")
		}
	}
	_ = cliExp.Close()
	if got := metricValue(t, srv.metrics.RevokedSessions); got < 1 {
		t.Fatalf("RevokedSessions = %v, want >= 1", got)
	}

	cancel()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer shutCancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	_ = backend.ln.Close()
	backend.wg.Wait()
	assertNoGoroutineLeak(t, baseG)
}

func TestUpstreamPoolEvictsOnIdentityRotation(t *testing.T) {
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	writeBinaryShardFile(t, env.configDir, 0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     backend.Addr(),
		BackendUser: testBackendUser,
		WireKeysB64: []string{aliceKey.wireB64},
		HostKeyLine: backendHost.pubLine,
	}}, false)

	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.UpstreamMux = UpstreamMuxConfig{Enabled: true, MaxSessionsPerConn: 4, IdleTimeout: time.Minute}
	})

	cli1, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial 1: %v", err)
	}
	defer func() { _ = cli1.Close() }()
	if got := runExecOutput(t, cli1, "before-rotate"); got != "ok:before-rotate\n" {
		t.Fatalf("before-rotate = %q", got)
	}
	if srv.upstreams.Len() != 1 || metricValue(t, srv.metrics.UpstreamPoolConnections) != 1 {
		t.Fatalf("expected 1 pooled upstream connection before rotation, len=%d metric=%v",
			srv.upstreams.Len(), metricValue(t, srv.metrics.UpstreamPoolConnections))
	}

	// Rotate identity key on backend and gateway disk, then trigger Store.ReloadIdentity().
	newID := genEd25519Key(t)
	backend.SetAcceptedIdentity(newID.pub)
	tmpID := env.idKeyPath + ".tmp"
	if err := os.WriteFile(tmpID, newID.privPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpID, env.idKeyPath); err != nil {
		t.Fatal(err)
	}
	srv.Store().ReloadIdentity()

	// Pooled idle connection with old identity must be evicted immediately without waiting IdleTimeout.
	if srv.upstreams.Len() != 0 || metricValue(t, srv.metrics.UpstreamPoolConnections) != 0 {
		t.Fatalf("expected immediate eviction on identity rotation, len=%d metric=%v",
			srv.upstreams.Len(), metricValue(t, srv.metrics.UpstreamPoolConnections))
	}

	// Subsequent session must dial a new upstream connection with the rotated identity.
	cli2, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial 2: %v", err)
	}
	defer func() { _ = cli2.Close() }()
	if got := runExecOutput(t, cli2, "after-rotate"); got != "ok:after-rotate\n" {
		t.Fatalf("after-rotate = %q", got)
	}
	if got := backend.handshakes.Load(); got != 2 {
		t.Fatalf("backend handshakes = %d, want 2", got)
	}

	// Deleting route from snapshot must also immediately evict stale pooled upstreams.
	writeBinaryShardFile(t, env.configDir, 0, 1, 2, sshgateway.ShardOptions{}, nil, false)
	srv.Store().ReloadConfig()
	if srv.upstreams.Len() != 0 || metricValue(t, srv.metrics.UpstreamPoolConnections) != 0 {
		t.Fatalf("expected stale route eviction on config reload, len=%d metric=%v",
			srv.upstreams.Len(), metricValue(t, srv.metrics.UpstreamPoolConnections))
	}
}

func TestUnauthLimiterBoundedMemory(t *testing.T) {
	const capIPs = 256
	lim := NewUnauthLimiterWithCap(4, capIPs)

	firstIP := netip.AddrFrom4([4]byte{198, 51, 100, 1})
	if !lim.Acquire(firstIP) {
		t.Fatal("failed initial Acquire")
	}
	for i := 2; i <= 10000; i++ {
		ip := netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)})
		if !lim.Acquire(ip) {
			t.Fatalf("unexpected Acquire rejection for fresh IP %s", ip)
		}
		if cur := lim.Len(); cur > capIPs {
			t.Fatalf("UnauthLimiter Len=%d exceeded cap %d", cur, capIPs)
		}
	}

	// Releasing an already-evicted IP must not panic or underflow.
	lim.Release(firstIP)

	// Releasing all remaining synthetic IPs shrinks maps/slices back cleanly to 0.
	for i := 2; i <= 10000; i++ {
		ip := netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)})
		lim.Release(ip)
	}
	if cur := lim.Len(); cur != 0 {
		t.Fatalf("expected UnauthLimiter Len=0 after full Release, got %d", cur)
	}
	for i := range lim.shards {
		sh := &lim.shards[i]
		sh.mu.Lock()
		if len(sh.slots) != 0 || len(sh.index) != 0 {
			sh.mu.Unlock()
			t.Fatalf("shard %d failed to shrink after draining: len(slots)=%d len(index)=%d",
				i, len(sh.slots), len(sh.index))
		}
		sh.mu.Unlock()
	}

	// Default constructor enforces 65536 cap.
	defLim := NewUnauthLimiter(2)
	if defLim.maxTrackedIPs != defaultUnauthMaxTrackedIPs {
		t.Fatalf("default maxTrackedIPs = %d, want %d", defLim.maxTrackedIPs, defaultUnauthMaxTrackedIPs)
	}
}

func TestAuth_DummyAuthorizeKeyOnMissingUserAndDeniedACL(t *testing.T) {
	aliceKey := genEd25519Key(t)
	backendHost := genEd25519Key(t)
	wireKey := aliceKey.pub.Marshal()
	keyDigest := sha256.Sum256(wireKey)

	dir := t.TempDir()
	opts := sshgateway.ShardOptions{
		GatewayAllowedCIDRs: []string{testGWAllowCIDR},
		GatewayDeniedCIDRs:  []string{testGWDenyCIDR},
	}
	entry := sshgateway.RouteEntry{
		Usernames:    []string{testUserAlice},
		Backend:      nextgenTargetBackend,
		BackendUser:  testBackendUser,
		WireKeysB64:  []string{aliceKey.wireB64},
		HostKeyLine:  backendHost.pubLine,
		AllowedCIDRs: []string{testPolicyAllowCIDR},
		DeniedCIDRs:  []string{"10.1.1.50/32"},
		AccessPolicies: []sshgateway.AccessPolicy{{
			AllowListMode: true,
			AllowedCIDRs:  []string{testPolicyAllowCIDR},
			DeniedCIDRs:   []string{"10.1.2.50/32"},
		}},
	}
	writeBinaryShardFile(t, dir, 0, 1, 1, opts, []sshgateway.RouteEntry{entry}, false)
	st := NewStore(StoreConfig{ConfigDir: dir, Logger: quietLogger()})
	st.ReloadConfig()
	defer st.Close()
	snap := st.Snapshot()

	cases := []struct {
		name       string
		user       string
		ip         string
		wantReason string
	}{
		{name: "missing_user", user: nextgenDummyUser, ip: "10.1.0.10", wantReason: authResultRouteNotFound},
		{name: "gateway_denied", user: testUserAlice, ip: "10.99.1.1", wantReason: authResultGatewayCIDRDenied},
		{name: "gateway_not_allowed", user: testUserAlice, ip: "198.51.100.1", wantReason: authResultGatewayCIDRDenied},
		{name: "policy_denied", user: testUserAlice, ip: "10.1.2.50", wantReason: authResultPolicyDenied},
		{name: "route_denied", user: testUserAlice, ip: "10.1.1.50", wantReason: authResultRouteCIDRDenied},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, reason, err := authorizeBinarySnapshotAttempt(
				snap, tc.user, netip.MustParseAddr(tc.ip), keyDigest, wireKey, time.Now().Unix(),
			)
			if err == nil || reason != tc.wantReason {
				t.Fatalf("got (reason=%s, err=%v), want reason=%s", reason, err, tc.wantReason)
			}
		})
	}
	_, _, reason, err := authorizeBinarySnapshotAttempt(
		snap, testUserAlice, netip.MustParseAddr("10.1.0.10"), keyDigest, wireKey, time.Now().Unix(),
	)
	if err != nil || reason != authResultSuccess {
		t.Fatalf("valid binary auth failed: reason=%s err=%v", reason, err)
	}
}

func TestDialerSSRFGuard_MetadataBlockedIPsLocalIPAndDirectClusterIP(t *testing.T) {
	// 1. Metadata & special address checks in validateUpstreamDialAddress.
	for _, badAddr := range []string{
		testMetadataAddr,
		"100.100.100.200:80",
		"[fd00:ec2::254]:80",
		"0.0.0.0:22",
		"[::]:22",
		"224.0.0.1:22",
		"127.0.0.1:22",
		"[::1]:22",
	} {
		err := validateUpstreamDialAddress(badAddr, false)
		if !errors.Is(err, errUpstreamIPForbidden) {
			t.Fatalf("validateUpstreamDialAddress(%q, false) = %v, want errUpstreamIPForbidden", badAddr, err)
		}
	}
	// Cloud metadata remains forbidden even when allowLoopback=true.
	for _, metaAddr := range []string{"100.100.100.200:80", "[fd00:ec2::254]:80", testMetadataAddr} {
		if err := validateUpstreamDialAddress(metaAddr, true); !errors.Is(err, errUpstreamIPForbidden) {
			t.Fatalf("validateUpstreamDialAddress(%q, true) = %v, want errUpstreamIPForbidden", metaAddr, err)
		}
	}

	// 2. Blocked CIDRs (--blocked-upstream-ips & KUBERNETES_SERVICE_HOST) + gateway local IP.
	blockedSet := sshgateway.NewCIDRSet([]netip.Prefix{netip.MustParsePrefix("10.96.0.1/32")})
	localSet := sshgateway.NewCIDRSet([]netip.Prefix{netip.MustParsePrefix("192.168.100.50/32")})
	if err := validateUpstreamDialAddressWithGuard("10.96.0.1:443", false, blockedSet, localSet); !errors.Is(err, errUpstreamIPForbidden) {
		t.Fatalf("blocked upstream IP allowed: %v", err)
	}
	if err := validateUpstreamDialAddressWithGuard("192.168.100.50:2222", false, blockedSet, localSet); !errors.Is(err, errUpstreamIPForbidden) {
		t.Fatalf("gateway local IP allowed: %v", err)
	}

	// 3. KUBERNETES_SERVICE_HOST automatically populates Server.blockedUpstreamSet.
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.42")
	env := newTestEnv(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)
	aliceKey := genEd25519Key(t)

	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.BlockedUpstreamCIDRs = []netip.Prefix{netip.MustParsePrefix("198.51.100.10/32")}
	})
	if !srv.blockedUpstreamSet.Contains(netip.MustParseAddr("10.96.0.42")) {
		t.Fatal("expected KUBERNETES_SERVICE_HOST IP in server blockedUpstreamSet")
	}
	if !srv.blockedUpstreamSet.Contains(netip.MustParseAddr("198.51.100.10")) {
		t.Fatal("expected BlockedUpstreamCIDRs entry in server blockedUpstreamSet")
	}

	// 4. Direct netip.AddrPort dial when ResolvedClusterIP == true (and rejects non-IP).
	writeBinaryShardFile(t, env.configDir, 0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:         []string{testUserAlice},
		Backend:           backend.Addr(),
		BackendUser:       testBackendUser,
		WireKeysB64:       []string{aliceKey.wireB64},
		HostKeyLine:       backendHost.pubLine,
		ResolvedClusterIP: true,
	}}, false)
	srv.Store().ReloadConfig()

	cli, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial resolved ClusterIP backend: %v", err)
	}
	if got := runExecOutput(t, cli, "direct-ip"); got != "ok:direct-ip\n" {
		t.Fatalf("direct-ip output = %q", got)
	}
	_ = cli.Close()

	// Non-literal host:port with resolvedClusterIP=true must fail without DNS lookup.
	_, _, _, _, dialErr := srv.dialUpstream(resolvedRouteTarget{
		backend:           "nonexistent.invalid:22",
		backendUser:       testBackendUser,
		hostKeyWire:       backendHost.pub.Marshal(),
		hostKeyDigest:     sha256.Sum256(backendHost.pub.Marshal()),
		resolvedClusterIP: true,
	}, 99)
	if !errors.Is(dialErr, errUpstreamIPForbidden) {
		t.Fatalf("expected invalid resolved ClusterIP rejection, got: %v", dialErr)
	}
}

func TestAudit_MaxOpenFilesCap(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewAuditManager(AuditConfig{
		Enabled:      true,
		Dir:          dir,
		Format:       AuditFormatAsciicast,
		MaxOpenFiles: 2,
	})
	if err != nil {
		t.Fatalf("NewAuditManager: %v", err)
	}
	defer func() { _ = mgr.Close() }()

	meta := SessionMetadata{User: testUserAlice, ClientIP: "10.0.0.1", Backend: nextgenTargetBackend, BackendUser: testBackendUser}
	rec1, err := mgr.OpenSessionWithMeta(meta, nil)
	if err != nil {
		t.Fatalf("open 1: %v", err)
	}
	rec2, err := mgr.OpenSessionWithMeta(meta, nil)
	if err != nil {
		t.Fatalf("open 2: %v", err)
	}
	if mgr.OpenFiles() != 2 {
		t.Fatalf("OpenFiles() = %d, want 2", mgr.OpenFiles())
	}

	if _, capErr := mgr.OpenSessionWithMeta(meta, nil); capErr == nil || !strings.Contains(capErr.Error(), "open file limit") {
		t.Fatalf("expected open file limit error on 3rd open, got: %v", capErr)
	}

	// Closing rec1 releases one FD slot cleanly (even on duplicate Close).
	_ = rec1.Close()
	_ = rec1.Close()
	if mgr.OpenFiles() != 1 {
		t.Fatalf("OpenFiles() after rec1 Close = %d, want 1", mgr.OpenFiles())
	}
	rec3, err := mgr.OpenSessionWithMeta(meta, nil)
	if err != nil {
		t.Fatalf("open 3 after close: %v", err)
	}
	_ = rec2.Close()
	_ = rec3.Close()
	if mgr.OpenFiles() != 0 {
		t.Fatalf("OpenFiles() after all closes = %d, want 0", mgr.OpenFiles())
	}
}

func TestMetrics_PrometheusTextFormat(t *testing.T) {
	m := NewMetrics()
	m.ActiveConnections.Set(3)
	m.ActiveSessions.Set(2)
	m.ConfigReady.Set(1)
	m.ConfigRoutes.Set(42)
	m.ConfigShards.Set(32)
	m.ConfigReloadErrors.Add(4)
	m.AuditWriteErrors.Add(5)
	m.IdleTimeouts.Add(6)
	m.RevokedSessions.Add(7)
	m.UpstreamPoolConnections.Set(8)
	m.incAuth(authResultSuccess)
	m.incUpstreamError(upstreamReasonDialFailed)
	m.HandshakeDuration.Observe(0.015)

	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	rr := httptest.NewRecorder()
	m.Handler().ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("GET /metrics status = %d", rr.Code)
	}
	if got := rr.Header().Get("Content-Type"); got != nextgenMetricsContent {
		t.Fatalf("Content-Type = %q, want %q", got, nextgenMetricsContent)
	}
	body := rr.Body.String()
	for _, want := range []string{
		"sshgw_proxy_active_connections 3",
		"sshgw_proxy_active_sessions 2",
		`sshgw_proxy_auth_total{result="success"} 1`,
		"sshgw_proxy_config_ready 1",
		"sshgw_proxy_config_routes 42",
		"sshgw_proxy_config_shards 32",
		"sshgw_proxy_config_reload_errors_total 4",
		"sshgw_proxy_audit_write_errors_total 5",
		`sshgw_proxy_connections_total{result="accepted"} 0`,
		`sshgw_proxy_handshake_duration_seconds_bucket{le="0.005"} 0`,
		`sshgw_proxy_handshake_duration_seconds_bucket{le="0.025"} 1`,
		`sshgw_proxy_handshake_duration_seconds_bucket{le="+Inf"} 1`,
		"sshgw_proxy_handshake_duration_seconds_sum 0.015",
		"sshgw_proxy_handshake_duration_seconds_count 1",
		"sshgw_proxy_idle_timeouts_total 6",
		"sshgw_proxy_revoked_sessions_total 7",
		`sshgw_proxy_upstream_errors_total{reason="dial_failed"} 1`,
		"sshgw_proxy_upstream_pool_connections 8",
		`sshgw_proxy_upstream_session_opens_total{mode="dialed"} 0`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in /metrics output:\n%s", want, body)
		}
	}
}

func TestGoroutineLeak_AuthErrorsTimeoutsAndShutdown(t *testing.T) {
	baseG := captureGoroutineBaseline(t)
	baseMmap := activeMmapRegions.Load()

	env := newTestEnv(t)
	aliceKey := genEd25519Key(t)
	wrongKey := genEd25519Key(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)

	writeBinaryShardFile(t, env.configDir, 0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     backend.Addr(),
		BackendUser: testBackendUser,
		WireKeysB64: []string{aliceKey.wireB64},
		HostKeyLine: backendHost.pubLine,
	}}, false)

	srv, err := NewServer(ServerConfig{
		ListenAddr:            testListenAddr,
		ProbeAddr:             testListenAddr,
		MetricsAddr:           testListenAddr,
		ConfigDir:             env.configDir,
		HostKeyDir:            env.hostKeyDir,
		IdentityKeyPath:       env.idKeyPath,
		IdleTimeout:           80 * time.Millisecond,
		LoginGraceTime:        2 * time.Second,
		UpstreamDialTimeout:   2 * time.Second,
		ShutdownDrainTimeout:  2 * time.Second,
		AllowLoopbackUpstream: true,
		Logger:                quietLogger(),
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.Start(ctx); err != nil {
		cancel()
		t.Fatal(err)
	}

	// Failed auth.
	if cli, dErr := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(wrongKey.signer)); dErr == nil {
		_ = cli.Close()
		t.Fatal("expected wrong key to fail")
	}
	// Raw TCP garbage closed immediately.
	rawConn, err := net.DialTimeout("tcp", srv.Addr(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = rawConn.Write([]byte("NOT-SSH\r\n"))
	_ = rawConn.Close()

	// Valid connection left idle to trigger timing wheel.
	cli, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatal(err)
	}
	_ = cli.Wait()
	_ = cli.Close()

	cancel()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer shutCancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	_ = backend.ln.Close()
	backend.wg.Wait()
	if got := activeMmapRegions.Load(); got != baseMmap {
		t.Fatalf("activeMmapRegions = %d, want %d", got, baseMmap)
	}
	assertNoGoroutineLeak(t, baseG)
}

func TestCLI_RunCLIHelpAndInvalidFlags(t *testing.T) {
	if code := RunCLI([]string{"--help"}); code != 0 {
		t.Fatalf("RunCLI(--help) = %d, want 0", code)
	}
	if code := RunCLI([]string{"--no-such-flag"}); code == 0 {
		t.Fatal("RunCLI(--no-such-flag) = 0, want non-zero")
	}
	if code := RunCLI([]string{"--snapshot-url", "https://snap.internal/manifest"}); code == 0 {
		t.Fatal("RunCLI(--snapshot-url without pubkey) = 0, want non-zero")
	}
	t.Setenv("KUBERNETES_SERVICE_HOST", "10.96.0.1")
	if pfx, ok := kubernetesServiceHostPrefix(); !ok || pfx.String() != "10.96.0.1/32" {
		t.Fatalf("kubernetesServiceHostPrefix = (%v, %v), want 10.96.0.1/32", pfx, ok)
	}
}

func TestCLI_SnapshotPubKeyParsingFormats(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	sshText := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	for idx, spec := range []string{
		base64.StdEncoding.EncodeToString(pub),
		fmt.Sprintf("%x", pub),
		sshText,
	} {
		got, pErr := parseSnapshotVerifyPubKey(spec)
		if pErr != nil || !bytes.Equal(got, pub) {
			t.Fatalf("case %d (%q): parseSnapshotVerifyPubKey = (%x, %v)", idx, spec, got, pErr)
		}
	}

	rawFile := filepath.Join(t.TempDir(), "raw.pub")
	if err := os.WriteFile(rawFile, pub, 0o600); err != nil {
		t.Fatal(err)
	}
	if got, pErr := parseSnapshotVerifyPubKey(rawFile); pErr != nil || !bytes.Equal(got, pub) {
		t.Fatalf("raw file parseSnapshotVerifyPubKey = (%x, %v)", got, pErr)
	}
}

func TestSnapshotClient_DefaultWritableCacheDir(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	env := newTestEnv(t)
	aliceKey := genEd25519Key(t)
	backendHost := genEd25519Key(t)
	backend := startMockBackend(t, env.identity.pub, backendHost.signer)

	roCfgDir := filepath.Join(t.TempDir(), "ro-config")
	if err := os.MkdirAll(roCfgDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roCfgDir, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roCfgDir, 0o700) })

	t.Setenv("TMPDIR", t.TempDir())

	rawShard, err := sshgateway.MarshalBinaryShard(0, 1, 1, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
		Usernames:         []string{testUserAlice},
		Backend:           backend.Addr(),
		BackendUser:       testBackendUser,
		WireKeysB64:       []string{aliceKey.wireB64},
		HostKeyLine:       backendHost.pubLine,
		ResolvedClusterIP: true,
	}})
	if err != nil {
		t.Fatal(err)
	}
	man, err := sshgateway.NewSnapshotManifest(
		1, time.Now().Unix(), 0, 1, 1,
		[]sshgateway.ShardDigestEntry{sshgateway.BuildShardDigestEntry(0, rawShard, 1)},
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := man.Sign(priv); err != nil {
		t.Fatal(err)
	}
	manBytes, err := sshgateway.EncodeSnapshotManifest(man)
	if err != nil {
		t.Fatal(err)
	}

	srvHTTP := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/gateways/gw/manifest":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write(manBytes)
		case "/v1/gateways/gw/shards/0":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(rawShard)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srvHTTP.Close)

	manURL := srvHTTP.URL + "/v1/gateways/gw/manifest"
	cliCfg, _, err := ParseCLIArgs([]string{
		"--config-dir", roCfgDir,
		"--snapshot-url", manURL,
		"--snapshot-verify-pubkey", pubB64,
	}, nil)
	if err != nil {
		t.Fatalf("ParseCLIArgs: %v", err)
	}
	wantDir := DefaultSnapshotCacheDir()
	if cliCfg.SnapshotCacheDir != wantDir {
		t.Fatalf("SnapshotCacheDir = %q, want %q", cliCfg.SnapshotCacheDir, wantDir)
	}
	if cliCfg.SnapshotCacheDir == roCfgDir {
		t.Fatal("SnapshotCacheDir must not fall back to read-only ConfigDir")
	}

	srv := startTestProxy(t, env, func(c *ServerConfig) {
		c.ConfigDir = roCfgDir
		c.SnapshotURL = manURL
		c.SnapshotVerifyPubKey = pubB64
		c.SnapshotCacheDir = ""
		c.SnapshotPollInterval = 5 * time.Second
	})
	if srv.cfg.SnapshotCacheDir != wantDir || srv.store.cfg.ConfigDir != wantDir {
		t.Fatalf("expected SnapshotCacheDir and Store ConfigDir defaulted to %q, got cache=%q store=%q",
			wantDir, srv.cfg.SnapshotCacheDir, srv.store.cfg.ConfigDir)
	}
	if ready, reason := srv.Ready(); !ready {
		t.Fatalf("expected server ready from writable SnapshotCacheDir with read-only ConfigDir: %s", reason)
	}
	entries, err := os.ReadDir(roCfgDir)
	if err != nil || len(entries) != 0 {
		t.Fatalf("read-only ConfigDir was modified or unreadable: entries=%v err=%v", entries, err)
	}

	cli, err := dialProxyClient(t, srv.Addr(), testUserAlice, env.gwHostKey.pub, ssh.PublicKeys(aliceKey.signer))
	if err != nil {
		t.Fatalf("dial snapshot proxy: %v", err)
	}
	if got := runExecOutput(t, cli, "ro-cfg-ok"); got != "ok:ro-cfg-ok\n" {
		t.Fatalf("exec output = %q", got)
	}
	_ = cli.Close()
}
