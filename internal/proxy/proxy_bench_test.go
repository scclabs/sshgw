package proxy

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

func buildBenchSnapshot(routeCount int) (*RouteSnapshot, string, [32]byte) {
	const shardCount = 32
	shardUsers := make([]map[string]*sshgateway.CompiledRoute, shardCount)
	perShard := max(routeCount/shardCount+1, 16)
	for i := range shardUsers {
		shardUsers[i] = make(map[string]*sshgateway.CompiledRoute, perShard)
	}

	keyDigest := sha256.Sum256([]byte("bench-ed25519-wire-key"))
	ks := sshgateway.NewKeySetFromDigests([][32]byte{keyDigest})
	gwAllow := sshgateway.NewCIDRSet([]netip.Prefix{
		netip.MustParsePrefix(testGWAllowCIDR),
		netip.MustParsePrefix(testGWAllowCIDRv6),
	})
	gwDeny := sshgateway.NewCIDRSet([]netip.Prefix{
		netip.MustParsePrefix(testGWDenyCIDR),
	})
	pol := &sshgateway.CompiledAccessPolicy{
		Allow: sshgateway.NewCIDRSet([]netip.Prefix{netip.MustParsePrefix(testPolicyAllowCIDR)}),
		Deny:  sshgateway.NewCIDRSet([]netip.Prefix{netip.MustParsePrefix("10.1.99.0/24")}),
	}
	routeAllow := sshgateway.NewCIDRSet([]netip.Prefix{netip.MustParsePrefix(testRouteAllowCIDR)})
	routeDeny := sshgateway.NewCIDRSet([]netip.Prefix{netip.MustParsePrefix("10.1.2.250/32")})
	policies := []*sshgateway.CompiledAccessPolicy{pol}

	routes := make([]sshgateway.CompiledRoute, routeCount)
	var targetUser string
	for i := range routeCount {
		u := fmt.Sprintf("u%06d", i)
		if i == routeCount/2 {
			targetUser = u
		}
		routes[i] = sshgateway.CompiledRoute{
			Backend:        nextgenTargetBackend,
			BackendUser:    testBackendUserApp,
			Keys:           ks,
			AllowCIDRs:     routeAllow,
			DenyCIDRs:      routeDeny,
			AccessPolicies: policies,
		}
		idx := sshgateway.ShardIndexForKey(u, shardCount)
		shardUsers[idx][u] = &routes[i]
	}

	return &RouteSnapshot{
		ShardCount: shardCount,
		RouteCount: routeCount,
		UserCount:  routeCount,
		GWAllow:    gwAllow,
		GWDeny:     gwDeny,
		ShardUsers: shardUsers,
	}, targetUser, keyDigest
}

func BenchmarkAuthorizeAuthAttempt_10000Routes(b *testing.B) {
	benchAuthorizeAuthAttempt(b, 10000)
}

func BenchmarkAuthorizeAuthAttempt_100000Routes(b *testing.B) {
	benchAuthorizeAuthAttempt(b, 100000)
}

func benchAuthorizeAuthAttempt(b *testing.B, routeCount int) {
	b.Helper()
	snap, user, digest := buildBenchSnapshot(routeCount)
	store := NewStore(StoreConfig{Logger: quietLogger()})
	store.snapshot.Store(snap)
	srv := &Server{store: store}
	clientIP := netip.MustParseAddr("10.1.2.42")

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r, reason, err := srv.authorizeAuthAttempt(user, clientIP, digest)
		if err != nil || r == nil || reason != authResultSuccess {
			b.Fatalf("authorizeAuthAttempt failed: reason=%s err=%v", reason, err)
		}
	}
}

func BenchmarkThreeLayerCIDR_64Rules(b *testing.B) {
	pfxs := make([]netip.Prefix, 64)
	for i := range 64 {
		pfxs[i] = netip.MustParsePrefix(fmt.Sprintf("10.50.%d.0/24", i*2+2))
	}
	allowSet := sshgateway.NewCIDRSet(pfxs)
	denySet := sshgateway.NewCIDRSet([]netip.Prefix{netip.MustParsePrefix("10.50.128.250/32")})
	policies := []*sshgateway.CompiledAccessPolicy{
		{Allow: allowSet, Deny: denySet},
		{Allow: allowSet, Deny: denySet},
	}
	ip := netip.MustParseAddr("10.50.128.42")

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if !checkGatewayCIDR(ip, allowSet, denySet) ||
			!checkAccessPolicies(ip, policies) ||
			!checkRouteCIDR(ip, allowSet, denySet) {
			b.Fatal("expected IP allowed across 3 layers")
		}
	}
}

func BenchmarkRateLimiterAllow_Disabled(b *testing.B) {
	rl := NewRateLimiter(nil)
	ip := netip.MustParseAddr("203.0.113.5")
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if !rl.Allow(ip) {
				b.Fatal("disabled rate limiter denied")
			}
		}
	})
}

func BenchmarkRateLimiterAllow_Normal(b *testing.B) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(func() time.Time { return now })
	rl.Configure(&sshgateway.CompiledRateLimit{
		MaxConnections: 1000000,
		WindowSeconds:  60,
		MaxTrackedIPs:  8192,
	})
	var seq atomic.Uint32
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			n := seq.Add(1)
			ip := netip.AddrFrom4([4]byte{198, 51, byte((n >> 8) & 0x0f), byte(n)})
			_ = rl.Allow(ip)
		}
	})
}

func BenchmarkRateLimiterAllow_SaturatedEviction(b *testing.B) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	rl := NewRateLimiter(func() time.Time { return now })
	rl.Configure(&sshgateway.CompiledRateLimit{
		MaxConnections: 2,
		WindowSeconds:  60,
		MaxTrackedIPs:  256,
	})
	for i := range 512 {
		ip := netip.AddrFrom4([4]byte{198, 18, byte(i >> 8), byte(i)})
		_ = rl.Allow(ip)
		_ = rl.Allow(ip)
		_ = rl.Allow(ip)
	}
	var seq uint32
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		seq++
		ip := netip.AddrFrom4([4]byte{198, 19, byte(seq >> 8), byte(seq)})
		_ = rl.Allow(ip)
	}
}

func BenchmarkFailToBanAllow(b *testing.B) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	ftb := NewFailToBan(FailToBanConfig{
		Enabled:       true,
		MaxFailures:   5,
		BanDuration:   time.Hour,
		MaxTrackedIPs: 16384,
	}, quietLogger(), func() time.Time { return now })
	for i := range 1000 {
		ftb.RecordFailure(netip.AddrFrom4([4]byte{203, 0, byte(i >> 8), byte(i)}))
	}
	var seq atomic.Uint32
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			n := seq.Add(1)
			ip := netip.AddrFrom4([4]byte{198, 51, byte((n >> 8) & 0x0f), byte(n)})
			if !ftb.Allow(ip) {
				b.Fatal("unexpected ban")
			}
		}
	})
}

type benchMemConn struct {
	r    bytes.Reader
	peer net.Addr
}

func (c *benchMemConn) Read(p []byte) (int, error)       { return c.r.Read(p) }
func (c *benchMemConn) Write(p []byte) (int, error)      { return len(p), nil }
func (c *benchMemConn) Close() error                     { return nil }
func (c *benchMemConn) LocalAddr() net.Addr              { return c.peer }
func (c *benchMemConn) RemoteAddr() net.Addr             { return c.peer }
func (c *benchMemConn) SetDeadline(time.Time) error      { return nil }
func (c *benchMemConn) SetReadDeadline(time.Time) error  { return nil }
func (c *benchMemConn) SetWriteDeadline(time.Time) error { return nil }

func BenchmarkUnwrapProxyProtocolV1(b *testing.B) {
	compiled := compileProxyProtocol(ProxyProtocolConfig{
		Enabled:           true,
		AllowedPrefixes:   []netip.Prefix{netip.MustParsePrefix(testLoopbackCIDR)},
		ReadHeaderTimeout: time.Second,
	})
	hdr := []byte("PROXY TCP4 203.0.113.10 10.0.0.1 40001 2222\r\n")
	conn := &benchMemConn{peer: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		conn.r.Reset(hdr)
		if _, err := unwrapProxyProtocolCompiled(conn, compiled); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkUnwrapProxyProtocolV2(b *testing.B) {
	compiled := compileProxyProtocol(ProxyProtocolConfig{
		Enabled:           true,
		AllowedPrefixes:   []netip.Prefix{netip.MustParsePrefix(testLoopbackCIDR)},
		ReadHeaderTimeout: time.Second,
	})
	hdr := buildProxyV2HeaderIPv4([4]byte{203, 0, 113, 10}, 40001)
	conn := &benchMemConn{peer: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 40000}}
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		conn.r.Reset(hdr)
		if _, err := unwrapProxyProtocolCompiled(conn, compiled); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkStoreReloadConfig_Idle32Shards(b *testing.B) {
	dir := b.TempDir()
	_, pubLine, err := sshgateway.GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	pub, err := sshgateway.ParsePublicKey(pubLine)
	if err != nil {
		b.Fatal(err)
	}
	b64 := base64.StdEncoding.EncodeToString(pub.Marshal())
	past := time.Now().Add(-10 * time.Second)
	for i := range 32 {
		data, mErr := sshgateway.MarshalShard(i, 32, sshgateway.ShardOptions{}, []sshgateway.RouteEntry{{
			Usernames:   []string{fmt.Sprintf("user_%02d", i)},
			Backend:     nextgenTargetBackend,
			BackendUser: testBackendUserApp,
			WireKeysB64: []string{b64},
			HostKeyLine: pubLine,
		}})
		if mErr != nil {
			b.Fatal(mErr)
		}
		p := filepath.Join(dir, sshgateway.RouteShardFileName(i))
		if wErr := os.WriteFile(p, data, 0o600); wErr != nil {
			b.Fatal(wErr)
		}
		_ = os.Chtimes(p, past, past)
	}

	store := NewStore(StoreConfig{
		ConfigDir: dir,
		Metrics:   NewMetrics(),
		Logger:    quietLogger(),
	})
	store.ReloadConfig()
	if store.Snapshot() == nil || store.Snapshot().ShardCount != 32 {
		b.Fatalf("initial 32-shard load failed: %+v", store.Snapshot())
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		store.ReloadConfig()
	}
}

type discardWriteCloser struct{}

func (discardWriteCloser) Write(p []byte) (int, error) { return len(p), nil }
func (discardWriteCloser) Close() error                { return nil }

func BenchmarkSessionRecorderWrite_Asciicast(b *testing.B) {
	rec, err := newSessionRecorderWithMeta(AuditFormatAsciicast, discardWriteCloser{}, time.Now(), SessionMetadata{}, nil)
	if err != nil {
		b.Fatal(err)
	}
	chunk := []byte("drwxr-xr-x 2 app app 4096 Jan 01 00:00 workspace\t\"ok\" 你好\r\n")
	b.SetBytes(int64(len(chunk)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		if _, wErr := rec.Write(chunk); wErr != nil {
			b.Fatal(wErr)
		}
	}
}

func BenchmarkCopyAdaptive_Bulk32K(b *testing.B) {
	payload := bytes.Repeat([]byte("A"), 256*1024)
	var r bytes.Reader
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r.Reset(payload)
		if err := copyAdaptiveWithTouch(io.Discard, &r, mediumIOBufSize, nil); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkCopyAdaptive_Interactive(b *testing.B) {
	payload := []byte("ls -la /var/log/sshgw\r\n")
	var r bytes.Reader
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		r.Reset(payload)
		if err := copyAdaptiveWithTouch(io.Discard, &r, smallIOBufSize, nil); err != nil {
			b.Fatal(err)
		}
	}
}
