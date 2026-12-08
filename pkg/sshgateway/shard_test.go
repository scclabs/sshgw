package sshgateway

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestRouteShardFileNameAndShardKey(t *testing.T) {
	if got := RouteShardFileName(0); got != testShard0File {
		t.Fatalf("RouteShardFileName(0) = %q, want %s", got, testShard0File)
	}
	if got := RouteShardFileName(-5); got != testShard0File {
		t.Fatalf("RouteShardFileName(-5) = %q, want %s", got, testShard0File)
	}
	if got := RouteShardFileName(31); got != "routes-31.dat" {
		t.Fatalf("RouteShardFileName(31) = %q, want routes-31.dat", got)
	}
	if got := ShardKey(RouteEntry{Usernames: []string{testUserAlice, testUserBob}}); got != testUserAlice {
		t.Fatalf("ShardKey() = %q, want %s", got, testUserAlice)
	}
	if got := ShardKey(RouteEntry{}); got != "" {
		t.Fatalf("ShardKey(empty) = %q, want empty", got)
	}
}

func TestMarshalAndParseShardRoundTrip(t *testing.T) {
	_, keyLine1, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pub1, err := ParsePublicKey(keyLine1)
	if err != nil {
		t.Fatal(err)
	}
	_, keyLine2, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pub2, err := ParsePublicKey(keyLine2)
	if err != nil {
		t.Fatal(err)
	}
	hk := hostKey(t)
	hkLine := AuthorizedKeyLine(hk)

	b64k1 := base64.StdEncoding.EncodeToString(pub1.Marshal())
	b64k2 := base64.StdEncoding.EncodeToString(pub2.Marshal())

	opts := ShardOptions{
		GatewayAllowedCIDRs: []string{testOfficeCIDR, "2001:db8::/32"},
		GatewayDeniedCIDRs:  []string{"203.0.113.250/32"},
		GatewayRateLimit: &RateLimit{
			MaxConnections: 20,
			WindowSeconds:  60,
			MaxTrackedIPs:  8192,
			IgnoreCIDRs:    []string{"10.0.0.1", "10.1.0.0/16"},
		},
	}
	sharedPol := AccessPolicy{
		AllowListMode: true,
		AllowedCIDRs:  []string{testOfficeCIDR},
		DeniedCIDRs:   []string{"203.0.113.99/32"},
	}
	denyAllPol := AccessPolicy{AllowListMode: true}
	denyOnlyPol := AccessPolicy{AllowListMode: false, DeniedCIDRs: []string{"198.51.100.0/24"}}

	entries := []RouteEntry{
		{
			Usernames:      []string{testUserAlice, testUserAliceRO},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			WireKeysB64:    []string{b64k1, b64k2},
			HostKeyLine:    hkLine,
			AllowedCIDRs:   []string{testAllowCIDR},
			DeniedCIDRs:    []string{testDenyCIDR16},
			AccessPolicies: []AccessPolicy{sharedPol, denyOnlyPol},
		},
		{
			Usernames:      []string{testUserBob},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			WireKeysB64:    []string{b64k1, b64k2},
			HostKeyLine:    hkLine,
			AccessPolicies: []AccessPolicy{sharedPol, denyAllPol},
		},
	}

	raw, err := MarshalShard(0, 1, opts, entries)
	if err != nil {
		t.Fatalf("MarshalShard error = %v", err)
	}
	rev, body, ok := strings.Cut(string(raw), "\n")
	if !ok {
		t.Fatalf("missing revision newline")
	}
	sum := sha256.Sum256([]byte(body))
	if rev != hex.EncodeToString(sum[:]) {
		t.Fatalf("rev = %q, want %q", rev, hex.EncodeToString(sum[:]))
	}

	wantBody := strings.Join([]string{
		"G\t1\t" + testOfficeCIDR + ",2001:db8::/32\t203.0.113.250/32",
		"L\t20\t60\t8192\t10.0.0.1/32,10.1.0.0/16",
		"K\t0\t" + b64k1 + "," + b64k2,
		"H\t0\t" + hkLine,
		"B\t0\t" + testBackend,
		"P\t0\t" + testOfficeCIDR + "\t203.0.113.99/32",
		"P\t1\t\t198.51.100.0/24",
		"P\t2\tNONE\t",
		"R\talice,alice-ro\t@0\tapp\t0\t0\t10.0.0.0/8\t10.1.0.0/16\t0,1",
		"R\tbob\t@0\tapp\t0\t0\t\t\t0,2",
		"",
	}, "\n")
	if body != wantBody {
		t.Fatalf("body =\n%s\nwant:\n%s", body, wantBody)
	}

	parsed, err := ParseShard(raw, 0)
	if err != nil {
		t.Fatalf("ParseShard(0) error = %v", err)
	}
	assertParsedShardRoundTrip(t, parsed, rev, pub1, pub2, hk)

	compiled, err := CompileShard(raw, 0)
	if err != nil {
		t.Fatalf("CompileShard(0) error = %v", err)
	}
	assertCompiledShardRoundTrip(t, compiled, rev, pub1, pub2, hk)

	// Non-zero shard emits S header carrying shardCount and shardIndex.
	rawS1, err := MarshalShard(1, 2, ShardOptions{}, nil)
	if err != nil {
		t.Fatalf("MarshalShard(1, 2) error = %v", err)
	}
	parsedS1, err := ParseShard(rawS1, 1)
	if err != nil {
		t.Fatalf("ParseShard(1) error = %v", err)
	}
	if parsedS1.ShardCount != 2 || parsedS1.ShardIndex != 1 {
		t.Fatalf("parsedS1 = %+v, want count=2 idx=1", parsedS1)
	}
	// Wrong expectedIndex must fail closed.
	if _, err := ParseShard(rawS1, 2); err == nil {
		t.Fatal("ParseShard with wrong expectedIndex succeeded, want error")
	}
}

func assertParsedShardRoundTrip(t *testing.T, parsed *ParsedShard, rev string, pub1, pub2, hk ssh.PublicKey) {
	t.Helper()
	if parsed.Revision != rev || parsed.ShardCount != 1 || parsed.ShardIndex != 0 {
		t.Fatalf("parsed header = %+v", parsed)
	}
	if len(parsed.GatewayAllowed) != 2 || parsed.GatewayAllowed[0] != netip.MustParsePrefix(testOfficeCIDR) {
		t.Fatalf("GatewayAllowed = %v", parsed.GatewayAllowed)
	}
	if parsed.RateLimit == nil || parsed.RateLimit.MaxConnections != 20 || len(parsed.RateLimit.IgnoreCIDRs) != 2 {
		t.Fatalf("RateLimit = %+v", parsed.RateLimit)
	}
	if len(parsed.Routes) != 2 {
		t.Fatalf("Routes = %d, want 2", len(parsed.Routes))
	}
	r0 := parsed.Routes[0]
	if r0.Backend != testBackend {
		t.Fatalf("r0.Backend = %q, want %q", r0.Backend, testBackend)
	}
	if _, hasK1 := r0.WireKeys[string(pub1.Marshal())]; !hasK1 {
		t.Fatal("parsed route missing pub1 raw wire key")
	}
	if _, hasK2 := r0.WireKeys[string(pub2.Marshal())]; !hasK2 {
		t.Fatal("parsed route missing pub2 raw wire key")
	}
	if !bytes.Equal(r0.HostKey.Marshal(), hk.Marshal()) {
		t.Fatal("parsed route hostKey mismatch")
	}
	if len(parsed.Routes[1].AccessPolicies) != 2 || !parsed.Routes[1].AccessPolicies[1].DenyAll {
		t.Fatalf("bob policies = %+v, want second policy DenyAll=true", parsed.Routes[1].AccessPolicies)
	}
}

func assertCompiledShardRoundTrip(t *testing.T, compiled *CompiledShard, rev string, pub1, pub2, hk ssh.PublicKey) {
	t.Helper()
	if compiled.Revision != rev || compiled.RouteCount != 2 || compiled.UserCount != 3 {
		t.Fatalf("compiled meta = rev:%s routes:%d users:%d", compiled.Revision, compiled.RouteCount, compiled.UserCount)
	}
	if !compiled.GatewayAllowed.Contains(netip.MustParseAddr("203.0.113.5")) ||
		!compiled.GatewayDenied.Contains(netip.MustParseAddr("203.0.113.250")) {
		t.Fatal("compiled gateway CIDRSets mismatch")
	}
	if compiled.RateLimit == nil || !compiled.RateLimit.IgnoreCIDRs.Contains(netip.MustParseAddr(testIPv4)) {
		t.Fatalf("compiled RateLimit = %+v", compiled.RateLimit)
	}
	crAlice := compiled.PrimaryUsers[testUserAlice]
	if crAlice == nil || crAlice.Backend != testBackend || crAlice.BackendUser != testBackendUser ||
		!crAlice.Keys.ContainsWire(pub1.Marshal()) || !crAlice.Keys.ContainsWire(pub2.Marshal()) ||
		!bytes.Equal(crAlice.HostKeyWire, hk.Marshal()) ||
		!slices.Equal(crAlice.HostKeyAlgos, HostKeyAlgorithmsFor(hk.Type())) ||
		!crAlice.AllowCIDRs.Contains(netip.MustParseAddr("10.2.3.4")) ||
		!crAlice.DenyCIDRs.Contains(netip.MustParseAddr("10.1.2.3")) ||
		crAlice.DenyAll {
		t.Fatalf("compiled alice route mismatch: %+v", crAlice)
	}
	crBob := compiled.PrimaryUsers[testUserBob]
	if crBob == nil || !crBob.DenyAll {
		t.Fatalf("compiled bob route = %+v, want DenyAll=true", crBob)
	}
}

func TestParseShardRejectsCorruptionAndTampering(t *testing.T) {
	hkLine := AuthorizedKeyLine(hostKey(t))
	_, kLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	kPub, _ := ParsePublicKey(kLine)
	b64k := base64.StdEncoding.EncodeToString(kPub.Marshal())

	valid, err := MarshalShard(0, 1, ShardOptions{}, []RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     testBackend,
		BackendUser: testBackendUser,
		WireKeysB64: []string{b64k},
		HostKeyLine: hkLine,
	}})
	if err != nil {
		t.Fatal(err)
	}

	// Corrupt body without updating SHA-256 revision -> must fail.
	tampered := bytes.Replace(valid, []byte("alice"), []byte("mallory"), 1)
	if _, err := ParseShard(tampered, 0); err == nil {
		t.Fatal("ParseShard accepted tampered body, want digest error")
	}

	// Corrupt revision header.
	if _, err := ParseShard([]byte("short\nG\t1\t\t\n"), 0); err == nil {
		t.Fatal("ParseShard accepted short revision, want error")
	}

	// Crafted valid-digest bodies with malformed records must fail closed on both ParseShard and CompileShard.
	makeShard := func(body string) []byte {
		sum := sha256.Sum256([]byte(body))
		return append([]byte(hex.EncodeToString(sum[:])+"\n"), body...)
	}

	cert := &ssh.Certificate{Key: kPub, CertType: ssh.UserCert, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, mustSigner(t)); err != nil {
		t.Fatal(err)
	}
	b64Cert := base64.StdEncoding.EncodeToString(cert.Marshal())
	weakLine := syntheticRSAPublicKeyLine(t, 1024, 15)
	b64Weak := strings.Fields(weakLine)[1]
	b64Corrupt := base64.StdEncoding.EncodeToString([]byte("not-an-ssh-wire-key"))

	const (
		hdr0   = "G\t1\t\t\n"
		route0 = "\nR\talice\tapp:22\tapp\t0\t0\t\t\n"
	)
	baseKH := hdr0 + "K\t0\t" + b64k + "\nH\t0\t" + hkLine

	badBodies := []struct {
		name  string
		index int
		body  string
	}{
		{"empty body", 0, ""},
		{"wrong header tag on shard 0", 0, "S\t1\t0\n"},
		{"wrong header tag on shard 1", 1, "G\t2\t\t\n"},
		{"shard count out of range", 0, "G\t99\t\t\n"},
		{"shard index >= shard count", 5, "S\t2\t5\n"},
		{"unknown tag", 0, hdr0 + "X\tfoo\n"},
		{"unknown keyset ref", 0, hdr0 + "H\t0\t" + hkLine + "\nR\talice\tapp:22\tapp\t9\t0\t\t\n"},
		{"unknown hostkey ref", 0, hdr0 + "K\t0\t" + b64k + "\nR\talice\tapp:22\tapp\t0\t9\t\t\n"},
		{"unknown policy ref", 0, baseKH + "\nR\talice\tapp:22\tapp\t0\t0\t\t\t5\n"},
		{"unknown backend ref", 0, baseKH + "\nR\talice\t@9\tapp\t0\t0\t\t\n"},
		{"unknown cidr ref", 0, baseKH + "\nR\talice\tapp:22\tapp\t0\t0\t@9\t\n"},
		{"duplicate username in shard", 0, baseKH + route0 + strings.TrimPrefix(route0, "\n")},
		{"duplicate keyset id", 0, hdr0 + "K\t0\t" + b64k + "\nK\t0\t" + b64k + "\n"},
		{"duplicate hostkey id", 0, hdr0 + "H\t0\t" + hkLine + "\nH\t0\t" + hkLine + "\n"},
		{"duplicate backend id", 0, hdr0 + "B\t0\t" + testBackend + "\nB\t0\t" + testBackend + "\n"},
		{"duplicate cidr id", 0, hdr0 + "C\t0\t" + testAllowCIDR + "\nC\t0\t" + testAllowCIDR + "\n"},
		{"duplicate policy id", 0, hdr0 + "P\t0\t" + testAllowCIDR + "\t\nP\t0\t" + testAllowCIDR + "\t\n"},
		{"bad base64 key", 0, hdr0 + "K\t0\tnot!base64\n"},
		{"certificate in K wire key", 0, hdr0 + "K\t0\t" + b64Cert + "\n"},
		{"weak rsa in K wire key", 0, hdr0 + "K\t0\t" + b64Weak + "\n"},
		{"corrupt wire key bytes", 0, hdr0 + "K\t0\t" + b64Corrupt + "\n"},
		{"invalid backend addr", 0, baseKH + "\nR\talice\tno-port\tapp\t0\t0\t\t\n"},
		{"invalid backend user", 0, baseKH + "\nR\talice\tapp:22\tBad User\t0\t0\t\t\n"},
		{"rate limit maxTrackedIPs exceeds cap", 0, hdr0 + "L\t20\t60\t99999\t\n"},
		{"bad cidr", 0, "G\t1\tnot-a-cidr\t\n"},
	}
	for _, tt := range badBodies {
		t.Run(tt.name, func(t *testing.T) {
			raw := makeShard(tt.body)
			if _, err := ParseShard(raw, tt.index); err == nil {
				t.Fatalf("ParseShard(%s) succeeded, want error", tt.name)
			}
			if _, err := CompileShard(raw, tt.index); err == nil {
				t.Fatalf("CompileShard(%s) succeeded, want error", tt.name)
			}
		})
	}
}

func TestMarshalShardRejectsInjection(t *testing.T) {
	_, kLine, _ := GenerateEd25519()
	kPub, _ := ParsePublicKey(kLine)
	valid := RouteEntry{
		Usernames:   []string{testUserAlice},
		Backend:     testBackend,
		BackendUser: testBackendUser,
		WireKeysB64: []string{base64.StdEncoding.EncodeToString(kPub.Marshal())},
		HostKeyLine: AuthorizedKeyLine(hostKey(t)),
	}
	if _, err := MarshalShard(0, 0, ShardOptions{}, nil); err == nil {
		t.Fatal("shardCount=0 succeeded, want error")
	}
	if _, err := MarshalShard(2, 2, ShardOptions{}, nil); err == nil {
		t.Fatal("shardIndex==shardCount succeeded, want error")
	}
	mutators := []struct {
		name string
		fn   func(*RouteEntry)
	}{
		{"empty usernames", func(e *RouteEntry) { e.Usernames = nil }},
		{"tab in username", func(e *RouteEntry) { e.Usernames = []string{"a\tb"} }},
		{"comma in username", func(e *RouteEntry) { e.Usernames = []string{"a,b"} }},
		{"newline in backend", func(e *RouteEntry) { e.Backend = "app:22\nevil" }},
		{"tab in backendUser", func(e *RouteEntry) { e.BackendUser = "app\troot" }},
		{"empty wire keys", func(e *RouteEntry) { e.WireKeysB64 = nil }},
		{"invalid base64", func(e *RouteEntry) { e.WireKeysB64 = []string{"not-valid!"} }},
		{"tab in hostKeyLine", func(e *RouteEntry) { e.HostKeyLine = "ssh-ed25519\tAAAA" }},
		{"comma in allowedCIDR", func(e *RouteEntry) { e.AllowedCIDRs = []string{"10.0.0.0/8,1.2.3.4/32"} }},
		{"at-sign prefix in backend", func(e *RouteEntry) { e.Backend = "@0" }},
		{"at-sign prefix in allowedCIDR", func(e *RouteEntry) { e.AllowedCIDRs = []string{"@0"} }},
		{"literal NONE policy CIDR", func(e *RouteEntry) {
			e.AccessPolicies = []AccessPolicy{{AllowListMode: true, AllowedCIDRs: []string{"NONE"}}}
		}},
	}
	for _, tt := range mutators {
		t.Run(tt.name, func(t *testing.T) {
			e := valid
			tt.fn(&e)
			if _, err := MarshalShard(0, 1, ShardOptions{}, []RouteEntry{e}); err == nil {
				t.Fatalf("MarshalShard(%s) succeeded, want error", tt.name)
			}
		})
	}
}

func TestMarshalShardedStabilityAndLimits(t *testing.T) {
	emptyPlan := Build(nil)
	emptyPlan.GatewayAllowedCIDRs = []string{testAllowCIDR}
	emptyShards, err := MarshalSharded(emptyPlan, 0)
	if err != nil {
		t.Fatalf("MarshalSharded(empty) error = %v", err)
	}
	if len(emptyShards) != 1 || emptyShards[0].Index != 0 || emptyShards[0].FileName != testShard0File {
		t.Fatalf("emptyShards = %+v, want 1 shard %s", emptyShards, testShard0File)
	}
	if _, err := MarshalSharded(emptyPlan, 10); !errors.Is(err, ErrConfigTooLarge) {
		t.Fatalf("tiny budget err = %v, want ErrConfigTooLarge", err)
	}

	key := clientKey(t)
	hk := hostKey(t)
	routes := make([]Route, 120)
	for i := range routes {
		routes[i] = route("ns", fmt.Sprintf("r%03d", i), time.Unix(int64(i+1), 0), Rule{
			Usernames:      []string{fmt.Sprintf("u%03d", i)},
			AuthorizedKeys: []string{key},
			Backend:        fmt.Sprintf("sshd-%03d.ns.svc:22", i),
			BackendUser:    testBackendUser,
			HostKey:        hk,
		})
	}
	plan := Build(routes)
	one, err := MarshalSharded(plan, DefaultMaxShardBytes)
	if err != nil || len(one) != 1 {
		t.Fatalf("single shard = (%d, %v), want 1", len(one), err)
	}
	limit := (len(one[0].Data) * 2) / 5
	shardsA, err := MarshalSharded(plan, limit)
	if err != nil {
		t.Fatalf("MarshalSharded(A) error = %v", err)
	}
	if len(shardsA) != 4 {
		t.Fatalf("got %d shards, want 4", len(shardsA))
	}
	for i, s := range shardsA {
		parsed, parseErr := ParseShard(s.Data, i)
		if parseErr != nil {
			t.Fatalf("ParseShard(%d) error = %v", i, parseErr)
		}
		if parsed.ShardCount != 4 || s.FileName != RouteShardFileName(i) || len(s.Data) > limit {
			t.Fatalf("shard %d invalid: count=%d len=%d limit=%d", i, parsed.ShardCount, len(s.Data), limit)
		}
	}

	// Mutating ONE route dirties ONLY its hash-partitioned shard.
	planB := plan
	planB.Routes = slices.Clone(plan.Routes)
	targetShard := ShardIndexForKey(ShardKey(planB.Routes[0]), len(shardsA))
	planB.Routes[0].Backend = "updated.ns.svc:22"
	shardsB, err := MarshalSharded(planB, limit)
	if err != nil {
		t.Fatalf("MarshalSharded(B) error = %v", err)
	}
	changed := 0
	for i := range shardsA {
		if !bytes.Equal(shardsA[i].Data, shardsB[i].Data) {
			changed++
			if i != targetShard {
				t.Fatalf("unexpected shard %d changed, expected only shard %d", i, targetShard)
			}
		}
	}
	if changed != 1 {
		t.Fatalf("changed shards = %d, want 1", changed)
	}
}

func TestParseIPOrCIDRToCIDRList(t *testing.T) {
	got, err := ParseIPOrCIDRToCIDRList([]string{
		" 203.0.113.10 ",
		"203.0.113.10/32",
		"::ffff:203.0.113.10",
		"10.0.1.5/16",
		"2001:db8::1",
		"2001:db8:0:0::1/128",
	})
	if err != nil {
		t.Fatalf("ParseIPOrCIDRToCIDRList error = %v", err)
	}
	want := []string{"203.0.113.10/32", "10.0.0.0/16", "2001:db8::1/128"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for _, bad := range []string{"", "not-an-ip", "fe80::1%eth0", "10.0.0.1/33"} {
		if _, err := ParseIPOrCIDRToCIDRList([]string{bad}); err == nil {
			t.Errorf("ParseIPOrCIDRToCIDRList(%q) succeeded, want error", bad)
		}
	}
}

func TestShardDeduplicationLegacyCompatAndCrossShardUsers(t *testing.T) {
	_, kLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	kPub, err := ParsePublicKey(kLine)
	if err != nil {
		t.Fatal(err)
	}
	b64k := base64.StdEncoding.EncodeToString(kPub.Marshal())
	hkLine := AuthorizedKeyLine(hostKey(t))

	// 1. Repeated Backend and Allowed/Denied CIDR lists emit B and C tables and round-trip cleanly.
	raw, err := MarshalShard(0, 1, ShardOptions{}, []RouteEntry{
		{
			Usernames:    []string{testUserAlice},
			Backend:      testBackend,
			BackendUser:  testBackendUser,
			WireKeysB64:  []string{b64k},
			HostKeyLine:  hkLine,
			AllowedCIDRs: []string{testAllowCIDR, testAllowCIDR2},
			DeniedCIDRs:  []string{testDenyCIDR16},
		},
		{
			Usernames:    []string{testUserBob},
			Backend:      testBackend,
			BackendUser:  testBackendUser,
			WireKeysB64:  []string{b64k},
			HostKeyLine:  hkLine,
			AllowedCIDRs: []string{testAllowCIDR, testAllowCIDR2},
			DeniedCIDRs:  []string{testDenyCIDR16},
		},
	})
	if err != nil {
		t.Fatalf("MarshalShard(dedup) error = %v", err)
	}
	if !bytes.Contains(raw, []byte("\nB\t0\t")) || !bytes.Contains(raw, []byte("\nC\t0\t")) {
		t.Fatalf("expected B and C dedup tables in shard:\n%s", string(raw))
	}
	parsed, err := ParseShard(raw, 0)
	if err != nil || len(parsed.Routes) != 2 || len(parsed.Routes[1].AllowedCIDRs) != 2 {
		t.Fatalf("ParseShard(dedup) = (%+v, %v)", parsed, err)
	}
	compiled, err := CompileShard(raw, 0)
	if err != nil || !compiled.PrimaryUsers[testUserBob].AllowCIDRs.Contains(netip.MustParseAddr("172.16.1.1")) {
		t.Fatalf("CompileShard(dedup) = (%+v, %v)", compiled, err)
	}

	// 2. Legacy shard without B or C tables still parses and compiles identically.
	legacyBody := strings.Join([]string{
		"G\t1\t\t",
		"K\t0\t" + b64k,
		"H\t0\t" + hkLine,
		"R\talice\t" + testBackend + "\tapp\t0\t0\t" + testAllowCIDR + "\t" + testDenyCIDR16,
		"",
	}, "\n")
	sum := sha256.Sum256([]byte(legacyBody))
	legacyRaw := append([]byte(hex.EncodeToString(sum[:])+"\n"), legacyBody...)
	if p, err := ParseShard(legacyRaw, 0); err != nil || len(p.Routes) != 1 || p.Routes[0].Backend != testBackend {
		t.Fatalf("ParseShard(legacy) = (%+v, %v)", p, err)
	}
	if c, err := CompileShard(legacyRaw, 0); err != nil || c.PrimaryUsers[testUserAlice] == nil {
		t.Fatalf("CompileShard(legacy) = (%+v, %v)", c, err)
	}

	// 3. Multi-username route spanning hash buckets populates PrimaryUsers and CrossShardUsers cleanly.
	var primary0, alias1 string
	for i := range 100 {
		u := fmt.Sprintf("u%d", i)
		if ShardIndexForKey(u, 2) == 0 && primary0 == "" {
			primary0 = u
		} else if ShardIndexForKey(u, 2) == 1 && alias1 == "" {
			alias1 = u
		}
		if primary0 != "" && alias1 != "" {
			break
		}
	}
	multiRaw, err := MarshalShard(0, 2, ShardOptions{}, []RouteEntry{{
		Usernames:   []string{primary0, alias1},
		Backend:     testBackend,
		BackendUser: testBackendUser,
		WireKeysB64: []string{b64k},
		HostKeyLine: hkLine,
	}})
	if err != nil {
		t.Fatalf("MarshalShard(cross-shard) error = %v", err)
	}
	mc, err := CompileShard(multiRaw, 0)
	if err != nil {
		t.Fatalf("CompileShard(cross-shard) error = %v", err)
	}
	if mc.PrimaryUsers[primary0] == nil || mc.CrossShardUsers[alias1] == nil ||
		mc.PrimaryUsers[primary0] != mc.CrossShardUsers[alias1] {
		t.Fatalf("unexpected shard maps: primary=%v cross=%v", mc.PrimaryUsers, mc.CrossShardUsers)
	}
}

func TestHostKeyAlgorithmsFor(t *testing.T) {
	cases := []struct {
		keyType string
		want    []string
	}{
		{ssh.KeyAlgoRSA, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}},
		{ssh.KeyAlgoED25519, []string{ssh.KeyAlgoED25519}},
		{ssh.KeyAlgoECDSA256, []string{ssh.KeyAlgoECDSA256}},
		{ssh.KeyAlgoECDSA384, []string{ssh.KeyAlgoECDSA384}},
		{ssh.KeyAlgoECDSA521, []string{ssh.KeyAlgoECDSA521}},
		{ssh.KeyAlgoSKED25519, []string{ssh.KeyAlgoSKED25519}},
		{ssh.KeyAlgoSKECDSA256, []string{ssh.KeyAlgoSKECDSA256}},
		{"custom-algo", []string{"custom-algo"}},
	}
	for _, tc := range cases {
		got := HostKeyAlgorithmsFor(tc.keyType)
		if !slices.Equal(got, tc.want) {
			t.Fatalf("HostKeyAlgorithmsFor(%q) = %v, want %v", tc.keyType, got, tc.want)
		}
	}
	if slices.Contains(HostKeyAlgorithmsFor(ssh.KeyAlgoRSA), ssh.KeyAlgoRSA) {
		t.Fatal("HostKeyAlgorithmsFor(ssh-rsa) must not include SHA-1 ssh-rsa")
	}

	// Verify CompileShard wires RSA host keys without SHA-1 ssh-rsa.
	rsaPriv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, err := ssh.NewPublicKey(&rsaPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	_, kLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	kPub, err := ParsePublicKey(kLine)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := MarshalShard(0, 1, ShardOptions{}, []RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     testBackend,
		BackendUser: testBackendUser,
		WireKeysB64: []string{base64.StdEncoding.EncodeToString(kPub.Marshal())},
		HostKeyLine: AuthorizedKeyLine(rsaPub),
	}})
	if err != nil {
		t.Fatalf("MarshalShard(rsa hostkey) error = %v", err)
	}
	compiled, err := CompileShard(raw, 0)
	if err != nil {
		t.Fatalf("CompileShard(rsa hostkey) error = %v", err)
	}
	wantRSA := []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	if got := compiled.PrimaryUsers[testUserAlice].HostKeyAlgos; !slices.Equal(got, wantRSA) {
		t.Fatalf("compiled RSA HostKeyAlgos = %v, want %v", got, wantRSA)
	}
}
