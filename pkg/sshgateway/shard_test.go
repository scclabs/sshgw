package sshgateway

import (
	"bytes"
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
		"P\t0\t" + testOfficeCIDR + "\t203.0.113.99/32",
		"P\t1\t\t198.51.100.0/24",
		"P\t2\tNONE\t",
		"R\talice,alice-ro\tapp.demo.svc:22\tapp\t0\t0\t10.0.0.0/8\t10.1.0.0/16\t0,1",
		"R\tbob\tapp.demo.svc:22\tapp\t0\t0\t\t\t0,2",
		"",
	}, "\n")
	if body != wantBody {
		t.Fatalf("body =\n%s\nwant:\n%s", body, wantBody)
	}

	parsed, err := ParseShard(raw, 0)
	if err != nil {
		t.Fatalf("ParseShard(0) error = %v", err)
	}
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

	// Crafted valid-digest bodies with malformed records must fail closed.
	makeShard := func(body string) []byte {
		sum := sha256.Sum256([]byte(body))
		return append([]byte(hex.EncodeToString(sum[:])+"\n"), body...)
	}
	badBodies := []struct {
		name  string
		index int
		body  string
	}{
		{"empty body", 0, ""},
		{"wrong header tag on shard 0", 0, "S\t1\t0\n"},
		{"wrong header tag on shard 1", 1, "G\t2\t\t\n"},
		{"shard count out of range", 0, "G\t99\t\t\n"},
		{"unknown tag", 0, "G\t1\t\t\nX\tfoo\n"},
		{"unknown keyset ref", 0, "G\t1\t\t\nH\t0\t" + hkLine + "\nR\talice\tapp:22\tapp\t9\t0\t\t\n"},
		{"unknown hostkey ref", 0, "G\t1\t\t\nK\t0\t" + b64k + "\nR\talice\tapp:22\tapp\t0\t9\t\t\n"},
		{"unknown policy ref", 0, "G\t1\t\t\nK\t0\t" + b64k + "\nH\t0\t" + hkLine + "\nR\talice\tapp:22\tapp\t0\t0\t\t\t5\n"},
		{
			"duplicate username in shard",
			0,
			"G\t1\t\t\nK\t0\t" + b64k + "\nH\t0\t" + hkLine +
				"\nR\talice\tapp:22\tapp\t0\t0\t\t\nR\talice\tapp:22\tapp\t0\t0\t\t\n",
		},
		{"bad base64 key", 0, "G\t1\t\t\nK\t0\tnot!base64\n"},
		{"bad cidr", 0, "G\t1\tnot-a-cidr\t\n"},
	}
	for _, tt := range badBodies {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := ParseShard(makeShard(tt.body), tt.index); err == nil {
				t.Fatalf("ParseShard(%s) succeeded, want error", tt.name)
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
