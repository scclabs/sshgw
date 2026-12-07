package sshgateway

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	testRouterConfigDir    = "/etc/sshgateway/config"
	testRouterIdentityPath = "/etc/sshgateway/identity/ssh-privatekey"
	testOfficeCIDR24       = "203.0.113.0/24"
	testUserBob            = "bob"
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
	if got := LuaShardKey(LuaRouteEntry{Usernames: []string{testUserAlice, testUserBob}}); got != testUserAlice {
		t.Fatalf("LuaShardKey() = %q, want %s", got, testUserAlice)
	}
	if got := LuaShardKey(LuaRouteEntry{}); got != "" {
		t.Fatalf("LuaShardKey(empty) = %q, want empty", got)
	}
}

func TestMarshalLuaShardEmptyAndDedup(t *testing.T) {
	empty, err := MarshalLuaShard(0, 1, []string{testAllowCIDR}, []string{"10.9.0.0/16"}, nil)
	if err != nil {
		t.Fatalf("MarshalLuaShard(empty) error = %v", err)
	}
	rev, body, ok := strings.Cut(string(empty), "\n")
	if !ok {
		t.Fatalf("missing revision newline: %q", string(empty))
	}
	wantBody := "G\t10.0.0.0/8\t10.9.0.0/16\t1\n"
	if body != wantBody {
		t.Fatalf("body = %q, want %q", body, wantBody)
	}
	sum := sha256.Sum256([]byte(wantBody))
	if rev != hex.EncodeToString(sum[:]) {
		t.Fatalf("rev = %q, want %q", rev, hex.EncodeToString(sum[:]))
	}

	// Non-zero shard must NOT emit a G header line.
	emptyS1, err := MarshalLuaShard(1, 2, []string{testAllowCIDR}, nil, nil)
	if err != nil {
		t.Fatalf("MarshalLuaShard(1, 2, empty) error = %v", err)
	}
	_, bodyS1, _ := strings.Cut(string(emptyS1), "\n")
	if bodyS1 != "" {
		t.Fatalf("non-zero empty shard body = %q, want empty", bodyS1)
	}

	// Shared keyset and hostkey across entries deduplicate to single K/H records.
	k1 := "0000000b7373682d6564323535313900"
	k2 := "0000000b7373682d65643235353139ff"
	hk := "app.demo.svc ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest"
	entries := []LuaRouteEntry{
		{
			Usernames:      []string{testUserAlice, "alice-ro"},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			WireKeysHex:    []string{k1, k2},
			KnownHostsLine: hk,
			AllowedCIDRs:   []string{testAllowCIDR},
			DeniedCIDRs:    []string{testDenyCIDR16},
		},
		{
			Usernames:      []string{testUserBob},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			WireKeysHex:    []string{k1, k2},
			KnownHostsLine: hk,
		},
	}
	raw, err := MarshalLuaShard(0, 1, nil, nil, entries)
	if err != nil {
		t.Fatalf("MarshalLuaShard(dedup) error = %v", err)
	}
	_, body, _ = strings.Cut(string(raw), "\n")
	wantDedup := strings.Join([]string{
		"G\t\t\t1",
		"K\t0\t" + k1 + "," + k2,
		"H\t0\t" + hk,
		"R\talice,alice-ro\tapp.demo.svc:22\tapp\t0\t0\t10.0.0.0/8\t10.1.0.0/16",
		"R\tbob\tapp.demo.svc:22\tapp\t0\t0\t\t",
		"",
	}, "\n")
	if body != wantDedup {
		t.Fatalf("dedup body =\n%q\nwant:\n%q", body, wantDedup)
	}
}

func TestMarshalLuaShardValidationRejectsInjection(t *testing.T) {
	valid := LuaRouteEntry{
		Usernames:      []string{testUserAlice},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		WireKeysHex:    []string{"01020304"},
		KnownHostsLine: "app.demo.svc ssh-ed25519 AAAA",
	}

	if _, err := MarshalLuaShard(0, 0, nil, nil, nil); err == nil {
		t.Fatal("shardCount=0 succeeded, want error")
	}
	if _, err := MarshalLuaShard(2, 2, nil, nil, nil); err == nil {
		t.Fatal("shardIndex==shardCount succeeded, want error")
	}
	if _, err := MarshalLuaShard(0, 1, []string{"10.0.0.0/8\tbad"}, nil, nil); err == nil {
		t.Fatal("tab in gatewayAllowed succeeded, want error")
	}
	if _, err := MarshalLuaShard(0, 1, nil, []string{"10.0.0.0/8\nbad"}, nil); err == nil {
		t.Fatal("newline in gatewayDenied succeeded, want error")
	}

	mutators := []struct {
		name string
		fn   func(*LuaRouteEntry)
	}{
		{"empty usernames", func(e *LuaRouteEntry) { e.Usernames = nil }},
		{"tab in username", func(e *LuaRouteEntry) { e.Usernames = []string{"a\tb"} }},
		{"comma in username", func(e *LuaRouteEntry) { e.Usernames = []string{"a,b"} }},
		{"newline in backend", func(e *LuaRouteEntry) { e.Backend = "app:22\nevil" }},
		{"tab in backendUser", func(e *LuaRouteEntry) { e.BackendUser = "app\troot" }},
		{"empty wire keys", func(e *LuaRouteEntry) { e.WireKeysHex = nil }},
		{"odd hex length", func(e *LuaRouteEntry) { e.WireKeysHex = []string{"abc"} }},
		{"uppercase hex rejected", func(e *LuaRouteEntry) { e.WireKeysHex = []string{"ABCD"} }},
		{"non-hex chars", func(e *LuaRouteEntry) { e.WireKeysHex = []string{"zzzz"} }},
		{"tab in knownHostsLine", func(e *LuaRouteEntry) { e.KnownHostsLine = "app\tssh-ed25519 AAAA" }},
		{"cr in knownHostsLine", func(e *LuaRouteEntry) { e.KnownHostsLine = "app ssh-ed25519 AAAA\r" }},
		{"tab in allowedCIDR", func(e *LuaRouteEntry) { e.AllowedCIDRs = []string{"10.0.0.0/8\t"} }},
		{"comma in deniedCIDR", func(e *LuaRouteEntry) { e.DeniedCIDRs = []string{"10.0.0.0/8,1.2.3.4/32"} }},
	}
	for _, tt := range mutators {
		t.Run(tt.name, func(t *testing.T) {
			e := valid
			tt.fn(&e)
			if _, err := MarshalLuaShard(0, 1, nil, nil, []LuaRouteEntry{e}); err == nil {
				t.Fatalf("MarshalLuaShard(%s) succeeded, want error", tt.name)
			}
		})
	}
}

func TestBuildLuaRoutesWireKeyFidelity(t *testing.T) {
	_, edLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	edPub, err := ParsePublicKey(edLine)
	if err != nil {
		t.Fatal(err)
	}
	rsaLine := syntheticRSAPublicKeyLine(t, 2048, 5)
	rsaPub, err := ParsePublicKey(rsaLine)
	if err != nil {
		t.Fatal(err)
	}
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecPub, err := ssh.NewPublicKey(&ecPriv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	ecLine := AuthorizedKeyLine(ecPub)
	hk := hostKey(t)

	ks, err := ParseAuthorizedKeySet(rsaLine+"\n"+ecLine+"\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	plan := Build(testPrivateKey, []Route{
		route("demo", "r1", time.Unix(1, 0), Rule{
			Usernames:         []string{testUserAlice},
			AuthorizedKeys:    []string{edLine + " comment"},
			AuthorizedKeySets: []AuthorizedKeySet{ks},
			Backend:           "app.demo.svc:2222",
			BackendUser:       testBackendUser,
			HostKey:           hk,
		}),
	})
	if len(plan.Problems) != 0 || len(plan.LuaRoutes) != 1 {
		t.Fatalf("LuaRoutes=%d problems=%+v", len(plan.LuaRoutes), plan.Problems)
	}
	got := plan.LuaRoutes[0]
	wantHex := []string{
		hex.EncodeToString(edPub.Marshal()),
		hex.EncodeToString(rsaPub.Marshal()),
		hex.EncodeToString(ecPub.Marshal()),
	}
	if !slices.Equal(got.WireKeysHex, wantHex) {
		t.Fatalf("WireKeysHex mismatch:\ngot:  %v\nwant: %v", got.WireKeysHex, wantHex)
	}
	wantKH := "[app.demo.svc]:2222 " + AuthorizedKeyLine(hk)
	if got.KnownHostsLine != wantKH {
		t.Fatalf("KnownHostsLine = %q, want %q", got.KnownHostsLine, wantKH)
	}
}

func TestMarshalLuaShardedStabilityAndLimits(t *testing.T) {
	// Empty plan still emits shard 0 with gateway CIDR header.
	emptyPlan := Build(testPrivateKey, nil)
	emptyPlan.GatewayAllowedCIDRs = []string{testAllowCIDR}
	emptyShards, err := MarshalLuaSharded(emptyPlan, 0)
	if err != nil {
		t.Fatalf("MarshalLuaSharded(empty) error = %v", err)
	}
	if len(emptyShards) != 1 || emptyShards[0].Index != 0 || emptyShards[0].FileName != testShard0File {
		t.Fatalf("emptyShards = %+v, want 1 shard %s", emptyShards, testShard0File)
	}
	if !strings.Contains(string(emptyShards[0].Data), "\nG\t10.0.0.0/8\t\t1\n") {
		t.Fatalf("empty shard missing G line:\n%s", emptyShards[0].Data)
	}
	if _, err := MarshalLuaSharded(emptyPlan, 10); !errors.Is(err, ErrConfigTooLarge) {
		t.Fatalf("tiny budget err = %v, want ErrConfigTooLarge", err)
	}

	// Build 120 routes with distinct backends so sharding splits cleanly into 4 shards.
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
	plan := Build(testPrivateKey, routes)
	one, err := MarshalLuaSharded(plan, DefaultMaxShardBytes)
	if err != nil || len(one) != 1 {
		t.Fatalf("single shard = (%d, %v), want 1", len(one), err)
	}
	limit := (len(one[0].Data) * 2) / 5
	shardsA, err := MarshalLuaSharded(plan, limit)
	if err != nil {
		t.Fatalf("MarshalLuaSharded(A) error = %v", err)
	}
	if len(shardsA) != 4 {
		t.Fatalf("got %d shards, want 4", len(shardsA))
	}
	for i, s := range shardsA {
		if s.Index != i || s.FileName != RouteShardFileName(i) || len(s.Data) > limit {
			t.Fatalf("shard %d invalid: idx=%d file=%q len=%d limit=%d", i, s.Index, s.FileName, len(s.Data), limit)
		}
	}

	// Mutating ONE route dirties ONLY its hash-partitioned shard.
	planB := plan
	planB.LuaRoutes = slices.Clone(plan.LuaRoutes)
	targetShard := ShardIndexForKey(LuaShardKey(planB.LuaRoutes[0]), len(shardsA))
	planB.LuaRoutes[0].Backend = "updated.ns.svc:22"
	shardsB, err := MarshalLuaSharded(planB, limit)
	if err != nil {
		t.Fatalf("MarshalLuaSharded(B) error = %v", err)
	}
	if len(shardsB) != len(shardsA) {
		t.Fatalf("shard count changed from %d to %d", len(shardsA), len(shardsB))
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

func TestRouterLuaScriptContract(t *testing.T) {
	script := RouterLuaScript(testRouterConfigDir+"/", testRouterIdentityPath)
	wantPrefix := `local CONFIG_DIR = "` + testRouterConfigDir + `"` + "\n" +
		`local IDENTITY_PATH = "` + testRouterIdentityPath + `"` + "\n"
	if !strings.HasPrefix(script, wantPrefix) {
		t.Fatalf("RouterLuaScript header mismatch:\n%s", script[:min(len(script), 160)])
	}

	// Strictly ONLY the three pure-publickey sshpiper callbacks may be globals.
	var globals []string
	for line := range strings.SplitSeq(script, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "function ") {
			globals = append(globals, trimmed)
		}
	}
	wantGlobals := []string{
		"function sshpiper_on_new_connection(conn)",
		"function sshpiper_on_next_auth_methods(conn)",
		"function sshpiper_on_publickey(conn, key)",
	}
	if !slices.Equal(globals, wantGlobals) {
		t.Fatalf("global Lua functions = %v, want %v", globals, wantGlobals)
	}

	forbidden := []string{
		"sshpiper_on_password",
		"sshpiper_on_noauth",
		"sshpiper_on_keyboard_interactive",
		"sshpiper_on_upstream_auth",
		"ignore_hostkey",
		"bit32",
		"table.unpack",
		"goto ",
		"//",
	}
	for _, tok := range forbidden {
		if strings.Contains(script, tok) {
			t.Errorf("RouterLuaScript must not contain %q", tok)
		}
	}

	required := []string{
		`return { "publickey" }`,
		`private_key_data = state.identity_pem`,
		`known_hosts_data = u[4] .. "\n"`,
		`if not u[3][key] then`,
		`local IDENTITY_TTL = 5`,
	}
	for _, tok := range required {
		if !strings.Contains(script, tok) {
			t.Errorf("RouterLuaScript missing required clause %q", tok)
		}
	}

	// Verify balanced Lua 5.1 block openers vs "end" outside double-quoted strings.
	depth := 0
	for lineNum, raw := range strings.Split(script, "\n") {
		clean := stripLuaDoubleQuoted(raw)
		fields := luaIdentTokens(clean)
		hasLoop := false
		for _, tok := range fields {
			switch tok {
			case "function", "if", "for", "while":
				depth++
				if tok == "for" || tok == "while" {
					hasLoop = true
				}
			case "do":
				if !hasLoop {
					depth++
				}
			case "end":
				depth--
				if depth < 0 {
					t.Fatalf("Lua block depth went negative at line %d: %s", lineNum+1, raw)
				}
			}
		}
	}
	if depth != 0 {
		t.Fatalf("unbalanced Lua blocks: final depth = %d", depth)
	}

	// Verify Lua 5.1 string escaping for special characters in paths.
	weird := RouterLuaScript("/tmp/a\"b\\c\nd\te\x01", "/id/k\"1\\2")
	wantWeird := `local CONFIG_DIR = "/tmp/a\"b\\c\nd\te\001"` + "\n" +
		`local IDENTITY_PATH = "/id/k\"1\\2"` + "\n"
	if !strings.HasPrefix(weird, wantWeird) {
		t.Fatalf("escaped header = %q, want prefix %q", weird[:min(len(weird), 100)], wantWeird)
	}
}

func stripLuaDoubleQuoted(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	inStr := false
	escaped := false
	for i := range len(s) {
		c := s[i]
		if inStr {
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inStr = false
			}
			continue
		}
		if c == '"' {
			inStr = true
			continue
		}
		b.WriteByte(c)
	}
	return b.String()
}

func luaIdentTokens(s string) []string {
	var out []string
	start := -1
	for i := range len(s) {
		c := s[i]
		isIdent := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			(c >= '0' && c <= '9') || c == '_'
		if isIdent {
			if start < 0 {
				start = i
			}
		} else if start >= 0 {
			out = append(out, s[start:i])
			start = -1
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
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

func TestMarshalLuaShardWithPoliciesAndRateLimit(t *testing.T) {
	k1 := "0000000b7373682d6564323535313900"
	hk := "app.demo.svc ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAtest"
	sharedPol := AccessPolicy{
		AllowListMode: true,
		AllowedCIDRs:  []string{testOfficeCIDR24},
		DeniedCIDRs:   []string{"203.0.113.99/32"},
	}
	denyAllPol := AccessPolicy{AllowListMode: true}
	denyOnlyPol := AccessPolicy{
		AllowListMode: false,
		DeniedCIDRs:   []string{"198.51.100.0/24"},
	}

	opts := LuaShardOptions{
		GatewayAllowedCIDRs: []string{"0.0.0.0/0"},
		GatewayDeniedCIDRs:  []string{"192.0.2.0/24"},
		GatewayRateLimit: &RateLimit{
			MaxConnections: 20,
			WindowSeconds:  60,
			MaxTrackedIPs:  0, // defaults to DefaultRateLimitMaxTrackedIPs
			IgnoreCIDRs:    []string{"10.0.0.1", "10.1.0.0/16"},
		},
	}
	entries := []LuaRouteEntry{
		{
			Usernames:      []string{testUserAlice},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			WireKeysHex:    []string{k1},
			KnownHostsLine: hk,
			AccessPolicies: []AccessPolicy{sharedPol, denyOnlyPol},
		},
		{
			Usernames:      []string{testUserBob},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			WireKeysHex:    []string{k1},
			KnownHostsLine: hk,
			AccessPolicies: []AccessPolicy{sharedPol, denyAllPol},
		},
	}
	raw, err := MarshalLuaShardWithOptions(0, 1, opts, entries)
	if err != nil {
		t.Fatalf("MarshalLuaShardWithOptions error = %v", err)
	}
	_, body, _ := strings.Cut(string(raw), "\n")
	want := strings.Join([]string{
		"G\t0.0.0.0/0\t192.0.2.0/24\t1",
		"L\t20\t60\t8192\t10.0.0.1/32,10.1.0.0/16",
		"K\t0\t" + k1,
		"H\t0\t" + hk,
		"P\t0\t" + testOfficeCIDR24 + "\t203.0.113.99/32",
		"P\t1\t\t198.51.100.0/24",
		"P\t2\tNONE\t",
		"R\talice\tapp.demo.svc:22\tapp\t0\t0\t\t\t0,1",
		"R\tbob\tapp.demo.svc:22\tapp\t0\t0\t\t\t0,2",
		"",
	}, "\n")
	if body != want {
		t.Fatalf("body =\n%s\nwant:\n%s", body, want)
	}

	// Reject invalid rate limit window and literal NONE CIDR.
	if _, err := MarshalLuaShardWithOptions(0, 1, LuaShardOptions{
		GatewayRateLimit: &RateLimit{MaxConnections: 5, WindowSeconds: 0},
	}, nil); err == nil {
		t.Fatal("expected error for windowSeconds=0")
	}
	badEntry := entries[0]
	badEntry.AccessPolicies = []AccessPolicy{{AllowListMode: true, AllowedCIDRs: []string{"NONE"}}}
	if _, err := MarshalLuaShardWithOptions(0, 1, LuaShardOptions{}, []LuaRouteEntry{badEntry}); err == nil {
		t.Fatal("expected error for literal NONE in AllowedCIDRs")
	}
}

func TestBuildWithAccessPolicies(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)
	plan := Build(testPrivateKey, []Route{
		route("demo", "good", time.Unix(1, 0), Rule{
			Usernames:      []string{testUserAlice},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
			AccessPolicies: []AccessPolicy{
				{AllowListMode: true, AllowedCIDRs: []string{"203.0.113.5/24"}},
				{AllowListMode: true}, // empty allowlist -> fail-closed NONE
			},
		}),
		route("demo", "bad-pol", time.Unix(2, 0), Rule{
			Usernames:      []string{testUserBob},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
			AccessPolicies: []AccessPolicy{
				{AllowListMode: true, AllowedCIDRs: []string{"not-a-cidr"}},
			},
		}),
	})
	if len(plan.LuaRoutes) != 1 {
		t.Fatalf("LuaRoutes = %d, want 1 (problems=%+v)", len(plan.LuaRoutes), plan.Problems)
	}
	pols := plan.LuaRoutes[0].AccessPolicies
	if len(pols) != 2 || pols[0].AllowedCIDRs[0] != testOfficeCIDR24 ||
		!pols[1].AllowListMode || len(pols[1].AllowedCIDRs) != 0 {
		t.Fatalf("unexpected prepared policies: %+v", pols)
	}
	if p, ok := plan.Problems["demo/bad-pol"]; !ok || p.Reason != ReasonInvalidCIDR {
		t.Fatalf("bad-pol problem = %+v, want %s", p, ReasonInvalidCIDR)
	}
}

func TestRouterLuaRuntimeExecution(t *testing.T) {
	luaBin, err := exec.LookPath("lua")
	if err != nil {
		t.Skip("lua interpreter not installed; skipping runtime execution test")
	}

	privPEM, pubLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pubKey, err := ParsePublicKey(pubLine)
	if err != nil {
		t.Fatal(err)
	}
	wireBytes := pubKey.Marshal()
	wireHex := hex.EncodeToString(wireBytes)
	hk := hostKey(t)

	dir := t.TempDir()
	idPath := filepath.Join(dir, "ssh-privatekey")
	if err := os.WriteFile(idPath, privPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	plan := Plan{
		GatewayAllowedCIDRs: []string{
			testOfficeCIDR24, "198.51.100.0/24", "2001:db8::/32",
			"10.0.0.0/8", "127.0.0.1/32", "::1/128",
		},
		GatewayDeniedCIDRs: []string{"203.0.113.250/32"},
		GatewayRateLimit: &RateLimit{
			MaxConnections: 2,
			WindowSeconds:  60,
			MaxTrackedIPs:  3,
			IgnoreCIDRs:    []string{"10.99.0.0/16"},
		},
		LuaRoutes: []LuaRouteEntry{
			{
				Usernames:      []string{testUserAlice},
				Backend:        "app.ns-a.svc:22",
				BackendUser:    testBackendUser,
				WireKeysHex:    []string{wireHex},
				KnownHostsLine: "app.ns-a.svc " + AuthorizedKeyLine(hk),
				AllowedCIDRs:   []string{"203.0.113.0/25"},
				AccessPolicies: []AccessPolicy{{
					AllowListMode: true,
					AllowedCIDRs:  []string{testOfficeCIDR24},
					DeniedCIDRs:   []string{"203.0.113.13/32"},
				}},
			},
			{
				Usernames:      []string{"locked"},
				Backend:        "app.ns-locked.svc:22",
				BackendUser:    testBackendUser,
				WireKeysHex:    []string{wireHex},
				KnownHostsLine: "app.ns-locked.svc " + AuthorizedKeyLine(hk),
				AccessPolicies: []AccessPolicy{{AllowListMode: true}}, // NONE fail-closed
			},
		},
	}
	shards, err := MarshalLuaSharded(plan, DefaultMaxShardBytes)
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range shards {
		if err := os.WriteFile(filepath.Join(dir, s.FileName), s.Data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	routerPath := filepath.Join(dir, RouterScriptFileName)
	if err := os.WriteFile(routerPath, []byte(RouterLuaScript(dir, idPath)), 0o600); err != nil {
		t.Fatal(err)
	}

	harness := fmt.Sprintf(`
dofile(%q)
local function hex2raw(h)
  return (h:gsub("%%x%%x", function(b) return string.char(tonumber(b, 16)) end))
end
local key = hex2raw(%q)
local errDeny = "sshgw router: source IP denied by gateway policy"
local errNotAllow = "sshgw router: source IP not allowed by gateway policy"
local errRL = "sshgw router: rate limit exceeded for source IP"

assert(sshpiper_on_next_auth_methods({})[1] == "publickey")

assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "203.0.113.250:1111" }) == errDeny)
assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "1.2.3.4:1111" }) == errNotAllow)

assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "203.0.113.10:1001" }) == true)
assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "[::ffff:203.0.113.10]:1002" }) == true)
assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "203.0.113.10:1003" }) == errRL)

for i = 1, 5 do
  assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "127.0.0.1:" .. tostring(2000 + i) }) == true)
  assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "[::1]:" .. tostring(2100 + i) }) == true)
  assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "10.88.0.5:" .. tostring(2200 + i) }) == true)
  assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "10.99.1.2:" .. tostring(2300 + i) }) == true)
end

assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "[2001:db8::1]:3001" }) == true)
assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "[2001:0db8:0000:0000:0000:0000:0000:0001]:3002" }) == true)
assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "[2001:db8::1]:3003" }) == errRL)
for i = 1, 10 do
  assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "198.51.100." .. tostring(i) .. ":4000" }) == true)
end
assert(sshpiper_on_new_connection({ sshpiper_remote_addr = "203.0.113.10:1004" }) == errRL)

local res = sshpiper_on_publickey({ sshpiper_user = "alice", sshpiper_remote_addr = "203.0.113.10:5000" }, key)
assert(res ~= nil and res.host == "app.ns-a.svc:22" and res.username == "app")

assert(sshpiper_on_publickey({ sshpiper_user = "alice", sshpiper_remote_addr = "203.0.113.13:5001" }, key) == nil)
assert(sshpiper_on_publickey({ sshpiper_user = "alice", sshpiper_remote_addr = "203.0.113.200:5002" }, key) == nil)
assert(sshpiper_on_publickey({ sshpiper_user = "alice", sshpiper_remote_addr = "198.51.100.1:5003" }, key) == nil)
assert(sshpiper_on_publickey({ sshpiper_user = "locked", sshpiper_remote_addr = "203.0.113.10:5004" }, key) == nil)

print("LUA_OK")
`, routerPath, wireHex)

	cmd := exec.Command(luaBin, "-e", harness)
	cmd.Env = append(os.Environ(), "HOST_IP=10.88.0.5")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "LUA_OK") {
		t.Fatalf("lua runtime test failed: err=%v out=\n%s", err, string(out))
	}
}
