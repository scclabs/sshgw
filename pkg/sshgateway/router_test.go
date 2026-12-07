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
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const (
	testRouterConfigDir    = "/etc/sshgateway/config"
	testRouterIdentityPath = "/etc/sshgateway/identity/ssh-privatekey"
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
	if got := LuaShardKey(LuaRouteEntry{Usernames: []string{testUserAlice, "bob"}}); got != testUserAlice {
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
			Usernames:      []string{"bob"},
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
