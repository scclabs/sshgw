package sshgateway

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"sigs.k8s.io/yaml"
)

func hostKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	_, line, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(line)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func clientKey(t *testing.T) string {
	t.Helper()
	_, line, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func route(ns, name string, created time.Time, rules ...Rule) Route {
	return Route{Namespace: ns, Name: name, Created: created, Rules: rules}
}

const (
	testBackend     = "app.demo.svc:22"
	testBackendUser = "app"
	testPrivateKey  = "/etc/sshgateway/identity/ssh-privatekey"
	testUserAlice   = "alice"
	testRouteKey    = "ns/r"
	testDenyCIDR16  = "10.1.0.0/16"
	testShard0File  = "routes-00.dat"
)

func TestBuildConfigForRule(t *testing.T) {
	key := clientKey(t)
	host := hostKey(t)
	rule := Rule{
		Usernames:      []string{testUserAlice, "alice-ro"},
		AuthorizedKeys: []string{key + " alice@laptop"},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        host,
	}
	plan := Build(testPrivateKey, []Route{route("demo", "app-ssh", time.Unix(1, 0), rule)})

	if len(plan.Problems) != 0 {
		t.Fatalf("Problems = %v, want none", plan.Problems)
	}
	if plan.AcceptedRoutes != 1 {
		t.Errorf("AcceptedRoutes = %d, want 1", plan.AcceptedRoutes)
	}
	if len(plan.LuaRoutes) != 1 || len(plan.LuaRoutes[0].WireKeysHex) != 1 ||
		plan.LuaRoutes[0].Backend != testBackend || plan.LuaRoutes[0].BackendUser != testBackendUser {
		t.Errorf("LuaRoutes = %+v, want 1 populated entry", plan.LuaRoutes)
	}
	if plan.Config.Version != ConfigVersion {
		t.Errorf("version = %q, want %q", plan.Config.Version, ConfigVersion)
	}
	if len(plan.Config.Pipes) != 1 {
		t.Fatalf("got %d pipes, want 1", len(plan.Config.Pipes))
	}
	p := plan.Config.Pipes[0]

	if len(p.From) != 2 {
		t.Fatalf("got %d from entries, want one per username", len(p.From))
	}
	for _, f := range p.From {
		if f.AuthorizedKeysData != base64.StdEncoding.EncodeToString([]byte(key+"\n")) {
			t.Errorf(
				"from %s authorized_keys_data = %q, want base64 of canonical key",
				f.Username, f.AuthorizedKeysData,
			)
		}
	}

	if p.To.Host != testBackend || p.To.Username != testBackendUser {
		t.Errorf("to = %+v, want host and backend user", p.To)
	}
	khLine, err := base64.StdEncoding.DecodeString(p.To.KnownHostsData)
	if err != nil || !strings.HasPrefix(string(khLine), "app.demo.svc ssh-ed25519 ") {
		t.Errorf(
			"known_hosts_data = %q (%v), want a base64 known_hosts line for the backend",
			p.To.KnownHostsData, err,
		)
	}
	if p.To.PrivateKey != testPrivateKey {
		t.Errorf("private_key = %q, want %q", p.To.PrivateKey, testPrivateKey)
	}
}

func TestMarshalIsSSHPiperYAML(t *testing.T) {
	rule := Rule{
		Usernames:      []string{testUserAlice},
		AuthorizedKeys: []string{clientKey(t)},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hostKey(t),
	}
	plan := Build(testPrivateKey, []Route{route("demo", "app-ssh", time.Unix(1, 0), rule)})

	out, err := plan.Config.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	text := string(out)
	wants := []string{
		`version: "1.0"`, "pipes:", "from:", "username: alice", "to:", "private_key: " + testPrivateKey,
	}
	for _, want := range wants {
		if !strings.Contains(text, want) {
			t.Errorf("config lacks %q:\n%s", want, text)
		}
	}

	var back Config
	if err := yaml.Unmarshal(out, &back); err != nil {
		t.Fatalf("config does not read back: %v", err)
	}
	if len(back.Pipes) != 1 || back.Pipes[0].To.Host != testBackend {
		t.Errorf("read back %+v, want the planned pipe", back)
	}
}

func TestBuildEmptyConfigHasNoPipes(t *testing.T) {
	plan := Build(testPrivateKey, nil)
	if plan.AcceptedRoutes != 0 {
		t.Fatalf("AcceptedRoutes = %d, want 0", plan.AcceptedRoutes)
	}
	if len(plan.LuaRoutes) != 0 {
		t.Fatalf("empty plan LuaRoutes = %d, want 0", len(plan.LuaRoutes))
	}
	out, err := plan.Config.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "pipes: []") {
		t.Fatalf("config = %s, want an empty pipes list", out)
	}
}

func TestBuildOneRouteRejectsAllOnProblem(t *testing.T) {
	good := Rule{
		Usernames:      []string{"a"},
		AuthorizedKeys: []string{clientKey(t)},
		Backend:        "x.ns.svc:22",
		BackendUser:    testBackendUser,
		HostKey:        hostKey(t),
	}
	badKey := Rule{
		Usernames:      []string{"b"},
		AuthorizedKeys: []string{`command="id" ` + clientKey(t)},
		Backend:        "y.ns.svc:22",
		BackendUser:    testBackendUser,
		HostKey:        hostKey(t),
	}
	plan := Build(testPrivateKey, []Route{route("ns", "r", time.Unix(1, 0), good, badKey)})

	if len(plan.Config.Pipes) != 0 {
		t.Fatalf("got %d pipes, want none: a route is served all or nothing", len(plan.Config.Pipes))
	}
	if plan.AcceptedRoutes != 0 {
		t.Fatalf("AcceptedRoutes = %d, want 0", plan.AcceptedRoutes)
	}
	p, ok := plan.Problems[testRouteKey]
	if !ok || p.Reason != ReasonInvalidAuthorizedKeys {
		t.Fatalf("Problems[%s] = %+v, want %s", testRouteKey, p, ReasonInvalidAuthorizedKeys)
	}
}

func TestBuildBackendProblems(t *testing.T) {
	key := clientKey(t)
	tests := []struct {
		name   string
		rule   Rule
		reason string
	}{
		{
			name:   "no backend",
			rule:   Rule{Usernames: []string{"a"}, AuthorizedKeys: []string{key}, HostKey: hostKey(t)},
			reason: ReasonBackendNotFound,
		},
		{
			name: "no host key",
			rule: Rule{
				Usernames:      []string{"a"},
				AuthorizedKeys: []string{key},
				Backend:        "x.ns.svc:22",
				BackendUser:    testBackendUser,
			},
			reason: ReasonHostKeyNotFound,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan := Build(testPrivateKey, []Route{route("ns", "r", time.Unix(1, 0), tt.rule)})
			if got := plan.Problems[testRouteKey].Reason; got != tt.reason {
				t.Fatalf("reason = %q, want %q", got, tt.reason)
			}
		})
	}
}

func TestBuildUsernameFirstCreatedWins(t *testing.T) {
	older := route("ns-a", "old", time.Unix(10, 0), Rule{
		Usernames:      []string{"shared"},
		AuthorizedKeys: []string{clientKey(t)},
		Backend:        "a.ns.svc:22",
		BackendUser:    testBackendUser,
		HostKey:        hostKey(t),
	})
	newer := route("ns-b", "new", time.Unix(20, 0), Rule{
		Usernames:      []string{"shared"},
		AuthorizedKeys: []string{clientKey(t)},
		Backend:        "b.ns.svc:22",
		BackendUser:    testBackendUser,
		HostKey:        hostKey(t),
	})
	plan := Build(testPrivateKey, []Route{newer, older})

	if len(plan.Config.Pipes) != 1 || plan.Config.Pipes[0].To.Host != "a.ns.svc:22" {
		t.Fatalf("pipes = %+v, want only the older route's pipe", plan.Config.Pipes)
	}
	if plan.AcceptedRoutes != 1 {
		t.Fatalf("AcceptedRoutes = %d, want 1", plan.AcceptedRoutes)
	}
	if got := plan.Problems["ns-b/new"].Reason; got != ReasonUsernameConflict {
		t.Fatalf("newer route reason = %q, want %s", got, ReasonUsernameConflict)
	}
}

func TestBuildCrossRuleDuplicateUsernameInSameRoute(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)
	r := route("ns", "dup-self", time.Unix(1, 0),
		Rule{
			Usernames: []string{"dup-u"}, AuthorizedKeys: []string{key},
			Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
		},
		Rule{
			Usernames: []string{"dup-u"}, AuthorizedKeys: []string{key},
			Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
		},
	)
	p, bad := ValidateRoute(r)
	if !bad || p.Reason != ReasonUsernameConflict || !strings.Contains(p.Message, "duplicate username") {
		t.Fatalf("ValidateRoute(self-dup) = (%+v, %v), want duplicate username in route", p, bad)
	}
	plan := Build(testPrivateKey, []Route{r})
	if gp := plan.Problems["ns/dup-self"]; gp.Reason != ReasonUsernameConflict ||
		!strings.Contains(gp.Message, "duplicate username") {
		t.Fatalf("Build(self-dup) problem = %+v, want duplicate username in route", gp)
	}
}

func TestBuildCIDRAccessControl(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)

	plan := Build(testPrivateKey, []Route{
		route("ns-a", "allow-deny", time.Unix(10, 0), Rule{
			Usernames:      []string{"acl-alice"},
			AuthorizedKeys: []string{key},
			AllowedCIDRs:   []string{"10.0.0.5/8"},
			DeniedCIDRs:    []string{"10.1.0.9/16"},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
		route("ns-b", "deny-only", time.Unix(20, 0), Rule{
			Usernames:      []string{"acl-bob"},
			AuthorizedKeys: []string{key},
			DeniedCIDRs:    []string{"192.168.10.0/24"},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
	})
	if len(plan.Problems) != 0 {
		t.Fatalf("unexpected problems: %+v", plan.Problems)
	}
	if len(plan.Config.Pipes) != 2 {
		t.Fatalf("got %d pipes, want 2", len(plan.Config.Pipes))
	}

	// sshpiper's yaml plugin discards OpenSSH options in authorized_keys_data,
	// so authorized_keys_data must carry clean canonical keys without from="...".
	for _, pipe := range plan.Config.Pipes {
		raw, err := base64.StdEncoding.DecodeString(pipe.From[0].AuthorizedKeysData)
		if err != nil {
			t.Fatal(err)
		}
		if string(raw) != key+"\n" {
			t.Fatalf("authorized_keys = %q, want plain canonical key %q", string(raw), key+"\n")
		}
	}

	if len(plan.LuaRoutes) != 2 {
		t.Fatalf("LuaRoutes len = %d, want 2", len(plan.LuaRoutes))
	}
	if !slices.Equal(plan.LuaRoutes[0].AllowedCIDRs, []string{testAllowCIDR}) ||
		!slices.Equal(plan.LuaRoutes[0].DeniedCIDRs, []string{testDenyCIDR16}) {
		t.Fatalf("alice LuaRoute CIDRs = (%v, %v)", plan.LuaRoutes[0].AllowedCIDRs, plan.LuaRoutes[0].DeniedCIDRs)
	}
	if len(plan.LuaRoutes[1].AllowedCIDRs) != 0 ||
		!slices.Equal(plan.LuaRoutes[1].DeniedCIDRs, []string{"192.168.10.0/24"}) {
		t.Fatalf("bob LuaRoute CIDRs = (%v, %v)", plan.LuaRoutes[1].AllowedCIDRs, plan.LuaRoutes[1].DeniedCIDRs)
	}
	shards, err := MarshalLuaSharded(plan, DefaultMaxShardBytes)
	if err != nil || len(shards) != 1 {
		t.Fatalf("MarshalLuaSharded() = (%d shards, %v), want 1 shard", len(shards), err)
	}
	body := string(shards[0].Data)
	for _, want := range []string{
		"R\tacl-alice\tapp.demo.svc:22\tapp\t0\t0\t10.0.0.0/8\t10.1.0.0/16\n",
		"R\tacl-bob\tapp.demo.svc:22\tapp\t0\t0\t\t192.168.10.0/24\n",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("shard 0 missing %q:\n%s", want, body)
		}
	}
}

func TestBuildInvalidCIDR(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)
	tests := []struct {
		name string
		rule Rule
	}{
		{
			name: "invalid allowedCIDRs",
			rule: Rule{
				Usernames: []string{"a"}, AuthorizedKeys: []string{key},
				AllowedCIDRs: []string{"not-a-cidr"}, Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
			},
		},
		{
			name: "invalid deniedCIDRs",
			rule: Rule{
				Usernames: []string{"b"}, AuthorizedKeys: []string{key},
				DeniedCIDRs: []string{testIPv4}, Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan := Build(testPrivateKey, []Route{route("ns", "r", time.Unix(1, 0), tt.rule)})
			if len(plan.Config.Pipes) != 0 {
				t.Fatalf("pipes = %+v, want none on invalid CIDR", plan.Config.Pipes)
			}
			if got := plan.Problems[testRouteKey].Reason; got != ReasonInvalidCIDR {
				t.Fatalf("reason = %q, want %q", got, ReasonInvalidCIDR)
			}
		})
	}
}

func TestBuildRejectsInjectionAndMalformedInputs(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)
	tests := []struct {
		name   string
		rules  []Rule
		reason string
	}{
		{name: "no rules", rules: nil, reason: ReasonInvalid},
		{
			name: "wildcard client username",
			rules: []Rule{{
				Usernames: []string{"*"}, AuthorizedKeys: []string{key},
				Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
			}},
			reason: ReasonInvalid,
		},
		{
			name: "newline in client username",
			rules: []Rule{{
				Usernames: []string{"alice\nroot"}, AuthorizedKeys: []string{key},
				Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
			}},
			reason: ReasonInvalid,
		},
		{
			name: "uppercase backend username",
			rules: []Rule{{
				Usernames: []string{testUserAlice}, AuthorizedKeys: []string{key},
				Backend: testBackend, BackendUser: "Root", HostKey: hk,
			}},
			reason: ReasonInvalid,
		},
		{
			name: "userinfo in backend address",
			rules: []Rule{{
				Usernames: []string{testUserAlice}, AuthorizedKeys: []string{key},
				Backend: "root@evil.svc:22", BackendUser: testBackendUser, HostKey: hk,
			}},
			reason: ReasonInvalid,
		},
		{
			name: "invalid backend port",
			rules: []Rule{{
				Usernames: []string{testUserAlice}, AuthorizedKeys: []string{key},
				Backend: "app.demo.svc:70000", BackendUser: testBackendUser, HostKey: hk,
			}},
			reason: ReasonInvalid,
		},
		{
			name: "signed backend port",
			rules: []Rule{{
				Usernames: []string{testUserAlice}, AuthorizedKeys: []string{key},
				Backend: "app.demo.svc:+22", BackendUser: testBackendUser, HostKey: hk,
			}},
			reason: ReasonInvalid,
		},
		{
			name: "empty authorized keys",
			rules: []Rule{{
				Usernames: []string{testUserAlice}, AuthorizedKeys: nil,
				Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
			}},
			reason: ReasonInvalidAuthorizedKeys,
		},
		{
			name: "empty usernames",
			rules: []Rule{{
				Usernames: nil, AuthorizedKeys: []string{key},
				Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
			}},
			reason: ReasonInvalid,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			plan := Build(testPrivateKey, []Route{route("ns", "r", time.Unix(1, 0), tt.rules...)})
			if len(plan.Config.Pipes) != 0 {
				t.Fatalf("pipes = %+v, want none", plan.Config.Pipes)
			}
			if got := plan.Problems[testRouteKey].Reason; got != tt.reason {
				t.Fatalf("reason = %q, want %q (%s)", got, tt.reason, plan.Problems[testRouteKey].Message)
			}
		})
	}
}

func TestBuildDisabledExpiredAndUsernameReservation(t *testing.T) {
	const (
		contestedDisabledUser   = "contested-d"
		contestedUnresolvedUser = "contested-u"
		contestedReserveUser    = "contested-r"
		contestedUnpermitted    = "contested-ref"
	)
	key := clientKey(t)
	hk := hostKey(t)
	expiredAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

	validRule := func(user string) Rule {
		return Rule{
			Usernames:      []string{user},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}
	}

	// Disabled older route RESERVES its username against hijacking by a newer route.
	disabledOlder := route("ns", "disabled-old", time.Unix(10, 0), validRule(contestedDisabledUser))
	disabledOlder.Disabled = true
	hijackDisabled := route("ns-evil", "hijack-disabled", time.Unix(20, 0), validRule(contestedDisabledUser))

	// Transiently unresolved older route (BackendNotFound) RESERVES its username.
	unresolvedOlder := route("ns", "unresolved-old", time.Unix(10, 0), Rule{
		Usernames:      []string{contestedUnresolvedUser},
		AuthorizedKeys: []string{key},
		HostKey:        hk,
	})
	hijackUnresolved := route("ns-evil", "hijack-unresolved", time.Unix(20, 0), validRule(contestedUnresolvedUser))

	// ReserveOnly older route reserves its valid username without emitting a pipe.
	reserveOnlyOlder := route("ns", "reserve-only", time.Unix(10, 0), Rule{
		Usernames: []string{contestedReserveUser, "*invalid*"},
	})
	reserveOnlyOlder.ReserveOnly = true
	hijackReserved := route("ns-evil", "hijack-reserved", time.Unix(20, 0), validRule(contestedReserveUser))

	// Unauthorized cross-namespace route (RefNotPermitted) must NOT reserve its
	// username so attackers cannot squat usernames without an SSHReferenceGrant.
	unpermittedOlder := route("ns-evil", "unpermitted-old", time.Unix(10, 0), Rule{
		Usernames:       []string{contestedUnpermitted},
		AuthorizedKeys:  []string{key},
		RefNotPermitted: true,
		BackendRef:      "ns/svc",
	})
	legitNewer := route("ns", "legit-after-unpermitted", time.Unix(20, 0), validRule(contestedUnpermitted))

	// Expired older route RELEASES its username to a newer active route.
	expiredOlder := route("ns", "expired-old", time.Unix(10, 0), validRule("contested-e"))
	expiredOlder.Expired = true
	expiredOlder.ExpiredAt = expiredAt
	promotedNewer := route("ns", "promoted-new", time.Unix(20, 0), validRule("contested-e"))

	// Disabled takes precedence over Expired for reason, while expired releases username.
	both := route("ns", "both", time.Unix(15, 0), validRule("both-user"))
	both.Disabled = true
	both.Expired = true

	// Route with one disabled rule and one active rule succeeds.
	partial := route("ns", "partial", time.Unix(25, 0),
		Rule{Disabled: true, Usernames: []string{contestedDisabledUser}},
		validRule("partial-active"),
	)

	// Route where all rules are disabled is reported as Disabled.
	allDisabled := route("ns", "all-disabled", time.Unix(30, 0),
		Rule{Disabled: true, Usernames: []string{"off-1"}},
		Rule{Disabled: true, Usernames: []string{"off-2"}},
	)

	plan := Build(testPrivateKey, []Route{
		disabledOlder, hijackDisabled,
		unresolvedOlder, hijackUnresolved,
		reserveOnlyOlder, hijackReserved,
		unpermittedOlder, legitNewer,
		expiredOlder, promotedNewer,
		both, partial, allDisabled,
	})

	if plan.AcceptedRoutes != 3 {
		t.Fatalf("AcceptedRoutes = %d, want 3 (problems: %+v)", plan.AcceptedRoutes, plan.Problems)
	}
	if len(plan.Config.Pipes) != 3 {
		t.Fatalf("got %d pipes, want 3", len(plan.Config.Pipes))
	}
	if got := plan.Problems["ns-evil/unpermitted-old"].Reason; got != ReasonRefNotPermitted {
		t.Errorf("unpermitted-old reason = %q, want %s", got, ReasonRefNotPermitted)
	}
	if p, rejected := plan.Problems["ns/legit-after-unpermitted"]; rejected {
		t.Errorf("legit-after-unpermitted unexpectedly rejected: %+v", p)
	}
	if got := plan.Problems["ns/disabled-old"].Reason; got != ReasonDisabled {
		t.Errorf("disabled-old reason = %q, want %s", got, ReasonDisabled)
	}
	if got := plan.Problems["ns-evil/hijack-disabled"].Reason; got != ReasonUsernameConflict {
		t.Errorf("hijack-disabled reason = %q, want %s", got, ReasonUsernameConflict)
	}
	if got := plan.Problems["ns-evil/hijack-unresolved"].Reason; got != ReasonUsernameConflict {
		t.Errorf("hijack-unresolved reason = %q, want %s", got, ReasonUsernameConflict)
	}
	if got := plan.Problems["ns-evil/hijack-reserved"].Reason; got != ReasonUsernameConflict {
		t.Errorf("hijack-reserved reason = %q, want %s", got, ReasonUsernameConflict)
	}
	expProb := plan.Problems["ns/expired-old"]
	if expProb.Reason != ReasonExpired || !strings.Contains(expProb.Message, expiredAt.Format(time.RFC3339)) {
		t.Errorf("expired-old problem = %+v, want %s with timestamp", expProb, ReasonExpired)
	}
	if got := plan.Problems["ns/both"].Reason; got != ReasonDisabled {
		t.Errorf("both reason = %q, want %s", got, ReasonDisabled)
	}
	if got := plan.Problems["ns/all-disabled"].Reason; got != ReasonDisabled {
		t.Errorf("all-disabled reason = %q, want %s", got, ReasonDisabled)
	}
}

func TestBuildPerPipeSizeDoSRejectedIndividually(t *testing.T) {
	hk := hostKey(t)
	normalKey := clientKey(t)

	// 100 distinct RSA-4096 keys (~95 KiB base64) exceed MaxPipeBytes (64 KiB).
	hugeKeys := make([]string, 100)
	for i := range hugeKeys {
		hugeKeys[i] = syntheticRSAPublicKeyLine(t, 4096, int64(i+10))
	}
	abusive := route("tenant-bad", "huge", time.Unix(1, 0), Rule{
		Usernames:      []string{"huge-user"},
		AuthorizedKeys: hugeKeys,
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})
	good := route("tenant-good", "ok", time.Unix(2, 0), Rule{
		Usernames:      []string{"good-user"},
		AuthorizedKeys: []string{normalKey},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})

	vp, bad := ValidateRoute(abusive)
	if !bad || vp.Reason != ReasonConfigTooLarge {
		t.Fatalf("ValidateRoute(abusive) = (%+v, %v), want %s", vp, bad, ReasonConfigTooLarge)
	}

	plan := Build(testPrivateKey, []Route{abusive, good})
	if plan.AcceptedRoutes != 1 || len(plan.Config.Pipes) != 1 {
		t.Fatalf("Build accepted=%d pipes=%d, want 1/1 (problems=%+v)",
			plan.AcceptedRoutes, len(plan.Config.Pipes), plan.Problems)
	}
	if got := plan.Problems["tenant-bad/huge"].Reason; got != ReasonConfigTooLarge {
		t.Fatalf("abusive route reason = %q, want %s", got, ReasonConfigTooLarge)
	}
	if plan.Config.Pipes[0].From[0].Username != "good-user" {
		t.Fatalf("served username = %q, want good-user", plan.Config.Pipes[0].From[0].Username)
	}
}

func TestBuildAuthorizedKeySets(t *testing.T) {
	k1 := clientKey(t)
	k2 := clientKey(t)
	hk := hostKey(t)

	ks, err := ParseAuthorizedKeySet(k1+"\n"+k2+"\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	rSetOnly := route("ns", "set-only", time.Unix(1, 0), Rule{
		Usernames:         []string{"set-u"},
		AuthorizedKeySets: []AuthorizedKeySet{ks},
		Backend:           testBackend,
		BackendUser:       testBackendUser,
		HostKey:           hk,
	})
	rMixed := route("ns", "mixed", time.Unix(2, 0), Rule{
		Usernames:         []string{"mixed-u"},
		AuthorizedKeys:    []string{k2 + " inline-dup"},
		AuthorizedKeySets: []AuthorizedKeySet{ks},
		Backend:           testBackend,
		BackendUser:       testBackendUser,
		HostKey:           hk,
	})

	plan := Build(testPrivateKey, []Route{rSetOnly, rMixed})
	if plan.AcceptedRoutes != 2 || len(plan.Config.Pipes) != 2 {
		t.Fatalf("accepted=%d pipes=%d problems=%+v", plan.AcceptedRoutes, len(plan.Config.Pipes), plan.Problems)
	}
	rawSet, err := base64.StdEncoding.DecodeString(plan.Config.Pipes[0].From[0].AuthorizedKeysData)
	if err != nil || string(rawSet) != k1+"\n"+k2+"\n" {
		t.Fatalf("set-only authorized_keys = %q (%v)", string(rawSet), err)
	}
	rawMixed, err := base64.StdEncoding.DecodeString(plan.Config.Pipes[1].From[0].AuthorizedKeysData)
	if err != nil || string(rawMixed) != k2+"\n"+k1+"\n" {
		t.Fatalf("mixed authorized_keys = %q (%v)", string(rawMixed), err)
	}
}

func TestBuildReferenceGrantAndAuthKeysErrors(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)

	tests := []struct {
		name        string
		rule        Rule
		wantReason  string
		wantMessage string
	}{
		{
			name: "ref not permitted with backendRef",
			rule: Rule{
				Usernames:       []string{"ref-u1"},
				AuthorizedKeys:  []string{key},
				RefNotPermitted: true,
				BackendRef:      "other/svc",
			},
			wantReason:  ReasonRefNotPermitted,
			wantMessage: "other/svc",
		},
		{
			name: "ref not permitted without backendRef",
			rule: Rule{
				Usernames:       []string{"ref-u2"},
				AuthorizedKeys:  []string{key},
				RefNotPermitted: true,
			},
			wantReason:  ReasonRefNotPermitted,
			wantMessage: "SSHReferenceGrant",
		},
		{
			name: "missing backend with backendRef",
			rule: Rule{
				Usernames:      []string{"miss-u"},
				AuthorizedKeys: []string{key},
				BackendRef:     "team/missing",
			},
			wantReason:  ReasonBackendNotFound,
			wantMessage: "team/missing",
		},
		{
			name: "authorizedKeysFrom source not found",
			rule: Rule{
				Usernames:           []string{"src-u"},
				Backend:             testBackend,
				BackendUser:         testBackendUser,
				HostKey:             hk,
				AuthKeysSourceError: "ConfigMap team/keys not found",
			},
			wantReason:  ReasonAuthorizedKeysSourceNotFound,
			wantMessage: "ConfigMap team/keys not found",
		},
		{
			name: "authorizedKeysFrom parse error",
			rule: Rule{
				Usernames:          []string{"parse-u"},
				Backend:            testBackend,
				BackendUser:        testBackendUser,
				HostKey:            hk,
				AuthKeysParseError: "line 1: key options are not allowed",
			},
			wantReason:  ReasonInvalidAuthorizedKeys,
			wantMessage: "line 1: key options are not allowed",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := route("ns", "r", time.Unix(1, 0), tt.rule)
			plan := Build(testPrivateKey, []Route{r})
			if plan.AcceptedRoutes != 0 || len(plan.Config.Pipes) != 0 {
				t.Fatalf("got accepted=%d pipes=%d, want 0/0", plan.AcceptedRoutes, len(plan.Config.Pipes))
			}
			p := plan.Problems[testRouteKey]
			if p.Reason != tt.wantReason || !strings.Contains(p.Message, tt.wantMessage) {
				t.Fatalf("problem = %+v, want reason=%s msg containing %q", p, tt.wantReason, tt.wantMessage)
			}
			vp, bad := ValidateRoute(r)
			if !bad || vp.Reason != tt.wantReason {
				t.Fatalf("ValidateRoute() = (%+v, %v), want reason %s", vp, bad, tt.wantReason)
			}
		})
	}
}

func TestBuildAuthorizedKeysDedupAndLimit(t *testing.T) {
	k1 := clientKey(t)
	k2 := clientKey(t)
	hk := hostKey(t)

	dedupRule := Rule{
		Usernames:      []string{"dedup-u"},
		AuthorizedKeys: []string{k1 + " first", k2 + " second", k1 + " duplicate"},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	}
	plan := Build(testPrivateKey, []Route{route("ns", "dedup", time.Unix(1, 0), dedupRule)})
	if plan.AcceptedRoutes != 1 || len(plan.Config.Pipes) != 1 {
		t.Fatalf("dedup plan accepted=%d pipes=%d problems=%+v",
			plan.AcceptedRoutes, len(plan.Config.Pipes), plan.Problems)
	}
	raw, err := base64.StdEncoding.DecodeString(plan.Config.Pipes[0].From[0].AuthorizedKeysData)
	if err != nil {
		t.Fatal(err)
	}
	if want := k1 + "\n" + k2 + "\n"; string(raw) != want {
		t.Fatalf("authorized_keys = %q, want %q", string(raw), want)
	}

	keys := make([]string, MaxAuthorizedKeysPerRule+1)
	for i := range keys {
		keys[i] = clientKey(t)
	}
	okPlan := Build(testPrivateKey, []Route{route("ns", "ok", time.Unix(1, 0), Rule{
		Usernames:      []string{"limit-ok"},
		AuthorizedKeys: keys[:MaxAuthorizedKeysPerRule],
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})})
	if okPlan.AcceptedRoutes != 1 {
		t.Fatalf("at max keys: accepted=%d problems=%+v, want 1", okPlan.AcceptedRoutes, okPlan.Problems)
	}

	withDups := append(slices.Clone(keys[:MaxAuthorizedKeysPerRule]), keys[0]+" dup-comment", keys[1])
	dupPlan := Build(testPrivateKey, []Route{route("ns", "dups-ok", time.Unix(1, 0), Rule{
		Usernames:      []string{"limit-dups-ok"},
		AuthorizedKeys: withDups,
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})})
	if dupPlan.AcceptedRoutes != 1 || len(dupPlan.Config.Pipes) != 1 {
		t.Fatalf("max distinct keys with dups: accepted=%d problems=%+v, want 1",
			dupPlan.AcceptedRoutes, dupPlan.Problems)
	}
	dupRaw, err := base64.StdEncoding.DecodeString(dupPlan.Config.Pipes[0].From[0].AuthorizedKeysData)
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Count(string(dupRaw), "\n"); lines != MaxAuthorizedKeysPerRule {
		t.Fatalf("deduplicated key line count = %d, want %d", lines, MaxAuthorizedKeysPerRule)
	}

	overPlan := Build(testPrivateKey, []Route{route("ns", "r", time.Unix(1, 0), Rule{
		Usernames:      []string{"limit-over"},
		AuthorizedKeys: keys,
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})})
	if overPlan.AcceptedRoutes != 0 || overPlan.Problems[testRouteKey].Reason != ReasonInvalidAuthorizedKeys {
		t.Fatalf("over max keys: accepted=%d problem=%+v, want %s",
			overPlan.AcceptedRoutes, overPlan.Problems[testRouteKey], ReasonInvalidAuthorizedKeys)
	}
}

func TestBuildAcceptedRoutesCountsRoutesNotPipes(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)

	multiRule := route("ns", "multi", time.Unix(1, 0),
		Rule{
			Usernames: []string{"m1"}, AuthorizedKeys: []string{key},
			Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
		},
		Rule{
			Usernames: []string{"m2"}, AuthorizedKeys: []string{key},
			Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
		},
	)
	badRoute := route("ns", "bad", time.Unix(2, 0), Rule{
		Usernames: []string{"m3"}, AuthorizedKeys: []string{key},
	})
	plan := Build(testPrivateKey, []Route{multiRule, badRoute})
	if plan.AcceptedRoutes != 1 {
		t.Fatalf("AcceptedRoutes = %d, want 1", plan.AcceptedRoutes)
	}
	if len(plan.Config.Pipes) != 2 {
		t.Fatalf("pipes = %d, want 2", len(plan.Config.Pipes))
	}
}

func TestConfigMarshalYAMLRoundTripEdgeCases(t *testing.T) {
	cfg := Config{
		Version: "1.0",
		Pipes: []ConfigPipe{{
			From: []ConfigFrom{{Username: "true", AuthorizedKeysData: "=YWJjCg=="}},
			To: ConfigTo{
				Host:           "[::1]:2222",
				Username:       "no",
				KnownHostsData: "ZGVmCg==",
				PrivateKey:     "/etc/path: \"q\" #h\nline2\u0085nel\u2028ls\u2029ps",
			},
		}},
	}
	raw, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `\u0085`) ||
		!strings.Contains(string(raw), `\u2028`) ||
		!strings.Contains(string(raw), `\u2029`) {
		t.Fatalf("expected Unicode line breaks escaped in YAML:\n%s", raw)
	}
	var back Config
	if err := yaml.Unmarshal(raw, &back); err != nil {
		t.Fatalf("yaml.Unmarshal() error = %v\n%s", err, raw)
	}
	if len(back.Pipes) != 1 || back.Pipes[0].From[0].Username != "true" ||
		back.Pipes[0].From[0].AuthorizedKeysData != "=YWJjCg==" ||
		back.Pipes[0].To.Username != "no" ||
		back.Pipes[0].To.Host != "[::1]:2222" ||
		back.Pipes[0].To.PrivateKey != cfg.Pipes[0].To.PrivateKey {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", back, cfg)
	}
}

func TestConfigMarshalYAMLAnchorsRoundTripAndCap(t *testing.T) {
	// Shared authorized_keys_data >= 128 bytes across 20 entries.
	k1 := clientKey(t)
	k2 := clientKey(t)
	hk := hostKey(t)
	routes := make([]Route, 20)
	for i := range routes {
		routes[i] = route("demo", fmt.Sprintf("r%02d", i), time.Unix(int64(i+1), 0), Rule{
			Usernames:      []string{fmt.Sprintf("user_%02d", i)},
			AuthorizedKeys: []string{k1, k2},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		})
	}
	plan := Build(testPrivateKey, routes)
	raw, err := plan.Config.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	// 20 occurrences with max 8 aliases per anchor => 3 anchors (&k0, &k1, &k2),
	// with alias counts 8, 8, and 1 (never exceeding maxAnchorAliases=8).
	for _, want := range []string{"&k0 ", "*k0\n", "&k1 ", "*k1\n", "&k2 ", "*k2\n"} {
		if !strings.Contains(text, want) {
			t.Fatalf("anchored YAML missing %q:\n%s", want, text)
		}
	}
	if n := strings.Count(text, "*k0\n"); n != maxAnchorAliases {
		t.Fatalf("*k0 alias count = %d, want %d", n, maxAnchorAliases)
	}
	if n := strings.Count(text, "*k1\n"); n != maxAnchorAliases {
		t.Fatalf("*k1 alias count = %d, want %d", n, maxAnchorAliases)
	}
	if n := strings.Count(text, "*k2\n"); n != 1 {
		t.Fatalf("*k2 alias count = %d, want 1", n)
	}

	var back Config
	if err := yaml.Unmarshal(raw, &back); err != nil {
		t.Fatalf("yaml.Unmarshal(anchored) error = %v", err)
	}
	if len(back.Pipes) != 20 {
		t.Fatalf("decoded pipes = %d, want 20", len(back.Pipes))
	}
	wantB64 := plan.Config.Pipes[0].From[0].AuthorizedKeysData
	for i, p := range back.Pipes {
		if p.From[0].AuthorizedKeysData != wantB64 {
			t.Fatalf("pipe %d authorized_keys_data mismatch after anchor decode", i)
		}
	}
}

func testConfigPipes(t *testing.T, n int) []ConfigPipe {
	t.Helper()
	key := clientKey(t)
	hk := hostKey(t)
	routes := make([]Route, n)
	for i := range n {
		routes[i] = route("ns", fmt.Sprintf("r%03d", i), time.Unix(int64(i+1), 0), Rule{
			Usernames:      []string{fmt.Sprintf("u%03d", i)},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		})
	}
	return Build(testPrivateKey, routes).Config.Pipes
}

func TestConfigMarshalShardedEmpty(t *testing.T) {
	emptyCfg := Config{Version: ConfigVersion}
	want, err := emptyCfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	shards, err := emptyCfg.MarshalSharded(0)
	if err != nil {
		t.Fatalf("MarshalSharded(0) error = %v", err)
	}
	if len(shards) != 1 || shards[0].Index != 0 || shards[0].FileName != ConfigKey {
		t.Fatalf("shards = %+v, want 1 shard named %s", shards, ConfigKey)
	}
	if !bytes.Equal(shards[0].Data, want) {
		t.Fatalf("shard data mismatch:\ngot:\n%s\nwant:\n%s", shards[0].Data, want)
	}
	if _, err := emptyCfg.MarshalSharded(5); !errors.Is(err, ErrConfigTooLarge) {
		t.Fatalf("MarshalSharded(5) err = %v, want ErrConfigTooLarge", err)
	}
}

func TestConfigMarshalShardedBoundary(t *testing.T) {
	cfg := Config{Version: ConfigVersion, Pipes: testConfigPipes(t, 2)}
	full, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}

	// Default budget and exact full size both emit 1 shard identical to Marshal().
	for _, limit := range []int{0, DefaultMaxShardBytes, len(full)} {
		shards, err := cfg.MarshalSharded(limit)
		if err != nil {
			t.Fatalf("MarshalSharded(%d) error = %v", limit, err)
		}
		if len(shards) != 1 || shards[0].Index != 0 || shards[0].FileName != ConfigKey {
			t.Fatalf("MarshalSharded(%d) got %d shards, want 1", limit, len(shards))
		}
		if !bytes.Equal(shards[0].Data, full) {
			t.Fatalf("MarshalSharded(%d) data differs from Marshal()", limit)
		}
	}

	// One byte below full size forces hash-partitioned power-of-2 sharding.
	limit := len(full) - 1
	shards, err := cfg.MarshalSharded(limit)
	if err != nil {
		t.Fatalf("MarshalSharded(%d) error = %v", limit, err)
	}
	if len(shards) < 2 || len(shards)&(len(shards)-1) != 0 {
		t.Fatalf("got %d shards, want power-of-2 >= 2", len(shards))
	}
	if shards[0].FileName != ConfigKey || shards[1].FileName != "sshpiperd-shard-01.yaml" {
		t.Fatalf("filenames = [%s, %s]", shards[0].FileName, shards[1].FileName)
	}
	users := make([]string, 0, len(cfg.Pipes))
	for i, s := range shards {
		if s.Index != i || len(s.Data) > limit {
			t.Fatalf("shard %d invalid: index=%d len=%d limit=%d", i, s.Index, len(s.Data), limit)
		}
		var back Config
		if err := yaml.Unmarshal(s.Data, &back); err != nil {
			t.Fatalf("shard %d unmarshal error: %v", i, err)
		}
		if back.Version != ConfigVersion {
			t.Fatalf("shard %d version = %q, want %q", i, back.Version, ConfigVersion)
		}
		for _, p := range back.Pipes {
			users = append(users, p.From[0].Username)
		}
	}
	slices.Sort(users)
	if !slices.Equal(users, []string{"u000", "u001"}) {
		t.Fatalf("reconstructed usernames = %v, want [u000 u001]", users)
	}
}

func TestConfigMarshalShardedHashStabilityAndIncremental(t *testing.T) {
	pipes := testConfigPipes(t, 120)
	full, err := (Config{Version: ConfigVersion, Pipes: pipes}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	// Budget sized so ~4 shards are needed (~40% of full size per shard).
	limit := (len(full) * 2) / 5
	shardsA, err := (Config{Version: ConfigVersion, Pipes: pipes}).MarshalSharded(limit)
	if err != nil {
		t.Fatalf("MarshalSharded(A) error = %v", err)
	}
	if len(shardsA) != 4 {
		t.Fatalf("got %d shards, want 4", len(shardsA))
	}

	// Verify all 120 users round-trip across shards.
	gotUsers := make([]string, 0, len(pipes))
	for i, s := range shardsA {
		if s.Index != i || s.FileName != ShardFileName(i) || len(s.Data) > limit {
			t.Fatalf("shard %d invalid: index=%d name=%q len=%d limit=%d", i, s.Index, s.FileName, len(s.Data), limit)
		}
		var back Config
		if err := yaml.Unmarshal(s.Data, &back); err != nil {
			t.Fatalf("shard %d invalid YAML: %v", i, err)
		}
		for _, p := range back.Pipes {
			gotUsers = append(gotUsers, p.From[0].Username)
		}
	}
	slices.Sort(gotUsers)
	wantUsers := make([]string, len(pipes))
	for i, p := range pipes {
		wantUsers[i] = p.From[0].Username
	}
	if !slices.Equal(gotUsers, wantUsers) {
		t.Fatalf("reconstructed users mismatch: got %d, want %d", len(gotUsers), len(wantUsers))
	}

	// Mutate ONE pipe: ONLY its hash bucket shard may change; all other shards
	// must remain byte-for-byte identical.
	modified := slices.Clone(pipes)
	targetShard := ShardIndexForKey(PipeShardKey(modified[0]), len(shardsA))
	modified[0].To.Host = "updated.demo.svc:22"
	shardsB, err := (Config{Version: ConfigVersion, Pipes: modified}).MarshalSharded(limit)
	if err != nil {
		t.Fatalf("MarshalSharded(B) error = %v", err)
	}
	if len(shardsB) != len(shardsA) {
		t.Fatalf("shard count changed from %d to %d", len(shardsA), len(shardsB))
	}
	changed := 0
	for i := range shardsA {
		if !bytes.Equal(shardsA[i].Data, shardsB[i].Data) {
			changed++
			if i != targetShard {
				t.Fatalf("unexpected shard %d changed (expected only shard %d)", i, targetShard)
			}
		}
	}
	if changed != 1 {
		t.Fatalf("changed shards = %d, want 1", changed)
	}

	// Incremental MarshalShard on target bucket matches MarshalSharded byte-for-byte.
	var targetBucket []ConfigPipe
	for _, p := range modified {
		if ShardIndexForKey(PipeShardKey(p), len(shardsB)) == targetShard {
			targetBucket = append(targetBucket, p)
		}
	}
	incData, err := MarshalShard(targetBucket)
	if err != nil {
		t.Fatalf("MarshalShard() error = %v", err)
	}
	if !bytes.Equal(incData, shardsB[targetShard].Data) {
		t.Fatalf("MarshalShard() differs from MarshalSharded() shard %d", targetShard)
	}
}

func TestConfigMarshalShardedLimits(t *testing.T) {
	pipes := testConfigPipes(t, MaxConfigShards+1)
	oneBytes, err := (Config{Version: ConfigVersion, Pipes: pipes[:1]}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	oneLimit := len(oneBytes)

	if _, err := (Config{Version: ConfigVersion, Pipes: pipes[:1]}).MarshalSharded(10); !errors.Is(
		err, ErrConfigTooLarge,
	) {
		t.Fatalf("tiny limit err = %v, want ErrConfigTooLarge", err)
	}
	if _, err := (Config{Version: ConfigVersion, Pipes: pipes[:1]}).MarshalSharded(oneLimit - 1); !errors.Is(
		err, ErrConfigTooLarge,
	) {
		t.Fatalf("single-pipe overflow err = %v, want ErrConfigTooLarge", err)
	}
	if _, err := (Config{Version: ConfigVersion, Pipes: pipes}).MarshalSharded(oneLimit); !errors.Is(
		err, ErrConfigTooLarge,
	) {
		t.Fatalf("MaxConfigShards+1 err = %v, want ErrConfigTooLarge", err)
	}
	if got := ShardFileName(MaxConfigShards - 1); got != "sshpiperd-shard-31.yaml" {
		t.Fatalf("ShardFileName(31) = %q, want sshpiperd-shard-31.yaml", got)
	}
}
