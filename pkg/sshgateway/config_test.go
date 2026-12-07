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
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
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

// testBackend is the SSH address of the backend the specs route to, and
// testBackendUser the account they forward as on it. testPrivateKey is the
// file the gateway logs in with.
const (
	testBackend     = "app.project-a.svc:22"
	testBackendUser = "agent"
	testPrivateKey  = "/etc/sshgateway/identity/ssh-privatekey"
	testUserAlice   = "alice"
	testRouteKey    = "ns/r"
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
	plan := Build(testPrivateKey, []Route{route("project-a", "sb", time.Unix(1, 0), rule)})

	if len(plan.Problems) != 0 {
		t.Fatalf("Problems = %v, want none", plan.Problems)
	}
	if plan.AcceptedRoutes != 1 {
		t.Errorf("AcceptedRoutes = %d, want 1", plan.AcceptedRoutes)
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
	if err != nil || !strings.HasPrefix(string(khLine), "app.project-a.svc ssh-ed25519 ") {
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
	plan := Build(testPrivateKey, []Route{route("project-a", "sb", time.Unix(1, 0), rule)})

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
	// The list order must not matter: the older route keeps the username.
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

	rawAlice, err := base64.StdEncoding.DecodeString(plan.Config.Pipes[0].From[0].AuthorizedKeysData)
	if err != nil {
		t.Fatal(err)
	}
	if wantPrefix := `from="!10.1.0.0/16,10.0.0.0/8" `; !strings.HasPrefix(string(rawAlice), wantPrefix) {
		t.Fatalf("alice authorized_keys = %q, want prefix %q", rawAlice, wantPrefix)
	}

	rawBob, err := base64.StdEncoding.DecodeString(plan.Config.Pipes[1].From[0].AuthorizedKeysData)
	if err != nil {
		t.Fatal(err)
	}
	if wantPrefix := `from="!192.168.10.0/24,*" `; !strings.HasPrefix(string(rawBob), wantPrefix) {
		t.Fatalf("bob authorized_keys = %q, want prefix %q", rawBob, wantPrefix)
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
		{
			name:   "no rules",
			rules:  nil,
			reason: ReasonInvalid,
		},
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
				Backend: "app.project-a.svc:70000", BackendUser: testBackendUser, HostKey: hk,
			}},
			reason: ReasonInvalid,
		},
		{
			name: "signed backend port",
			rules: []Rule{{
				Usernames: []string{testUserAlice}, AuthorizedKeys: []string{key},
				Backend: "app.project-a.svc:+22", BackendUser: testBackendUser, HostKey: hk,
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

func TestBuildDisabledAndExpiredRoutes(t *testing.T) {
	const contestedDisabledUser = "contested-d"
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

	// Disabled older route yields its username to a newer active route.
	disabledOlder := route("ns", "disabled-old", time.Unix(10, 0), validRule(contestedDisabledUser))
	disabledOlder.Disabled = true
	activeNewer := route("ns", "active-new", time.Unix(20, 0), validRule(contestedDisabledUser))

	// Expired older route yields its username to a newer active route.
	expiredOlder := route("ns", "expired-old", time.Unix(10, 0), validRule("contested-e"))
	expiredOlder.Expired = true
	expiredOlder.ExpiredAt = expiredAt
	promotedNewer := route("ns", "promoted-new", time.Unix(20, 0), validRule("contested-e"))

	// Disabled takes precedence over Expired when both are true.
	both := route("ns", "both", time.Unix(15, 0), validRule("both-user"))
	both.Disabled = true
	both.Expired = true

	// Route with one disabled broken rule (even reusing a claimed username) and one active rule succeeds.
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
		disabledOlder, activeNewer, expiredOlder, promotedNewer, both, partial, allDisabled,
	})

	if plan.AcceptedRoutes != 3 {
		t.Fatalf("AcceptedRoutes = %d, want 3 (problems: %+v)", plan.AcceptedRoutes, plan.Problems)
	}
	if len(plan.Config.Pipes) != 3 {
		t.Fatalf("got %d pipes, want 3", len(plan.Config.Pipes))
	}
	if got := plan.Problems["ns/disabled-old"].Reason; got != ReasonDisabled {
		t.Errorf("disabled-old reason = %q, want %s", got, ReasonDisabled)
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

	// Duplicates (including different comments) are collapsed preserving order.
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

	// Exactly MaxAuthorizedKeysPerRule distinct keys succeeds; duplicates above raw 256 also succeed.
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

	// MaxAuthorizedKeysPerRule + 1 distinct keys fails.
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
			From: []ConfigFrom{{Username: "true", AuthorizedKeysData: "YWJjCg=="}},
			To: ConfigTo{
				Host:           "[::1]:2222",
				Username:       "no",
				KnownHostsData: "ZGVmCg==",
				PrivateKey:     "/etc/path: with \"quotes\" and #hash\nline2",
			},
		}},
	}
	raw, err := cfg.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	var back Config
	if err := yaml.Unmarshal(raw, &back); err != nil {
		t.Fatalf("yaml.Unmarshal() error = %v\n%s", err, raw)
	}
	if len(back.Pipes) != 1 || back.Pipes[0].From[0].Username != "true" ||
		back.Pipes[0].To.Username != "no" ||
		back.Pipes[0].To.Host != "[::1]:2222" ||
		back.Pipes[0].To.PrivateKey != cfg.Pipes[0].To.PrivateKey {
		t.Fatalf("round-trip mismatch: got %+v, want %+v", back, cfg)
	}
}

func testConfigPipes(t *testing.T, n int) []ConfigPipe {
	t.Helper()
	key := clientKey(t)
	hk := hostKey(t)
	routes := make([]Route, n)
	for i := range n {
		routes[i] = route("ns", fmt.Sprintf("r%02d", i), time.Unix(int64(i+1), 0), Rule{
			Usernames:      []string{fmt.Sprintf("u%02d", i)},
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

	// One byte below full size forces a 2-shard split.
	limit := len(full) - 1
	shards, err := cfg.MarshalSharded(limit)
	if err != nil {
		t.Fatalf("MarshalSharded(%d) error = %v", limit, err)
	}
	if len(shards) != 2 {
		t.Fatalf("got %d shards, want 2", len(shards))
	}
	if shards[0].FileName != ConfigKey || shards[1].FileName != "sshpiperd-shard-1.yaml" {
		t.Fatalf("filenames = [%s, %s]", shards[0].FileName, shards[1].FileName)
	}
	users := make([]string, 0, len(shards))
	for i, s := range shards {
		if s.Index != i || len(s.Data) > limit {
			t.Fatalf("shard %d invalid: index=%d len=%d limit=%d", i, s.Index, len(s.Data), limit)
		}
		var back Config
		if err := yaml.Unmarshal(s.Data, &back); err != nil {
			t.Fatalf("shard %d unmarshal error: %v", i, err)
		}
		if back.Version != ConfigVersion || len(back.Pipes) != 1 {
			t.Fatalf("shard %d decoded = %+v, want version %s and 1 pipe", i, back, ConfigVersion)
		}
		users = append(users, back.Pipes[0].From[0].Username)
	}
	if !slices.Equal(users, []string{"u00", "u01"}) {
		t.Fatalf("reconstructed usernames = %v, want [u00 u01]", users)
	}
}

func TestConfigMarshalShardedMultiShard(t *testing.T) {
	pipes := testConfigPipes(t, 10)
	threeBytes, err := (Config{Version: ConfigVersion, Pipes: pipes[:3]}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	shards, err := (Config{Version: ConfigVersion, Pipes: pipes}).MarshalSharded(len(threeBytes))
	if err != nil {
		t.Fatalf("MarshalSharded() error = %v", err)
	}
	if len(shards) != 4 {
		t.Fatalf("got %d shards, want 4", len(shards))
	}
	gotUsers := make([]string, 0, len(pipes))
	for i, s := range shards {
		if s.Index != i {
			t.Fatalf("shard %d index = %d", i, s.Index)
		}
		if len(s.Data) > len(threeBytes) {
			t.Fatalf("shard %d exceeds limit: %d > %d", i, len(s.Data), len(threeBytes))
		}
		var back Config
		if err := yaml.Unmarshal(s.Data, &back); err != nil {
			t.Fatalf("shard %d invalid YAML: %v", i, err)
		}
		if back.Version != ConfigVersion {
			t.Fatalf("shard %d version = %q, want %q", i, back.Version, ConfigVersion)
		}
		for _, p := range back.Pipes {
			gotUsers = append(gotUsers, p.From[0].Username)
		}
	}
	wantUsers := make([]string, len(pipes))
	for i, p := range pipes {
		wantUsers[i] = p.From[0].Username
	}
	if !slices.Equal(gotUsers, wantUsers) {
		t.Fatalf("reconstructed users = %v, want %v", gotUsers, wantUsers)
	}
}

func TestConfigMarshalShardedLimits(t *testing.T) {
	pipes := testConfigPipes(t, MaxConfigShards+1)
	oneBytes, err := (Config{Version: ConfigVersion, Pipes: pipes[:1]}).Marshal()
	if err != nil {
		t.Fatal(err)
	}
	oneLimit := len(oneBytes)

	// Framing smaller than header+footer fails with ErrConfigTooLarge.
	if _, err := (Config{Version: ConfigVersion, Pipes: pipes[:1]}).MarshalSharded(10); !errors.Is(
		err, ErrConfigTooLarge,
	) {
		t.Fatalf("tiny limit err = %v, want ErrConfigTooLarge", err)
	}

	// Single pipe 1 byte above limit fails with ErrConfigTooLarge.
	if _, err := (Config{Version: ConfigVersion, Pipes: pipes[:1]}).MarshalSharded(oneLimit - 1); !errors.Is(
		err, ErrConfigTooLarge,
	) {
		t.Fatalf("single-pipe overflow err = %v, want ErrConfigTooLarge", err)
	}

	// Exactly MaxConfigShards shards succeeds.
	maxShards, err := (Config{Version: ConfigVersion, Pipes: pipes[:MaxConfigShards]}).MarshalSharded(oneLimit)
	if err != nil {
		t.Fatalf("exact MaxConfigShards err = %v", err)
	}
	if len(maxShards) != MaxConfigShards {
		t.Fatalf("got %d shards, want %d", len(maxShards), MaxConfigShards)
	}
	last := maxShards[MaxConfigShards-1]
	if last.Index != MaxConfigShards-1 || last.FileName != "sshpiperd-shard-31.yaml" {
		t.Fatalf("last shard = {Index:%d FileName:%q}", last.Index, last.FileName)
	}

	// MaxConfigShards + 1 fails with ErrConfigTooLarge.
	if _, err := (Config{Version: ConfigVersion, Pipes: pipes}).MarshalSharded(oneLimit); !errors.Is(
		err, ErrConfigTooLarge,
	) {
		t.Fatalf("MaxConfigShards+1 err = %v, want ErrConfigTooLarge", err)
	}
}
