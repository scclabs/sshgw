package sshgateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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
	testUserAlice   = "alice"
	testUserAliceRO = "alice-ro"
	testUserBob     = "bob"
	testDenyCIDR16  = "10.1.0.0/16"
	testShard0File  = "routes-00.dat"
	testOfficeCIDR  = "203.0.113.0/24"
)

func TestBuildPlanForRule(t *testing.T) {
	key := clientKey(t)
	pub, err := ParsePublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	host := hostKey(t)
	rule := Rule{
		Usernames:      []string{testUserAlice, testUserAliceRO},
		AuthorizedKeys: []string{key + " alice@laptop"},
		AllowedCIDRs:   []string{"10.0.0.5/8"},
		DeniedCIDRs:    []string{"10.1.0.5/16"},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        host,
	}
	plan := Build([]Route{route("demo", "app-ssh", time.Unix(1, 0), rule)})

	if len(plan.Problems) != 0 {
		t.Fatalf("Problems = %v, want none", plan.Problems)
	}
	if plan.AcceptedRoutes != 1 {
		t.Errorf("AcceptedRoutes = %d, want 1", plan.AcceptedRoutes)
	}
	if len(plan.Routes) != 1 {
		t.Fatalf("Routes = %d, want 1", len(plan.Routes))
	}
	got := plan.Routes[0]
	wantB64 := base64.StdEncoding.EncodeToString(pub.Marshal())
	if !slices.Equal(got.Usernames, []string{testUserAlice, testUserAliceRO}) ||
		got.Backend != testBackend ||
		got.BackendUser != testBackendUser ||
		!slices.Equal(got.WireKeysB64, []string{wantB64}) ||
		got.HostKeyLine != AuthorizedKeyLine(host) ||
		!slices.Equal(got.AllowedCIDRs, []string{testAllowCIDR}) ||
		!slices.Equal(got.DeniedCIDRs, []string{testDenyCIDR16}) {
		t.Fatalf("unexpected RouteEntry: %+v", got)
	}
}

func TestBuildWireKeyFidelityMultiAlgo(t *testing.T) {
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
	plan := Build([]Route{
		route("demo", "r1", time.Unix(1, 0), Rule{
			Usernames:         []string{testUserAlice},
			AuthorizedKeys:    []string{edLine + " comment"},
			AuthorizedKeySets: []AuthorizedKeySet{ks},
			Backend:           "app.demo.svc:2222",
			BackendUser:       testBackendUser,
			HostKey:           hk,
		}),
	})
	if len(plan.Problems) != 0 || len(plan.Routes) != 1 {
		t.Fatalf("Routes=%d problems=%+v", len(plan.Routes), plan.Problems)
	}
	wantB64 := []string{
		base64.StdEncoding.EncodeToString(edPub.Marshal()),
		base64.StdEncoding.EncodeToString(rsaPub.Marshal()),
		base64.StdEncoding.EncodeToString(ecPub.Marshal()),
	}
	if !slices.Equal(plan.Routes[0].WireKeysB64, wantB64) {
		t.Fatalf("WireKeysB64 mismatch:\ngot:  %v\nwant: %v", plan.Routes[0].WireKeysB64, wantB64)
	}
}

func TestBuildRejectsInvalidRulesAndUsernameConflicts(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)

	plan := Build([]Route{
		route("ns", "first", time.Unix(1, 0), Rule{
			Usernames:      []string{testUserAlice},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
		route("ns", "conflict", time.Unix(2, 0), Rule{
			Usernames:      []string{testUserAlice},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
		route("ns", "dup-intra", time.Unix(3, 0),
			Rule{
				Usernames: []string{testUserBob}, AuthorizedKeys: []string{key},
				Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
			},
			Rule{
				Usernames: []string{testUserBob}, AuthorizedKeys: []string{key},
				Backend: testBackend, BackendUser: testBackendUser, HostKey: hk,
			},
		),
		route("ns", "bad-cidr", time.Unix(4, 0), Rule{
			Usernames:      []string{"charlie"},
			AuthorizedKeys: []string{key},
			AllowedCIDRs:   []string{"not-a-cidr"},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
		route("ns", "bad-key", time.Unix(5, 0), Rule{
			Usernames:      []string{"dave"},
			AuthorizedKeys: []string{"from=\"1.2.3.4\" " + key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
		route("ns", "no-backend", time.Unix(6, 0), Rule{
			Usernames:      []string{"eve"},
			AuthorizedKeys: []string{key},
			BackendRef:     "ns/missing",
			BackendUser:    testBackendUser,
		}),
		route("ns", "no-grant", time.Unix(7, 0), Rule{
			Usernames:       []string{"frank"},
			AuthorizedKeys:  []string{key},
			RefNotPermitted: true,
			BackendRef:      "other/svc",
			BackendUser:     testBackendUser,
		}),
		route("ns", "bad-inline-hk", time.Unix(8, 0), Rule{
			Usernames:            []string{"grace"},
			AuthorizedKeys:       []string{key},
			Backend:              testBackend,
			BackendUser:          testBackendUser,
			HostKeyError:         "inline hostKey is invalid: parse key: bad",
			HostKeyInlineInvalid: true,
		}),
		route("ns", "grace-winner", time.Unix(9, 0), Rule{
			Usernames:      []string{"grace"},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
	})

	wantReasons := map[string]string{
		"ns/conflict":      ReasonUsernameConflict,
		"ns/dup-intra":     ReasonUsernameConflict,
		"ns/bad-cidr":      ReasonInvalidCIDR,
		"ns/bad-key":       ReasonInvalidAuthorizedKeys,
		"ns/no-backend":    ReasonBackendNotFound,
		"ns/no-grant":      ReasonRefNotPermitted,
		"ns/bad-inline-hk": ReasonHostKeyNotFound,
	}
	for k, want := range wantReasons {
		if got := plan.Problems[k].Reason; got != want {
			t.Errorf("Problems[%s] = %+v, want reason %s", k, plan.Problems[k], want)
		}
	}
	if !strings.Contains(plan.Problems["ns/bad-inline-hk"].Message, "inline hostKey is invalid") {
		t.Errorf("bad-inline-hk message = %q, want diagnostic detail preserved", plan.Problems["ns/bad-inline-hk"].Message)
	}
	if _, rejected := plan.Problems["ns/grace-winner"]; rejected {
		t.Fatalf("grace-winner should succeed because invalid inline hostKey must not reserve username")
	}
	if plan.AcceptedRoutes != 2 {
		t.Fatalf("AcceptedRoutes = %d, want 2", plan.AcceptedRoutes)
	}
}

func TestBuildReservationCannotBeBypassedByMultiRuleOrdering(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)

	// Older route has rule 0 transiently missing backend AND rule 1 RefNotPermitted:
	// it must NOT reserve any usernames (preventing cross-ns squatting via rule ordering).
	squatter := route("evil", "squat", time.Unix(1, 0),
		Rule{
			Usernames:      []string{"u-transient"},
			AuthorizedKeys: []string{key},
			BackendRef:     "evil/nonexistent",
			BackendUser:    testBackendUser,
		},
		Rule{
			Usernames:       []string{"prod-admin"},
			AuthorizedKeys:  []string{key},
			RefNotPermitted: true,
			BackendRef:      "prod/db",
			BackendUser:     testBackendUser,
		},
	)
	legit := route("prod", "legit", time.Unix(2, 0), Rule{
		Usernames:      []string{"prod-admin"},
		AuthorizedKeys: []string{key},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})
	plan := Build([]Route{squatter, legit})
	if plan.Problems["evil/squat"].Reason != ReasonBackendNotFound {
		t.Fatalf("squat problem = %+v, want BackendNotFound", plan.Problems["evil/squat"])
	}
	if p, rejected := plan.Problems["prod/legit"]; rejected {
		t.Fatalf("prod/legit rejected (%+v), want accepted (multi-rule RefNotPermitted must not reserve)", p)
	}
}

func TestBuildDisabledAndExpiredReservation(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)

	disabled := route("ns", "disabled-old", time.Unix(1, 0), Rule{
		Usernames:      []string{testUserAlice},
		AuthorizedKeys: []string{key},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})
	disabled.Disabled = true

	hijackAlice := route("ns", "hijack-alice", time.Unix(2, 0), Rule{
		Usernames:      []string{testUserAlice},
		AuthorizedKeys: []string{key},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})

	expired := route("ns", "expired-old", time.Unix(1, 0), Rule{
		Usernames:      []string{testUserBob},
		AuthorizedKeys: []string{key},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})
	expired.Expired = true
	expired.ExpiredAt = time.Unix(100, 0)

	reuseBob := route("ns", "reuse-bob", time.Unix(2, 0), Rule{
		Usernames:      []string{testUserBob},
		AuthorizedKeys: []string{key},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})

	plan := Build([]Route{disabled, hijackAlice, expired, reuseBob})
	if plan.Problems["ns/disabled-old"].Reason != ReasonDisabled {
		t.Fatalf("disabled-old = %+v, want Disabled", plan.Problems["ns/disabled-old"])
	}
	if plan.Problems["ns/hijack-alice"].Reason != ReasonUsernameConflict {
		t.Fatalf("hijack-alice = %+v, want UsernameConflict", plan.Problems["ns/hijack-alice"])
	}
	if plan.Problems["ns/expired-old"].Reason != ReasonExpired {
		t.Fatalf("expired-old = %+v, want Expired", plan.Problems["ns/expired-old"])
	}
	if p, rejected := plan.Problems["ns/reuse-bob"]; rejected {
		t.Fatalf("reuse-bob rejected (%+v), want accepted after expiry", p)
	}
}

func TestBuildPerRuleSizeBudget(t *testing.T) {
	hk := hostKey(t)
	// Generate 80 distinct RSA-8192 keys (~1400 bytes base64 each -> ~112 KiB > MaxRuleBytes 64 KiB).
	keys := make([]string, 80)
	for i := range keys {
		keys[i] = syntheticRSAPublicKeyLine(t, MaxRSABits, int64(i+10))
	}
	oversized := route("ns", "huge", time.Unix(1, 0), Rule{
		Usernames:      []string{"hugeuser"},
		AuthorizedKeys: keys,
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})
	plan := Build([]Route{oversized})
	if plan.Problems["ns/huge"].Reason != ReasonConfigTooLarge {
		t.Fatalf("huge problem = %+v, want %s", plan.Problems["ns/huge"], ReasonConfigTooLarge)
	}
	if p, bad := ValidateRoute(oversized); !bad || p.Reason != ReasonConfigTooLarge {
		t.Fatalf("ValidateRoute(huge) = (%+v, %v), want %s", p, bad, ReasonConfigTooLarge)
	}
}

func TestBuildWithAccessPolicies(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)
	plan := Build([]Route{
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
	if len(plan.Routes) != 1 {
		t.Fatalf("Routes = %d, want 1 (problems=%+v)", len(plan.Routes), plan.Problems)
	}
	pols := plan.Routes[0].AccessPolicies
	if len(pols) != 2 || pols[0].AllowedCIDRs[0] != testOfficeCIDR ||
		!pols[1].AllowListMode || len(pols[1].AllowedCIDRs) != 0 {
		t.Fatalf("unexpected prepared policies: %+v", pols)
	}
	if p, ok := plan.Problems["demo/bad-pol"]; !ok || p.Reason != ReasonInvalidCIDR {
		t.Fatalf("bad-pol problem = %+v, want %s", p, ReasonInvalidCIDR)
	}
}

func TestIsValidUsernameAndParsePort(t *testing.T) {
	for _, good := range []string{"a", "alice", "_svc", "dev-01_test", strings.Repeat("a", 32)} {
		if !IsValidUsername(good) {
			t.Errorf("IsValidUsername(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{"", "1user", "-dash", "Alice", "a.b", "a@b", strings.Repeat("a", 33)} {
		if IsValidUsername(bad) {
			t.Errorf("IsValidUsername(%q) = true, want false", bad)
		}
	}
	if port, ok := ParsePort("22"); !ok || port != 22 {
		t.Fatalf("ParsePort(22) = (%d, %v)", port, ok)
	}
	for _, bad := range []string{"", "0", "65536", "+22", "-1", "abc"} {
		if _, ok := ParsePort(bad); ok {
			t.Errorf("ParsePort(%q) = true, want false", bad)
		}
	}
}
