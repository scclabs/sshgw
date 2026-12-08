package sshgateway

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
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
	testBackendIP   = "10.96.1.10:22"
	testBackendUser = "app"
	testUserAlice   = "alice"
	testUserAliceRO = "alice-ro"
	testUserBob     = "bob"
	testDenyCIDR16  = "10.1.0.0/16"
	testShard0File  = "routes-00.dat"
	testOfficeCIDR  = "203.0.113.0/24"
	testBackendRef  = "ns/svc"
	testNSDemo      = "demo"
	testNSProd      = "prod"
	testNSEvil      = "evil"
	testNSA         = "ns-a"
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
	plan := Build([]Route{route(testNSDemo, "app-ssh", time.Unix(1, 0), rule)})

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
		route(testNSDemo, "r1", time.Unix(1, 0), Rule{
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
		route(testNSDemo, "good", time.Unix(1, 0), Rule{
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
		route(testNSDemo, "bad-pol", time.Unix(2, 0), Rule{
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
	for _, good := range []string{"a", testUserAlice, "_svc", "dev-01_test", strings.Repeat("a", 32)} {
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

func TestBuildDisabledReservationAntiSquatting(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)

	// Valid controller-style disabled route (Backend == "", HostKey == nil, BackendRef != "")
	// MUST reserve its username against newer routes.
	validDisabled := route("ns", "valid-disabled", time.Unix(1, 0), Rule{
		Usernames:      []string{"keep-disabled"},
		AuthorizedKeys: []string{key},
		BackendRef:     testBackendRef,
		BackendUser:    testBackendUser,
	})
	validDisabled.Disabled = true

	// Invalid disabled routes MUST NOT reserve usernames (blocks squatting).
	squatCases := []struct {
		name string
		user string
		rule Rule
	}{
		{
			name: "disabled-ref-not-permitted",
			user: "sq-ref",
			rule: Rule{
				Usernames:       []string{"sq-ref"},
				AuthorizedKeys:  []string{key},
				RefNotPermitted: true,
				BackendRef:      "prod/db",
				BackendUser:     testBackendUser,
			},
		},
		{
			name: "disabled-bad-key",
			user: "sq-key",
			rule: Rule{
				Usernames:      []string{"sq-key"},
				AuthorizedKeys: []string{"not-a-key"},
				BackendRef:     testBackendRef,
				BackendUser:    testBackendUser,
			},
		},
		{
			name: "disabled-empty-keys",
			user: "sq-emptykey",
			rule: Rule{
				Usernames:   []string{"sq-emptykey"},
				BackendRef:  testBackendRef,
				BackendUser: testBackendUser,
			},
		},
		{
			name: "disabled-bad-cidr",
			user: "sq-cidr",
			rule: Rule{
				Usernames:      []string{"sq-cidr"},
				AuthorizedKeys: []string{key},
				AllowedCIDRs:   []string{"999.0.0.0/8"},
				BackendRef:     testBackendRef,
				BackendUser:    testBackendUser,
			},
		},
		{
			name: "disabled-no-backend-ref",
			user: "sq-nobackend",
			rule: Rule{
				Usernames:      []string{"sq-nobackend"},
				AuthorizedKeys: []string{key},
				BackendUser:    testBackendUser,
			},
		},
		{
			name: "disabled-bad-backend-user",
			user: "sq-baduser",
			rule: Rule{
				Usernames:      []string{"sq-baduser"},
				AuthorizedKeys: []string{key},
				BackendRef:     testBackendRef,
				BackendUser:    "Bad User!",
			},
		},
		{
			name: "disabled-invalid-inline-hostkey",
			user: "sq-badhk",
			rule: Rule{
				Usernames:            []string{"sq-badhk"},
				AuthorizedKeys:       []string{key},
				BackendRef:           testBackendRef,
				BackendUser:          testBackendUser,
				HostKeyInlineInvalid: true,
			},
		},
	}

	// Mixed active-transient + invalid-disabled rule: active rule reserves, invalid disabled does not.
	mixed := route("ns", "mixed", time.Unix(1, 0),
		Rule{
			Usernames:      []string{"mix-active"},
			AuthorizedKeys: []string{key},
			BackendRef:     "ns/missing-svc",
			BackendUser:    testBackendUser,
		},
		Rule{
			Disabled:        true,
			Usernames:       []string{"mix-squat"},
			AuthorizedKeys:  []string{key},
			RefNotPermitted: true,
			BackendRef:      "other/svc",
			BackendUser:     testBackendUser,
		},
	)

	routes := make([]Route, 0, 2+2*len(squatCases)+3)
	routes = append(routes, validDisabled, mixed)
	for _, sc := range squatCases {
		r := route(testNSEvil, sc.name, time.Unix(1, 0), sc.rule)
		r.Disabled = true
		routes = append(routes, r)
		routes = append(routes, route(testNSProd, "legit-"+sc.user, time.Unix(2, 0), Rule{
			Usernames:      []string{sc.user},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}))
	}
	routes = append(routes,
		route(testNSProd, "hijack-disabled", time.Unix(2, 0), Rule{
			Usernames:      []string{"keep-disabled"},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
		route(testNSProd, "hijack-mix-active", time.Unix(2, 0), Rule{
			Usernames:      []string{"mix-active"},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
		route(testNSProd, "legit-mix-squat", time.Unix(2, 0), Rule{
			Usernames:      []string{"mix-squat"},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
	)

	plan := Build(routes)
	if plan.Problems["prod/hijack-disabled"].Reason != ReasonUsernameConflict {
		t.Fatalf("hijack-disabled = %+v, want UsernameConflict", plan.Problems["prod/hijack-disabled"])
	}
	if plan.Problems["prod/hijack-mix-active"].Reason != ReasonUsernameConflict {
		t.Fatalf("hijack-mix-active = %+v, want UsernameConflict", plan.Problems["prod/hijack-mix-active"])
	}
	if p, rejected := plan.Problems["prod/legit-mix-squat"]; rejected {
		t.Fatalf("legit-mix-squat rejected (%+v), invalid disabled rule must not reserve", p)
	}
	for _, sc := range squatCases {
		rk := "prod/legit-" + sc.user
		if p, rejected := plan.Problems[rk]; rejected {
			t.Fatalf("%s rejected (%+v), want accepted (invalid disabled route %s must not reserve)", rk, p, sc.name)
		}
	}
}

func TestBuildTransientRefReservationValidatesInlineKeysAndPolicies(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)

	// Missing authorizedKeysFrom WITH malformed inline authorizedKeys must NOT reserve.
	badInline := route(testNSEvil, "bad-inline-with-src-err", time.Unix(1, 0), Rule{
		Usernames:           []string{"u-bad-inline"},
		AuthorizedKeys:      []string{"command=\"id\" " + key},
		AuthKeysSourceError: "ConfigMap ns/keys not found",
		Backend:             testBackend,
		BackendUser:         testBackendUser,
		HostKey:             hk,
	})
	// Missing authorizedKeysFrom WITH NO inline keys IS transient and MUST reserve.
	transientSrc := route(testNSProd, "transient-src", time.Unix(1, 0), Rule{
		Usernames:           []string{"u-transient-src"},
		AuthKeysSourceError: "ConfigMap prod/keys not found",
		Backend:             testBackend,
		BackendUser:         testBackendUser,
		HostKey:             hk,
	})
	// Missing backend WITH invalid AccessPolicy CIDR must NOT reserve.
	badPol := route(testNSEvil, "bad-pol-with-missing-backend", time.Unix(1, 0), Rule{
		Usernames:      []string{"u-bad-pol"},
		AuthorizedKeys: []string{key},
		BackendRef:     "evil/missing",
		BackendUser:    testBackendUser,
		AccessPolicies: []AccessPolicy{{AllowListMode: true, AllowedCIDRs: []string{"bad-cidr"}}},
	})

	plan := Build([]Route{
		badInline,
		transientSrc,
		badPol,
		route(testNSProd, "claim-bad-inline", time.Unix(2, 0), Rule{
			Usernames:      []string{"u-bad-inline"},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
		route(testNSEvil, "hijack-transient-src", time.Unix(2, 0), Rule{
			Usernames:      []string{"u-transient-src"},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
		route(testNSProd, "claim-bad-pol", time.Unix(2, 0), Rule{
			Usernames:      []string{"u-bad-pol"},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
	})

	if p, rejected := plan.Problems["prod/claim-bad-inline"]; rejected {
		t.Fatalf("claim-bad-inline rejected (%+v), want accepted", p)
	}
	if plan.Problems["evil/hijack-transient-src"].Reason != ReasonUsernameConflict {
		t.Fatalf("hijack-transient-src = %+v, want UsernameConflict", plan.Problems["evil/hijack-transient-src"])
	}
	if p, rejected := plan.Problems["prod/claim-bad-pol"]; rejected {
		t.Fatalf("claim-bad-pol rejected (%+v), want accepted", p)
	}
}

func TestBuildBackendInvalidDoesNotReserveUsernames(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)
	const wantMsg = `backend Service "evil/headless" must define a non-empty pod selector`

	plan := Build([]Route{
		route(testNSEvil, "no-selector", time.Unix(1, 0), Rule{
			Usernames:      []string{testUserAlice},
			AuthorizedKeys: []string{key},
			BackendRef:     "evil/headless",
			BackendInvalid: true,
			BackendError:   wantMsg,
			BackendUser:    testBackendUser,
		}),
		route(testNSProd, "legit", time.Unix(2, 0), Rule{
			Usernames:      []string{testUserAlice},
			AuthorizedKeys: []string{key},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}),
	})

	p, rejected := plan.Problems["evil/no-selector"]
	if !rejected || p.Reason != ReasonBackendNotFound || p.Message != wantMsg {
		t.Fatalf("evil/no-selector problem = %+v, want Reason=%s Msg=%q", p, ReasonBackendNotFound, wantMsg)
	}
	if p2, rejected2 := plan.Problems["prod/legit"]; rejected2 {
		t.Fatalf("prod/legit rejected (%+v), invalid backend must not reserve usernames", p2)
	}
	if plan.AcceptedRoutes != 1 {
		t.Fatalf("AcceptedRoutes = %d, want 1", plan.AcceptedRoutes)
	}
}

func TestBuildWithOptionsMaxUsernamesPerNamespace(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)
	opts := BuildOptions{MaxUsernamesPerNamespace: 2}

	r1 := route(testNSA, "r1", time.Unix(1, 0), Rule{
		Usernames:      []string{"u1", "u2"},
		AuthorizedKeys: []string{key},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})
	r2OverQuota := route(testNSA, "r2-over", time.Unix(2, 0), Rule{
		Usernames:      []string{"u3"},
		AuthorizedKeys: []string{key},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})
	r3OtherNS := route("ns-b", "r3-other-ns", time.Unix(3, 0), Rule{
		Usernames:      []string{"u3"},
		AuthorizedKeys: []string{key},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})
	r4ReservedQuota := route("ns-c", "r4-missing", time.Unix(4, 0), Rule{
		Usernames:      []string{"u4", "u5"},
		AuthorizedKeys: []string{key},
		BackendRef:     "ns-c/missing",
		BackendUser:    testBackendUser,
	})
	r5NSCOver := route("ns-c", "r5-over", time.Unix(5, 0), Rule{
		Usernames:      []string{"u6"},
		AuthorizedKeys: []string{key},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})
	r6NSDOverSingle := route("ns-d", "r6-too-many", time.Unix(6, 0), Rule{
		Usernames:      []string{"u7", "u8", "u9"},
		AuthorizedKeys: []string{key},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})

	plan := BuildWithOptions([]Route{
		r1, r2OverQuota, r3OtherNS, r4ReservedQuota, r5NSCOver, r6NSDOverSingle,
	}, opts)

	if p, bad := plan.Problems["ns-a/r2-over"]; !bad || p.Reason != ReasonInvalid {
		t.Fatalf("ns-a/r2-over = %+v, want Reason=%s", p, ReasonInvalid)
	}
	if p, bad := plan.Problems["ns-b/r3-other-ns"]; bad {
		t.Fatalf("ns-b/r3-other-ns rejected (%+v), rejected over-quota route must not reserve", p)
	}
	if p, bad := plan.Problems["ns-c/r5-over"]; !bad || p.Reason != ReasonInvalid {
		t.Fatalf("ns-c/r5-over = %+v, want Reason=%s from reserved quota", p, ReasonInvalid)
	}
	if p, bad := plan.Problems["ns-d/r6-too-many"]; !bad || p.Reason != ReasonInvalid {
		t.Fatalf("ns-d/r6-too-many = %+v, want Reason=%s", p, ReasonInvalid)
	}
	if plan.ClaimedUsernames["u7"] {
		t.Fatalf("u7 from rejected over-quota route must not be claimed")
	}

	if p := CheckRouteConflictAndQuota(r2OverQuota, []Route{r1}, opts); p.Reason != ReasonInvalid {
		t.Fatalf("CheckRouteConflictAndQuota over quota = %+v, want Reason=%s", p, ReasonInvalid)
	}
	dup := route(testNSA, "dup", time.Unix(7, 0), Rule{
		Usernames:      []string{"u1"},
		AuthorizedKeys: []string{key},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	})
	if p := CheckRouteConflictAndQuota(dup, []Route{r1}, opts); p.Reason != ReasonUsernameConflict {
		t.Fatalf("CheckRouteConflictAndQuota conflict = %+v, want Reason=%s", p, ReasonUsernameConflict)
	}
}

func TestDefaultGatewayImageMutableVar(t *testing.T) {
	orig := DefaultGatewayImage
	t.Cleanup(func() { DefaultGatewayImage = orig })
	if orig == "" {
		t.Fatal("DefaultGatewayImage is empty")
	}
	DefaultGatewayImage = "ghcr.io/example/custom-sshgw:v1.2.3"
	if DefaultGatewayImage != "ghcr.io/example/custom-sshgw:v1.2.3" {
		t.Fatalf("DefaultGatewayImage = %q", DefaultGatewayImage)
	}
}

func TestIsValidHostname(t *testing.T) {
	for _, good := range []string{
		"app.demo.svc",
		"app.demo.svc.cluster.local.",
		"sshd-01",
		testIPv4,
		testIPv6,
	} {
		if !IsValidHostname(good) {
			t.Errorf("IsValidHostname(%q) = false, want true", good)
		}
	}
	for _, bad := range []string{
		"",
		"0.0.0.0",
		"::",
		"999.999.999.999",
		"-bad.svc",
		"bad-.svc",
		"bad..svc",
		"*.example.com",
		"bad_host.svc",
		"bad host",
		"host/path",
		"user@host",
		"12345",
		strings.Repeat("a", 254),
		strings.Repeat("a", 64) + ".svc",
	} {
		if IsValidHostname(bad) {
			t.Errorf("IsValidHostname(%q) = true, want false", bad)
		}
	}
}

func TestValidateRouteRuleAndInputs(t *testing.T) {
	key := clientKey(t)
	hk := hostKey(t)

	validInputs := RouteInputs{
		Usernames:      []string{testUserAlice, testUserAliceRO},
		Hostname:       "app.demo.svc",
		Port:           22,
		BackendUser:    testBackendUser,
		AuthorizedKeys: []string{key},
		AllowedCIDRs:   []string{testAllowCIDR},
		HostKey:        hk,
	}
	if err := ValidateRouteInputs(validInputs); err != nil {
		t.Fatalf("ValidateRouteInputs(valid) error = %v", err)
	}

	validRule := Rule{
		Usernames:      validInputs.Usernames,
		AuthorizedKeys: validInputs.AuthorizedKeys,
		AllowedCIDRs:   validInputs.AllowedCIDRs,
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		HostKey:        hk,
	}
	if err := ValidateRouteRule(validRule); err != nil {
		t.Fatalf("ValidateRouteRule(valid) error = %v", err)
	}

	assertValErr := func(t *testing.T, err error, wantReason, wantSub string) {
		t.Helper()
		if err == nil {
			t.Fatalf("expected error (reason=%s substr=%q), got nil", wantReason, wantSub)
		}
		var ve RouteValidationError
		if !errors.As(err, &ve) {
			t.Fatalf("err type = %T, want RouteValidationError", err)
		}
		if ve.Reason != wantReason {
			t.Fatalf("ve.Reason = %q, want %q (err=%v)", ve.Reason, wantReason, err)
		}
		if wantSub != "" && !strings.Contains(ve.Error(), wantSub) {
			t.Fatalf("ve.Error() = %q, want containing %q", ve.Error(), wantSub)
		}
		if ve.Problem() != Problem(ve) {
			t.Fatalf("ve.Problem() mismatch: %+v", ve.Problem())
		}
	}

	t.Run("rejects bad username port hostname and duplicate", func(t *testing.T) {
		in := validInputs
		in.Hostname = "*.evil.svc"
		assertValErr(t, ValidateRouteInputs(in), ReasonInvalid, "hostname")

		in = validInputs
		in.Port = 0
		assertValErr(t, ValidateRouteInputs(in), ReasonInvalid, "port")

		in = validInputs
		in.Port = 70000
		assertValErr(t, ValidateRouteInputs(in), ReasonInvalid, "port")

		in = validInputs
		in.Usernames = []string{"BadUser"}
		assertValErr(t, ValidateRouteInputs(in), ReasonInvalid, "username")

		in = validInputs
		in.Usernames = []string{testUserAlice, testUserAlice}
		assertValErr(t, ValidateRouteInputs(in), ReasonUsernameConflict, "duplicate")

		dupRule := validRule
		dupRule.Usernames = []string{testUserAlice, testUserAlice}
		assertValErr(t, ValidateRouteRule(dupRule), ReasonUsernameConflict, "duplicate")

		badPortRule := validRule
		badPortRule.Backend = "app.demo.svc:0"
		assertValErr(t, ValidateRouteRule(badPortRule), ReasonInvalid, "backend")
	})

	t.Run("enforces 256 distinct authorized keys limit", func(t *testing.T) {
		manyKeys := make([]string, MaxAuthorizedKeysPerRule+1)
		for i := range manyKeys {
			manyKeys[i] = syntheticRSAPublicKeyLine(t, MinRSABits, int64(i+100))
		}
		in := validInputs
		in.AuthorizedKeys = manyKeys
		const wantMsg = "rule has more than 256 distinct authorized keys"
		assertValErr(t, ValidateRouteInputs(in), ReasonInvalidAuthorizedKeys, wantMsg)

		rTooMany := validRule
		rTooMany.AuthorizedKeys = manyKeys
		assertValErr(t, ValidateRouteRule(rTooMany), ReasonInvalidAuthorizedKeys, wantMsg)
	})

	t.Run("enforces 64 KiB rule budget", func(t *testing.T) {
		bigKeys := make([]string, 80)
		for i := range bigKeys {
			bigKeys[i] = syntheticRSAPublicKeyLine(t, MaxRSABits, int64(i+1000))
		}
		in := validInputs
		in.AuthorizedKeys = bigKeys
		assertValErr(t, ValidateRouteInputs(in), ReasonConfigTooLarge, "exceeds maximum")
	})
}
