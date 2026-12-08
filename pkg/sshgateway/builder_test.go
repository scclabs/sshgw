package sshgateway

import (
	"fmt"
	"math/rand/v2"
	"reflect"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type builderFixture struct {
	clientKeys []string
	keySets    []AuthorizedKeySet
	hostKeys   []ssh.PublicKey
	bigCIDRs   []string
}

func newBuilderFixture(t testing.TB) *builderFixture {
	t.Helper()
	f := &builderFixture{}
	for range 3 {
		_, line, err := GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		f.clientKeys = append(f.clientKeys, line)
	}
	for i := range 2 {
		ks, err := ParseAuthorizedKeySet(f.clientKeys[i]+"\n"+f.clientKeys[i+1], MaxAuthorizedKeysPerRule)
		if err != nil {
			t.Fatal(err)
		}
		f.keySets = append(f.keySets, ks)
	}
	for range 2 {
		_, line, err := GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ParsePublicKey(line)
		if err != nil {
			t.Fatal(err)
		}
		f.hostKeys = append(f.hostKeys, pub)
	}
	// Enough distinct /32 entries to push a single rule past MaxRuleBytes.
	for i := range 6000 {
		f.bigCIDRs = append(f.bigCIDRs, fmt.Sprintf("10.%d.%d.%d/32", i/65536, (i/256)%256, i%256))
	}
	return f
}

var builderTestUsernames = []string{testUserAlice, "bob", "carol", "dave", "eve", "frank", "git", "Bad!", ""}

func pick[T any](r *rand.Rand, items []T) T { return items[r.IntN(len(items))] }

func (f *builderFixture) randomCIDRs(r *rand.Rand) []string {
	switch r.IntN(8) {
	case 0, 1, 2:
		return nil
	case 3:
		return []string{testAllowCIDR}
	case 4:
		return []string{testAllowCIDR, "192.168.0.0/16"}
	case 5:
		return []string{"203.0.113.0/24", "198.51.100.7"}
	case 6:
		return []string{"bogus/cidr"}
	default:
		return []string{"172.16.0.0/12"}
	}
}

func (f *builderFixture) randomPolicies(r *rand.Rand) []AccessPolicy {
	if r.IntN(3) != 0 {
		return nil
	}
	n := 1 + r.IntN(2)
	out := make([]AccessPolicy, n)
	for i := range out {
		out[i] = AccessPolicy{
			AllowListMode: r.IntN(2) == 0,
			AllowedCIDRs:  f.randomCIDRs(r),
			DeniedCIDRs:   f.randomCIDRs(r),
		}
	}
	return out
}

func (f *builderFixture) randomRule(r *rand.Rand) Rule {
	rule := Rule{
		Disabled:    r.IntN(8) == 0,
		BackendRef:  pick(r, []string{"", "ns-a/svc", "ns-b/svc"}),
		Backend:     pick(r, []string{testBackend, "db.demo.svc:2222", testBackend, "", "bad addr"}),
		BackendUser: pick(r, []string{testBackendUser, testBackendUser, "root", "Bad"}),
		HostKey:     f.hostKeys[r.IntN(len(f.hostKeys))],
	}
	nUsers := r.IntN(4)
	if r.IntN(10) == 0 {
		nUsers = 0
	}
	for range nUsers {
		u := pick(r, builderTestUsernames)
		if r.IntN(3) == 0 {
			u = fmt.Sprintf("user_%d", r.IntN(40))
		}
		rule.Usernames = append(rule.Usernames, u)
	}
	switch r.IntN(6) {
	case 0:
	case 1:
		rule.AuthorizedKeySets = []AuthorizedKeySet{pick(r, f.keySets)}
	case 2:
		rule.AuthorizedKeys = []string{"ssh-ed25519 not-base64"}
	case 3:
		rule.AuthorizedKeys = []string{pick(r, f.clientKeys), pick(r, f.clientKeys)}
		rule.AuthorizedKeySets = []AuthorizedKeySet{pick(r, f.keySets)}
	default:
		rule.AuthorizedKeys = []string{pick(r, f.clientKeys)}
	}
	if r.IntN(12) == 0 {
		rule.AuthorizedKeys = nil
		rule.AuthorizedKeySets = nil
	}
	rule.AllowedCIDRs = f.randomCIDRs(r)
	rule.DeniedCIDRs = f.randomCIDRs(r)
	rule.AccessPolicies = f.randomPolicies(r)
	switch r.IntN(30) {
	case 0:
		rule.RefNotPermitted = true
	case 1:
		rule.HostKey = nil
		rule.HostKeyError = "host key Secret missing"
	case 2:
		rule.HostKey = nil
		rule.HostKeyInlineInvalid = true
	case 3:
		rule.AuthKeysSourceError = "ConfigMap keys not found"
	case 4:
		rule.AuthKeysParseError = "bad key in ConfigMap"
	case 5:
		rule.AllowedCIDRs = f.bigCIDRs
		rule.DeniedCIDRs = nil
	}
	return rule
}

func (f *builderFixture) randomRoute(r *rand.Rand, ns, name string) Route {
	rt := Route{
		Namespace: ns,
		Name:      name,
		Created:   time.Unix(1700000000+int64(r.IntN(6)), 0),
	}
	switch r.IntN(14) {
	case 0:
		rt.Disabled = true
	case 1:
		rt.Expired = true
		if r.IntN(2) == 0 {
			rt.ExpiredAt = time.Unix(1700001000, 0)
		}
	case 2:
		rt.ReserveOnly = true
	}
	nRules := 1 + r.IntN(3)
	if r.IntN(20) == 0 {
		nRules = 0
	}
	for range nRules {
		rt.Rules = append(rt.Rules, f.randomRule(r))
	}
	return rt
}

// mutateRoute applies a small content change keeping the route key.
func (f *builderFixture) mutateRoute(r *rand.Rand, rt Route) Route {
	out := rt
	out.Rules = slices.Clone(rt.Rules)
	switch r.IntN(7) {
	case 0:
		out.Disabled = !out.Disabled
	case 1:
		if len(out.Rules) > 0 {
			i := r.IntN(len(out.Rules))
			out.Rules[i].AccessPolicies = f.randomPolicies(r)
		}
	case 2:
		if len(out.Rules) > 0 {
			i := r.IntN(len(out.Rules))
			out.Rules[i].Usernames = []string{pick(r, builderTestUsernames)}
		}
	case 3:
		if len(out.Rules) > 0 {
			i := r.IntN(len(out.Rules))
			out.Rules[i].Disabled = !out.Rules[i].Disabled
		}
	case 4:
		out.Created = time.Unix(1700000000+int64(r.IntN(6)), 0)
	case 5:
		if len(out.Rules) > 0 {
			i := r.IntN(len(out.Rules))
			out.Rules[i].Backend = pick(r, []string{testBackend, "other.demo.svc:22", ""})
		}
	default:
		return f.randomRoute(r, rt.Namespace, rt.Name)
	}
	return out
}

type builderModelRoute struct {
	route   Route
	version uint64
}

func shardBuckets(entries []RouteEntry) [MaxConfigShards][]RouteEntry {
	var out [MaxConfigShards][]RouteEntry
	for _, e := range entries {
		i := ShardIndexForKey(ShardKey(e), MaxConfigShards)
		out[i] = append(out[i], e)
	}
	return out
}

func runBuilderProperty(t *testing.T, seed uint64, steps int) {
	runBuilderPropertyWithOptions(t, seed, steps, BuilderOptions{})
}

func runBuilderPropertyWithOptions(t *testing.T, seed uint64, steps int, bOpts BuilderOptions) {
	t.Helper()
	f := newBuilderFixture(t)
	r := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	b := NewBuilder(bOpts)
	model := map[string]builderModelRoute{}
	var nextVersion uint64
	newVersion := func() uint64 {
		if r.IntN(10) == 0 {
			return 0
		}
		nextVersion++
		return nextVersion
	}
	type snapshot struct {
		rev    uint64
		routes []RouteEntry
	}
	var history []snapshot
	opts := ShardOptions{}

	for step := range steps {
		nOps := 1 + r.IntN(4)
		if r.IntN(15) == 0 {
			nOps = 20
		}
		for range nOps {
			keys := make([]string, 0, len(model))
			for k := range model {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			switch op := r.IntN(10); {
			case op < 3 || len(keys) == 0:
				ns := pick(r, []string{testNSA, "ns-b"})
				name := fmt.Sprintf("route-%d", r.IntN(30))
				k := ns + "/" + name
				model[k] = builderModelRoute{route: f.randomRoute(r, ns, name), version: newVersion()}
			case op < 5:
				delete(model, pick(r, keys))
			default:
				k := pick(r, keys)
				m := model[k]
				model[k] = builderModelRoute{route: f.mutateRoute(r, m.route), version: newVersion()}
			}
		}
		if r.IntN(6) == 0 {
			opts = ShardOptions{
				GatewayAllowedCIDRs: f.randomCIDRs(r),
				GatewayDeniedCIDRs:  f.randomCIDRs(r),
			}
			if r.IntN(2) == 0 {
				opts.GatewayRateLimit = &RateLimit{MaxConnections: 5, WindowSeconds: 60, IgnoreCIDRs: []string{testAllowCIDR}}
			}
		}

		keys := make([]string, 0, len(model))
		for k := range model {
			keys = append(keys, k)
		}
		r.Shuffle(len(keys), func(i, j int) { keys[i], keys[j] = keys[j], keys[i] })

		if r.IntN(8) == 0 {
			// Aborted sync pass: partial Sets without Commit must not corrupt state.
			b.Begin()
			for _, k := range keys[:len(keys)/2] {
				m := model[k]
				b.Set(m.route, m.version)
			}
		}

		b.Begin()
		routes := make([]Route, 0, len(keys))
		for _, k := range keys {
			m := model[k]
			b.Set(m.route, m.version)
			routes = append(routes, m.route)
		}
		got := b.Commit()
		want := BuildWithOptions(routes, BuildOptions{
			MaxUsernamesPerNamespace: bOpts.MaxUsernamesPerNamespace,
		})
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("seed %d step %d: Builder plan differs from Build\n got: %+v\nwant: %+v", seed, step, got, want)
		}

		rev := b.Rev()
		if rev == 0 {
			history = history[:0]
			continue
		}
		if est, wantEst := b.EstimateRouteEntriesBytes(opts), EstimateRouteEntriesBytes(got.Routes, opts); est != wantEst {
			t.Fatalf("seed %d step %d: incremental estimate %d, want %d", seed, step, est, wantEst)
		}
		if routesSame(b.Routes(), got.Routes) == false {
			t.Fatalf("seed %d step %d: Routes() does not alias the committed plan", seed, step)
		}
		cur := shardBuckets(got.Routes)
		for _, h := range history {
			mask := b.ChangedShardMaskSince(h.rev)
			prev := shardBuckets(h.routes)
			for i := range MaxConfigShards {
				if mask&(1<<i) == 0 && !reflect.DeepEqual(prev[i], cur[i]) {
					t.Fatalf("seed %d step %d: shard %d changed since rev %d but mask %032b is clean",
						seed, step, i, h.rev, mask)
				}
			}
		}
		if b.ChangedShardMaskSince(rev) != 0 {
			t.Fatalf("seed %d step %d: mask since current rev must be empty", seed, step)
		}
		history = append(history, snapshot{rev: rev, routes: got.Routes})
		if len(history) > 8 {
			history = history[1:]
		}
	}
}

func routesSame(a, b []RouteEntry) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

func TestBuilderMatchesBuildRandomized(t *testing.T) {
	for seed := range uint64(24) {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			runBuilderProperty(t, seed, 150)
		})
	}
}

func TestBuilderMatchesBuildWithFallbackTransitions(t *testing.T) {
	prev := builderIncrementalBudget
	builderIncrementalBudget = 4000
	t.Cleanup(func() { builderIncrementalBudget = prev })
	for seed := range uint64(8) {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			runBuilderProperty(t, 1000+seed, 150)
		})
	}
}

func TestBuilderOmitClaimedUsernamesAndEmpty(t *testing.T) {
	f := newBuilderFixture(t)
	b := NewBuilder(BuilderOptions{OmitClaimedUsernames: true})
	b.Begin()
	if got, want := b.Commit(), Build(nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("empty Commit = %+v, want %+v", got, want)
	}
	rt := Route{
		Namespace: "ns", Name: "r", Created: time.Unix(1, 0),
		Rules: []Rule{{
			Usernames: []string{testUserAlice}, AuthorizedKeys: []string{f.clientKeys[0]},
			Backend: testBackend, BackendUser: testBackendUser, HostKey: f.hostKeys[0],
		}},
	}
	b.Begin()
	b.Set(rt, 1)
	got := b.Commit()
	want := Build([]Route{rt})
	want.ClaimedUsernames = nil
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Commit = %+v, want %+v", got, want)
	}
	rev := b.Rev()
	// Unchanged pass reuses the previous plan storage and revision.
	b.Begin()
	b.Set(rt, 1)
	again := b.Commit()
	if b.Rev() != rev || !routesSame(again.Routes, got.Routes) {
		t.Fatalf("unchanged Commit changed rev %d -> %d or reallocated routes", rev, b.Rev())
	}
	// Removing every route yields the Build(nil) plan.
	b.Begin()
	if got, want := b.Commit(), Build(nil); !reflect.DeepEqual(got, want) {
		t.Fatalf("emptied Commit = %+v, want %+v", got, want)
	}
}

func TestEntriesEstimatorMatchesBatch(t *testing.T) {
	routes := make([]Route, 0, 200)
	f := newBuilderFixture(t)
	r := rand.New(rand.NewPCG(7, 11))
	for i := range 200 {
		routes = append(routes, f.randomRoute(r, "ns", fmt.Sprintf("r-%d", i)))
	}
	plan := Build(routes)
	est := newEntriesEstimator()
	for i := range plan.Routes {
		est.add(&plan.Routes[i])
	}
	opts := ShardOptions{GatewayAllowedCIDRs: []string{testAllowCIDR}}
	if got, want := estimateShardOptionsBytes(opts)+est.total, EstimateRouteEntriesBytes(plan.Routes, opts); got != want {
		t.Fatalf("estimator = %d, want %d", got, want)
	}
	// Removing every other entry must match the batch estimate of the rest.
	var rest []RouteEntry
	for i := range plan.Routes {
		if i%2 == 0 {
			est.remove(&plan.Routes[i])
		} else {
			rest = append(rest, plan.Routes[i])
		}
	}
	if got, want := estimateShardOptionsBytes(opts)+est.total, EstimateRouteEntriesBytes(rest, opts); got != want {
		t.Fatalf("estimator after removals = %d, want %d", got, want)
	}
}

func TestBuilderMatchesBuildWithBucketOverflowFallback(t *testing.T) {
	_, hostLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	hk, err := ParsePublicKey(hostLine)
	if err != nil {
		t.Fatal(err)
	}

	var keysText string
	for range MaxAuthorizedKeysPerRule {
		_, line, err := GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		keysText += line + "\n"
	}
	ks, err := ParseAuthorizedKeySet(keysText, MaxAuthorizedKeysPerRule)
	if err != nil {
		t.Fatal(err)
	}

	const targetBucket = 7
	var bucketUsers []string
	var otherUser string
	for i := 0; len(bucketUsers) < 60 || otherUser == ""; i++ {
		u := fmt.Sprintf("bucketuser-%d", i)
		b := ShardIndexForKey(u, MaxConfigShards)
		if b == targetBucket && len(bucketUsers) < 60 {
			bucketUsers = append(bucketUsers, u)
		} else if b != targetBucket && otherUser == "" {
			otherUser = u
		}
	}

	base := time.Unix(1700000000, 0)
	routes := make([]Route, 0, len(bucketUsers)+1)
	for i, u := range bucketUsers {
		routes = append(routes, Route{
			Namespace: "ns-overflow",
			Name:      fmt.Sprintf("r-%03d", i),
			Created:   base.Add(time.Duration(i) * time.Second),
			Rules: []Rule{{
				Usernames:         []string{u},
				Backend:           "app.demo.svc:22",
				BackendUser:       "dev",
				HostKey:           hk,
				AuthorizedKeySets: []AuthorizedKeySet{ks},
			}},
		})
	}
	otherRoute := Route{
		Namespace: "ns-overflow",
		Name:      "r-other",
		Created:   base.Add(time.Hour),
		Rules: []Rule{{
			Usernames:   []string{otherUser},
			Backend:     "app.demo.svc:22",
			BackendUser: "dev",
			HostKey:     hk,
		}},
	}
	routes = append(routes, otherRoute)

	b := NewBuilder(BuilderOptions{})
	b.Begin()
	for _, rt := range routes {
		b.Set(rt, 1)
	}
	got := b.Commit()
	want := Build(routes)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Builder plan differs from Build on bucket overflow\n got problems=%d routes=%d\nwant problems=%d routes=%d",
			len(got.Problems), len(got.Routes), len(want.Problems), len(want.Routes))
	}
	if b.Rev() != 0 {
		t.Fatalf("expected fallback Rev()==0 on single-bucket overflow, got %d", b.Rev())
	}
	if len(got.Problems) == 0 {
		t.Fatalf("expected ConfigTooLarge problem(s) when single bucket overflows, got none")
	}
	newestUser := bucketUsers[len(bucketUsers)-1]
	if !got.ClaimedUsernames[newestUser] {
		t.Fatalf("expected newest rejected bucket route username %q to remain in ClaimedUsernames", newestUser)
	}
	if _, err := MarshalSharded(got, DefaultMaxShardBytes); err != nil {
		t.Fatalf("MarshalSharded after bucket overflow failed: %v", err)
	}

	// Removing overflowing routes must restore incremental planning.
	remaining := append(append([]Route(nil), routes[:2]...), otherRoute)
	b.Begin()
	for _, rt := range remaining {
		b.Set(rt, 1)
	}
	got2 := b.Commit()
	want2 := Build(remaining)
	if !reflect.DeepEqual(got2, want2) {
		t.Fatalf("Builder plan differs from Build after overflow recovery")
	}
	if b.Rev() == 0 {
		t.Fatalf("expected incremental Rev()>0 after removing overflowing routes, got 0")
	}
}

func TestBuilderMatchesBuildWithNamespaceQuotaRandomized(t *testing.T) {
	for seed := range uint64(16) {
		t.Run(fmt.Sprintf("seed-%d", seed), func(t *testing.T) {
			runBuilderPropertyWithOptions(t, 2000+seed, 150, BuilderOptions{
				MaxUsernamesPerNamespace: 3,
			})
		})
	}
}

func TestBuilderNamespaceQuotaReclaimsOnDelete(t *testing.T) {
	f := newBuilderFixture(t)
	b := NewBuilder(BuilderOptions{MaxUsernamesPerNamespace: 2})
	r1 := Route{
		Namespace: testNSA, Name: "r1", Created: time.Unix(1, 0),
		Rules: []Rule{{
			Usernames: []string{"u1", "u2"}, AuthorizedKeys: []string{f.clientKeys[0]},
			Backend: testBackend, BackendUser: testBackendUser, HostKey: f.hostKeys[0],
		}},
	}
	r2 := Route{
		Namespace: testNSA, Name: "r2", Created: time.Unix(2, 0),
		Rules: []Rule{{
			Usernames: []string{"u3"}, AuthorizedKeys: []string{f.clientKeys[0]},
			Backend: testBackend, BackendUser: testBackendUser, HostKey: f.hostKeys[0],
		}},
	}

	b.Begin()
	b.Set(r1, 1)
	b.Set(r2, 1)
	p1 := b.Commit()
	if p1.Problems["ns-a/r2"].Reason != ReasonInvalid {
		t.Fatalf("r2 problem = %+v, want %s", p1.Problems["ns-a/r2"], ReasonInvalid)
	}
	if p1.ClaimedUsernames["u3"] {
		t.Fatalf("u3 should not be claimed while over quota")
	}

	b.Begin()
	b.Set(r2, 1)
	p2 := b.Commit()
	if len(p2.Problems) != 0 || p2.AcceptedRoutes != 1 {
		t.Fatalf("after deleting r1: problems=%+v accepted=%d, want 0/1", p2.Problems, p2.AcceptedRoutes)
	}
}
