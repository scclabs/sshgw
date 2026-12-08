package sshgateway

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
)

func TestDeltaBuilderMatchesFullBuild(t *testing.T) {
	const (
		numShards  = 8
		numUsers   = 500
		totalSteps = 100000
	)
	rng := rand.New(rand.NewPCG(0x55aa1234, 0x9e3779b97f4a7c15))

	// Pre-generate distinct client/host keys and backends to keep 100k steps fast.
	keysB64 := make([]string, 6)
	wireMap := make(map[string][]byte, 6)
	for i := range keysB64 {
		_, line, err := GenerateEd25519()
		if err != nil {
			t.Fatal(err)
		}
		pub, err := ParsePublicKey(line)
		if err != nil {
			t.Fatal(err)
		}
		wire := pub.Marshal()
		b64 := base64.StdEncoding.EncodeToString(wire)
		keysB64[i] = b64
		wireMap[b64] = wire
	}

	hostLines := make([]string, 4)
	hostWireMap := make(map[string][]byte, 4)
	for i := range hostLines {
		hk := hostKey(t)
		hl := AuthorizedKeyLine(hk)
		hostLines[i] = hl
		hostWireMap[hl] = hk.Marshal()
	}

	testIP := netip.MustParseAddr("10.10.1.5")

	cidrs := []string{"10.0.0.0/8", "10.10.0.0/16", "172.16.0.0/12", "192.168.0.0/16"}
	backends := []string{"app.demo.svc:22", "10.96.1.10:22", "10.96.2.20:2222", "worker.ns.svc:22"}
	users := make([]string, numUsers)
	for i := range users {
		users[i] = fmt.Sprintf("user-%04d", i)
	}

	db := NewDeltaBuilder(numShards)
	model := make(map[string]RouteEntry, numUsers)
	var modelACL AccessPolicy
	var modelRL *RateLimit

	verifyAllShards := func(step uint64) {
		t.Helper()
		buckets := make([][]RouteEntry, numShards)
		for _, entry := range model {
			si := ShardIndexForKey(ShardKey(entry), numShards)
			buckets[si] = append(buckets[si], entry)
		}
		for s := range numShards {
			slices.SortFunc(buckets[s], func(a, b RouteEntry) int {
				return cmp.Compare(ShardKey(a), ShardKey(b))
			})
			var opts ShardOptions
			if s == 0 {
				opts = ShardOptions{
					GatewayAllowedCIDRs: modelACL.AllowedCIDRs,
					GatewayDeniedCIDRs:  modelACL.DeniedCIDRs,
					GatewayRateLimit:    modelRL,
				}
			}
			wantBin, err := MarshalBinaryShard(s, numShards, step, opts, buckets[s])
			if err != nil {
				t.Fatalf("step %d: MarshalBinaryShard(%d) error = %v", step, s, err)
			}
			gotBin, err := db.EncodeShardBinary(s, step)
			if err != nil {
				t.Fatalf("step %d: EncodeShardBinary(%d) error = %v", step, s, err)
			}
			if !bytes.Equal(gotBin, wantBin) {
				t.Fatalf("step %d shard %d: EncodeShardBinary bytes differ from full reference build", step, s)
			}

			gotEnv, err := db.EncodeShardEnvelope(s, step)
			if err != nil {
				t.Fatalf("step %d: EncodeShardEnvelope(%d) error = %v", step, s, err)
			}
			decEnv, err := DecompressShardEnvelope(gotEnv)
			if err != nil || !bytes.Equal(decEnv, wantBin) {
				t.Fatalf("step %d shard %d: envelope mismatch err=%v", step, s, err)
			}

			bs, err := OpenBinaryShard(gotBin)
			if err != nil {
				t.Fatalf("step %d shard %d: OpenBinaryShard error = %v", step, s, err)
			}
			if bs.RouteCount() != len(buckets[s]) {
				t.Fatalf("step %d shard %d: RouteCount=%d want %d", step, s, bs.RouteCount(), len(buckets[s]))
			}
			for _, re := range buckets[s] {
				ref, ok := bs.LookupUser(re.Usernames[0])
				if !ok {
					t.Fatalf("step %d shard %d: missing user %q", step, s, re.Usernames[0])
				}
				if bs.Backend(ref) != re.Backend {
					t.Fatalf("step %d user %q backend=%q want %q", step, re.Usernames[0], bs.Backend(ref), re.Backend)
				}
				if !bs.AuthorizeKey(ref, wireMap[re.WireKeysB64[0]]) {
					t.Fatalf("step %d user %q failed AuthorizeKey", step, re.Usernames[0])
				}
				if !bs.MatchHostKey(ref, hostWireMap[re.HostKeyLine]) {
					t.Fatalf("step %d user %q failed MatchHostKey", step, re.Usernames[0])
				}
				if re.ExpiresAtUnix > 0 {
					if okACL, _ := bs.CheckACL(ref, testIP, re.ExpiresAtUnix); okACL {
						t.Fatalf("step %d user %q CheckACL did not fail on expired timestamp", step, re.Usernames[0])
					}
				}
			}
		}
		if dirty := db.DirtyShards(); len(dirty) != 0 {
			t.Fatalf("step %d: expected empty DirtyShards after full encode, got %v", step, dirty)
		}
	}

	for step := range totalSteps {
		op := rng.IntN(100)
		switch {
		case op < 55:
			// Upsert or update a route.
			u := users[rng.IntN(numUsers)]
			kIdx := rng.IntN(len(keysB64))
			hIdx := rng.IntN(len(hostLines))
			var exp int64
			if rng.IntN(3) == 0 {
				exp = 1700000000 + int64(rng.IntN(1000))
			}
			var allow []string
			if rng.IntN(2) == 0 {
				allow = []string{cidrs[rng.IntN(len(cidrs))]}
			}
			entry := RouteEntry{
				Usernames:     []string{u},
				Backend:       backends[rng.IntN(len(backends))],
				BackendUser:   testBackendUser,
				WireKeysB64:   []string{keysB64[kIdx]},
				HostKeyLine:   hostLines[hIdx],
				AllowedCIDRs:  allow,
				ExpiresAtUnix: exp,
			}
			si, changed := db.UpsertRoute(entry)
			wantSI := ShardIndexForKey(u, numShards)
			if si != wantSI {
				t.Fatalf("step %d: shardIdx=%d want %d", step, si, wantSI)
			}
			prev, existed := model[u]
			wantChanged := !existed || !routeEntrySerializedEqual(prev, entry)
			if changed != wantChanged {
				t.Fatalf("step %d: changed=%v want %v", step, changed, wantChanged)
			}
			model[u] = cloneRouteEntry(entry)

		case op < 80:
			// Delete a route.
			u := users[rng.IntN(numUsers)]
			si, changed := db.DeleteRoute(u)
			_, existed := model[u]
			if changed != existed {
				t.Fatalf("step %d: DeleteRoute(%q) changed=%v want %v", step, u, changed, existed)
			}
			if existed && si != ShardIndexForKey(u, numShards) {
				t.Fatalf("step %d: DeleteRoute(%q) shard=%d", step, u, si)
			}
			delete(model, u)

		case op < 85:
			// Idempotent re-upsert must report changed=false.
			u := users[rng.IntN(numUsers)]
			if existing, ok := model[u]; ok {
				if _, changed := db.UpsertRoute(existing); changed {
					t.Fatalf("step %d: idempotent re-upsert reported changed=true", step)
				}
			}

		case op < 90:
			// Policy update only dirties shard 0.
			var newACL AccessPolicy
			if rng.IntN(2) == 0 {
				newACL.AllowedCIDRs = []string{cidrs[rng.IntN(len(cidrs))]}
			}
			var newRL *RateLimit
			if rng.IntN(2) == 0 {
				newRL = &RateLimit{
					MaxConnections: 10 + rng.IntN(90),
					WindowSeconds:  30,
					MaxTrackedIPs:  1024,
					IgnoreCIDRs:    []string{"10.0.0.1"},
				}
			}
			db.SetGatewayPolicy(newACL, newRL)
			modelACL = newACL
			modelRL = cloneRateLimit(newRL)

		default:
			// Encode only currently dirty shards cleanly.
			for _, ds := range db.DirtyShards() {
				if _, err := db.EncodeShardBinary(ds, uint64(step+1)); err != nil {
					t.Fatalf("step %d: EncodeShardBinary(%d) error = %v", step, ds, err)
				}
			}
			if rem := db.DirtyShards(); len(rem) != 0 {
				t.Fatalf("step %d: DirtyShards not cleared: %v", step, rem)
			}
		}

		// Periodically cross-check full byte-identical output against MarshalBinaryShard.
		if step%2500 == 0 {
			verifyAllShards(uint64(step + 1))
		}
	}

	verifyAllShards(uint64(totalSteps + 1))

	// Verify isolated shard dirtying.
	dbIso := NewDeltaBuilder(8)
	s0, ch0 := dbIso.UpsertRoute(RouteEntry{
		Usernames:   []string{"isolated-u1"},
		Backend:     "app.demo.svc:22",
		BackendUser: testBackendUser,
		WireKeysB64: []string{keysB64[0]},
		HostKeyLine: hostLines[0],
	})
	if !ch0 {
		t.Fatal("initial isolated UpsertRoute returned changed=false")
	}
	if dirty := dbIso.DirtyShards(); !slices.Equal(dirty, []int{s0}) {
		t.Fatalf("DirtyShards = %v, want [%d]", dirty, s0)
	}
	if _, err := dbIso.EncodeShardBinary(s0, 1); err != nil {
		t.Fatal(err)
	}
	if !dbIso.SetGatewayPolicy(AccessPolicy{AllowedCIDRs: []string{"10.0.0.0/8"}}, nil) {
		t.Fatal("SetGatewayPolicy returned changed=false")
	}
	if dirty := dbIso.DirtyShards(); !slices.Equal(dirty, []int{0}) {
		t.Fatalf("SetGatewayPolicy DirtyShards = %v, want [0]", dirty)
	}
}
