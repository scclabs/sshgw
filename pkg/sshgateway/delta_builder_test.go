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

type deltaTestFixture struct {
	keysB64     []string
	wireMap     map[string][]byte
	hostLines   []string
	hostWireMap map[string][]byte
	cidrs       []string
	backends    []string
	users       []string
	testIP      netip.Addr
}

func newDeltaTestFixture(t *testing.T, numUsers int) deltaTestFixture {
	t.Helper()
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

	users := make([]string, numUsers)
	for i := range users {
		users[i] = fmt.Sprintf("user-%04d", i)
	}

	return deltaTestFixture{
		keysB64:     keysB64,
		wireMap:     wireMap,
		hostLines:   hostLines,
		hostWireMap: hostWireMap,
		cidrs:       []string{testAllowCIDR, "10.10.0.0/16", testAllowCIDR2, "192.168.0.0/16"},
		backends:    []string{testBackend, testBackendIP, "10.96.2.20:2222", "worker.ns.svc:22"},
		users:       users,
		testIP:      netip.MustParseAddr(testClientIPv4),
	}
}

type deltaTestHarness struct {
	db        *DeltaBuilder
	model     map[string]RouteEntry
	modelACL  AccessPolicy
	modelRL   *RateLimit
	numShards int
	fx        deltaTestFixture
}

func (h *deltaTestHarness) applyStep(t *testing.T, rng *rand.Rand, step int) {
	t.Helper()
	op := rng.IntN(100)
	switch {
	case op < 55:
		h.stepUpsert(t, rng, step)
	case op < 80:
		h.stepDelete(t, rng, step)
	case op < 85:
		h.stepReupsert(t, rng, step)
	case op < 90:
		h.stepPolicy(rng)
	default:
		h.stepEncodeDirty(t, step)
	}
}

func (h *deltaTestHarness) stepUpsert(t *testing.T, rng *rand.Rand, step int) {
	t.Helper()
	u := h.fx.users[rng.IntN(len(h.fx.users))]
	kIdx := rng.IntN(len(h.fx.keysB64))
	hIdx := rng.IntN(len(h.fx.hostLines))
	var exp int64
	if rng.IntN(3) == 0 {
		exp = 1700000000 + int64(rng.IntN(1000))
	}
	var allow []string
	if rng.IntN(2) == 0 {
		allow = []string{h.fx.cidrs[rng.IntN(len(h.fx.cidrs))]}
	}
	entry := RouteEntry{
		Usernames:     []string{u},
		Backend:       h.fx.backends[rng.IntN(len(h.fx.backends))],
		BackendUser:   testBackendUser,
		WireKeysB64:   []string{h.fx.keysB64[kIdx]},
		HostKeyLine:   h.fx.hostLines[hIdx],
		AllowedCIDRs:  allow,
		ExpiresAtUnix: exp,
	}
	si, changed := h.db.UpsertRoute(entry)
	wantSI := ShardIndexForKey(u, h.numShards)
	if si != wantSI {
		t.Fatalf("step %d: shardIdx=%d want %d", step, si, wantSI)
	}
	prev, existed := h.model[u]
	wantChanged := !existed || !routeEntrySerializedEqual(prev, entry)
	if changed != wantChanged {
		t.Fatalf("step %d: changed=%v want %v", step, changed, wantChanged)
	}
	h.model[u] = cloneRouteEntry(entry)
}

func (h *deltaTestHarness) stepDelete(t *testing.T, rng *rand.Rand, step int) {
	t.Helper()
	u := h.fx.users[rng.IntN(len(h.fx.users))]
	si, changed := h.db.DeleteRoute(u)
	_, existed := h.model[u]
	if changed != existed {
		t.Fatalf("step %d: DeleteRoute(%q) changed=%v want %v", step, u, changed, existed)
	}
	if existed && si != ShardIndexForKey(u, h.numShards) {
		t.Fatalf("step %d: DeleteRoute(%q) shard=%d", step, u, si)
	}
	delete(h.model, u)
}

func (h *deltaTestHarness) stepReupsert(t *testing.T, rng *rand.Rand, step int) {
	t.Helper()
	u := h.fx.users[rng.IntN(len(h.fx.users))]
	if existing, ok := h.model[u]; ok {
		if _, changed := h.db.UpsertRoute(existing); changed {
			t.Fatalf("step %d: idempotent re-upsert reported changed=true", step)
		}
	}
}

func (h *deltaTestHarness) stepPolicy(rng *rand.Rand) {
	var newACL AccessPolicy
	if rng.IntN(2) == 0 {
		newACL.AllowedCIDRs = []string{h.fx.cidrs[rng.IntN(len(h.fx.cidrs))]}
	}
	var newRL *RateLimit
	if rng.IntN(2) == 0 {
		newRL = &RateLimit{
			MaxConnections: 10 + rng.IntN(90),
			WindowSeconds:  30,
			MaxTrackedIPs:  1024,
			IgnoreCIDRs:    []string{testIPv4},
		}
	}
	h.db.SetGatewayPolicy(newACL, newRL)
	h.modelACL = newACL
	h.modelRL = cloneRateLimit(newRL)
}

func (h *deltaTestHarness) stepEncodeDirty(t *testing.T, step int) {
	t.Helper()
	for _, ds := range h.db.DirtyShards() {
		if _, err := h.db.EncodeShardBinary(ds, uint64(step+1)); err != nil {
			t.Fatalf("step %d: EncodeShardBinary(%d) error = %v", step, ds, err)
		}
	}
	if rem := h.db.DirtyShards(); len(rem) != 0 {
		t.Fatalf("step %d: DirtyShards not cleared: %v", step, rem)
	}
}

func (h *deltaTestHarness) verifyAllShards(t *testing.T, step uint64) {
	t.Helper()
	buckets := make([][]RouteEntry, h.numShards)
	for _, entry := range h.model {
		si := ShardIndexForKey(ShardKey(entry), h.numShards)
		buckets[si] = append(buckets[si], entry)
	}
	for s := range h.numShards {
		h.verifyOneShard(t, s, step, buckets[s])
	}
	if dirty := h.db.DirtyShards(); len(dirty) != 0 {
		t.Fatalf("step %d: expected empty DirtyShards after full encode, got %v", step, dirty)
	}
}

func (h *deltaTestHarness) verifyOneShard(t *testing.T, shard int, step uint64, entries []RouteEntry) {
	t.Helper()
	slices.SortFunc(entries, func(a, b RouteEntry) int {
		return cmp.Compare(ShardKey(a), ShardKey(b))
	})
	var opts ShardOptions
	if shard == 0 {
		opts = ShardOptions{
			GatewayAllowedCIDRs: h.modelACL.AllowedCIDRs,
			GatewayDeniedCIDRs:  h.modelACL.DeniedCIDRs,
			GatewayRateLimit:    h.modelRL,
		}
	}
	wantBin, err := MarshalBinaryShard(shard, h.numShards, step, opts, entries)
	if err != nil {
		t.Fatalf("step %d: MarshalBinaryShard(%d) error = %v", step, shard, err)
	}
	gotBin, err := h.db.EncodeShardBinary(shard, step)
	if err != nil {
		t.Fatalf("step %d: EncodeShardBinary(%d) error = %v", step, shard, err)
	}
	if !bytes.Equal(gotBin, wantBin) {
		t.Fatalf("step %d shard %d: EncodeShardBinary bytes differ from full reference build", step, shard)
	}

	gotEnv, err := h.db.EncodeShardEnvelope(shard, step)
	if err != nil {
		t.Fatalf("step %d: EncodeShardEnvelope(%d) error = %v", step, shard, err)
	}
	decEnv, err := DecompressShardEnvelope(gotEnv)
	if err != nil || !bytes.Equal(decEnv, wantBin) {
		t.Fatalf("step %d shard %d: envelope mismatch err=%v", step, shard, err)
	}

	bs, err := OpenBinaryShard(gotBin)
	if err != nil {
		t.Fatalf("step %d shard %d: OpenBinaryShard error = %v", step, shard, err)
	}
	if bs.RouteCount() != len(entries) {
		t.Fatalf("step %d shard %d: RouteCount=%d want %d", step, shard, bs.RouteCount(), len(entries))
	}
	for _, re := range entries {
		h.verifyBinaryShardEntry(t, bs, shard, step, re)
	}
}

func (h *deltaTestHarness) verifyBinaryShardEntry(
	t *testing.T,
	bs *BinaryShard,
	shard int,
	step uint64,
	re RouteEntry,
) {
	t.Helper()
	ref, ok := bs.LookupUser(re.Usernames[0])
	if !ok {
		t.Fatalf("step %d shard %d: missing user %q", step, shard, re.Usernames[0])
	}
	if bs.Backend(ref) != re.Backend {
		t.Fatalf("step %d user %q backend=%q want %q", step, re.Usernames[0], bs.Backend(ref), re.Backend)
	}
	if !bs.AuthorizeKey(ref, h.fx.wireMap[re.WireKeysB64[0]]) {
		t.Fatalf("step %d user %q failed AuthorizeKey", step, re.Usernames[0])
	}
	if !bs.MatchHostKey(ref, h.fx.hostWireMap[re.HostKeyLine]) {
		t.Fatalf("step %d user %q failed MatchHostKey", step, re.Usernames[0])
	}
	if re.ExpiresAtUnix > 0 {
		if okACL, _ := bs.CheckACL(ref, h.fx.testIP, re.ExpiresAtUnix); okACL {
			t.Fatalf("step %d user %q CheckACL did not fail on expired timestamp", step, re.Usernames[0])
		}
	}
}

func assertDeltaBuilderIsolatedDirtying(t *testing.T, fx deltaTestFixture) {
	t.Helper()
	dbIso := NewDeltaBuilder(8)
	s0, ch0 := dbIso.UpsertRoute(RouteEntry{
		Usernames:   []string{"isolated-u1"},
		Backend:     testBackend,
		BackendUser: testBackendUser,
		WireKeysB64: []string{fx.keysB64[0]},
		HostKeyLine: fx.hostLines[0],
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
	if !dbIso.SetGatewayPolicy(AccessPolicy{AllowedCIDRs: []string{testAllowCIDR}}, nil) {
		t.Fatal("SetGatewayPolicy returned changed=false")
	}
	if dirty := dbIso.DirtyShards(); !slices.Equal(dirty, []int{0}) {
		t.Fatalf("SetGatewayPolicy DirtyShards = %v, want [0]", dirty)
	}
}

func TestDeltaBuilderMatchesFullBuild(t *testing.T) {
	const (
		numShards  = 8
		numUsers   = 500
		totalSteps = 100000
	)
	rng := rand.New(rand.NewPCG(0x55aa1234, 0x9e3779b97f4a7c15))
	fx := newDeltaTestFixture(t, numUsers)
	h := &deltaTestHarness{
		db:        NewDeltaBuilder(numShards),
		model:     make(map[string]RouteEntry, numUsers),
		numShards: numShards,
		fx:        fx,
	}

	for step := range totalSteps {
		h.applyStep(t, rng, step)
		// Periodically cross-check full byte-identical output against MarshalBinaryShard.
		if step%2500 == 0 {
			h.verifyAllShards(t, uint64(step+1))
		}
	}

	h.verifyAllShards(t, uint64(totalSteps+1))
	assertDeltaBuilderIsolatedDirtying(t, fx)
}
