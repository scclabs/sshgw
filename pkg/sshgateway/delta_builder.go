package sshgateway

import (
	"cmp"
	"fmt"
	"math/bits"
	"slices"
)

type deltaShardState struct {
	routes map[string]RouteEntry
}

type deltaUserLoc struct {
	shardIdx    int
	primaryUser string
}

// DeltaBuilder maintains an event-driven, per-shard routing table with an O(1)
// dirty bitset and reusable scratch encoding buffer. Upserting or deleting a
// single route touches only its target shard (never cloning the global route
// slice), and changing gateway policy dirties only shard 0.
type DeltaBuilder struct {
	numShards      int
	shards         []deltaShardState
	userIndex      map[string]deltaUserLoc
	dirtyWords     []uint64
	gwAllowedCIDRs []string
	gwDeniedCIDRs  []string
	gwRateLimit    *RateLimit
	encoder        *binEncoder
	scratchEntries []RouteEntry
	scratchBuf     []byte
}

// NewDeltaBuilder constructs a DeltaBuilder partitioned across numShards shards.
func NewDeltaBuilder(numShards int) *DeltaBuilder {
	if numShards <= 0 {
		numShards = 1
	}
	if numShards > int(^uint16(0)) {
		numShards = int(^uint16(0))
	}
	shards := make([]deltaShardState, numShards)
	for i := range shards {
		shards[i].routes = make(map[string]RouteEntry)
	}
	return &DeltaBuilder{
		numShards:      numShards,
		shards:         shards,
		userIndex:      make(map[string]deltaUserLoc),
		dirtyWords:     make([]uint64, (numShards+63)/64),
		encoder:        newBinEncoder(16),
		scratchEntries: make([]RouteEntry, 0, 16),
	}
}

// ShardCount returns the fixed shard count configured for this builder.
func (d *DeltaBuilder) ShardCount() int { return d.numShards }

func (d *DeltaBuilder) markDirty(shardIdx int) {
	if shardIdx < 0 || shardIdx >= d.numShards {
		return
	}
	d.dirtyWords[shardIdx>>6] |= 1 << (uint(shardIdx) & 63)
}

func (d *DeltaBuilder) clearDirty(shardIdx int) {
	if shardIdx < 0 || shardIdx >= d.numShards {
		return
	}
	d.dirtyWords[shardIdx>>6] &^= 1 << (uint(shardIdx) & 63)
}

// SetGatewayPolicy updates gateway-level CIDR ACLs and rate-limit configuration,
// marking shard 0 dirty only when the serialized policy changes.
func (d *DeltaBuilder) SetGatewayPolicy(globalACL AccessPolicy, rl *RateLimit) bool {
	if slices.Equal(d.gwAllowedCIDRs, globalACL.AllowedCIDRs) &&
		slices.Equal(d.gwDeniedCIDRs, globalACL.DeniedCIDRs) &&
		rateLimitEqual(d.gwRateLimit, rl) {
		return false
	}
	d.gwAllowedCIDRs = slices.Clone(globalACL.AllowedCIDRs)
	d.gwDeniedCIDRs = slices.Clone(globalACL.DeniedCIDRs)
	d.gwRateLimit = cloneRateLimit(rl)
	d.markDirty(0)
	return true
}

// UpsertRoute inserts or updates entry in its hash-partitioned shard in O(1)
// amortized time without cloning routes outside that entry, returning the
// target shard index and whether state changed.
func (d *DeltaBuilder) UpsertRoute(entry RouteEntry) (shardIdx int, changed bool) {
	if len(entry.Usernames) == 0 {
		return 0, false
	}
	primary := ShardKey(entry)
	shardIdx = ShardIndexForKey(primary, d.numShards)

	prev, exists := d.shards[shardIdx].routes[primary]
	if exists && routeEntrySerializedEqual(prev, entry) {
		conflict := false
		for _, u := range entry.Usernames {
			if loc, ok := d.userIndex[u]; ok && (loc.shardIdx != shardIdx || loc.primaryUser != primary) {
				conflict = true
				break
			}
		}
		if !conflict {
			return shardIdx, false
		}
	}

	// Reclaim any username currently claimed by another route entry.
	for _, u := range entry.Usernames {
		loc, ok := d.userIndex[u]
		if !ok || (loc.shardIdx == shardIdx && loc.primaryUser == primary) {
			continue
		}
		d.removeEntryLocked(loc.shardIdx, loc.primaryUser)
	}
	if exists {
		for _, oldU := range prev.Usernames {
			delete(d.userIndex, oldU)
		}
	}

	cloned := cloneRouteEntry(entry)
	d.shards[shardIdx].routes[primary] = cloned
	for _, u := range cloned.Usernames {
		d.userIndex[u] = deltaUserLoc{shardIdx: shardIdx, primaryUser: primary}
	}
	d.markDirty(shardIdx)
	return shardIdx, true
}

// DeleteRoute removes the route owning username in O(1) time, returning its
// shard index and true when a route was removed.
func (d *DeltaBuilder) DeleteRoute(username string) (shardIdx int, changed bool) {
	if username == "" {
		return 0, false
	}
	loc, ok := d.userIndex[username]
	if !ok {
		return 0, false
	}
	if !d.removeEntryLocked(loc.shardIdx, loc.primaryUser) {
		delete(d.userIndex, username)
		return 0, false
	}
	return loc.shardIdx, true
}

func (d *DeltaBuilder) removeEntryLocked(shardIdx int, primary string) bool {
	if shardIdx < 0 || shardIdx >= d.numShards {
		return false
	}
	entry, exists := d.shards[shardIdx].routes[primary]
	if !exists {
		return false
	}
	for _, u := range entry.Usernames {
		delete(d.userIndex, u)
	}
	delete(d.shards[shardIdx].routes, primary)
	d.markDirty(shardIdx)
	return true
}

// DirtyShards returns the sorted indices of all shards modified since their
// last successful EncodeShardBinary or EncodeShardEnvelope call.
func (d *DeltaBuilder) DirtyShards() []int {
	var out []int
	for wordIdx, w := range d.dirtyWords {
		for w != 0 {
			bit := bits.TrailingZeros64(w)
			idx := wordIdx*64 + bit
			if idx < d.numShards {
				out = append(out, idx)
			}
			w &= w - 1
		}
	}
	return out
}

func (d *DeltaBuilder) encodeShardScratch(shardIdx int, gen uint64) ([]byte, error) {
	if shardIdx < 0 || shardIdx >= d.numShards {
		return nil, fmt.Errorf("shard index %d out of range [0, %d)", shardIdx, d.numShards)
	}
	routesMap := d.shards[shardIdx].routes
	d.scratchEntries = d.scratchEntries[:0]
	if cap(d.scratchEntries) < len(routesMap) {
		d.scratchEntries = make([]RouteEntry, 0, len(routesMap))
	}
	for _, r := range routesMap {
		d.scratchEntries = append(d.scratchEntries, r)
	}
	if len(d.scratchEntries) > 1 {
		slices.SortFunc(d.scratchEntries, func(a, b RouteEntry) int {
			return cmp.Compare(ShardKey(a), ShardKey(b))
		})
	}
	var opts ShardOptions
	if shardIdx == 0 {
		opts = ShardOptions{
			GatewayAllowedCIDRs: d.gwAllowedCIDRs,
			GatewayDeniedCIDRs:  d.gwDeniedCIDRs,
			GatewayRateLimit:    d.gwRateLimit,
		}
	}
	encoded, err := d.encoder.encodeInto(
		d.scratchBuf[:0], shardIdx, d.numShards, gen, opts, d.scratchEntries, false,
	)
	if err != nil {
		return nil, err
	}
	d.scratchBuf = encoded
	return encoded, nil
}

// EncodeShardBinary serializes shardIdx into an SSHGWBIN v1 byte slice and
// clears shardIdx's dirty bit on success.
func (d *DeltaBuilder) EncodeShardBinary(shardIdx int, gen uint64) ([]byte, error) {
	encoded, err := d.encodeShardScratch(shardIdx, gen)
	if err != nil {
		return nil, err
	}
	d.clearDirty(shardIdx)
	out := make([]byte, len(encoded))
	copy(out, encoded)
	return out, nil
}

// EncodeShardEnvelope serializes shardIdx into SSHGWBIN v1, wraps it in an
// SSHGWLZ4 compressed envelope, and clears shardIdx's dirty bit on success.
func (d *DeltaBuilder) EncodeShardEnvelope(shardIdx int, gen uint64) ([]byte, error) {
	encoded, err := d.encodeShardScratch(shardIdx, gen)
	if err != nil {
		return nil, err
	}
	d.clearDirty(shardIdx)
	return CompressShardEnvelope(encoded), nil
}

func cloneRouteEntry(in RouteEntry) RouteEntry {
	out := in
	out.Usernames = slices.Clone(in.Usernames)
	out.WireKeysB64 = slices.Clone(in.WireKeysB64)
	out.AllowedCIDRs = slices.Clone(in.AllowedCIDRs)
	out.DeniedCIDRs = slices.Clone(in.DeniedCIDRs)
	if len(in.AccessPolicies) > 0 {
		pols := make([]AccessPolicy, len(in.AccessPolicies))
		for i, p := range in.AccessPolicies {
			pols[i] = AccessPolicy{
				AllowListMode: p.AllowListMode,
				AllowedCIDRs:  slices.Clone(p.AllowedCIDRs),
				DeniedCIDRs:   slices.Clone(p.DeniedCIDRs),
			}
		}
		out.AccessPolicies = pols
	}
	return out
}

func cloneRateLimit(in *RateLimit) *RateLimit {
	if in == nil {
		return nil
	}
	cp := *in
	cp.IgnoreCIDRs = slices.Clone(in.IgnoreCIDRs)
	return &cp
}

func rateLimitEqual(a, b *RateLimit) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.MaxConnections == b.MaxConnections &&
		a.WindowSeconds == b.WindowSeconds &&
		a.MaxTrackedIPs == b.MaxTrackedIPs &&
		slices.Equal(a.IgnoreCIDRs, b.IgnoreCIDRs)
}

func routeEntrySerializedEqual(a, b RouteEntry) bool {
	if a.Backend != b.Backend ||
		a.BackendUser != b.BackendUser ||
		a.HostKeyLine != b.HostKeyLine ||
		a.ExpiresAtUnix != b.ExpiresAtUnix ||
		a.ResolvedClusterIP != b.ResolvedClusterIP ||
		a.RequireHardwareKey != b.RequireHardwareKey ||
		a.WakeTarget != b.WakeTarget ||
		a.Forwarding != b.Forwarding ||
		!slices.Equal(a.Usernames, b.Usernames) ||
		!slices.Equal(a.WireKeysB64, b.WireKeysB64) ||
		!slices.Equal(a.AllowedCIDRs, b.AllowedCIDRs) ||
		!slices.Equal(a.DeniedCIDRs, b.DeniedCIDRs) ||
		len(a.AccessPolicies) != len(b.AccessPolicies) {
		return false
	}
	for i := range a.AccessPolicies {
		pa, pb := a.AccessPolicies[i], b.AccessPolicies[i]
		if pa.AllowListMode != pb.AllowListMode ||
			!slices.Equal(pa.AllowedCIDRs, pb.AllowedCIDRs) ||
			!slices.Equal(pa.DeniedCIDRs, pb.DeniedCIDRs) {
			return false
		}
	}
	return true
}
