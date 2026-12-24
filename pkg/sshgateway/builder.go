package sshgateway

import (
	"container/heap"
	"slices"
	"strings"
)

// BuilderOptions configures an incremental Builder.
type BuilderOptions struct {
	// OmitClaimedUsernames skips materializing Plan.ClaimedUsernames on Commit
	// (the field is left nil), saving an O(routes) map per commit for callers
	// that never read it.
	OmitClaimedUsernames bool
	// MaxUsernamesPerNamespace caps distinct claimed usernames per route
	// namespace in deterministic route order. Zero or negative means unlimited.
	MaxUsernamesPerNamespace int
	// RequireHardwareKey enforces FIDO2/U2F hardware-backed public keys across
	// every route planned for the gateway.
	RequireHardwareKey bool
	// ForwardingCeiling bounds which forwarding capabilities routes on this
	// gateway may activate (zero value disables all forwarding, fail-closed).
	ForwardingCeiling ForwardingPolicy
}

// builderChangeLogLimit bounds the per-revision shard change log retained by a
// Builder. Callers lagging further behind observe an all-shards-dirty mask.
const builderChangeLogLimit = 256

// AllShardsChanged is the ChangedShardMaskSince result when the changed shard
// set is unknown: every shard must be treated as dirty.
const AllShardsChanged uint32 = 1<<MaxConfigShards - 1

// builderIncrementalBudget is the total-size bound under which the cap-free
// incremental evaluation is provably identical to Build (tests lower it to
// exercise the fallback path).
var builderIncrementalBudget = MaxTotalConfigBytes

// builderBucketBudget is the per-bucket conservative size bound matching
// fitShardBuckets (tests may lower it to exercise bucket-overflow fallback).
var builderBucketBudget = DefaultMaxShardBytes - ShardZeroHeadroomBytes

type builderKey struct {
	namespace, name string
}

type bucketUpperDelta struct {
	bucket uint8
	bytes  int
}

type builderOutcome struct {
	bad          bool
	problem      Problem
	accepted     bool
	entries      []RouteEntry
	contrib      []string
	nsAddedCount int
	upper        int
	bucketUppers []bucketUpperDelta
	shardBits    uint32
}

type builderEntry struct {
	key        builderKey
	problemKey string
	route      Route
	version    uint64
	gen        uint64
	// names lists every distinct username mentioned by any rule of the route
	// (valid or not), in first-appearance order. Build only ever reads or
	// writes claimed usernames from this set while processing the route.
	names []string

	removed   bool
	stale     bool
	evaluated bool
	heapIdx   int
	// lastSeen records which names were claimed by earlier routes when the
	// route was last evaluated.
	lastSeen   []bool
	lastNSUsed int
	out        builderOutcome
}

// RouteChange describes a route whose presence, content, or rejection state
// changed during the last Commit. Old is nil for added routes and New is nil
// for removed routes.
type RouteChange struct {
	Old, New                 *Route
	OldRejected, NewRejected bool
}

type routeSnapshot struct {
	route    Route
	version  uint64
	rejected bool
	present  bool
}

type builderRevMask struct {
	rev  uint64
	mask uint32
}

// Builder incrementally maintains the Plan that Build would produce for a
// keyed set of routes. Per-route preparation (key normalization, CIDR
// canonicalization, username validation, size estimation) is cached and only
// redone for routes whose content changed or whose cross-route username claim
// context changed, while the deterministic first-claimer-wins ordering of
// Build is preserved exactly.
//
// Usage per sync pass: Begin, then Set every current route, then Commit.
// Routes not Set since Begin are removed on Commit. Plans returned by Commit
// share immutable backing storage with the Builder and later Plans; callers
// must not mutate them. A Builder is not safe for concurrent use.
type Builder struct {
	opts       BuilderOptions
	entries    map[builderKey]*builderEntry
	order      []*builderEntry
	adds       []*builderEntry
	mentions   map[string][]*builderEntry
	claimers   map[string][]*builderEntry
	nsEntries  map[string][]*builderEntry
	nsClaimers map[string][]*builderEntry
	queue      builderHeap

	gen        uint64
	scanning   bool
	touched    int
	anyRemoved bool

	acceptedCount int
	entryCount    int
	upperTotal    int
	bucketUpper   [MaxConfigShards]int
	est           entriesEstimator

	routesChanged   bool
	problemsChanged bool
	claimsChanged   bool
	pendingMask     uint32

	last         Plan
	hasLast      bool
	lastFallback bool
	lastRoutes   []RouteEntry

	routesRev uint64
	changeLog []builderRevMask
	logStart  uint64

	// pendingChanges snapshots, per route touched since the last Commit, its
	// state as of that Commit; committedChanges is the resulting RouteChanges.
	pendingChanges   map[*builderEntry]*routeSnapshot
	committedChanges []RouteChange
}

// NewBuilder returns an empty incremental Builder.
func NewBuilder(opts BuilderOptions) *Builder {
	b := &Builder{
		opts:     opts,
		entries:  make(map[builderKey]*builderEntry),
		mentions: make(map[string][]*builderEntry),
		claimers: make(map[string][]*builderEntry),
		est:      newEntriesEstimator(),

		pendingChanges: make(map[*builderEntry]*routeSnapshot),
	}
	if opts.MaxUsernamesPerNamespace > 0 {
		b.nsEntries = make(map[string][]*builderEntry)
		b.nsClaimers = make(map[string][]*builderEntry)
	}
	return b
}

// Len returns the number of routes currently held by the Builder.
func (b *Builder) Len() int { return len(b.entries) }

// Begin starts a sync pass. Every route that is not Set before the next
// Commit is removed by that Commit.
func (b *Builder) Begin() {
	b.gen++
	b.scanning = true
	b.touched = 0
}

// Set records route (keyed by Namespace/Name) as present in the current sync
// pass. version identifies the route content: when a non-zero version equals
// the version previously Set for the same key, the cached preparation is
// reused without inspecting route. Version 0 always re-evaluates the route.
// Callers must never reuse a non-zero version for different route content and
// must not mutate route (including its Rules) after Set.
func (b *Builder) Set(route Route, version uint64) {
	k := builderKey{namespace: route.Namespace, name: route.Name}
	e := b.entries[k]
	if e != nil && (version == 0 || version != e.version) && !route.Created.Equal(e.route.Created) {
		// The ordering key changed: re-insert as a new route.
		b.detach(e)
		delete(b.entries, k)
		e = nil
	}
	if e == nil {
		e = &builderEntry{
			key:        k,
			problemKey: key(route),
			route:      route,
			version:    version,
			heapIdx:    -1,
			stale:      true,
		}
		b.entries[k] = e
		if b.opts.MaxUsernamesPerNamespace > 0 {
			b.nsEntries[k.namespace] = append(b.nsEntries[k.namespace], e)
		}
		b.pendingChanges[e] = &routeSnapshot{}
		b.setNames(e)
		b.adds = append(b.adds, e)
		b.enqueue(e)
	} else if version == 0 || version != e.version {
		b.recordChange(e)
		b.unsetNames(e)
		e.route = route
		e.version = version
		b.setNames(e)
		e.stale = true
		b.enqueue(e)
	}
	if e.gen != b.gen {
		e.gen = b.gen
		b.touched++
	}
}

// Commit removes routes not Set since Begin, re-evaluates only the routes
// whose content or username claim context changed, and returns the Plan that
// Build would return for the current route set.
func (b *Builder) Commit() Plan {
	if b.scanning && b.touched != len(b.entries) {
		for k, e := range b.entries {
			if e.gen != b.gen {
				b.detach(e)
				delete(b.entries, k)
			}
		}
	}
	b.scanning = false
	b.mergeOrder()
	b.processQueue()
	b.publishChanges()
	return b.assemble()
}

// recordChange snapshots e's committed state before its first change since
// the last Commit.
func (b *Builder) recordChange(e *builderEntry) {
	if _, ok := b.pendingChanges[e]; ok {
		return
	}
	b.pendingChanges[e] = &routeSnapshot{route: e.route, version: e.version, rejected: e.out.bad, present: true}
}

func (b *Builder) publishChanges() {
	clear(b.committedChanges)
	b.committedChanges = b.committedChanges[:0]
	for e, snap := range b.pendingChanges {
		present := !e.removed
		if !snap.present && !present {
			continue
		}
		if snap.present && present && snap.rejected == e.out.bad && snap.version != 0 && snap.version == e.version {
			continue
		}
		var ch RouteChange
		if snap.present {
			ch.Old, ch.OldRejected = &snap.route, snap.rejected
		}
		if present {
			ch.New, ch.NewRejected = &e.route, e.out.bad
		}
		b.committedChanges = append(b.committedChanges, ch)
	}
	clear(b.pendingChanges)
}

// Rev returns the routes revision of the last Commit, or 0 when the last
// Commit fell back to Build because the route table may exceed
// MaxTotalConfigBytes (in which case incremental metadata does not describe
// the returned Plan).
func (b *Builder) Rev() uint64 {
	if !b.hasLast || b.lastFallback {
		return 0
	}
	return b.routesRev
}

// RouteChanges lists the routes added, removed, or changed in content or
// rejection state (cap-free evaluation) by the last Commit, in no particular
// order. The result is valid until the next Commit.
func (b *Builder) RouteChanges() []RouteChange { return b.committedChanges }

// Routes returns Plan.Routes of the last incremental Commit (nil after a
// fallback Commit).
func (b *Builder) Routes() []RouteEntry {
	if b.Rev() == 0 {
		return nil
	}
	return b.lastRoutes
}

// ChangedShardMaskSince returns a bitmask over ShardIndexForKey(key, 32) of
// every route entry added, removed, or modified between routes revision rev
// and the current revision. Because shard counts are powers of two not
// exceeding MaxConfigShards, bit j maps to shard j%shardCount for any
// shardCount. It returns AllShardsChanged when rev is unknown.
func (b *Builder) ChangedShardMaskSince(rev uint64) uint32 {
	cur := b.Rev()
	if rev == 0 || cur == 0 || rev > cur || rev < b.logStart {
		return AllShardsChanged
	}
	var mask uint32
	for i := len(b.changeLog) - 1; i >= 0 && b.changeLog[i].rev > rev; i-- {
		mask |= b.changeLog[i].mask
	}
	return mask
}

// EstimateRouteEntriesBytes returns EstimateRouteEntriesBytes(Routes(), opts)
// in O(1) from incrementally maintained deduplication counters. It is only
// meaningful while Rev() != 0.
func (b *Builder) EstimateRouteEntriesBytes(opts ShardOptions) int {
	return estimateShardOptionsBytes(opts) + b.est.total
}

// RangeRoutes calls fn for each route in Build order with whether the route
// was rejected (has a Problem) by the last Commit's cap-free evaluation.
func (b *Builder) RangeRoutes(fn func(route *Route, rejected bool) bool) {
	for _, e := range b.order {
		if !fn(&e.route, e.out.bad) {
			return
		}
	}
}

func builderLess(a, b *builderEntry) bool {
	return compareRoutes(&a.route, &b.route) < 0
}

func compareRoutes(a, b *Route) int {
	if c := a.Created.Compare(b.Created); c != 0 {
		return c
	}
	if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
		return c
	}
	return strings.Compare(a.Name, b.Name)
}

func (b *Builder) setNames(e *builderEntry) {
	e.names = e.names[:0]
	for i := range e.route.Rules {
		for _, u := range e.route.Rules[i].Usernames {
			if !slices.Contains(e.names, u) {
				e.names = append(e.names, u)
			}
		}
	}
	e.names = slices.Clip(e.names)
	for _, u := range e.names {
		b.mentions[u] = append(b.mentions[u], e)
	}
}

func (b *Builder) unsetNames(e *builderEntry) {
	for _, u := range e.names {
		b.mentions[u] = removeEntryRef(b.mentions[u], e)
		if len(b.mentions[u]) == 0 {
			delete(b.mentions, u)
		}
	}
	e.names = nil
}

func removeEntryRef(list []*builderEntry, e *builderEntry) []*builderEntry {
	for i, x := range list {
		if x == e {
			last := len(list) - 1
			list[i] = list[last]
			list[last] = nil
			return list[:last]
		}
	}
	return list
}

func (b *Builder) enqueue(e *builderEntry) {
	if e.heapIdx < 0 && !e.removed {
		heap.Push(&b.queue, e)
	}
}

// detach removes e from every index and propagates the loss of its outputs
// and username claims.
func (b *Builder) detach(e *builderEntry) {
	if e.heapIdx >= 0 {
		heap.Remove(&b.queue, e.heapIdx)
	}
	b.recordChange(e)
	e.removed = true
	b.anyRemoved = true
	b.unsetNames(e)
	if b.opts.MaxUsernamesPerNamespace > 0 {
		ns := e.key.namespace
		b.nsEntries[ns] = removeEntryRef(b.nsEntries[ns], e)
		if len(b.nsEntries[ns]) == 0 {
			delete(b.nsEntries, ns)
		}
	}
	if e.evaluated {
		b.applyOutcome(e, builderOutcome{})
	}
}

// mergeOrder drops removed routes from the sorted order and inserts added ones.
func (b *Builder) mergeOrder() {
	if b.anyRemoved {
		b.order = slices.DeleteFunc(b.order, func(e *builderEntry) bool { return e.removed })
		b.anyRemoved = false
	}
	if len(b.adds) == 0 {
		return
	}
	adds := slices.DeleteFunc(b.adds, func(e *builderEntry) bool { return e.removed })
	if len(adds) > 32 {
		b.order = append(b.order, adds...)
		slices.SortFunc(b.order, func(x, y *builderEntry) int { return compareRoutes(&x.route, &y.route) })
	} else {
		for _, e := range adds {
			i, _ := slices.BinarySearchFunc(b.order, e, func(x, t *builderEntry) int {
				return compareRoutes(&x.route, &t.route)
			})
			b.order = slices.Insert(b.order, i, e)
		}
	}
	clear(b.adds)
	b.adds = b.adds[:0]
}

// claimedBefore reports, for each of e's names, whether a route ordered before
// e claims it.
func (b *Builder) claimedBefore(e *builderEntry) []bool {
	seen := make([]bool, len(e.names))
	for i, u := range e.names {
		for _, c := range b.claimers[u] {
			if c != e && builderLess(c, e) {
				seen[i] = true
				break
			}
		}
	}
	return seen
}

func (b *Builder) nsUsedBefore(e *builderEntry) int {
	if b.opts.MaxUsernamesPerNamespace <= 0 {
		return 0
	}
	used := 0
	for _, c := range b.nsClaimers[e.key.namespace] {
		if c != e && builderLess(c, e) {
			used += c.out.nsAddedCount
		}
	}
	return used
}

func (b *Builder) processQueue() {
	if b.queue.Len() == 0 {
		return
	}
	var bc *buildCache
	scratch := make(map[string]bool, 8)
	for b.queue.Len() > 0 {
		e := heap.Pop(&b.queue).(*builderEntry)
		if e.removed {
			continue
		}
		seen := b.claimedBefore(e)
		nsUsed := b.nsUsedBefore(e)
		if e.evaluated && !e.stale && slices.Equal(seen, e.lastSeen) && nsUsed == e.lastNSUsed {
			continue
		}
		if bc == nil {
			bc = newBuildCache()
		}
		out := evaluateRoute(
			e, seen, nsUsed, b.opts.MaxUsernamesPerNamespace,
			b.opts.RequireHardwareKey, b.opts.ForwardingCeiling, scratch, bc,
		)
		e.lastSeen = seen
		e.lastNSUsed = nsUsed
		e.stale = false
		e.evaluated = true
		b.applyOutcome(e, out)
	}
}

// evaluateRoute mirrors one iteration of Build's per-route loop with the
// claimed set restricted to the route's own usernames, omitting the
// MaxTotalConfigBytes check (guarded globally by Builder.assemble).
func evaluateRoute(
	e *builderEntry,
	seen []bool,
	nsUsed, maxPerNS int,
	requireHardwareKey bool,
	forwardingCeiling ForwardingPolicy,
	claimed map[string]bool,
	bc *buildCache,
) builderOutcome {
	clear(claimed)
	for i, u := range e.names {
		if seen[i] {
			claimed[u] = true
		}
	}
	route := e.route
	var out builderOutcome
	single, multi, count, p, bad, canReserve := prepareRoute(route, claimed, bc, requireHardwareKey)
	switch {
	case bad:
		out.bad = true
		out.problem = p
		if !route.Expired && canReserve {
			added := collectReservedUsernames(route, claimed, bc)
			if maxPerNS <= 0 || nsUsed+len(added) <= maxPerNS {
				for _, u := range added {
					claimed[u] = true
				}
				out.nsAddedCount = len(added)
			}
		}
	case count == 0:
	default:
		var disabledAdded []string
		if !route.Expired {
			disabledAdded = collectDisabledReservedUsernames(route, claimed, bc)
		}
		newUsers := countPreparedUsernames(single, multi) + len(disabledAdded)
		if maxPerNS > 0 && nsUsed+newUsers > maxPerNS {
			out.bad = true
			out.problem = namespaceQuotaProblem(route.Namespace, maxPerNS)
			break
		}
		out.accepted = true
		prs := multi
		if len(multi) == 0 {
			prs = []preparedRule{single}
		}
		out.entries = make([]RouteEntry, 0, len(prs))
		out.bucketUppers = make([]bucketUpperDelta, 0, len(prs))
		for j := range prs {
			pr := &prs[j]
			entryUpper := estimateRouteDeltaBytes(*pr, nil, nil, nil)
			out.upper += entryUpper
			for _, u := range pr.rule.Usernames {
				claimed[u] = true
			}
			usernames := make([]string, len(pr.rule.Usernames))
			copy(usernames, pr.rule.Usernames)
			entry := RouteEntry{
				RouteKey:           e.problemKey,
				Usernames:          usernames,
				Backend:            pr.rule.Backend,
				BackendUser:        pr.rule.BackendUser,
				ExpiresAtUnix:      route.ExpiresAtUnix,
				ResolvedClusterIP:  pr.rule.ResolvedClusterIP,
				WireKeysB64:        pr.wireKeysB64,
				HostKeyLine:        pr.hostKeyLine,
				AllowedCIDRs:       pr.allowedCIDRs,
				DeniedCIDRs:        pr.deniedCIDRs,
				AccessPolicies:     pr.accessPolicies,
				RequireHardwareKey: pr.rule.RequireHardwareKey,
				WakeTarget:         pr.rule.WakeTarget,
				Forwarding:         pr.rule.Forwarding.Intersect(forwardingCeiling),
			}
			bucket := ShardIndexForKey(ShardKey(entry), MaxConfigShards)
			out.shardBits |= 1 << bucket
			// +32+4*policies bounds MarshalShard per-entry overhead above
			// estimateRouteDeltaBytes so bucketUpper[i]+96 >= len(MarshalShard).
			out.bucketUppers = append(out.bucketUppers, bucketUpperDelta{
				bucket: uint8(bucket),
				bytes:  entryUpper + 32 + 4*len(pr.policyKeys),
			})
			out.entries = append(out.entries, entry)
		}
		for _, u := range disabledAdded {
			claimed[u] = true
		}
		out.nsAddedCount = newUsers
	}
	for _, u := range e.names {
		if claimed[u] {
			out.contrib = append(out.contrib, u)
		}
	}
	return out
}

// applyOutcome replaces e's outcome with next, updating aggregate counters,
// change tracking, the claimer index, and propagating claim changes to later
// routes sharing a username.
func (b *Builder) applyOutcome(e *builderEntry, next builderOutcome) {
	prev := e.out
	if prev.accepted != next.accepted || !routeEntriesEqual(prev.entries, next.entries) {
		b.routesChanged = true
		b.pendingMask |= prev.shardBits | next.shardBits
		for i := range prev.entries {
			b.est.remove(&prev.entries[i])
		}
		for i := range next.entries {
			b.est.add(&next.entries[i])
		}
		b.entryCount += len(next.entries) - len(prev.entries)
		if prev.accepted {
			b.acceptedCount--
		}
		if next.accepted {
			b.acceptedCount++
		}
	} else {
		// Equal entries keep the previous slices so unchanged plans stay shared.
		next.entries = prev.entries
	}
	b.upperTotal += next.upper - prev.upper
	for _, d := range prev.bucketUppers {
		b.bucketUpper[d.bucket] -= d.bytes
	}
	for _, d := range next.bucketUppers {
		b.bucketUpper[d.bucket] += d.bytes
	}
	if prev.bad != next.bad || prev.problem != next.problem {
		b.problemsChanged = true
		if prev.bad != next.bad {
			b.recordChange(e)
		}
	}
	if !slices.Equal(prev.contrib, next.contrib) {
		b.claimsChanged = true
		for _, u := range prev.contrib {
			if !slices.Contains(next.contrib, u) {
				b.claimers[u] = removeEntryRef(b.claimers[u], e)
				if len(b.claimers[u]) == 0 {
					delete(b.claimers, u)
				}
				b.propagate(e, u)
			}
		}
		for _, u := range next.contrib {
			if !slices.Contains(prev.contrib, u) {
				b.claimers[u] = append(b.claimers[u], e)
				b.propagate(e, u)
			}
		}
	}
	e.out = next
	if b.opts.MaxUsernamesPerNamespace > 0 && prev.nsAddedCount != next.nsAddedCount {
		ns := e.key.namespace
		if prev.nsAddedCount == 0 {
			b.nsClaimers[ns] = append(b.nsClaimers[ns], e)
		} else if next.nsAddedCount == 0 {
			b.nsClaimers[ns] = removeEntryRef(b.nsClaimers[ns], e)
			if len(b.nsClaimers[ns]) == 0 {
				delete(b.nsClaimers, ns)
			}
		}
		b.propagateNamespace(e)
	}
}

func (b *Builder) propagateNamespace(e *builderEntry) {
	for _, m := range b.nsEntries[e.key.namespace] {
		if m != e && builderLess(e, m) {
			b.enqueue(m)
		}
	}
}

// propagate queues every route ordered after e that mentions username u.
func (b *Builder) propagate(e *builderEntry, u string) {
	for _, m := range b.mentions[u] {
		if m != e && builderLess(e, m) {
			b.enqueue(m)
		}
	}
}

func (b *Builder) assemble() Plan {
	fallback := 96+b.upperTotal > builderIncrementalBudget
	if !fallback {
		for i := range b.bucketUpper {
			if 96+b.bucketUpper[i] > builderBucketBudget {
				fallback = true
				break
			}
		}
	}
	if fallback {
		// The cap-free evaluation cannot prove that MaxTotalConfigBytes and
		// every per-bucket shard budget stay within limits: defer to Build.
		routes := make([]Route, len(b.order))
		for i, e := range b.order {
			routes[i] = e.route
		}
		plan := BuildWithOptions(routes, BuildOptions{
			MaxUsernamesPerNamespace: b.opts.MaxUsernamesPerNamespace,
			RequireHardwareKey:       b.opts.RequireHardwareKey,
			ForwardingCeiling:        b.opts.ForwardingCeiling,
		})
		if b.opts.OmitClaimedUsernames {
			plan.ClaimedUsernames = nil
		}
		b.recordRoutesRev()
		b.last = plan
		b.hasLast = true
		b.lastFallback = true
		b.lastRoutes = nil
		return plan
	}

	if len(b.entries) == 0 {
		b.recordRoutesRev()
		b.last = Plan{Problems: map[string]Problem{}}
		b.lastRoutes = nil
		b.hasLast = true
		b.lastFallback = false
		return b.last
	}

	force := !b.hasLast || b.lastFallback || b.last.Routes == nil
	plan := b.last
	plan.AcceptedRoutes = b.acceptedCount
	if force || b.routesChanged {
		routes := make([]RouteEntry, 0, b.entryCount)
		for _, e := range b.order {
			routes = append(routes, e.out.entries...)
		}
		plan.Routes = routes
	}
	if force || b.problemsChanged {
		problems := map[string]Problem{}
		for _, e := range b.order {
			if e.out.bad {
				problems[e.problemKey] = e.out.problem
			}
		}
		plan.Problems = problems
	}
	if b.opts.OmitClaimedUsernames {
		plan.ClaimedUsernames = nil
	} else if force || b.claimsChanged || plan.ClaimedUsernames == nil {
		claimed := make(map[string]bool, len(b.claimers))
		for u := range b.claimers {
			claimed[u] = true
		}
		plan.ClaimedUsernames = claimed
	}
	b.recordRoutesRev()
	b.last = plan
	b.lastRoutes = plan.Routes
	b.hasLast = true
	b.lastFallback = false
	return plan
}

// recordRoutesRev closes the current change window, advancing the routes
// revision when any route entry changed.
func (b *Builder) recordRoutesRev() {
	if b.routesChanged {
		b.routesRev++
		b.changeLog = append(b.changeLog, builderRevMask{rev: b.routesRev, mask: b.pendingMask})
		if len(b.changeLog) > builderChangeLogLimit {
			drop := len(b.changeLog) - builderChangeLogLimit
			b.logStart = b.changeLog[drop-1].rev
			b.changeLog = slices.Delete(b.changeLog, 0, drop)
		}
	}
	b.routesChanged = false
	b.problemsChanged = false
	b.claimsChanged = false
	b.pendingMask = 0
}

func routeEntriesEqual(a, b []RouteEntry) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !routeEntryEqual(&a[i], &b[i]) {
			return false
		}
	}
	return true
}

func routeEntryEqual(a, b *RouteEntry) bool {
	if a.RouteKey != b.RouteKey || a.Backend != b.Backend || a.BackendUser != b.BackendUser ||
		a.ExpiresAtUnix != b.ExpiresAtUnix || a.ResolvedClusterIP != b.ResolvedClusterIP ||
		a.HostKeyLine != b.HostKeyLine || a.RequireHardwareKey != b.RequireHardwareKey ||
		a.WakeTarget != b.WakeTarget || a.Forwarding != b.Forwarding ||
		!slices.Equal(a.Usernames, b.Usernames) || !slices.Equal(a.WireKeysB64, b.WireKeysB64) ||
		!slices.Equal(a.AllowedCIDRs, b.AllowedCIDRs) || !slices.Equal(a.DeniedCIDRs, b.DeniedCIDRs) ||
		len(a.AccessPolicies) != len(b.AccessPolicies) {
		return false
	}
	// Nil versus empty slices are observable through reflect.DeepEqual; keep
	// them distinct so a reused entry is indistinguishable from a rebuilt one.
	if (a.AllowedCIDRs == nil) != (b.AllowedCIDRs == nil) || (a.DeniedCIDRs == nil) != (b.DeniedCIDRs == nil) ||
		(a.AccessPolicies == nil) != (b.AccessPolicies == nil) || (a.WireKeysB64 == nil) != (b.WireKeysB64 == nil) {
		return false
	}
	for i := range a.AccessPolicies {
		pa, pb := &a.AccessPolicies[i], &b.AccessPolicies[i]
		if pa.AllowListMode != pb.AllowListMode ||
			!slices.Equal(pa.AllowedCIDRs, pb.AllowedCIDRs) || !slices.Equal(pa.DeniedCIDRs, pb.DeniedCIDRs) ||
			(pa.AllowedCIDRs == nil) != (pb.AllowedCIDRs == nil) || (pa.DeniedCIDRs == nil) != (pb.DeniedCIDRs == nil) {
			return false
		}
	}
	return true
}

type builderHeap []*builderEntry

func (h builderHeap) Len() int           { return len(h) }
func (h builderHeap) Less(i, j int) bool { return builderLess(h[i], h[j]) }
func (h builderHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].heapIdx = i
	h[j].heapIdx = j
}

func (h *builderHeap) Push(x any) {
	e := x.(*builderEntry)
	e.heapIdx = len(*h)
	*h = append(*h, e)
}

func (h *builderHeap) Pop() any {
	old := *h
	n := len(old)
	e := old[n-1]
	old[n-1] = nil
	e.heapIdx = -1
	*h = old[:n-1]
	return e
}
