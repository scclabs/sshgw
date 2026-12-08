package proxy

import (
	"cmp"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	defaultFailToBanMaxTrackedIPs = 16384
	defaultUnauthMaxTrackedIPs    = 65536
	unauthShrinkResetThreshold    = 8
	unauthShrinkMinPeak           = 16
	guardShards                   = 64
	minSlotsPerGuardShard         = 16
	evictSampleSize               = 64
)

// guardShardCount chooses the largest power-of-two shard count <= guardShards
// that keeps at least minSlotsPerGuardShard slots per shard, preventing
// direct-mapped birthday-collision evictions at small MaxTrackedIPs (e.g. 64).
func guardShardCount(maxIPs int) int {
	n := 1
	for n < guardShards && maxIPs/(n*2) >= minSlotsPerGuardShard {
		n *= 2
	}
	return n
}

// extractRemoteAddrIP parses a net.Addr into a canonical unmapped netip.Addr
// (stripping IPv6 zones and unmapping IPv4-mapped IPv6 addresses).
func extractRemoteAddrIP(addr net.Addr) (netip.Addr, bool) {
	if addr == nil {
		return netip.Addr{}, false
	}
	if tcpAddr, ok := addr.(*net.TCPAddr); ok {
		ap := tcpAddr.AddrPort()
		if !ap.IsValid() {
			return netip.Addr{}, false
		}
		return ap.Addr().WithZone("").Unmap(), true
	}
	raw := addr.String()
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}
	parsed, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, false
	}
	return parsed.WithZone("").Unmap(), true
}

// randomHashSeed generates a per-instance cryptographic 64-bit hash seed so
// attackers cannot predict bucket shard collisions across proxy restarts.
func randomHashSeed() uint64 {
	var buf [8]byte
	if _, err := io.ReadFull(rand.Reader, buf[:]); err != nil {
		return uint64(time.Now().UnixNano())
	}
	return binary.LittleEndian.Uint64(buf[:])
}

// ipBucketKey is a compact, pointer-free tracking key normalizing IPv4 to /32
// and IPv6 to /64 so Go GC never scans rate-limit or fail-to-ban maps.
type ipBucketKey struct {
	prefix uint64
	isV6   bool
}

func makeIPBucketKey(ip netip.Addr) ipBucketKey {
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if ip.Is4() {
		b := ip.As4()
		return ipBucketKey{
			prefix: uint64(binary.BigEndian.Uint32(b[:])),
			isV6:   false,
		}
	}
	b := ip.As16()
	return ipBucketKey{
		prefix: binary.BigEndian.Uint64(b[:8]),
		isV6:   true,
	}
}

func (k ipBucketKey) shardIndex(seed, mask uint64) uint64 {
	if mask == 0 {
		return 0
	}
	x := k.prefix ^ seed
	if k.isV6 {
		x ^= 0x9e3779b97f4a7c15
	}
	x ^= x >> 30
	x *= 0xbf58476d1ce4e5b9
	x ^= x >> 27
	x *= 0x94d049bb133111eb
	x ^= x >> 31
	return x & mask
}

func (k ipBucketKey) String() string {
	if !k.isV6 {
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(k.prefix))
		return netip.PrefixFrom(netip.AddrFrom4(b), 32).String()
	}
	var b [16]byte
	binary.BigEndian.PutUint64(b[:8], k.prefix)
	return netip.PrefixFrom(netip.AddrFrom16(b), 64).String()
}

// checkGatewayCIDR enforces gateway-level deny/allow CIDR rules (deny precedes allow).
func checkGatewayCIDR(ip netip.Addr, allow, deny sshgateway.CIDRSet) bool {
	if !ip.IsValid() {
		return false
	}
	if !deny.Empty() && deny.Contains(ip) {
		return false
	}
	if !allow.Empty() && !allow.Contains(ip) {
		return false
	}
	return true
}

// checkAccessPolicies enforces all attached namespace SSHAccessPolicies (AND intersection).
func checkAccessPolicies(ip netip.Addr, policies []*sshgateway.CompiledAccessPolicy) bool {
	if len(policies) == 0 {
		return true
	}
	if !ip.IsValid() {
		return false
	}
	for _, pol := range policies {
		if pol.DenyAll {
			return false
		}
		if !pol.Deny.Empty() && pol.Deny.Contains(ip) {
			return false
		}
		if !pol.Allow.Empty() && !pol.Allow.Contains(ip) {
			return false
		}
	}
	return true
}

// checkRouteCIDR enforces per-route deny/allow CIDR rules (deny precedes allow).
func checkRouteCIDR(ip netip.Addr, allow, deny sshgateway.CIDRSet) bool {
	return checkGatewayCIDR(ip, allow, deny)
}

type rateLimitBucket struct {
	windowStartNano int64
	count           uint32
}

type rateLimitShard struct {
	mu      sync.Mutex
	limit   int
	buckets map[ipBucketKey]rateLimitBucket
}

type rateLimitState struct {
	cfg        sshgateway.CompiledRateLimit
	windowNano int64
	shardSeed  uint64
	shardMask  uint64
	shards     []rateLimitShard
}

// RateLimiter implements a 64-shard, pointer-free, bounded-memory per-IP
// (/32 IPv4, /64 IPv6) fixed-window connection rate limiter with a lock-free
// disabled fast-path and O(K) bounded non-blocking shard eviction.
type RateLimiter struct {
	now   func() time.Time
	cfgMu sync.Mutex
	state atomic.Pointer[rateLimitState]
}

// NewRateLimiter creates a RateLimiter. now defaults to time.Now when nil.
func NewRateLimiter(now func() time.Time) *RateLimiter {
	if now == nil {
		now = time.Now
	}
	return &RateLimiter{now: now}
}

// Configure updates the active rate limit settings from shard 0 metadata.
// Existing tracking buckets are preserved when settings are unchanged.
func (r *RateLimiter) Configure(cfg *sshgateway.CompiledRateLimit) {
	r.cfgMu.Lock()
	defer r.cfgMu.Unlock()

	if cfg == nil || cfg.MaxConnections <= 0 {
		r.state.Store(nil)
		return
	}
	if cur := r.state.Load(); cur != nil && compiledRateLimitsEqual(&cur.cfg, cfg) {
		return
	}

	maxIPs := cfg.MaxTrackedIPs
	if maxIPs <= 0 {
		maxIPs = sshgateway.DefaultRateLimitMaxTrackedIPs
	}
	numShards := guardShardCount(maxIPs)
	baseCap := maxIPs / numShards
	rem := maxIPs % numShards
	shards := make([]rateLimitShard, numShards)
	for i := range shards {
		c := baseCap
		if i < rem {
			c++
		}
		shards[i] = rateLimitShard{
			limit:   c,
			buckets: make(map[ipBucketKey]rateLimitBucket, min(c, 32)),
		}
	}
	st := &rateLimitState{
		cfg:        *cfg,
		windowNano: int64(cfg.WindowSeconds) * int64(time.Second),
		shardSeed:  randomHashSeed(),
		shardMask:  uint64(numShards - 1),
		shards:     shards,
	}
	r.state.Store(st)
}

// Len returns the current total number of tracked IP buckets across all shards.
func (r *RateLimiter) Len() int {
	st := r.state.Load()
	if st == nil {
		return 0
	}
	total := 0
	for i := range st.shards {
		sh := &st.shards[i]
		sh.mu.Lock()
		total += len(sh.buckets)
		sh.mu.Unlock()
	}
	return total
}

func compiledRateLimitsEqual(a, b *sshgateway.CompiledRateLimit) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.MaxConnections == b.MaxConnections &&
		a.WindowSeconds == b.WindowSeconds &&
		a.MaxTrackedIPs == b.MaxTrackedIPs &&
		a.IgnoreCIDRs.Equal(b.IgnoreCIDRs)
}

// Allow reports whether a new connection from ip is permitted under the active
// rate limit. Configured IgnoreCIDRs are always exempt.
func (r *RateLimiter) Allow(ip netip.Addr) bool {
	st := r.state.Load()
	if st == nil {
		return true
	}
	if !ip.IsValid() {
		return false
	}
	if !st.cfg.IgnoreCIDRs.Empty() && st.cfg.IgnoreCIDRs.Contains(ip) {
		return true
	}

	nowNano := r.now().UnixNano()
	key := makeIPBucketKey(ip)
	sh := &st.shards[key.shardIndex(st.shardSeed, st.shardMask)]
	maxConn := uint32(st.cfg.MaxConnections)

	sh.mu.Lock()
	if b, ok := sh.buckets[key]; ok {
		if nowNano < b.windowStartNano || nowNano-b.windowStartNano >= st.windowNano {
			sh.buckets[key] = rateLimitBucket{windowStartNano: nowNano, count: 1}
			sh.mu.Unlock()
			return true
		}
		if b.count >= maxConn {
			sh.mu.Unlock()
			return false
		}
		b.count++
		sh.buckets[key] = b
		sh.mu.Unlock()
		return true
	}

	if len(sh.buckets) >= sh.limit {
		evictRateLimitShardLocked(sh, nowNano, st.windowNano, maxConn)
	}
	sh.buckets[key] = rateLimitBucket{windowStartNano: nowNano, count: 1}
	sh.mu.Unlock()
	return true
}

type rlEvictCand struct {
	key   ipBucketKey
	start int64
	count uint32
}

// evictRateLimitShardLocked performs O(K) bounded, zero-allocation eviction
// inside one shard: expires stale entries first, then drops lowest-count /
// oldest unthrottled buckets, and only if the sample is fully saturated with
// throttled entries drops the oldest quarter to avoid per-connection O(N) scans.
func evictRateLimitShardLocked(sh *rateLimitShard, nowNano, windowNano int64, maxConn uint32) {
	var unthrottled [evictSampleSize]rlEvictCand
	var throttled [evictSampleSize]rlEvictCand
	nUnthrottled := 0
	nThrottled := 0
	inspected := 0

	for k, b := range sh.buckets {
		if nowNano < b.windowStartNano || nowNano-b.windowStartNano >= windowNano {
			delete(sh.buckets, k)
		} else if b.count < maxConn {
			unthrottled[nUnthrottled] = rlEvictCand{key: k, start: b.windowStartNano, count: b.count}
			nUnthrottled++
		} else {
			throttled[nThrottled] = rlEvictCand{key: k, start: b.windowStartNano, count: b.count}
			nThrottled++
		}
		inspected++
		if inspected >= evictSampleSize {
			break
		}
	}
	if len(sh.buckets) < sh.limit {
		return
	}

	if nUnthrottled > 0 {
		cands := unthrottled[:nUnthrottled]
		slices.SortFunc(cands, func(a, b rlEvictCand) int {
			if c := cmp.Compare(a.count, b.count); c != 0 {
				return c
			}
			return cmp.Compare(a.start, b.start)
		})
		toDrop := max(len(cands)/2, 1)
		for i := range toDrop {
			delete(sh.buckets, cands[i].key)
		}
		if len(sh.buckets) < sh.limit {
			return
		}
	}

	if nThrottled > 0 {
		cands := throttled[:nThrottled]
		slices.SortFunc(cands, func(a, b rlEvictCand) int {
			return cmp.Compare(a.start, b.start)
		})
		toDrop := max(len(cands)/4, 1)
		for i := range toDrop {
			delete(sh.buckets, cands[i].key)
		}
	}
}

// FailToBanConfig configures native bounded-memory brute-force banning.
type FailToBanConfig struct {
	Enabled       bool
	MaxFailures   int
	BanDuration   time.Duration
	LogOnly       bool
	MaxTrackedIPs int
	IgnoreCIDRs   []netip.Prefix
}

const failToBanLogOnlyWarnInterval = time.Minute

type banEntry struct {
	expiresAtNano       int64
	lastLogOnlyWarnNano int64
	failures            uint32
	banned              bool
}

type banShard struct {
	mu      sync.Mutex
	limit   int
	entries map[ipBucketKey]banEntry
}

// FailToBan tracks consecutive authentication failures per normalized IP
// (/32 IPv4, /64 IPv6) inside a 64-shard, pointer-free, bounded in-memory table.
type FailToBan struct {
	cfg        FailToBanConfig
	ignoreSet  sshgateway.CIDRSet
	banDurNano int64
	now        func() time.Time
	logger     *slog.Logger
	shardSeed  uint64
	shardMask  uint64
	shards     []banShard
}

// NewFailToBan creates a sharded, pointer-free, bounded-memory FailToBan guard.
func NewFailToBan(cfg FailToBanConfig, logger *slog.Logger, now func() time.Time) *FailToBan {
	if now == nil {
		now = time.Now
	}
	if logger == nil {
		logger = slog.Default()
	}
	if cfg.MaxFailures <= 0 {
		cfg.MaxFailures = 5
	}
	if cfg.BanDuration <= 0 {
		cfg.BanDuration = time.Hour
	}
	if cfg.MaxTrackedIPs <= 0 {
		cfg.MaxTrackedIPs = defaultFailToBanMaxTrackedIPs
	}

	f := &FailToBan{
		cfg:        cfg,
		ignoreSet:  sshgateway.NewCIDRSet(cfg.IgnoreCIDRs),
		banDurNano: cfg.BanDuration.Nanoseconds(),
		now:        now,
		logger:     logger,
		shardSeed:  randomHashSeed(),
	}
	if !cfg.Enabled {
		return f
	}

	numShards := guardShardCount(cfg.MaxTrackedIPs)
	baseCap := cfg.MaxTrackedIPs / numShards
	rem := cfg.MaxTrackedIPs % numShards
	shards := make([]banShard, numShards)
	for i := range shards {
		c := baseCap
		if i < rem {
			c++
		}
		shards[i] = banShard{
			limit:   c,
			entries: make(map[ipBucketKey]banEntry, min(c, 32)),
		}
	}
	f.shardMask = uint64(numShards - 1)
	f.shards = shards
	return f
}

// Len returns the current total number of tracked entries across all shards.
func (f *FailToBan) Len() int {
	if !f.cfg.Enabled {
		return 0
	}
	total := 0
	for i := range f.shards {
		sh := &f.shards[i]
		sh.mu.Lock()
		total += len(sh.entries)
		sh.mu.Unlock()
	}
	return total
}

// Allow reports whether ip is permitted to connect (not currently banned).
func (f *FailToBan) Allow(ip netip.Addr) bool {
	if !f.cfg.Enabled {
		return true
	}
	if !ip.IsValid() {
		return false
	}
	if !f.ignoreSet.Empty() && f.ignoreSet.Contains(ip) {
		return true
	}

	key := makeIPBucketKey(ip)
	sh := &f.shards[key.shardIndex(f.shardSeed, f.shardMask)]
	nowNano := f.now().UnixNano()

	sh.mu.Lock()
	e, ok := sh.entries[key]
	if !ok {
		sh.mu.Unlock()
		return true
	}
	if nowNano >= e.expiresAtNano {
		delete(sh.entries, key)
		sh.mu.Unlock()
		return true
	}
	if !e.banned {
		sh.mu.Unlock()
		return true
	}
	failures := e.failures
	shouldWarn := false
	if f.cfg.LogOnly && (e.lastLogOnlyWarnNano == 0 || nowNano-e.lastLogOnlyWarnNano >= failToBanLogOnlyWarnInterval.Nanoseconds()) {
		e.lastLogOnlyWarnNano = nowNano
		sh.entries[key] = e
		shouldWarn = true
	}
	sh.mu.Unlock()

	if f.cfg.LogOnly {
		if shouldWarn {
			f.logger.Warn("FailToBan log-only would reject banned source",
				"bucket", key.String(), "failures", failures)
		}
		return true
	}
	return false
}

// RecordSuccess clears consecutive non-banned failure history for ip after a
// successful authentication so legitimate shared-NAT clients are not slowly
// accumulated into a ban over intermittent typos.
func (f *FailToBan) RecordSuccess(ip netip.Addr) {
	if !f.cfg.Enabled || !ip.IsValid() {
		return
	}
	if !f.ignoreSet.Empty() && f.ignoreSet.Contains(ip) {
		return
	}
	key := makeIPBucketKey(ip)
	sh := &f.shards[key.shardIndex(f.shardSeed, f.shardMask)]
	sh.mu.Lock()
	if e, ok := sh.entries[key]; ok && !e.banned {
		delete(sh.entries, key)
	}
	sh.mu.Unlock()
}

// RecordFailure records an authentication failure for ip.
func (f *FailToBan) RecordFailure(ip netip.Addr) {
	if !f.cfg.Enabled || !ip.IsValid() {
		return
	}
	if !f.ignoreSet.Empty() && f.ignoreSet.Contains(ip) {
		return
	}

	nowNano := f.now().UnixNano()
	expNano := nowNano + f.banDurNano
	maxFail := uint32(f.cfg.MaxFailures)
	key := makeIPBucketKey(ip)
	sh := &f.shards[key.shardIndex(f.shardSeed, f.shardMask)]

	justBanned := false
	var failures uint32

	sh.mu.Lock()
	if e, ok := sh.entries[key]; ok {
		if nowNano >= e.expiresAtNano {
			e.failures = 0
			e.banned = false
			e.lastLogOnlyWarnNano = 0
		}
		e.failures++
		e.expiresAtNano = expNano
		if !e.banned && e.failures >= maxFail {
			e.banned = true
			justBanned = true
		}
		failures = e.failures
		sh.entries[key] = e
		sh.mu.Unlock()
	} else {
		if len(sh.entries) >= sh.limit {
			evictBanShardLocked(sh, nowNano)
		}
		banned := maxFail <= 1
		sh.entries[key] = banEntry{
			expiresAtNano: expNano,
			failures:      1,
			banned:        banned,
		}
		justBanned = banned
		failures = 1
		sh.mu.Unlock()
	}

	if justBanned {
		f.logger.Warn("FailToBan banned source after repeated failures",
			"bucket", key.String(),
			"failures", failures,
			"banDuration", f.cfg.BanDuration.String(),
			"logOnly", f.cfg.LogOnly)
	}
}

type banEvictCand struct {
	key     ipBucketKey
	expires int64
}

func evictBanShardLocked(sh *banShard, nowNano int64) {
	var nonBanned [evictSampleSize]banEvictCand
	var banned [evictSampleSize]banEvictCand
	nNonBanned := 0
	nBanned := 0
	inspected := 0

	for k, e := range sh.entries {
		if nowNano >= e.expiresAtNano {
			delete(sh.entries, k)
		} else if !e.banned {
			nonBanned[nNonBanned] = banEvictCand{key: k, expires: e.expiresAtNano}
			nNonBanned++
		} else {
			banned[nBanned] = banEvictCand{key: k, expires: e.expiresAtNano}
			nBanned++
		}
		inspected++
		if inspected >= evictSampleSize {
			break
		}
	}
	if len(sh.entries) < sh.limit {
		return
	}

	if nNonBanned > 0 {
		cands := nonBanned[:nNonBanned]
		slices.SortFunc(cands, func(a, b banEvictCand) int {
			return cmp.Compare(a.expires, b.expires)
		})
		toDrop := max(len(cands)/2, 1)
		for i := range toDrop {
			delete(sh.entries, cands[i].key)
		}
		if len(sh.entries) < sh.limit {
			return
		}
	}

	if nBanned > 0 {
		cands := banned[:nBanned]
		slices.SortFunc(cands, func(a, b banEvictCand) int {
			return cmp.Compare(a.expires, b.expires)
		})
		toDrop := max(len(cands)/4, 1)
		for i := range toDrop {
			delete(sh.entries, cands[i].key)
		}
	}
}

type unauthSlot struct {
	key   ipBucketKey
	count int
	prev  int
	next  int
}

type unauthShard struct {
	mu      sync.Mutex
	limit   int
	peakLen int
	head    int
	tail    int
	index   map[ipBucketKey]int
	slots   []unauthSlot
	free    []int
}

func newUnauthShard(limit int) unauthShard {
	return unauthShard{
		limit: limit,
		head:  -1,
		tail:  -1,
		index: make(map[ipBucketKey]int, min(limit, 8)),
	}
}

func (sh *unauthShard) unlinkLocked(idx int) {
	p := sh.slots[idx].prev
	n := sh.slots[idx].next
	if p >= 0 {
		sh.slots[p].next = n
	} else {
		sh.head = n
	}
	if n >= 0 {
		sh.slots[n].prev = p
	} else {
		sh.tail = p
	}
	sh.slots[idx].prev = -1
	sh.slots[idx].next = -1
}

func (sh *unauthShard) appendTailLocked(idx int) {
	sh.slots[idx].prev = sh.tail
	sh.slots[idx].next = -1
	if sh.tail >= 0 {
		sh.slots[sh.tail].next = idx
	} else {
		sh.head = idx
	}
	sh.tail = idx
}

func (sh *unauthShard) moveToTailLocked(idx int) {
	if sh.tail == idx {
		return
	}
	sh.unlinkLocked(idx)
	sh.appendTailLocked(idx)
}

func (sh *unauthShard) evictHeadLocked() {
	if sh.head < 0 {
		return
	}
	victim := sh.head
	key := sh.slots[victim].key
	delete(sh.index, key)
	sh.unlinkLocked(victim)
	sh.slots[victim] = unauthSlot{prev: -1, next: -1}
	sh.free = append(sh.free, victim)
}

func (sh *unauthShard) maybeShrinkLocked() {
	n := len(sh.index)
	if n == 0 {
		if sh.peakLen >= unauthShrinkResetThreshold || len(sh.slots) >= unauthShrinkResetThreshold {
			sh.index = make(map[ipBucketKey]int, 8)
		}
		sh.slots = nil
		sh.free = nil
		sh.head = -1
		sh.tail = -1
		sh.peakLen = 0
		return
	}
	if sh.peakLen < unauthShrinkMinPeak || n > sh.peakLen/4 {
		return
	}
	newSlots := make([]unauthSlot, 0, max(n*2, 8))
	newIndex := make(map[ipBucketKey]int, max(n*2, 8))
	for cur := sh.head; cur >= 0; cur = sh.slots[cur].next {
		slot := sh.slots[cur]
		newIdx := len(newSlots)
		newSlots = append(newSlots, unauthSlot{
			key:   slot.key,
			count: slot.count,
			prev:  newIdx - 1,
			next:  -1,
		})
		if newIdx > 0 {
			newSlots[newIdx-1].next = newIdx
		}
		newIndex[slot.key] = newIdx
	}
	sh.slots = newSlots
	sh.index = newIndex
	sh.free = nil
	if len(newSlots) == 0 {
		sh.head = -1
		sh.tail = -1
	} else {
		sh.head = 0
		sh.tail = len(newSlots) - 1
	}
	sh.peakLen = n
}

// UnauthLimiter bounds concurrent in-flight unauthenticated SSH handshakes
// per source IP (/32 IPv4, /64 IPv6) and caps total tracked buckets with
// deterministic LRU eviction and map shrinking when pressure subsides.
type UnauthLimiter struct {
	maxPerIP      int
	maxTrackedIPs int
	shardSeed     uint64
	shardMask     uint64
	shards        []unauthShard
}

// NewUnauthLimiter creates a sharded per-IP concurrent unauthenticated limiter
// with the default tracked IP cap (65536). When maxPerIP <= 0, per-IP limiting
// is disabled.
func NewUnauthLimiter(maxPerIP int) *UnauthLimiter {
	return NewUnauthLimiterWithCap(maxPerIP, defaultUnauthMaxTrackedIPs)
}

// NewUnauthLimiterWithCap creates a sharded per-IP concurrent unauthenticated
// limiter enforcing maxTrackedIPs across all shards.
func NewUnauthLimiterWithCap(maxPerIP, maxTrackedIPs int) *UnauthLimiter {
	if maxTrackedIPs <= 0 {
		maxTrackedIPs = defaultUnauthMaxTrackedIPs
	}
	u := &UnauthLimiter{
		maxPerIP:      maxPerIP,
		maxTrackedIPs: maxTrackedIPs,
		shardSeed:     randomHashSeed(),
	}
	if maxPerIP <= 0 {
		return u
	}
	numShards := guardShardCount(maxTrackedIPs)
	baseCap := maxTrackedIPs / numShards
	rem := maxTrackedIPs % numShards
	u.shardMask = uint64(numShards - 1)
	u.shards = make([]unauthShard, numShards)
	for i := range u.shards {
		c := baseCap
		if i < rem {
			c++
		}
		u.shards[i] = newUnauthShard(c)
	}
	return u
}

// Len returns the current number of tracked IP buckets across all shards.
func (u *UnauthLimiter) Len() int {
	if u == nil {
		return 0
	}
	total := 0
	for i := range u.shards {
		sh := &u.shards[i]
		sh.mu.Lock()
		total += len(sh.index)
		sh.mu.Unlock()
	}
	return total
}

// Acquire attempts to claim one concurrent unauthenticated handshake slot for ip.
func (u *UnauthLimiter) Acquire(ip netip.Addr) bool {
	if u == nil || u.maxPerIP <= 0 {
		return true
	}
	if !ip.IsValid() {
		return false
	}
	key := makeIPBucketKey(ip)
	sh := &u.shards[key.shardIndex(u.shardSeed, u.shardMask)]
	sh.mu.Lock()
	defer sh.mu.Unlock()

	if idx, ok := sh.index[key]; ok {
		if sh.slots[idx].count >= u.maxPerIP {
			return false
		}
		sh.slots[idx].count++
		sh.moveToTailLocked(idx)
		return true
	}

	if sh.limit <= 0 {
		return false
	}
	for len(sh.index) >= sh.limit {
		sh.evictHeadLocked()
	}
	var idx int
	if nFree := len(sh.free); nFree > 0 {
		idx = sh.free[nFree-1]
		sh.free = sh.free[:nFree-1]
		sh.slots[idx] = unauthSlot{key: key, count: 1, prev: -1, next: -1}
	} else {
		idx = len(sh.slots)
		sh.slots = append(sh.slots, unauthSlot{key: key, count: 1, prev: -1, next: -1})
	}
	sh.index[key] = idx
	sh.appendTailLocked(idx)
	if len(sh.index) > sh.peakLen {
		sh.peakLen = len(sh.index)
	}
	return true
}

// Release frees one concurrent unauthenticated handshake slot previously claimed for ip.
func (u *UnauthLimiter) Release(ip netip.Addr) {
	if u == nil || u.maxPerIP <= 0 || !ip.IsValid() {
		return
	}
	key := makeIPBucketKey(ip)
	sh := &u.shards[key.shardIndex(u.shardSeed, u.shardMask)]
	sh.mu.Lock()
	idx, ok := sh.index[key]
	if !ok {
		sh.mu.Unlock()
		return
	}
	if sh.slots[idx].count > 1 {
		sh.slots[idx].count--
		sh.mu.Unlock()
		return
	}
	delete(sh.index, key)
	sh.unlinkLocked(idx)
	sh.slots[idx] = unauthSlot{prev: -1, next: -1}
	sh.free = append(sh.free, idx)
	sh.maybeShrinkLocked()
	sh.mu.Unlock()
}
