package proxy

import (
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	defaultFailToBanMaxTrackedIPs = 16384
	ipv6RateLimitPrefixBits       = 64
)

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

func matchAnyPrefix(ip netip.Addr, prefixes []netip.Prefix) bool {
	if !ip.IsValid() || len(prefixes) == 0 {
		return false
	}
	ip = ip.Unmap()
	for i := range prefixes {
		if prefixes[i].Contains(ip) {
			return true
		}
	}
	return false
}

func isLoopback(ip netip.Addr) bool {
	return ip.IsValid() && ip.Unmap().IsLoopback()
}

// ipBucketPrefix normalizes an IP address into a fixed rate-limit / failtoban
// tracking key: /32 for IPv4 and /64 for IPv6 (preventing IPv6 /64 rotation
// from bypassing per-IP limits or filling the bounded tracking table).
func ipBucketPrefix(ip netip.Addr) netip.Prefix {
	ip = ip.Unmap()
	if ip.Is4() {
		return netip.PrefixFrom(ip, 32)
	}
	return netip.PrefixFrom(ip, ipv6RateLimitPrefixBits).Masked()
}

// checkGatewayCIDR enforces gateway-level deny/allow CIDR rules (deny precedes allow).
func checkGatewayCIDR(ip netip.Addr, allow, deny []netip.Prefix) bool {
	if !ip.IsValid() {
		return false
	}
	if matchAnyPrefix(ip, deny) {
		return false
	}
	if len(allow) > 0 && !matchAnyPrefix(ip, allow) {
		return false
	}
	return true
}

// checkAccessPolicies enforces all attached namespace SSHAccessPolicies (AND intersection).
func checkAccessPolicies(ip netip.Addr, policies []*sshgateway.ParsedAccessPolicy) bool {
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
		if matchAnyPrefix(ip, pol.Deny) {
			return false
		}
		if len(pol.Allow) > 0 && !matchAnyPrefix(ip, pol.Allow) {
			return false
		}
	}
	return true
}

// checkRouteCIDR enforces per-route deny/allow CIDR rules (deny precedes allow).
func checkRouteCIDR(ip netip.Addr, allow, deny []netip.Prefix) bool {
	return checkGatewayCIDR(ip, allow, deny)
}

type rateLimitBucket struct {
	windowStart time.Time
	count       int
}

// RateLimiter implements a bounded-memory per-IP (/32 IPv4, /64 IPv6) fixed-window
// connection rate limiter safe for concurrent access and dynamic hot-reconfiguration.
type RateLimiter struct {
	mu      sync.Mutex
	now     func() time.Time
	cfg     *sshgateway.ParsedRateLimit
	buckets map[netip.Prefix]*rateLimitBucket
}

// NewRateLimiter creates a RateLimiter. now defaults to time.Now when nil.
func NewRateLimiter(now func() time.Time) *RateLimiter {
	if now == nil {
		now = time.Now
	}
	return &RateLimiter{
		now:     now,
		buckets: make(map[netip.Prefix]*rateLimitBucket),
	}
}

// Configure updates the active rate limit settings from shard 0 metadata.
// Existing tracking buckets are preserved when settings are unchanged.
func (r *RateLimiter) Configure(cfg *sshgateway.ParsedRateLimit) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if rateLimitsEqual(r.cfg, cfg) {
		return
	}
	r.cfg = cfg
	clear(r.buckets)
}

func rateLimitsEqual(a, b *sshgateway.ParsedRateLimit) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.MaxConnections == b.MaxConnections &&
		a.WindowSeconds == b.WindowSeconds &&
		a.MaxTrackedIPs == b.MaxTrackedIPs &&
		slices.Equal(a.IgnoreCIDRs, b.IgnoreCIDRs)
}

// Allow reports whether a new connection from ip is permitted under the active
// rate limit. Loopback addresses and configured IgnoreCIDRs are always exempt.
func (r *RateLimiter) Allow(ip netip.Addr) bool {
	r.mu.Lock()
	defer r.mu.Unlock()

	cfg := r.cfg
	if cfg == nil || cfg.MaxConnections <= 0 {
		return true
	}
	if !ip.IsValid() {
		return false
	}
	if isLoopback(ip) || matchAnyPrefix(ip, cfg.IgnoreCIDRs) {
		return true
	}

	now := r.now()
	window := time.Duration(cfg.WindowSeconds) * time.Second
	key := ipBucketPrefix(ip)

	if b, ok := r.buckets[key]; ok {
		if now.Before(b.windowStart) || now.Sub(b.windowStart) >= window {
			b.windowStart = now
			b.count = 1
			return true
		}
		if b.count >= cfg.MaxConnections {
			return false
		}
		b.count++
		return true
	}

	maxIPs := cfg.MaxTrackedIPs
	if maxIPs <= 0 {
		maxIPs = sshgateway.DefaultRateLimitMaxTrackedIPs
	}
	if len(r.buckets) >= maxIPs {
		r.evictLocked(now, window, cfg.MaxConnections, maxIPs)
	}
	r.buckets[key] = &rateLimitBucket{windowStart: now, count: 1}
	return true
}

func (r *RateLimiter) evictLocked(now time.Time, window time.Duration, maxConn, maxIPs int) {
	// Step 1: drop expired buckets first.
	for k, b := range r.buckets {
		if now.Before(b.windowStart) || now.Sub(b.windowStart) >= window {
			delete(r.buckets, k)
		}
	}
	if len(r.buckets) < maxIPs {
		return
	}
	// Step 2: preserve currently throttled IPs; evict oldest half of unthrottled buckets
	// (rather than clearing all unthrottled buckets at once).
	type candidate struct {
		key   netip.Prefix
		start time.Time
		count int
	}
	unthrottled := make([]candidate, 0, len(r.buckets))
	for k, b := range r.buckets {
		if b.count < maxConn {
			unthrottled = append(unthrottled, candidate{key: k, start: b.windowStart, count: b.count})
		}
	}
	if len(unthrottled) > 0 {
		slices.SortFunc(unthrottled, func(a, b candidate) int {
			if a.count != b.count {
				return a.count - b.count // evict lowest-count (1-shot scanner) entries first
			}
			return a.start.Compare(b.start)
		})
		toDrop := max(len(unthrottled)/2, len(r.buckets)-maxIPs+1)
		toDrop = min(toDrop, len(unthrottled))
		for i := range toDrop {
			delete(r.buckets, unthrottled[i].key)
		}
	}
	if len(r.buckets) < maxIPs {
		return
	}
	// Step 3: table is saturated with blocked IPs; evict oldest half of blocked entries.
	all := make([]candidate, 0, len(r.buckets))
	for k, b := range r.buckets {
		all = append(all, candidate{key: k, start: b.windowStart})
	}
	slices.SortFunc(all, func(a, b candidate) int {
		return a.start.Compare(b.start)
	})
	toDrop := max(len(all)/2, 1)
	for i := range toDrop {
		delete(r.buckets, all[i].key)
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

type banEntry struct {
	failures  int
	expiresAt time.Time
	banned    bool
}

// FailToBan tracks consecutive authentication failures per normalized IP
// (/32 IPv4, /64 IPv6) inside a strictly bounded in-memory table.
type FailToBan struct {
	mu      sync.Mutex
	cfg     FailToBanConfig
	now     func() time.Time
	logger  *slog.Logger
	entries map[netip.Prefix]*banEntry
}

// NewFailToBan creates a bounded-memory FailToBan guard.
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
	return &FailToBan{
		cfg:     cfg,
		now:     now,
		logger:  logger,
		entries: make(map[netip.Prefix]*banEntry),
	}
}

// Allow reports whether ip is permitted to connect (not currently banned).
func (f *FailToBan) Allow(ip netip.Addr) bool {
	if !f.cfg.Enabled {
		return true
	}
	if !ip.IsValid() {
		return false
	}
	if isLoopback(ip) || matchAnyPrefix(ip, f.cfg.IgnoreCIDRs) {
		return true
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	key := ipBucketPrefix(ip)
	e, ok := f.entries[key]
	if !ok {
		return true
	}
	now := f.now()
	if !now.Before(e.expiresAt) {
		delete(f.entries, key)
		return true
	}
	if !e.banned {
		return true
	}
	if f.cfg.LogOnly {
		f.logger.Warn("FailToBan log-only would reject banned source", "bucket", key.String(), "failures", e.failures)
		return true
	}
	return false
}

// RecordFailure records an authentication or handshake failure for ip.
func (f *FailToBan) RecordFailure(ip netip.Addr) {
	if !f.cfg.Enabled || !ip.IsValid() {
		return
	}
	if isLoopback(ip) || matchAnyPrefix(ip, f.cfg.IgnoreCIDRs) {
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	now := f.now()
	key := ipBucketPrefix(ip)
	if e, ok := f.entries[key]; ok {
		if !now.Before(e.expiresAt) {
			e.failures = 0
			e.banned = false
		}
		e.failures++
		e.expiresAt = now.Add(f.cfg.BanDuration)
		if !e.banned && e.failures >= f.cfg.MaxFailures {
			e.banned = true
			f.logger.Warn("FailToBan banned source after repeated failures",
				"bucket", key.String(), "failures", e.failures, "banDuration", f.cfg.BanDuration.String(), "logOnly", f.cfg.LogOnly)
		}
		return
	}

	if len(f.entries) >= f.cfg.MaxTrackedIPs {
		f.evictLocked(now)
	}
	banned := f.cfg.MaxFailures <= 1
	f.entries[key] = &banEntry{
		failures:  1,
		expiresAt: now.Add(f.cfg.BanDuration),
		banned:    banned,
	}
	if banned {
		f.logger.Warn("FailToBan banned source after repeated failures",
			"bucket", key.String(), "failures", 1, "banDuration", f.cfg.BanDuration.String(), "logOnly", f.cfg.LogOnly)
	}
}

func (f *FailToBan) evictLocked(now time.Time) {
	for k, e := range f.entries {
		if !now.Before(e.expiresAt) {
			delete(f.entries, k)
		}
	}
	if len(f.entries) < f.cfg.MaxTrackedIPs {
		return
	}
	type item struct {
		key     netip.Prefix
		banned  bool
		expires time.Time
	}
	items := make([]item, 0, len(f.entries))
	for k, e := range f.entries {
		items = append(items, item{key: k, banned: e.banned, expires: e.expiresAt})
	}
	// Evict non-banned entries before banned entries, oldest expiry first.
	slices.SortFunc(items, func(a, b item) int {
		if a.banned != b.banned {
			if !a.banned {
				return -1
			}
			return 1
		}
		return a.expires.Compare(b.expires)
	})
	toDrop := max(len(items)/2, 1)
	for i := range toDrop {
		delete(f.entries, items[i].key)
	}
}
