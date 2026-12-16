package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	defaultShardSyncGraceWindow = 90 * time.Second
	defaultSecretSyncGrace      = 15 * time.Second
	statRacilyCleanThreshold    = 2 * time.Second
	hostKeyFilePrefix           = "ssh_host_"
	maxShardFileBytes           = 4 * 1024 * 1024
	maxBinaryShardBytes         = 64 * 1024 * 1024
)

// RouteSnapshot is an immutable, lock-free snapshot of all compiled gateway
// routes (either legacy TSV CompiledRoute maps or zero-copy mmap BinaryShards),
// gateway-level CIDR ACLs, and rate-limit configuration.
type RouteSnapshot struct {
	ShardCount      int
	RouteCount      int
	UserCount       int
	GWAllow         sshgateway.CIDRSet
	GWDeny          sshgateway.CIDRSet
	RateLimit       *sshgateway.CompiledRateLimit
	ShardUsers      []map[string]*sshgateway.CompiledRoute
	CrossShardUsers map[string]*sshgateway.CompiledRoute

	BinaryShards  []*sshgateway.BinaryShard
	CrossShardBin map[string]int

	regions []*mmapRegion
	refs    atomic.Int64
}

// Acquire pins any mmap regions referenced by s so they cannot be unmapped while
// concurrent readers inspect BinaryShard memory. Call Release when finished.
func (s *RouteSnapshot) Acquire() *RouteSnapshot {
	if s == nil {
		return nil
	}
	if len(s.regions) == 0 {
		return s
	}
	if s.tryPin() {
		return s
	}
	return nil
}

func (s *RouteSnapshot) tryPin() bool {
	for {
		cur := s.refs.Load()
		if cur <= 0 {
			return false
		}
		if s.refs.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
}

// Release drops a snapshot pin previously returned by AcquireSnapshot / Acquire.
func (s *RouteSnapshot) Release() {
	if s == nil || len(s.regions) == 0 {
		return
	}
	if s.refs.Add(-1) != 0 {
		return
	}
	for _, reg := range s.regions {
		reg.release()
	}
	s.regions = nil
}

// IsBinary reports whether this snapshot is backed by SSHGWBIN v1 BinaryShards.
func (s *RouteSnapshot) IsBinary() bool {
	return s != nil && len(s.BinaryShards) > 0
}

// LookupUser resolves username in O(1) via deterministic shard routing, falling
// back to CrossShardUsers only for secondary aliases whose hash differs from
// their shard index.
func (s *RouteSnapshot) LookupUser(username string) (*sshgateway.CompiledRoute, bool) {
	if s == nil || len(s.ShardUsers) == 0 {
		return nil, false
	}
	idx := sshgateway.ShardIndexForKey(username, len(s.ShardUsers))
	if r, ok := s.ShardUsers[idx][username]; ok {
		return r, true
	}
	if len(s.CrossShardUsers) > 0 {
		r, ok := s.CrossShardUsers[username]
		return r, ok
	}
	return nil, false
}

// LookupBinary resolves username in O(1) against zero-copy SSHGWBIN v1 shards,
// falling back to CrossShardBin only for secondary aliases hashed elsewhere.
func (s *RouteSnapshot) LookupBinary(username string) (*sshgateway.BinaryShard, sshgateway.BinaryRouteRef, bool) {
	if s == nil || len(s.BinaryShards) == 0 {
		return nil, sshgateway.BinaryRouteRef{}, false
	}
	idx := sshgateway.ShardIndexForKey(username, len(s.BinaryShards))
	if sh := s.BinaryShards[idx]; sh != nil {
		if ref, ok := sh.LookupUser(username); ok {
			return sh, ref, true
		}
	}
	if len(s.CrossShardBin) > 0 {
		if crossIdx, ok := s.CrossShardBin[username]; ok && crossIdx >= 0 && crossIdx < len(s.BinaryShards) {
			if sh := s.BinaryShards[crossIdx]; sh != nil {
				if ref, ok2 := sh.LookupUser(username); ok2 {
					return sh, ref, true
				}
			}
		}
	}
	return nil, sshgateway.BinaryRouteRef{}, false
}

type hostKeysHolder struct {
	digest  [32]byte
	signers []ssh.Signer
	baseCfg ssh.ServerConfig
}

type identityHolder struct {
	digest    [32]byte
	pubDigest [32]byte
	signer    ssh.Signer
}

type cachedShardEntry struct {
	shardIdx   int
	shardCount int
	isBinary   bool
	tsvRev     string
	tsv        *sshgateway.CompiledShard
	binDigest  [32]byte
	bin        *sshgateway.BinaryShard
	reg        *mmapRegion
	stamp      fileStatStamp
	hasStamp   bool
}

// StoreConfig configures file paths and reload behavior for the hot-reloading Store.
type StoreConfig struct {
	ConfigDir          string
	HostKeyDir         string
	IdentityKeyPath    string
	ConfigPollInterval time.Duration
	SecretPollInterval time.Duration
	ShardSyncGrace     time.Duration
	SecretSyncGrace    time.Duration
	RateLimiter        *RateLimiter
	Metrics            *Metrics
	Logger             *slog.Logger
	Now                func() time.Time
	// OnSnapshotChange is invoked synchronously under reloadMu after each
	// route snapshot swap (including nil on fail-closed). Callbacks must
	// never re-enter Store reload methods/locks.
	OnSnapshotChange func(*RouteSnapshot)
	// OnIdentityChange is invoked synchronously under reloadMu whenever the
	// backend identity public key rotates or fails closed.
	OnIdentityChange func(pubDigest [32]byte, hasIdentity bool)
}

// Store continuously hot-reloads sharded route files ("routes-00..NN.dat"),
// gateway host keys, and the backend identity private key, publishing immutable
// values via atomic pointers so the SSH authentication hot path is completely
// lock-free.
type Store struct {
	cfg StoreConfig

	snapshot atomic.Pointer[RouteSnapshot]
	hostKeys atomic.Pointer[hostKeysHolder]
	identity atomic.Pointer[identityHolder]

	// Reload loop state (guarded by reloadMu so Reload* calls are safe concurrently).
	reloadMu         sync.Mutex
	activeSnap       *RouteSnapshot
	cachedShards     []*cachedShardEntry
	scratchShards    []*cachedShardEntry
	shardPaths       []string
	pendingShard0    *cachedShardEntry
	shardCount       int
	shardMismatchAt  time.Time
	hostKeyStamps    []fileStatStamp
	hostKeyErrAt     time.Time
	identityStamp    fileStatStamp
	hasIdentityStamp bool
	identityErrAt    time.Time
	lastConfigErr    atomic.Pointer[string]
	lastIdentityErr  atomic.Pointer[string]
	lastHostKeyErr   atomic.Pointer[string]

	// watcherReady is closed once Run initializes its OS directory watcher (for tests).
	watcherReadyOnce sync.Once
	watcherReadyCh   chan struct{}
	nowFn            atomic.Pointer[func() time.Time]
}

// NewStore creates a Store ready for LoadAll / Run / Close.
func NewStore(cfg StoreConfig) *Store {
	if cfg.ShardSyncGrace <= 0 {
		cfg.ShardSyncGrace = defaultShardSyncGraceWindow
	}
	if cfg.SecretSyncGrace <= 0 {
		cfg.SecretSyncGrace = defaultSecretSyncGrace
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	st := &Store{
		cfg:            cfg,
		watcherReadyCh: make(chan struct{}),
	}
	fn := cfg.Now
	st.nowFn.Store(&fn)
	return st
}

// SetNow atomically overrides the clock function used for sync grace checks.
func (s *Store) SetNow(fn func() time.Time) {
	if s == nil {
		return
	}
	if fn == nil {
		fn = time.Now
	}
	s.nowFn.Store(&fn)
}

func (s *Store) now() time.Time {
	if fnPtr := s.nowFn.Load(); fnPtr != nil && *fnPtr != nil {
		return (*fnPtr)()
	}
	return time.Now()
}

// Close releases Store's active snapshot reference and cached mmap regions.
func (s *Store) Close() {
	if s == nil {
		return
	}
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	s.snapshot.Store(nil)
	if s.activeSnap != nil {
		s.activeSnap.Release()
		s.activeSnap = nil
	}
	s.releasePendingShard0Locked()
	s.releaseAllCachedLocked()
	s.shardCount = 0
}

// Snapshot returns the currently active immutable RouteSnapshot, or nil when
// config has not loaded or has failed closed. Callers accessing BinaryShard
// memory concurrently with reloads should use AcquireSnapshot / Release.
func (s *Store) Snapshot() *RouteSnapshot {
	return s.snapshot.Load()
}

// AcquireSnapshot atomically loads and pins the active RouteSnapshot so
// mmap-backed BinaryShards cannot be unmapped until the returned snapshot's
// Release method is called.
func (s *Store) AcquireSnapshot() *RouteSnapshot {
	for {
		snap := s.snapshot.Load()
		if snap == nil {
			return nil
		}
		if pinned := snap.Acquire(); pinned != nil {
			return pinned
		}
	}
}

// HostKeys returns the currently loaded gateway SSH host key signers.
func (s *Store) HostKeys() []ssh.Signer {
	h := s.hostKeys.Load()
	if h == nil {
		return nil
	}
	return h.signers
}

func (s *Store) hostKeysState() *hostKeysHolder {
	return s.hostKeys.Load()
}

// Identity returns the currently loaded backend identity SSH signer.
func (s *Store) Identity() ssh.Signer {
	h := s.identity.Load()
	if h == nil {
		return nil
	}
	return h.signer
}

// IdentityPublicDigest returns the SHA-256 digest of the loaded backend identity
// public key wire encoding, if an identity key is currently active.
func (s *Store) IdentityPublicDigest() ([32]byte, bool) {
	h := s.identity.Load()
	if h == nil || h.signer == nil {
		return [32]byte{}, false
	}
	return h.pubDigest, true
}

// Ready reports whether the data plane has valid route config, host keys, and
// backend identity key loaded and is safe to serve SSH connections.
func (s *Store) Ready() (bool, string) {
	if s.snapshot.Load() == nil {
		if msg := s.lastConfigErr.Load(); msg != nil {
			return false, "route config not ready: " + *msg
		}
		return false, "route config not loaded"
	}
	if h := s.hostKeys.Load(); h == nil || len(h.signers) == 0 {
		if msg := s.lastHostKeyErr.Load(); msg != nil {
			return false, "host keys not ready: " + *msg
		}
		return false, "host keys not loaded"
	}
	if h := s.identity.Load(); h == nil || h.signer == nil {
		if msg := s.lastIdentityErr.Load(); msg != nil {
			return false, "identity key not ready: " + *msg
		}
		return false, "identity key not loaded"
	}
	return true, ""
}

// LoadAll performs an immediate reload of route shards, host keys, and identity key.
func (s *Store) LoadAll() {
	s.ReloadConfig()
	s.ReloadHostKeys()
	s.ReloadIdentity()
	s.syncReadyMetric()
}

// Run monitors route shards and key secrets via event-driven OS directory/file
// notifications (inotify/kqueue) plus a bounded safety resync interval until ctx
// is cancelled.
func (s *Store) Run(ctx context.Context) {
	watcher, err := newDirWatcher([]watchTarget{
		{dir: s.cfg.ConfigDir, mask: watchConfig},
		{dir: s.cfg.HostKeyDir, mask: watchHostKeys},
		{dir: filepath.Dir(s.cfg.IdentityKeyPath), mask: watchIdentity},
	})
	if err != nil {
		s.watcherReadyOnce.Do(func() { close(s.watcherReadyCh) })
		s.cfg.Logger.Warn("Directory watcher unavailable; falling back to periodic resync", "error", err)
		s.runPollingFallback(ctx)
		return
	}
	s.watcherReadyOnce.Do(func() { close(s.watcherReadyCh) })

	runDone := make(chan struct{})
	wakeDone := make(chan struct{})
	go func() {
		defer close(wakeDone)
		select {
		case <-ctx.Done():
			watcher.wake()
		case <-runDone:
		}
	}()
	defer func() {
		close(runDone)
		<-wakeDone
		watcher.Close()
	}()

	resyncEvery := s.resyncInterval()
	nextResync := s.now().Add(resyncEvery)
	for {
		if ctx.Err() != nil {
			return
		}
		waitDur := s.computeWatchWait(nextResync)
		mask, woken, waitErr := watcher.wait(waitDur)
		if woken || ctx.Err() != nil {
			return
		}
		if waitErr != nil {
			s.cfg.Logger.Warn("Directory watcher error; running safety resync", "error", waitErr)
			mask = watchAll
		}
		now := s.now()
		if mask == 0 {
			if !now.Before(nextResync) {
				mask = watchAll
			} else if graceMask := s.activeGraceMask(); graceMask != 0 {
				mask = graceMask
			} else {
				continue
			}
		}
		s.reloadByMask(mask)
		if mask == watchAll || !now.Before(nextResync) {
			nextResync = now.Add(resyncEvery)
		}
	}
}

func (s *Store) reloadByMask(mask watchMask) {
	if mask&watchConfig != 0 {
		s.ReloadConfig()
	}
	if mask&watchHostKeys != 0 {
		s.ReloadHostKeys()
	}
	if mask&watchIdentity != 0 {
		s.ReloadIdentity()
	}
	s.syncReadyMetric()
}

func (s *Store) resyncInterval() time.Duration {
	resync := defaultFallbackResyncInterval
	if s.cfg.ConfigPollInterval > 0 && s.cfg.ConfigPollInterval < resync {
		resync = s.cfg.ConfigPollInterval
	}
	if s.cfg.SecretPollInterval > 0 && s.cfg.SecretPollInterval < resync {
		resync = s.cfg.SecretPollInterval
	}
	return resync
}

func (s *Store) computeWatchWait(nextResync time.Time) time.Duration {
	now := s.now()
	waitDur := max(nextResync.Sub(now), 0)
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	if !s.shardMismatchAt.IsZero() {
		rem := s.cfg.ShardSyncGrace - now.Sub(s.shardMismatchAt)
		if rem <= 0 {
			return time.Millisecond
		}
		if rem < waitDur {
			waitDur = rem
		}
	}
	for _, errAt := range [...]time.Time{s.hostKeyErrAt, s.identityErrAt} {
		if !errAt.IsZero() {
			rem := s.cfg.SecretSyncGrace - now.Sub(errAt)
			if rem <= 0 {
				return time.Millisecond
			}
			if rem < waitDur {
				waitDur = rem
			}
		}
	}
	return waitDur
}

func (s *Store) activeGraceMask() watchMask {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	var mask watchMask
	if !s.shardMismatchAt.IsZero() {
		mask |= watchConfig
	}
	if !s.hostKeyErrAt.IsZero() {
		mask |= watchHostKeys
	}
	if !s.identityErrAt.IsZero() {
		mask |= watchIdentity
	}
	return mask
}

func (s *Store) runPollingFallback(ctx context.Context) {
	cfgDur := s.cfg.ConfigPollInterval
	if cfgDur <= 0 {
		cfgDur = defaultFallbackResyncInterval
	}
	secDur := s.cfg.SecretPollInterval
	if secDur <= 0 {
		secDur = defaultFallbackResyncInterval
	}
	cfgTicker := time.NewTicker(cfgDur)
	secTicker := time.NewTicker(secDur)
	defer cfgTicker.Stop()
	defer secTicker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-cfgTicker.C:
			s.ReloadConfig()
			s.syncReadyMetric()
		case <-secTicker.C:
			s.ReloadHostKeys()
			s.ReloadIdentity()
			s.syncReadyMetric()
		}
	}
}

func (s *Store) syncReadyMetric() {
	if s.cfg.Metrics == nil {
		return
	}
	ready, _ := s.Ready()
	if ready {
		s.cfg.Metrics.ConfigReady.Set(1)
	} else {
		s.cfg.Metrics.ConfigReady.Set(0)
	}
}

func (s *Store) shardPath(idx int) string {
	if idx >= 0 && idx < len(s.shardPaths) {
		return s.shardPaths[idx]
	}
	return filepath.Join(s.cfg.ConfigDir, sshgateway.RouteShardFileName(idx))
}

func (s *Store) ensureShardPathCapacity(targetCount int) {
	if len(s.shardPaths) == targetCount {
		return
	}
	s.shardPaths = make([]string, targetCount)
	for i := range targetCount {
		s.shardPaths[i] = filepath.Join(s.cfg.ConfigDir, sshgateway.RouteShardFileName(i))
	}
}

func (s *Store) ensureScratchCapacity(targetCount int) []*cachedShardEntry {
	if cap(s.scratchShards) < targetCount {
		s.scratchShards = make([]*cachedShardEntry, targetCount)
	} else {
		s.scratchShards = s.scratchShards[:targetCount]
		clear(s.scratchShards)
	}
	return s.scratchShards
}

func (s *Store) releasePendingShard0Locked() {
	if s.pendingShard0 == nil {
		return
	}
	if len(s.cachedShards) == 0 || s.cachedShards[0] != s.pendingShard0 {
		s.pendingShard0.reg.release()
	}
	s.pendingShard0 = nil
}

func (s *Store) releaseAllCachedLocked() {
	for i, entry := range s.cachedShards {
		if entry != nil {
			entry.reg.release()
			s.cachedShards[i] = nil
		}
	}
	s.cachedShards = s.cachedShards[:0]
}

// ReloadConfig incrementally reloads any modified route shards in ConfigDir.
// Supports both zero-copy SSHGWBIN v1 (SSHGWB01 / SSHGWLZ4) via refcounted
// read-only mmap and legacy TSV v1 shards for zero-downtime rolling upgrades.
func (s *Store) ReloadConfig() {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	s.ensureShardPathCapacity(max(len(s.shardPaths), 1))
	shard0, changed0, err := s.readOrReuseShard(0)
	if err != nil {
		s.handleConfigFailure(err, false, nil)
		return
	}

	targetCount := shard0.shardCount
	s.ensureShardPathCapacity(targetCount)
	nextShards := s.ensureScratchCapacity(targetCount)
	nextShards[0] = shard0
	anyChanged := changed0 || targetCount != s.shardCount || s.snapshot.Load() == nil

	for idx := 1; idx < targetCount; idx++ {
		sh, changed, shardErr := s.readOrReuseShard(idx)
		if shardErr != nil {
			if changed0 && s.pendingShard0 != shard0 {
				s.releasePendingShard0Locked()
				s.pendingShard0 = shard0
			}
			s.handleConfigFailure(shardErr, true, nextShards[:idx])
			return
		}
		if sh.shardCount != targetCount {
			if changed0 && s.pendingShard0 != shard0 {
				s.releasePendingShard0Locked()
				s.pendingShard0 = shard0
			}
			sh.reg.release()
			s.handleConfigFailure(
				fmt.Errorf("shard %d reports shardCount=%d, expected %d (sync in progress)",
					idx, sh.shardCount, targetCount),
				true,
				nextShards[:idx],
			)
			return
		}
		if sh.isBinary != shard0.isBinary {
			if changed0 && s.pendingShard0 != shard0 {
				s.releasePendingShard0Locked()
				s.pendingShard0 = shard0
			}
			sh.reg.release()
			s.handleConfigFailure(
				fmt.Errorf("shard %d format differs from shard 0 (rolling upgrade sync in progress)", idx),
				true,
				nextShards[:idx],
			)
			return
		}
		nextShards[idx] = sh
		if changed {
			anyChanged = true
		}
	}

	if !anyChanged {
		s.shardMismatchAt = time.Time{}
		s.releasePendingShard0Locked()
		s.lastConfigErr.Store(nil)
		return
	}

	snap, buildErr := s.buildRouteSnapshot(nextShards)
	if buildErr != nil {
		s.handleConfigFailure(buildErr, true, nextShards)
		return
	}

	s.commitRouteSnapshot(nextShards, snap)
}

func (s *Store) buildRouteSnapshot(shards []*cachedShardEntry) (*RouteSnapshot, error) {
	if len(shards) == 0 {
		return nil, errors.New("empty shard slice")
	}
	if shards[0].isBinary {
		return buildBinaryRouteSnapshot(shards)
	}
	return buildTSVRouteSnapshot(shards)
}

func buildBinaryRouteSnapshot(shards []*cachedShardEntry) (*RouteSnapshot, error) {
	targetCount := len(shards)
	binShards := make([]*sshgateway.BinaryShard, targetCount)
	regions := make([]*mmapRegion, 0, targetCount)
	totalRoutes := 0
	for i, entry := range shards {
		binShards[i] = entry.bin
		totalRoutes += entry.bin.RouteCount()
		if entry.reg != nil {
			entry.reg.retain()
			regions = append(regions, entry.reg)
		}
	}

	crossBin, totalUsers, err := scanBinaryCrossShardAliases(binShards)
	if err != nil {
		for _, reg := range regions {
			reg.release()
		}
		return nil, err
	}

	snap := &RouteSnapshot{
		ShardCount:    targetCount,
		RouteCount:    totalRoutes,
		UserCount:     totalUsers,
		RateLimit:     binShards[0].RateLimitConfig(),
		BinaryShards:  binShards,
		CrossShardBin: crossBin,
		regions:       regions,
	}
	if len(regions) > 0 {
		snap.refs.Store(1)
	}
	return snap, nil
}

func buildTSVRouteSnapshot(shards []*cachedShardEntry) (*RouteSnapshot, error) {
	targetCount := len(shards)
	shardUsers := make([]map[string]*sshgateway.CompiledRoute, targetCount)
	totalRoutes := 0
	totalUsers := 0
	crossCount := 0
	for idx, entry := range shards {
		sh := entry.tsv
		shardUsers[idx] = sh.PrimaryUsers
		totalRoutes += sh.RouteCount
		totalUsers += sh.UserCount
		crossCount += len(sh.CrossShardUsers)
	}

	var crossShardUsers map[string]*sshgateway.CompiledRoute
	if crossCount > 0 {
		crossShardUsers = make(map[string]*sshgateway.CompiledRoute, crossCount)
		for _, entry := range shards {
			for u, r := range entry.tsv.CrossShardUsers {
				primaryIdx := sshgateway.ShardIndexForKey(u, targetCount)
				if _, dupPrimary := shardUsers[primaryIdx][u]; dupPrimary {
					return nil, fmt.Errorf(errFmtDupUsernameAcrossShards, u)
				}
				if _, dupCross := crossShardUsers[u]; dupCross {
					return nil, fmt.Errorf(errFmtDupUsernameAcrossShards, u)
				}
				crossShardUsers[u] = r
			}
		}
	}

	shard0 := shards[0].tsv
	return &RouteSnapshot{
		ShardCount:      targetCount,
		RouteCount:      totalRoutes,
		UserCount:       totalUsers,
		GWAllow:         shard0.GatewayAllowed,
		GWDeny:          shard0.GatewayDenied,
		RateLimit:       shard0.RateLimit,
		ShardUsers:      shardUsers,
		CrossShardUsers: crossShardUsers,
	}, nil
}

func (s *Store) commitRouteSnapshot(nextShards []*cachedShardEntry, snap *RouteSnapshot) {
	targetCount := len(nextShards)
	oldCached := s.cachedShards
	newCached := make([]*cachedShardEntry, targetCount)
	copy(newCached, nextShards)

	oldSnap := s.activeSnap
	s.shardMismatchAt = time.Time{}
	s.pendingShard0 = nil
	s.lastConfigErr.Store(nil)
	s.cachedShards = newCached
	s.shardCount = targetCount
	s.activeSnap = snap
	s.snapshot.Store(snap)

	for _, oldEntry := range oldCached {
		if oldEntry == nil {
			continue
		}
		if oldEntry.shardIdx < len(newCached) && newCached[oldEntry.shardIdx] == oldEntry {
			continue
		}
		oldEntry.reg.release()
	}
	if oldSnap != nil {
		oldSnap.Release()
	}

	if s.cfg.RateLimiter != nil {
		s.cfg.RateLimiter.Configure(snap.RateLimit)
	}
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.ConfigRoutes.Set(float64(snap.RouteCount))
		s.cfg.Metrics.ConfigShards.Set(float64(targetCount))
	}
	s.cfg.Logger.Info("Reloaded gateway route snapshot",
		"shards", targetCount, "routes", snap.RouteCount, "users", snap.UserCount,
		"binary", snap.IsBinary())
	if s.cfg.OnSnapshotChange != nil {
		s.cfg.OnSnapshotChange(snap)
	}
}

func (s *Store) cachedShardAt(idx int) *cachedShardEntry {
	if idx >= 0 && idx < len(s.cachedShards) {
		return s.cachedShards[idx]
	}
	return nil
}

func (s *Store) readOrReuseShard(idx int) (*cachedShardEntry, bool, error) {
	fullPath := s.shardPath(idx)
	prev := s.cachedShardAt(idx)
	stamp, stampOK := statFileStamp(fullPath, "")
	if stampOK && prev != nil && prev.hasStamp && stamp == prev.stamp &&
		isRacilyCleanModTime(stamp.modTimeNano, time.Now().UnixNano()) {
		return prev, false, nil
	}

	f, err := os.Open(fullPath)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()

	// Fast-path peek: read up to 66 bytes into a stack buffer to identify
	// SSHGWBIN v1 / SSHGWLZ4 or TSV v1 revision header.
	var hdr [66]byte
	n, readErr := io.ReadFull(f, hdr[:65])
	if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) && !errors.Is(readErr, io.EOF) {
		return nil, false, readErr
	}
	if n == 65 && hdr[64] == '\r' {
		if m, err2 := io.ReadFull(f, hdr[65:66]); err2 == nil && m == 1 {
			n = 66
		}
	}

	if n >= 8 && sshgateway.IsBinaryShard(hdr[:8]) {
		return s.readOrReuseBinaryShard(idx, f, hdr[:n], prev, stamp, stampOK)
	}
	return s.readOrReuseTSVShard(idx, f, hdr[:n], prev, stamp, stampOK)
}

func (s *Store) readOrReuseBinaryShard(
	idx int,
	f *os.File,
	prefix []byte,
	prev *cachedShardEntry,
	stamp fileStatStamp,
	stampOK bool,
) (*cachedShardEntry, bool, error) {
	info, statErr := f.Stat()
	if statErr != nil {
		return nil, false, statErr
	}
	size := info.Size()
	if size <= 0 || size > maxBinaryShardBytes {
		return nil, false, fmt.Errorf("binary shard %d size %d out of bounds", idx, size)
	}

	if bytes.Equal(prefix[:8], []byte("SSHGWB01")) {
		if size < 64+32 {
			return nil, false, fmt.Errorf("binary shard %d truncated (%d bytes)", idx, size)
		}
		var dig [32]byte
		if _, err := f.ReadAt(dig[:], size-32); err != nil {
			return nil, false, err
		}
		if prev != nil && prev.isBinary && prev.binDigest == dig {
			if stampOK {
				prev.stamp = stamp
				prev.hasStamp = true
			}
			return prev, false, nil
		}
		if idx == 0 && s.pendingShard0 != nil && s.pendingShard0.isBinary && s.pendingShard0.binDigest == dig {
			return s.pendingShard0, true, nil
		}
		reg, err := mmapReadOnlyFile(f, int(size))
		if err != nil {
			return nil, false, err
		}
		return openMappedBinaryEntry(idx, reg, stamp, stampOK)
	}

	// Compressed SSHGWLZ4 envelope: read, decompress, and place into anonymous
	// read-only mmap so active BinaryShards contain zero Go heap pointers.
	if _, err := f.Seek(int64(len(prefix)), io.SeekStart); err != nil {
		return nil, false, err
	}
	envelope, err := readRemainingShardBytes(f, prefix, maxBinaryShardBytes)
	if err != nil {
		return nil, false, err
	}
	raw, err := sshgateway.DecompressShardEnvelope(envelope)
	if err != nil {
		return nil, false, fmt.Errorf("decompress shard %d: %w", idx, err)
	}
	if len(raw) >= 64+32 {
		var dig [32]byte
		copy(dig[:], raw[len(raw)-32:])
		if prev != nil && prev.isBinary && prev.binDigest == dig {
			if stampOK {
				prev.stamp = stamp
				prev.hasStamp = true
			}
			return prev, false, nil
		}
		if idx == 0 && s.pendingShard0 != nil && s.pendingShard0.isBinary && s.pendingShard0.binDigest == dig {
			return s.pendingShard0, true, nil
		}
	}
	reg, err := mmapAnonReadOnly(raw)
	if err != nil {
		return nil, false, err
	}
	return openMappedBinaryEntry(idx, reg, stamp, stampOK)
}

func openMappedBinaryEntry(
	idx int,
	reg *mmapRegion,
	stamp fileStatStamp,
	stampOK bool,
) (*cachedShardEntry, bool, error) {
	bin, err := sshgateway.OpenBinaryShard(reg.data)
	if err != nil {
		reg.release()
		return nil, false, fmt.Errorf("open binary shard %d: %w", idx, err)
	}
	if bin.ShardIndex() != idx {
		reg.release()
		return nil, false, fmt.Errorf("binary shard index mismatch: file %d reports index %d", idx, bin.ShardIndex())
	}
	return &cachedShardEntry{
		shardIdx:   idx,
		shardCount: bin.ShardCount(),
		isBinary:   true,
		binDigest:  bin.Digest(),
		bin:        bin,
		reg:        reg,
		stamp:      stamp,
		hasStamp:   stampOK,
	}, true, nil
}

func (s *Store) readOrReuseTSVShard(
	idx int,
	f *os.File,
	prefix []byte,
	prev *cachedShardEntry,
	stamp fileStatStamp,
	stampOK bool,
) (*cachedShardEntry, bool, error) {
	revLine, _, hasNL := bytes.Cut(prefix, []byte{'\n'})
	if !hasNL {
		return nil, false, fmt.Errorf("shard %d revision: missing revision header newline", idx)
	}
	revBytes := bytes.TrimSuffix(revLine, []byte{'\r'})
	if len(revBytes) != 64 {
		return nil, false, fmt.Errorf("shard %d revision: malformed revision header", idx)
	}

	if prev != nil && !prev.isBinary && prev.tsvRev == string(revBytes) {
		if stampOK {
			prev.stamp = stamp
			prev.hasStamp = true
		}
		return prev, false, nil
	}
	if idx == 0 && s.pendingShard0 != nil && !s.pendingShard0.isBinary && s.pendingShard0.tsvRev == string(revBytes) {
		return s.pendingShard0, true, nil
	}

	data, err := readRemainingShardBytes(f, prefix, maxShardFileBytes)
	if err != nil {
		return nil, false, err
	}
	compiled, err := sshgateway.CompileShard(data, idx)
	if err != nil {
		return nil, false, err
	}
	return &cachedShardEntry{
		shardIdx:   idx,
		shardCount: compiled.ShardCount,
		tsvRev:     compiled.Revision,
		tsv:        compiled,
		stamp:      stamp,
		hasStamp:   stampOK,
	}, true, nil
}

func readRemainingShardBytes(f *os.File, prefix []byte, maxBytes int64) ([]byte, error) {
	info, statErr := f.Stat()
	if statErr == nil && info.Size() >= int64(len(prefix)) && info.Size() <= maxBytes {
		size := int(info.Size())
		buf := make([]byte, size)
		copy(buf, prefix)
		n, err := io.ReadFull(f, buf[len(prefix):])
		if err == nil {
			var extra [1]byte
			if m, eofErr := f.Read(extra[:]); m == 0 && errors.Is(eofErr, io.EOF) {
				return buf, nil
			} else if m > 0 {
				rest, rErr := io.ReadAll(io.LimitReader(f, maxBytes))
				if rErr != nil {
					return nil, rErr
				}
				buf = append(buf, extra[0])
				return append(buf, rest...), nil
			}
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return buf[:len(prefix)+n], nil
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
	}
	rest, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(prefix)+len(rest))
	copy(out, prefix)
	copy(out[len(prefix):], rest)
	return out, nil
}

func (s *Store) releaseStagedEntriesLocked(staged []*cachedShardEntry) {
	for _, entry := range staged {
		if entry == nil || entry == s.pendingShard0 || entry == s.cachedShardAt(entry.shardIdx) {
			continue
		}
		entry.reg.release()
	}
}

func (s *Store) handleConfigFailure(err error, allowGrace bool, staged []*cachedShardEntry) {
	s.releaseStagedEntriesLocked(staged)

	if s.cfg.Metrics != nil {
		s.cfg.Metrics.ConfigReloadErrors.Inc()
	}
	msg := err.Error()
	s.lastConfigErr.Store(&msg)

	if allowGrace && s.snapshot.Load() != nil {
		now := s.now()
		if s.shardMismatchAt.IsZero() {
			s.shardMismatchAt = now
			s.cfg.Logger.Warn("Transient shard sync skew; preserving last-known-good snapshot", "error", err)
			return
		}
		if now.Sub(s.shardMismatchAt) < s.cfg.ShardSyncGrace {
			return
		}
	}

	s.cfg.Logger.Error("Route config load failed; failing closed", "error", err)
	s.snapshot.Store(nil)
	if s.activeSnap != nil {
		s.activeSnap.Release()
		s.activeSnap = nil
	}
	s.releasePendingShard0Locked()
	s.releaseAllCachedLocked()
	s.shardCount = 0
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.ConfigRoutes.Set(0)
		s.cfg.Metrics.ConfigShards.Set(0)
	}
	if s.cfg.OnSnapshotChange != nil {
		s.cfg.OnSnapshotChange(nil)
	}
}

func isRacilyCleanModTime(modTimeNano, realNowNano int64) bool {
	diff := realNowNano - modTimeNano
	return diff >= int64(statRacilyCleanThreshold)
}

func stampsCleanlyMatch(prev, cur []fileStatStamp, realNowNano int64) bool {
	if len(prev) == 0 || len(prev) != len(cur) {
		return false
	}
	for i := range cur {
		if prev[i] != cur[i] || !isRacilyCleanModTime(cur[i].modTimeNano, realNowNano) {
			return false
		}
	}
	return true
}

// ReloadHostKeys scans HostKeyDir for ssh_host_* private keys (ignoring *.pub
// companion files) and atomically swaps the active ssh.Signer list and
// pre-built ssh.ServerConfig template when files change.
func (s *Store) ReloadHostKeys() {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	entries, err := os.ReadDir(s.cfg.HostKeyDir)
	if err != nil {
		s.failHostKeys(fmt.Errorf("read host key dir: %w", err), true)
		return
	}
	stamps := make([]fileStatStamp, 0, len(entries))
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, hostKeyFilePrefix) ||
			strings.HasPrefix(name, ".") ||
			strings.HasSuffix(name, ".pub") {
			continue
		}
		fullPath := filepath.Join(s.cfg.HostKeyDir, name)
		stamp, ok := statFileStamp(fullPath, name)
		if !ok {
			continue
		}
		info, statErr := os.Stat(fullPath)
		if statErr != nil || info.IsDir() {
			continue
		}
		stamps = append(stamps, stamp)
	}
	slices.SortFunc(stamps, func(a, b fileStatStamp) int {
		return strings.Compare(a.name, b.name)
	})
	if len(stamps) == 0 {
		s.failHostKeys(errors.New("no ssh_host_* private key files found in host key directory"), true)
		return
	}

	if cur := s.hostKeys.Load(); cur != nil && stampsCleanlyMatch(s.hostKeyStamps, stamps, time.Now().UnixNano()) {
		s.hostKeyErrAt = time.Time{}
		s.lastHostKeyErr.Store(nil)
		return
	}

	signers := make([]ssh.Signer, 0, len(stamps))
	digester := sha256.New()
	for _, st := range stamps {
		fullPath := filepath.Join(s.cfg.HostKeyDir, st.name)
		raw, rErr := readBoundedKeyFile(fullPath)
		if rErr != nil {
			s.failHostKeys(fmt.Errorf("read host key %s: %w", st.name, rErr), true)
			return
		}
		if len(raw) == 0 || len(raw) > sshgateway.MaxPrivateKeyPEMBytes {
			s.failHostKeys(fmt.Errorf("invalid host key %s PEM size", st.name), false)
			return
		}
		signer, pErr := sshgateway.ParsePrivateKey(raw)
		if pErr != nil {
			s.failHostKeys(fmt.Errorf("parse host key %s: %w", st.name, pErr), false)
			return
		}
		signers = append(signers, restrictHostKeySigner(signer))
		_, _ = digester.Write([]byte(st.name))
		_, _ = digester.Write([]byte{0})
		_, _ = digester.Write(raw)
	}

	var dig [32]byte
	copy(dig[:], digester.Sum(nil))
	if cur := s.hostKeys.Load(); cur != nil && cur.digest == dig {
		s.hostKeyStamps = stamps
		s.hostKeyErrAt = time.Time{}
		s.lastHostKeyErr.Store(nil)
		return
	}

	var baseCfg ssh.ServerConfig
	baseCfg.ServerVersion = proxySSHVersion
	baseCfg.MaxAuthTries = defaultMaxAuthTries
	applyHardenedServerCrypto(&baseCfg)
	for _, signer := range signers {
		baseCfg.AddHostKey(signer)
	}

	s.hostKeys.Store(&hostKeysHolder{
		digest:  dig,
		signers: signers,
		baseCfg: baseCfg,
	})
	s.hostKeyStamps = stamps
	s.hostKeyErrAt = time.Time{}
	s.lastHostKeyErr.Store(nil)
	s.cfg.Logger.Info("Loaded gateway host keys", "count", len(signers))
}

func (s *Store) failHostKeys(err error, transient bool) {
	msg := err.Error()
	s.lastHostKeyErr.Store(&msg)

	if transient && s.hostKeys.Load() != nil {
		now := s.now()
		if s.hostKeyErrAt.IsZero() {
			s.hostKeyErrAt = now
			s.cfg.Logger.Warn("Transient host key read error; preserving active host keys", "error", err)
			return
		}
		if now.Sub(s.hostKeyErrAt) < s.cfg.SecretSyncGrace {
			return
		}
	}

	s.hostKeyStamps = nil
	s.hostKeys.Store(nil)
	s.cfg.Logger.Error("Gateway host key load failed; failing closed", "error", err)
}

// ReloadIdentity reads and parses the backend identity private key in a single
// pass, swapping the active ssh.Signer atomically on rotation with zero restart.
func (s *Store) ReloadIdentity() {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	stamp, ok := statFileStamp(s.cfg.IdentityKeyPath, s.cfg.IdentityKeyPath)
	if !ok {
		_, statErr := os.Stat(s.cfg.IdentityKeyPath)
		if statErr == nil {
			statErr = errors.New("stat identity key failed")
		}
		s.failIdentity(fmt.Errorf("stat identity key: %w", statErr), true)
		return
	}
	if cur := s.identity.Load(); cur != nil && s.hasIdentityStamp &&
		stamp == s.identityStamp && isRacilyCleanModTime(stamp.modTimeNano, time.Now().UnixNano()) {
		s.identityErrAt = time.Time{}
		s.lastIdentityErr.Store(nil)
		return
	}

	if stamp.size <= 0 || stamp.size > sshgateway.MaxPrivateKeyPEMBytes {
		s.failIdentity(errors.New("invalid identity key PEM data"), false)
		return
	}
	raw, err := readBoundedKeyFile(s.cfg.IdentityKeyPath)
	if err != nil {
		s.failIdentity(fmt.Errorf("read identity key: %w", err), true)
		return
	}
	if len(raw) == 0 || len(raw) > sshgateway.MaxPrivateKeyPEMBytes ||
		!bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN ")) ||
		!bytes.Contains(raw, []byte("PRIVATE KEY-----")) {
		s.failIdentity(errors.New("invalid identity key PEM data"), false)
		return
	}
	dig := sha256.Sum256(raw)
	if cur := s.identity.Load(); cur != nil && cur.digest == dig {
		s.identityStamp = stamp
		s.hasIdentityStamp = true
		s.identityErrAt = time.Time{}
		s.lastIdentityErr.Store(nil)
		return
	}
	signer, err := sshgateway.ParsePrivateKey(raw)
	if err != nil {
		s.failIdentity(fmt.Errorf("parse identity key: %w", err), false)
		return
	}
	signer = restrictHostKeySigner(signer)
	pubDig := sha256.Sum256(signer.PublicKey().Marshal())
	prev := s.identity.Load()
	s.identity.Store(&identityHolder{digest: dig, pubDigest: pubDig, signer: signer})
	s.identityStamp = stamp
	s.hasIdentityStamp = true
	s.identityErrAt = time.Time{}
	s.lastIdentityErr.Store(nil)
	s.cfg.Logger.Info("Loaded gateway identity key",
		"fingerprint", sshgateway.FingerprintSHA256(signer.PublicKey()))

	if s.cfg.OnIdentityChange != nil && (prev == nil || prev.pubDigest != pubDig) {
		s.cfg.OnIdentityChange(pubDig, true)
	}
}

func (s *Store) failIdentity(err error, transient bool) {
	msg := err.Error()
	s.lastIdentityErr.Store(&msg)

	if transient && s.identity.Load() != nil {
		now := s.now()
		if s.identityErrAt.IsZero() {
			s.identityErrAt = now
			s.cfg.Logger.Warn("Transient identity key read error; preserving active identity key", "error", err)
			return
		}
		if now.Sub(s.identityErrAt) < s.cfg.SecretSyncGrace {
			return
		}
	}

	hadIdentity := s.identity.Load() != nil
	s.hasIdentityStamp = false
	s.identity.Store(nil)
	s.cfg.Logger.Error("Gateway identity key load failed; failing closed", "error", err)
	if hadIdentity && s.cfg.OnIdentityChange != nil {
		s.cfg.OnIdentityChange([32]byte{}, false)
	}
}

func readBoundedKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, sshgateway.MaxPrivateKeyPEMBytes+1))
}
