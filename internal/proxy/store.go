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
	defaultConfigPollInterval   = time.Second
	defaultSecretPollInterval   = 2 * time.Second
	defaultShardSyncGraceWindow = 90 * time.Second
	defaultSecretSyncGrace      = 15 * time.Second
	statRacilyCleanThreshold    = 2 * time.Second
	hostKeyFilePrefix           = "ssh_host_"
	maxShardFileBytes           = 4 * 1024 * 1024
)

// RouteSnapshot is an immutable, lock-free snapshot of all compiled gateway
// routes, gateway-level CIDR ACLs, and rate-limit configuration.
type RouteSnapshot struct {
	ShardCount      int
	RouteCount      int
	UserCount       int
	GWAllow         sshgateway.CIDRSet
	GWDeny          sshgateway.CIDRSet
	RateLimit       *sshgateway.CompiledRateLimit
	ShardUsers      []map[string]*sshgateway.CompiledRoute
	CrossShardUsers map[string]*sshgateway.CompiledRoute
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

type hostKeysHolder struct {
	digest  [32]byte
	signers []ssh.Signer
	baseCfg ssh.ServerConfig
}

type identityHolder struct {
	digest [32]byte
	signer ssh.Signer
}

type fileStatStamp struct {
	name        string
	size        int64
	modTimeNano int64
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
}

// Store continuously hot-reloads sharded route files ("routes-00..31.dat"),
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
	cachedShards     map[int]*sshgateway.CompiledShard
	pendingShard0    *sshgateway.CompiledShard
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
}

// NewStore creates a Store ready for LoadAll / Run.
func NewStore(cfg StoreConfig) *Store {
	if cfg.ConfigPollInterval <= 0 {
		cfg.ConfigPollInterval = defaultConfigPollInterval
	}
	if cfg.SecretPollInterval <= 0 {
		cfg.SecretPollInterval = defaultSecretPollInterval
	}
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
	return &Store{
		cfg:          cfg,
		cachedShards: make(map[int]*sshgateway.CompiledShard),
	}
}

// Snapshot returns the currently active immutable RouteSnapshot, or nil when
// config has not loaded or has failed closed.
func (s *Store) Snapshot() *RouteSnapshot {
	return s.snapshot.Load()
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

// Run polls route shards and key secrets until ctx is cancelled.
func (s *Store) Run(ctx context.Context) {
	cfgTicker := time.NewTicker(s.cfg.ConfigPollInterval)
	secTicker := time.NewTicker(s.cfg.SecretPollInterval)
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

// ReloadConfig incrementally reloads any modified route shards in ConfigDir
// using a 65-byte revision header peek (zero heap allocations for unchanged
// shards) and O(N/S) per-shard map reuse. Cross-shard duplicate usernames fail
// closed, and transient shard-count skew preserves LKG up to ShardSyncGrace.
func (s *Store) ReloadConfig() {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	shard0, changed0, err := s.readOrReuseShard(0)
	if err != nil {
		s.handleConfigFailure(err, false)
		return
	}

	targetCount := shard0.ShardCount
	nextShards := make(map[int]*sshgateway.CompiledShard, targetCount)
	nextShards[0] = shard0
	anyChanged := changed0 || targetCount != s.shardCount || s.snapshot.Load() == nil

	for idx := 1; idx < targetCount; idx++ {
		sh, changed, shardErr := s.readOrReuseShard(idx)
		if shardErr != nil {
			// Cache changed shard 0 while waiting for sibling shards to sync.
			if changed0 {
				s.pendingShard0 = shard0
			}
			s.handleConfigFailure(shardErr, true)
			return
		}
		if sh.ShardCount != targetCount {
			if changed0 {
				s.pendingShard0 = shard0
			}
			s.handleConfigFailure(
				fmt.Errorf("shard %d reports shardCount=%d, expected %d (sync in progress)",
					idx, sh.ShardCount, targetCount),
				true,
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
		s.pendingShard0 = nil
		s.lastConfigErr.Store(nil)
		return
	}

	shardUsers := make([]map[string]*sshgateway.CompiledRoute, targetCount)
	totalRoutes := 0
	totalUsers := 0
	crossCount := 0
	for idx := range targetCount {
		sh := nextShards[idx]
		shardUsers[idx] = sh.PrimaryUsers
		totalRoutes += sh.RouteCount
		totalUsers += sh.UserCount
		crossCount += len(sh.CrossShardUsers)
	}

	// PrimaryUsers across distinct shards are mathematically disjoint by
	// ShardIndexForKey, so cross-shard duplicate usernames can only appear
	// when a shard holds CrossShardUsers entries.
	var crossShardUsers map[string]*sshgateway.CompiledRoute
	if crossCount > 0 {
		crossShardUsers = make(map[string]*sshgateway.CompiledRoute, crossCount)
		for idx := range targetCount {
			for u, r := range nextShards[idx].CrossShardUsers {
				primaryIdx := sshgateway.ShardIndexForKey(u, targetCount)
				if _, dupPrimary := shardUsers[primaryIdx][u]; dupPrimary {
					s.handleConfigFailure(fmt.Errorf("duplicate username %q across route shards", u), true)
					return
				}
				if _, dupCross := crossShardUsers[u]; dupCross {
					s.handleConfigFailure(fmt.Errorf("duplicate username %q across route shards", u), true)
					return
				}
				crossShardUsers[u] = r
			}
		}
	}

	snap := &RouteSnapshot{
		ShardCount:      targetCount,
		RouteCount:      totalRoutes,
		UserCount:       totalUsers,
		GWAllow:         shard0.GatewayAllowed,
		GWDeny:          shard0.GatewayDenied,
		RateLimit:       shard0.RateLimit,
		ShardUsers:      shardUsers,
		CrossShardUsers: crossShardUsers,
	}
	s.shardMismatchAt = time.Time{}
	s.pendingShard0 = nil
	s.lastConfigErr.Store(nil)
	s.cachedShards = nextShards
	s.shardCount = targetCount
	s.snapshot.Store(snap)
	if s.cfg.RateLimiter != nil {
		s.cfg.RateLimiter.Configure(snap.RateLimit)
	}
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.ConfigRoutes.Set(float64(totalRoutes))
		s.cfg.Metrics.ConfigShards.Set(float64(targetCount))
	}
	s.cfg.Logger.Info("Reloaded gateway route snapshot",
		"shards", targetCount, "routes", totalRoutes, "users", totalUsers)
	if s.cfg.OnSnapshotChange != nil {
		s.cfg.OnSnapshotChange(snap)
	}
}

func (s *Store) readOrReuseShard(idx int) (*sshgateway.CompiledShard, bool, error) {
	path := filepath.Join(s.cfg.ConfigDir, sshgateway.RouteShardFileName(idx))
	f, err := os.Open(path)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = f.Close() }()

	// Fast-path: read only the 65-byte revision header into a stack buffer.
	var hdr [66]byte
	n, readErr := io.ReadFull(f, hdr[:65])
	if readErr != nil && !errors.Is(readErr, io.ErrUnexpectedEOF) {
		return nil, false, readErr
	}
	if n == 65 && hdr[64] == '\r' {
		if m, err2 := io.ReadFull(f, hdr[65:66]); err2 == nil && m == 1 {
			n = 66
		}
	}

	revLine, _, hasNL := bytes.Cut(hdr[:n], []byte{'\n'})
	if !hasNL {
		return nil, false, fmt.Errorf("shard %d revision: missing revision header newline", idx)
	}
	revBytes := bytes.TrimSuffix(revLine, []byte{'\r'})
	if len(revBytes) != 64 {
		return nil, false, fmt.Errorf("shard %d revision: malformed revision header", idx)
	}

	if prev, ok := s.cachedShards[idx]; ok && prev.Revision == string(revBytes) {
		return prev, false, nil
	}
	if idx == 0 && s.pendingShard0 != nil && s.pendingShard0.Revision == string(revBytes) {
		return s.pendingShard0, true, nil
	}

	// Revision changed: read remainder of the file and compile shard.
	data, err := readRemainingShardBytes(f, hdr[:n])
	if err != nil {
		return nil, false, err
	}
	compiled, err := sshgateway.CompileShard(data, idx)
	if err != nil {
		return nil, false, err
	}
	return compiled, true, nil
}

func readRemainingShardBytes(f *os.File, prefix []byte) ([]byte, error) {
	info, statErr := f.Stat()
	if statErr == nil && info.Size() >= int64(len(prefix)) && info.Size() <= maxShardFileBytes {
		size := int(info.Size())
		buf := make([]byte, size)
		copy(buf, prefix)
		n, err := io.ReadFull(f, buf[len(prefix):])
		if err == nil {
			// Verify no extra bytes were appended concurrently.
			var extra [1]byte
			if m, eofErr := f.Read(extra[:]); m == 0 && errors.Is(eofErr, io.EOF) {
				return buf, nil
			} else if m > 0 {
				rest, rErr := io.ReadAll(io.LimitReader(f, maxShardFileBytes))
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
	rest, err := io.ReadAll(io.LimitReader(f, maxShardFileBytes))
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(prefix)+len(rest))
	copy(out, prefix)
	copy(out[len(prefix):], rest)
	return out, nil
}

func (s *Store) handleConfigFailure(err error, allowGrace bool) {
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.ConfigReloadErrors.Inc()
	}
	msg := err.Error()
	s.lastConfigErr.Store(&msg)

	if allowGrace && s.snapshot.Load() != nil {
		now := s.cfg.Now()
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
	s.cachedShards = make(map[int]*sshgateway.CompiledShard)
	s.pendingShard0 = nil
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
		info, statErr := os.Stat(fullPath)
		if statErr != nil || info.IsDir() {
			continue
		}
		stamps = append(stamps, fileStatStamp{
			name:        name,
			size:        info.Size(),
			modTimeNano: info.ModTime().UnixNano(),
		})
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

	hasher := sha256.New()
	rawKeys := make([][]byte, 0, len(stamps))
	for _, st := range stamps {
		if st.size <= 0 || st.size > sshgateway.MaxPrivateKeyPEMBytes {
			s.failHostKeys(fmt.Errorf("host key %q has invalid size %d", st.name, st.size), false)
			return
		}
		raw, readErr := readBoundedKeyFile(filepath.Join(s.cfg.HostKeyDir, st.name))
		if readErr != nil {
			s.failHostKeys(fmt.Errorf("read host key %q: %w", st.name, readErr), true)
			return
		}
		if len(raw) == 0 || len(raw) > sshgateway.MaxPrivateKeyPEMBytes {
			s.failHostKeys(fmt.Errorf("host key %q has invalid size %d", st.name, len(raw)), false)
			return
		}
		_, _ = hasher.Write([]byte(st.name))
		_, _ = hasher.Write([]byte{0})
		_, _ = hasher.Write(raw)
		_, _ = hasher.Write([]byte{0})
		rawKeys = append(rawKeys, raw)
	}
	var dig [32]byte
	hasher.Sum(dig[:0])

	if cur := s.hostKeys.Load(); cur != nil && cur.digest == dig {
		s.hostKeyStamps = stamps
		s.hostKeyErrAt = time.Time{}
		s.lastHostKeyErr.Store(nil)
		return
	}

	signers := make([]ssh.Signer, 0, len(rawKeys))
	seenAlgo := make(map[string]struct{}, len(rawKeys))
	baseCfg := ssh.ServerConfig{
		ServerVersion: proxySSHVersion,
		MaxAuthTries:  defaultMaxAuthTries,
	}
	baseCfg.SetDefaults()
	// Apply hardened crypto algorithms after SetDefaults so weak defaults are never restored.
	applyHardenedServerCrypto(&baseCfg)

	for i, raw := range rawKeys {
		signer, parseErr := sshgateway.ParsePrivateKey(raw)
		if parseErr != nil {
			s.failHostKeys(fmt.Errorf("parse host key %q: %w", stamps[i].name, parseErr), false)
			return
		}
		algo := signer.PublicKey().Type()
		if _, dup := seenAlgo[algo]; dup {
			s.failHostKeys(fmt.Errorf("duplicate host key algorithm %q in %q", algo, stamps[i].name), false)
			return
		}
		seenAlgo[algo] = struct{}{}
		signer = restrictHostKeySigner(signer)
		signers = append(signers, signer)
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
	s.cfg.Logger.Info("Loaded gateway SSH host keys", "count", len(signers))
}

func (s *Store) failHostKeys(err error, transient bool) {
	msg := err.Error()
	s.lastHostKeyErr.Store(&msg)

	if transient && s.hostKeys.Load() != nil {
		now := s.cfg.Now()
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

	info, statErr := os.Stat(s.cfg.IdentityKeyPath)
	if statErr != nil {
		s.failIdentity(fmt.Errorf("stat identity key: %w", statErr), true)
		return
	}
	stamp := fileStatStamp{
		name:        s.cfg.IdentityKeyPath,
		size:        info.Size(),
		modTimeNano: info.ModTime().UnixNano(),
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
	s.identity.Store(&identityHolder{digest: dig, signer: signer})
	s.identityStamp = stamp
	s.hasIdentityStamp = true
	s.identityErrAt = time.Time{}
	s.lastIdentityErr.Store(nil)
	s.cfg.Logger.Info("Loaded gateway identity key",
		"fingerprint", sshgateway.FingerprintSHA256(signer.PublicKey()))
}

func (s *Store) failIdentity(err error, transient bool) {
	msg := err.Error()
	s.lastIdentityErr.Store(&msg)

	if transient && s.identity.Load() != nil {
		now := s.cfg.Now()
		if s.identityErrAt.IsZero() {
			s.identityErrAt = now
			s.cfg.Logger.Warn("Transient identity key read error; preserving active identity key", "error", err)
			return
		}
		if now.Sub(s.identityErrAt) < s.cfg.SecretSyncGrace {
			return
		}
	}

	s.hasIdentityStamp = false
	s.identity.Store(nil)
	s.cfg.Logger.Error("Gateway identity key load failed; failing closed", "error", err)
}

func readBoundedKeyFile(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return io.ReadAll(io.LimitReader(f, sshgateway.MaxPrivateKeyPEMBytes+1))
}
