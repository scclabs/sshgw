package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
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
	hostKeyFilePrefix           = "ssh_host_"
)

// RouteSnapshot is an immutable, lock-free snapshot of all compiled gateway
// routes, gateway-level CIDR ACLs, and rate-limit configuration.
type RouteSnapshot struct {
	ShardCount int
	RouteCount int
	GWAllow    []netip.Prefix
	GWDeny     []netip.Prefix
	RateLimit  *sshgateway.ParsedRateLimit
	Users      map[string]*sshgateway.ParsedRoute
}

type hostKeysHolder struct {
	digest  [32]byte
	signers []ssh.Signer
}

type identityHolder struct {
	digest [32]byte
	signer ssh.Signer
}

// StoreConfig configures file paths and reload behavior for the hot-reloading Store.
type StoreConfig struct {
	ConfigDir          string
	HostKeyDir         string
	IdentityKeyPath    string
	ConfigPollInterval time.Duration
	SecretPollInterval time.Duration
	ShardSyncGrace     time.Duration
	RateLimiter        *RateLimiter
	Metrics            *Metrics
	Logger             *slog.Logger
	Now                func() time.Time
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

	// Reload loop state (guarded by reloadMu so ReloadOnce is also safe in tests).
	reloadMu        sync.Mutex
	cachedShards    map[int]*sshgateway.ParsedShard
	shardCount      int
	shardMismatchAt time.Time
	lastConfigErr   atomic.Pointer[string]
	lastIdentityErr atomic.Pointer[string]
	lastHostKeyErr  atomic.Pointer[string]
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
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Store{
		cfg:          cfg,
		cachedShards: make(map[int]*sshgateway.ParsedShard),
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

// ReloadConfig incrementally reloads any modified route shards in ConfigDir.
// During multi-ConfigMap shard-count transitions, transient missing or
// mismatched-shardCount shards preserve the last-known-good snapshot up to
// ShardSyncGrace before failing closed.
func (s *Store) ReloadConfig() {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	shard0, changed0, err := s.readOrReuseShard(0)
	if err != nil {
		s.handleConfigFailure(err, false)
		return
	}

	targetCount := shard0.ShardCount
	nextShards := make(map[int]*sshgateway.ParsedShard, targetCount)
	nextShards[0] = shard0
	anyChanged := changed0 || targetCount != s.shardCount || s.snapshot.Load() == nil

	for idx := 1; idx < targetCount; idx++ {
		sh, changed, shardErr := s.readOrReuseShard(idx)
		if shardErr != nil {
			// Transient kubelet sync skew when scaling shards: preserve LKG within grace window.
			s.handleConfigFailure(shardErr, true)
			return
		}
		if sh.ShardCount != targetCount {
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

	s.shardMismatchAt = time.Time{}
	s.lastConfigErr.Store(nil)
	if !anyChanged {
		return
	}

	totalRoutes := 0
	for idx := range targetCount {
		totalRoutes += len(nextShards[idx].Routes)
	}
	users := make(map[string]*sshgateway.ParsedRoute, totalRoutes)
	for idx := range targetCount {
		for _, r := range nextShards[idx].Routes {
			for _, u := range r.Usernames {
				users[u] = r
			}
		}
	}

	snap := &RouteSnapshot{
		ShardCount: targetCount,
		RouteCount: totalRoutes,
		GWAllow:    shard0.GatewayAllowed,
		GWDeny:     shard0.GatewayDenied,
		RateLimit:  shard0.RateLimit,
		Users:      users,
	}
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
		"shards", targetCount, "routes", totalRoutes, "users", len(users))
}

func (s *Store) readOrReuseShard(idx int) (*sshgateway.ParsedShard, bool, error) {
	path := filepath.Join(s.cfg.ConfigDir, sshgateway.RouteShardFileName(idx))
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, false, err
	}
	rev, err := sshgateway.ReadShardRevision(data)
	if err != nil {
		return nil, false, fmt.Errorf("shard %d revision: %w", idx, err)
	}
	if prev, ok := s.cachedShards[idx]; ok && prev.Revision == rev {
		return prev, false, nil
	}
	parsed, err := sshgateway.ParseShard(data, idx)
	if err != nil {
		return nil, false, err
	}
	return parsed, true, nil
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
	s.cachedShards = make(map[int]*sshgateway.ParsedShard)
	s.shardCount = 0
	if s.cfg.Metrics != nil {
		s.cfg.Metrics.ConfigRoutes.Set(0)
		s.cfg.Metrics.ConfigShards.Set(0)
	}
}

// ReloadHostKeys scans HostKeyDir for ssh_host_* private keys and atomically
// swaps the active ssh.Signer list when files change.
func (s *Store) ReloadHostKeys() {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	entries, err := os.ReadDir(s.cfg.HostKeyDir)
	if err != nil {
		s.failHostKeys(fmt.Errorf("read host key dir: %w", err))
		return
	}
	var files []string
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, hostKeyFilePrefix) || strings.HasPrefix(name, ".") {
			continue
		}
		fullPath := filepath.Join(s.cfg.HostKeyDir, name)
		info, statErr := os.Stat(fullPath)
		if statErr != nil || info.IsDir() {
			continue
		}
		files = append(files, name)
	}
	slices.Sort(files)
	if len(files) == 0 {
		s.failHostKeys(errors.New("no ssh_host_* files found in host key directory"))
		return
	}

	hasher := sha256.New()
	rawKeys := make([][]byte, 0, len(files))
	for _, name := range files {
		raw, readErr := os.ReadFile(filepath.Join(s.cfg.HostKeyDir, name))
		if readErr != nil {
			s.failHostKeys(fmt.Errorf("read host key %q: %w", name, readErr))
			return
		}
		if len(raw) == 0 || len(raw) > sshgateway.MaxPrivateKeyPEMBytes {
			s.failHostKeys(fmt.Errorf("host key %q has invalid size %d", name, len(raw)))
			return
		}
		_, _ = hasher.Write([]byte(name))
		_, _ = hasher.Write([]byte{0})
		_, _ = hasher.Write(raw)
		_, _ = hasher.Write([]byte{0})
		rawKeys = append(rawKeys, raw)
	}
	var dig [32]byte
	hasher.Sum(dig[:0])

	if cur := s.hostKeys.Load(); cur != nil && cur.digest == dig {
		s.lastHostKeyErr.Store(nil)
		return
	}

	signers := make([]ssh.Signer, 0, len(rawKeys))
	seenAlgo := make(map[string]struct{}, len(rawKeys))
	for i, raw := range rawKeys {
		if _, valErr := sshgateway.PublicKeyOf(raw); valErr != nil {
			s.failHostKeys(fmt.Errorf("validate host key %q: %w", files[i], valErr))
			return
		}
		signer, parseErr := ssh.ParsePrivateKey(raw)
		if parseErr != nil {
			s.failHostKeys(fmt.Errorf("parse host key %q: %w", files[i], parseErr))
			return
		}
		algo := signer.PublicKey().Type()
		if _, dup := seenAlgo[algo]; dup {
			s.failHostKeys(fmt.Errorf("duplicate host key algorithm %q in %q", algo, files[i]))
			return
		}
		seenAlgo[algo] = struct{}{}
		signers = append(signers, signer)
	}

	s.hostKeys.Store(&hostKeysHolder{digest: dig, signers: signers})
	s.lastHostKeyErr.Store(nil)
	s.cfg.Logger.Info("Loaded gateway SSH host keys", "count", len(signers))
}

func (s *Store) failHostKeys(err error) {
	msg := err.Error()
	s.lastHostKeyErr.Store(&msg)
	s.hostKeys.Store(nil)
	s.cfg.Logger.Error("Gateway host key load failed; failing closed", "error", err)
}

// ReloadIdentity reads and pre-parses the backend identity private key, swapping
// the active ssh.Signer atomically on rotation with zero Pod restart.
func (s *Store) ReloadIdentity() {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()

	raw, err := os.ReadFile(s.cfg.IdentityKeyPath)
	if err != nil {
		s.failIdentity(fmt.Errorf("read identity key: %w", err))
		return
	}
	if len(raw) == 0 || len(raw) > sshgateway.MaxPrivateKeyPEMBytes ||
		!bytes.Contains(raw, []byte("-----BEGIN ")) ||
		!bytes.Contains(raw, []byte("PRIVATE KEY-----")) {
		s.failIdentity(errors.New("invalid identity key PEM data"))
		return
	}
	dig := sha256.Sum256(raw)
	if cur := s.identity.Load(); cur != nil && cur.digest == dig {
		s.lastIdentityErr.Store(nil)
		return
	}
	if _, valErr := sshgateway.PublicKeyOf(raw); valErr != nil {
		s.failIdentity(fmt.Errorf("validate identity key: %w", valErr))
		return
	}
	signer, err := ssh.ParsePrivateKey(raw)
	if err != nil {
		s.failIdentity(fmt.Errorf("parse identity key: %w", err))
		return
	}
	s.identity.Store(&identityHolder{digest: dig, signer: signer})
	s.lastIdentityErr.Store(nil)
	s.cfg.Logger.Info("Loaded gateway identity key",
		"fingerprint", sshgateway.FingerprintSHA256(signer.PublicKey()))
}

func (s *Store) failIdentity(err error) {
	msg := err.Error()
	s.lastIdentityErr.Store(&msg)
	s.identity.Store(nil)
	s.cfg.Logger.Error("Gateway identity key load failed; failing closed", "error", err)
}
