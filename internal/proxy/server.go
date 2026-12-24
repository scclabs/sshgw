package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	defaultListenAddr           = ":2222"
	defaultLoginGraceTime       = 30 * time.Second
	defaultUpstreamDialTimeout  = 10 * time.Second
	defaultShutdownDrainTimeout = 290 * time.Second
	defaultMaxConnections       = 4096
	defaultMaxUnauthConnections = 512
	defaultMaxUnauthPerIP       = 32
	defaultMaxSessionsPerConn   = 16
	defaultMaxAuthTries         = 6
	defaultTCPKeepAlivePeriod   = 30 * time.Second
	defaultHTTPShutdownTimeout  = 5 * time.Second
	defaultHTTPReadHeaderTime   = 5 * time.Second
	defaultHTTPReadTimeout      = 10 * time.Second
	defaultHTTPWriteTimeout     = 10 * time.Second
	defaultHTTPIdleTimeout      = 60 * time.Second
	defaultHTTPMaxHeaderBytes   = 8 << 10
	proxySSHVersion             = "SSH-2.0-sshgw"

	sshReqKeepalive      = "keepalive@openssh.com"
	sshReqNoMoreSessions = "no-more-sessions@openssh.com"
	sshReqHostkeys       = "hostkeys-00@openssh.com"
	sshReqHostkeysProve  = "hostkeys-prove-00@openssh.com"
	sshChannelSession    = "session"
	sshSessionReqExec    = "exec"
	sshSessionReqShell   = "shell"
	sshSessionReqSubsys  = "subsystem"
	sshSessionReqEnv     = "env"
	sshSessionReqPtyReq  = "pty-req"
	sshSessionReqWinChg  = "window-change"

	permExtKeySHA256 = "sshgw-key-sha256"
	permExtKeyWire   = "sshgw-key-wire"

	connTrackerShards   = 64
	activeSessionShards = 64
	smallIOBufSize      = 1024
	mediumIOBufSize     = 4096
	bulkIOBufSize       = 32 * 1024
	promoteFullReads    = 2
	demoteSmallReads    = 4
	demoteReadThreshold = 1024

	msgAuditedSSHReq        = "Audited SSH session request"
	malformedAuditReqDetail = "<malformed>"

	errMsgConfigUnavailable    = "gateway route configuration unavailable"
	errMsgGatewayDenied        = "client address denied by gateway policy"
	errMsgAuthDenied           = "authentication denied"
	errMsgKeyRejected          = "public key rejected"
	revokedReasonTargetChanged = "route_target_changed"
)

var (
	errUpstreamHostKeyMismatch = errors.New("upstream host key mismatch")
	errUpstreamIPForbidden     = errors.New("upstream target IP address is forbidden")
	errServerShuttingDown      = errors.New("proxy server shutting down")

	smallIOBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, smallIOBufSize)
			return &b
		},
	}
	mediumIOBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, mediumIOBufSize)
			return &b
		},
	}
	bulkIOBufPool = sync.Pool{
		New: func() any {
			b := make([]byte, bulkIOBufSize)
			return &b
		},
	}
)

// ServerConfig configures the native sshgw SSH gateway proxy engine.
type ServerConfig struct {
	ListenAddr                   string
	ProbeAddr                    string
	MetricsAddr                  string
	ConfigDir                    string
	HostKeyDir                   string
	IdentityKeyPath              string
	ConfigPollInterval           time.Duration
	SecretPollInterval           time.Duration
	ShardSyncGrace               time.Duration
	SecretSyncGrace              time.Duration
	LoginGraceTime               time.Duration
	UpstreamDialTimeout          time.Duration
	AutoWakeURL                  string
	AutoWakeToken                string
	AutoWakeTokenFile            string
	AutoWakeTimeout              time.Duration
	AutoWakeMaxConcurrent        int
	ShutdownDrainTimeout         time.Duration
	IdleTimeout                  time.Duration
	MaxSessionDuration           time.Duration
	MaxConcurrentSessionsPerUser int
	MaxConnections               int
	MaxUnauthConnections         int
	MaxUnauthPerIP               int
	MaxSessionsPerConn           int
	MaxForwardsPerConn           int
	MaxReverseForwardsPerConn    int
	Forwarding                   sshgateway.ForwardingPolicy
	UpstreamMux                  UpstreamMuxConfig
	BannerText                   string
	ProxyProtocol                ProxyProtocolConfig
	FailToBan                    FailToBanConfig
	Audit                        AuditConfig
	SnapshotURL                  string
	SnapshotVerifyPubKey         string
	SnapshotCacheDir             string
	SnapshotAuthToken            string
	SnapshotPollInterval         time.Duration
	WakeEndpoint                 string
	WakeAuthToken                string
	WakeTimeout                  time.Duration
	WakeMaxConcurrent            int
	BlockedUpstreamCIDRs         []netip.Prefix
	Logger                       *slog.Logger
	// AllowLoopbackUpstream permits dialing loopback upstream backends (127.0.0.0/8, ::1).
	// It defaults to false (never exposed as a CLI flag) and is intended solely for
	// unit tests dialing local mock sshd servers.
	AllowLoopbackUpstream bool
	// UpstreamDialContext optionally overrides upstream TCP dialing (never exposed
	// as a CLI flag) after prepareUpstreamDial SSRF validation has already passed.
	// Intended for full-stack integration tests that simulate Kubernetes ClusterIP DNAT.
	UpstreamDialContext func(ctx context.Context, network, addr string) (net.Conn, error)
}

type activeSession struct {
	id                       uint64
	user                     string
	clientIP                 netip.Addr
	keyDigest                [32]byte
	keyWire                  []byte
	keyFingerprint           string
	keyType                  string
	backend                  string
	backendUser              string
	hostKeyWire              []byte
	hostKeyDigest            [32]byte
	expiresAtUnix            int64
	maxDurationExpiresAtUnix int64
	forwarding               sshgateway.ForwardingPolicy
	downConn                 *ssh.ServerConn
	upConn                   ssh.Conn
	onTimerFire              wheelCallback
}

type activeSessionShard struct {
	mu       sync.Mutex
	sessions map[uint64]*activeSession
}

type activeSessionTracker struct {
	shards     [activeSessionShards]activeSessionShard
	userMu     sync.Mutex
	userCounts map[string]int
}

func newActiveSessionTracker() *activeSessionTracker {
	t := &activeSessionTracker{
		userCounts: make(map[string]int, 16),
	}
	for i := range t.shards {
		t.shards[i].sessions = make(map[uint64]*activeSession, 8)
	}
	return t
}

func (t *activeSessionTracker) tryRegister(sess *activeSession, maxPerUser int) bool {
	t.userMu.Lock()
	if maxPerUser > 0 && t.userCounts[sess.user] >= maxPerUser {
		t.userMu.Unlock()
		return false
	}
	t.userCounts[sess.user]++
	t.userMu.Unlock()

	sh := &t.shards[sess.id&(activeSessionShards-1)]
	sh.mu.Lock()
	sh.sessions[sess.id] = sess
	sh.mu.Unlock()
	return true
}

func (t *activeSessionTracker) decUserCount(user string) {
	t.userMu.Lock()
	if c := t.userCounts[user]; c <= 1 {
		delete(t.userCounts, user)
	} else {
		t.userCounts[user] = c - 1
	}
	t.userMu.Unlock()
}

func (t *activeSessionTracker) setUpConn(id uint64, upConn ssh.Conn) bool {
	sh := &t.shards[id&(activeSessionShards-1)]
	sh.mu.Lock()
	sess, ok := sh.sessions[id]
	if ok {
		sess.upConn = upConn
	}
	sh.mu.Unlock()
	return ok
}

func (t *activeSessionTracker) bindTimerCallback(id uint64, cb wheelCallback) (int64, bool) {
	sh := &t.shards[id&(activeSessionShards-1)]
	sh.mu.Lock()
	var exp int64
	sess, ok := sh.sessions[id]
	if ok {
		sess.onTimerFire = cb
		exp = sess.expiresAtUnix
	}
	sh.mu.Unlock()
	return exp, ok
}

func (t *activeSessionTracker) routeExpiresAt(id uint64) (int64, bool) {
	sh := &t.shards[id&(activeSessionShards-1)]
	sh.mu.Lock()
	var exp int64
	sess, ok := sh.sessions[id]
	if ok {
		exp = sess.expiresAtUnix
	}
	sh.mu.Unlock()
	return exp, ok
}

func (t *activeSessionTracker) remove(id uint64) bool {
	sh := &t.shards[id&(activeSessionShards-1)]
	sh.mu.Lock()
	sess, ok := sh.sessions[id]
	if ok {
		delete(sh.sessions, id)
	}
	sh.mu.Unlock()
	if ok {
		t.decUserCount(sess.user)
	}
	return ok
}

func formatKeyFingerprint(digest [32]byte) string {
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(digest[:])
}

func extractWireKeyType(wireKey []byte) string {
	if len(wireKey) < 4 {
		return ""
	}
	n := binary.BigEndian.Uint32(wireKey[:4])
	if n == 0 || int(n) > len(wireKey)-4 {
		return ""
	}
	return string(wireKey[4 : 4+n])
}

func effectiveExpiresAtUnix(routeExp, maxDurExp int64) int64 {
	if routeExp <= 0 {
		return maxDurExp
	}
	if maxDurExp <= 0 {
		return routeExp
	}
	return min(routeExp, maxDurExp)
}

func (s *Server) computeMaxDurationExpiry() int64 {
	if s.cfg.MaxSessionDuration <= 0 {
		return 0
	}
	now := time.Now()
	return max(now.Add(s.cfg.MaxSessionDuration).Unix(), now.Unix()+1)
}

func (s *Server) admitActiveSession(sess *activeSession) bool {
	if s.activeSessions.tryRegister(sess, s.cfg.MaxConcurrentSessionsPerUser) {
		return true
	}
	s.logger.Warn("Rejecting SSH session after exceeding per-user concurrency limit",
		"user", sess.user,
		"clientIP", sess.clientIP.String(),
		"keyFingerprint", sess.keyFingerprint,
		"keyType", sess.keyType,
		"maxConcurrentSessionsPerUser", s.cfg.MaxConcurrentSessionsPerUser)
	if s.metrics != nil && s.metrics.UserSessionLimitRejects != nil {
		s.metrics.UserSessionLimitRejects.Inc()
	}
	return false
}

type connTrackerShard struct {
	mu     sync.Mutex
	closed bool
	conns  map[io.Closer]struct{}
}

type connTracker struct {
	shards [connTrackerShards]connTrackerShard
}

func newConnTracker() *connTracker {
	t := &connTracker{}
	for i := range t.shards {
		t.shards[i].conns = make(map[io.Closer]struct{}, 16)
	}
	return t
}

func (t *connTracker) track(shardIdx uint64, c io.Closer) bool {
	sh := &t.shards[shardIdx&(connTrackerShards-1)]
	sh.mu.Lock()
	if sh.closed {
		sh.mu.Unlock()
		_ = c.Close()
		return false
	}
	sh.conns[c] = struct{}{}
	sh.mu.Unlock()
	return true
}

func (t *connTracker) untrack(shardIdx uint64, c io.Closer) {
	sh := &t.shards[shardIdx&(connTrackerShards-1)]
	sh.mu.Lock()
	delete(sh.conns, c)
	sh.mu.Unlock()
}

func (t *connTracker) closeAll() {
	for i := range t.shards {
		sh := &t.shards[i]
		sh.mu.Lock()
		sh.closed = true
		conns := make([]io.Closer, 0, len(sh.conns))
		for c := range sh.conns {
			conns = append(conns, c)
		}
		sh.conns = nil
		sh.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	}
}

// Server is the native Go SSH proxy data plane powered by golang.org/x/crypto/ssh.
// It enforces pure public-key authentication, 3-layer CIDR access control, bounded
// rate limiting and fail-to-ban, strict PROXY protocol parsing, strict session-only
// channel allowlisting, lock-free hot reloads, and graceful SIGTERM session draining.
type Server struct {
	cfg                ServerConfig
	logger             *slog.Logger
	metrics            *Metrics
	rateLimiter        *RateLimiter
	failToBan          *FailToBan
	unauthPerIP        *UnauthLimiter
	audit              *AuditManager
	store              *Store
	upstreams          *upstreamPool
	snapshotClient     *SnapshotClient
	wheel              *connTimerWheel
	proxyProto         compiledProxyProtocol
	blockedUpstreamSet sshgateway.CIDRSet
	localIPSet         sshgateway.CIDRSet
	banner             string
	dialer             net.Dialer

	connSem         chan struct{}
	unauthSem       chan struct{}
	wakeSem         chan struct{}
	wakeEndpoint    string
	wakeAuthToken   string
	wakeClient      *http.Client
	autoWakeSem     chan struct{}
	autoWakeClient  *http.Client
	autoWakeFlights autoWakeFlightGroup
	conns           *connTracker
	activeSessions  *activeSessionTracker
	nextConnID      atomic.Uint64

	draining   atomic.Bool
	hardCtx    context.Context
	hardCancel context.CancelFunc

	mu           sync.Mutex
	started      bool
	sshListener  net.Listener
	probeServer  *http.Server
	probeAddr    string
	metricsSrv   *http.Server
	metricsAddr  string
	storeCancel  context.CancelFunc
	storeDone    chan struct{}
	snapshotDone chan struct{}
	acceptDone   chan struct{}
	connsWG      sync.WaitGroup
	shutdownOnce sync.Once
}

func applyServerConfigDefaults(cfg *ServerConfig) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = defaultListenAddr
	}
	if cfg.LoginGraceTime <= 0 {
		cfg.LoginGraceTime = defaultLoginGraceTime
	}
	if cfg.UpstreamDialTimeout <= 0 {
		cfg.UpstreamDialTimeout = defaultUpstreamDialTimeout
	}
	if cfg.AutoWakeTimeout <= 0 {
		cfg.AutoWakeTimeout = 120 * time.Second
	} else if cfg.AutoWakeTimeout > maxAutoWakeTimeout {
		cfg.AutoWakeTimeout = maxAutoWakeTimeout
	}
	if cfg.AutoWakeMaxConcurrent <= 0 {
		cfg.AutoWakeMaxConcurrent = DefaultAutoWakeMaxConcurrent
	}
	if cfg.ShutdownDrainTimeout <= 0 {
		cfg.ShutdownDrainTimeout = defaultShutdownDrainTimeout
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = defaultMaxConnections
	}
	if cfg.MaxUnauthConnections <= 0 {
		cfg.MaxUnauthConnections = min(defaultMaxUnauthConnections, cfg.MaxConnections)
	}
	if cfg.MaxUnauthPerIP <= 0 {
		cfg.MaxUnauthPerIP = min(defaultMaxUnauthPerIP, cfg.MaxUnauthConnections)
	}
	if cfg.MaxSessionsPerConn <= 0 {
		cfg.MaxSessionsPerConn = defaultMaxSessionsPerConn
	}
	if cfg.MaxForwardsPerConn <= 0 {
		cfg.MaxForwardsPerConn = defaultMaxForwardsPerConn
	}
	if cfg.MaxReverseForwardsPerConn <= 0 {
		cfg.MaxReverseForwardsPerConn = defaultMaxReverseForwardsPerConn
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
}

// NewServer constructs a native SSH proxy Server from cfg.
func NewServer(cfg ServerConfig) (*Server, error) {
	applyServerConfigDefaults(&cfg)

	auditMgr, err := NewAuditManager(cfg.Audit)
	if err != nil {
		return nil, fmt.Errorf("initialize audit manager: %w", err)
	}

	effectiveConfigDir := cfg.ConfigDir
	if cfg.SnapshotURL != "" {
		if cfg.SnapshotCacheDir == "" {
			cfg.SnapshotCacheDir = DefaultSnapshotCacheDir()
		}
		if mkErr := os.MkdirAll(cfg.SnapshotCacheDir, 0o700); mkErr != nil {
			if auditMgr != nil {
				_ = auditMgr.Close()
			}
			return nil, fmt.Errorf("create snapshot cache directory %q: %w", cfg.SnapshotCacheDir, mkErr)
		}
		effectiveConfigDir = cfg.SnapshotCacheDir
	} else if cfg.SnapshotCacheDir != "" {
		effectiveConfigDir = cfg.SnapshotCacheDir
	}

	banner := cfg.BannerText
	if banner != "" && !strings.HasSuffix(banner, "\n") {
		banner += "\n"
	}

	blockedPrefixes := append([]netip.Prefix(nil), cfg.BlockedUpstreamCIDRs...)
	if k8sPrefix, ok := kubernetesServiceHostPrefix(); ok {
		blockedPrefixes = append(blockedPrefixes, k8sPrefix)
	}
	blockedSet := sshgateway.NewCIDRSet(blockedPrefixes)
	localSet := sshgateway.NewCIDRSet(collectGatewayLocalPrefixes(cfg.ListenAddr, cfg.ProbeAddr, cfg.MetricsAddr))

	metrics := NewMetrics()
	rateLimiter := NewRateLimiter(nil)
	failToBan := NewFailToBan(cfg.FailToBan, cfg.Logger, nil)
	var s *Server
	store := NewStore(StoreConfig{
		ConfigDir:          effectiveConfigDir,
		HostKeyDir:         cfg.HostKeyDir,
		IdentityKeyPath:    cfg.IdentityKeyPath,
		ConfigPollInterval: cfg.ConfigPollInterval,
		SecretPollInterval: cfg.SecretPollInterval,
		ShardSyncGrace:     cfg.ShardSyncGrace,
		SecretSyncGrace:    cfg.SecretSyncGrace,
		RateLimiter:        rateLimiter,
		Metrics:            metrics,
		Logger:             cfg.Logger,
		OnSnapshotChange: func(snap *RouteSnapshot) {
			s.reconcileActiveSessions(snap)
			if s.upstreams != nil {
				s.upstreams.EvictStaleRoutes(snap)
			}
		},
		OnIdentityChange: func(pubDigest [32]byte, hasIdentity bool) {
			if s.upstreams != nil {
				s.upstreams.EvictByIdentity(pubDigest, hasIdentity)
			}
		},
	})

	var snapClient *SnapshotClient
	if cfg.SnapshotURL != "" {
		snapClient, err = NewSnapshotClient(SnapshotClientConfig{
			ManifestURL:  cfg.SnapshotURL,
			VerifyPubKey: cfg.SnapshotVerifyPubKey,
			CacheDir:     cfg.SnapshotCacheDir,
			AuthToken:    cfg.SnapshotAuthToken,
			PollInterval: cfg.SnapshotPollInterval,
			Logger:       cfg.Logger,
			OnSync: func(uint64) {
				store.ReloadConfig()
				store.syncReadyMetric()
			},
		})
		if err != nil {
			if auditMgr != nil {
				_ = auditMgr.Close()
			}
			return nil, fmt.Errorf("initialize snapshot client: %w", err)
		}
	}

	hardCtx, hardCancel := context.WithCancel(context.Background())
	wheel := newConnTimerWheel(wheelTickDefault)

	wakeEndpoint := strings.TrimRight(strings.TrimSpace(cfg.WakeEndpoint), "/")
	var (
		wakeSem    chan struct{}
		wakeClient *http.Client
	)
	if wakeEndpoint != "" {
		wakeMax := cfg.WakeMaxConcurrent
		if wakeMax <= 0 {
			wakeMax = 32
		}
		wakeTimeout := cfg.WakeTimeout
		if wakeTimeout <= 0 {
			wakeTimeout = 60 * time.Second
		}
		wakeSem = make(chan struct{}, wakeMax)
		wakeClient = &http.Client{
			Timeout: wakeTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("wake client: HTTP redirects are not permitted")
			},
			Transport: &http.Transport{
				Proxy:               nil,
				DialContext:         (&net.Dialer{Timeout: cfg.UpstreamDialTimeout, KeepAlive: defaultTCPKeepAlivePeriod, Control: upstreamDialControlWithGuard(cfg.AllowLoopbackUpstream, blockedSet, localSet)}).DialContext,
				MaxIdleConnsPerHost: 8,
				IdleConnTimeout:     30 * time.Second,
			},
		}
	}

	upstreamDialer := net.Dialer{
		Timeout:   cfg.UpstreamDialTimeout,
		KeepAlive: defaultTCPKeepAlivePeriod,
		Control:   upstreamDialControlWithGuard(cfg.AllowLoopbackUpstream, blockedSet, localSet),
	}
	var (
		autoWakeSem    chan struct{}
		autoWakeClient *http.Client
	)
	if strings.TrimSpace(cfg.AutoWakeURL) != "" {
		autoWakeSem = make(chan struct{}, cfg.AutoWakeMaxConcurrent)
		autoWakeClient = &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("auto-wake HTTP redirects are not permitted")
			},
			Transport: &http.Transport{
				Proxy:               nil,
				DialContext:         upstreamDialer.DialContext,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     30 * time.Second,
			},
		}
	}

	s = &Server{
		cfg:                cfg,
		logger:             cfg.Logger,
		metrics:            metrics,
		rateLimiter:        rateLimiter,
		failToBan:          failToBan,
		unauthPerIP:        NewUnauthLimiterWithCap(cfg.MaxUnauthPerIP, max(defaultUnauthMaxTrackedIPs, cfg.MaxUnauthConnections*guardShards)),
		audit:              auditMgr,
		store:              store,
		snapshotClient:     snapClient,
		wheel:              wheel,
		wakeSem:            wakeSem,
		wakeEndpoint:       wakeEndpoint,
		wakeAuthToken:      strings.TrimSpace(cfg.WakeAuthToken),
		wakeClient:         wakeClient,
		autoWakeSem:        autoWakeSem,
		autoWakeClient:     autoWakeClient,
		proxyProto:         compileProxyProtocol(cfg.ProxyProtocol),
		blockedUpstreamSet: blockedSet,
		localIPSet:         localSet,
		banner:             banner,
		dialer:             upstreamDialer,
		connSem:            make(chan struct{}, cfg.MaxConnections),
		unauthSem:          make(chan struct{}, cfg.MaxUnauthConnections),
		conns:              newConnTracker(),
		activeSessions:     newActiveSessionTracker(),
		hardCtx:            hardCtx,
		hardCancel:         hardCancel,
	}
	if cfg.UpstreamMux.Enabled {
		s.upstreams = newUpstreamPool(s, cfg.UpstreamMux)
	}
	return s, nil
}

// Store returns the underlying hot-reloading Store.
func (s *Server) Store() *Store {
	return s.store
}

// Metrics returns the proxy Prometheus metrics registry and collectors.
func (s *Server) Metrics() *Metrics {
	return s.metrics
}

// Addr returns the bound SSH listen address after Start, or empty if not started.
func (s *Server) Addr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sshListener == nil {
		return ""
	}
	return s.sshListener.Addr().String()
}

// ProbeAddr returns the bound HTTP probe listen address after Start, or empty if disabled.
func (s *Server) ProbeAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.probeAddr
}

// MetricsAddr returns the bound HTTP metrics listen address after Start, or empty if disabled.
func (s *Server) MetricsAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.metricsAddr
}

// Ready reports whether the proxy is ready to serve new SSH connections.
// Returns false immediately once graceful drain begins.
func (s *Server) Ready() (bool, string) {
	if s.draining.Load() {
		return false, "gateway is draining"
	}
	return s.store.Ready()
}

func newHardenedHTTPServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: defaultHTTPReadHeaderTime,
		ReadTimeout:       defaultHTTPReadTimeout,
		WriteTimeout:      defaultHTTPWriteTimeout,
		IdleTimeout:       defaultHTTPIdleTimeout,
		MaxHeaderBytes:    defaultHTTPMaxHeaderBytes,
	}
}

// Start loads initial configuration and begins accepting SSH, probe, and metrics traffic.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("proxy server already started")
	}
	s.started = true
	s.mu.Unlock()

	resetStarted := func() {
		s.mu.Lock()
		s.started = false
		s.mu.Unlock()
	}

	if s.snapshotClient != nil {
		syncCtx, syncCancel := context.WithTimeout(ctx, 2*time.Second)
		if syncErr := s.snapshotClient.SyncOnce(syncCtx); syncErr != nil {
			s.logger.Warn("Initial signed snapshot sync failed; preserving local cache", "error", syncErr)
		}
		syncCancel()
	}
	s.store.LoadAll()

	sshLn, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		resetStarted()
		return fmt.Errorf("listen ssh %s: %w", s.cfg.ListenAddr, err)
	}

	var probeLn net.Listener
	if s.cfg.ProbeAddr != "" {
		probeLn, err = net.Listen("tcp", s.cfg.ProbeAddr)
		if err != nil {
			_ = sshLn.Close()
			resetStarted()
			return fmt.Errorf("listen probe %s: %w", s.cfg.ProbeAddr, err)
		}
	}

	var metricsLn net.Listener
	if s.cfg.MetricsAddr != "" {
		metricsLn, err = net.Listen("tcp", s.cfg.MetricsAddr)
		if err != nil {
			_ = sshLn.Close()
			if probeLn != nil {
				_ = probeLn.Close()
			}
			resetStarted()
			return fmt.Errorf("listen metrics %s: %w", s.cfg.MetricsAddr, err)
		}
	}

	storeCtx, storeCancel := context.WithCancel(ctx)
	storeDone := make(chan struct{})
	var snapshotDone chan struct{}
	if s.snapshotClient != nil {
		snapshotDone = make(chan struct{})
	}
	acceptDone := make(chan struct{})

	s.mu.Lock()
	s.sshListener = sshLn
	s.storeCancel = storeCancel
	s.storeDone = storeDone
	s.snapshotDone = snapshotDone
	s.acceptDone = acceptDone

	if probeLn != nil {
		s.probeAddr = probeLn.Addr().String()
		s.probeServer = newHardenedHTTPServer(newProbeMux(s.Ready))
		go func() {
			if serveErr := s.probeServer.Serve(probeLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				s.logger.Error("Probe HTTP server exited unexpectedly", "error", serveErr)
			}
		}()
	}

	if metricsLn != nil {
		mux := http.NewServeMux()
		mux.Handle("/metrics", s.metrics.Handler())
		s.metricsAddr = metricsLn.Addr().String()
		s.metricsSrv = newHardenedHTTPServer(mux)
		go func() {
			if serveErr := s.metricsSrv.Serve(metricsLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				s.logger.Error("Metrics HTTP server exited unexpectedly", "error", serveErr)
			}
		}()
	}
	probeAddr := s.probeAddr
	metricsAddr := s.metricsAddr
	s.mu.Unlock()

	go func() {
		defer close(storeDone)
		s.store.Run(storeCtx)
	}()
	if s.snapshotClient != nil && snapshotDone != nil {
		go func() {
			defer close(snapshotDone)
			s.snapshotClient.Run(storeCtx)
		}()
	}

	go func() {
		defer close(acceptDone)
		s.acceptLoop(sshLn)
	}()

	s.logger.Info("Started sshgw proxy server",
		"listenAddr", sshLn.Addr().String(),
		"probeAddr", probeAddr,
		"metricsAddr", metricsAddr)
	return nil
}

// Run starts the proxy server, blocks until ctx is cancelled, and then performs
// a graceful session drain bounded by ShutdownDrainTimeout.
func (s *Server) Run(ctx context.Context) error {
	if err := s.Start(ctx); err != nil {
		return err
	}
	<-ctx.Done()
	drainCtx, cancel := context.WithTimeout(context.Background(), s.cfg.ShutdownDrainTimeout)
	defer cancel()
	return s.Shutdown(drainCtx)
}

// Shutdown stops accepting new SSH connections, flips /readyz to 503, waits for
// active sessions to finish until ctx expires, cancels in-flight upstream dials
// and force-closes any remaining connections, and shuts down auxiliary HTTP servers.
func (s *Server) Shutdown(ctx context.Context) error {
	var firstErr error
	s.shutdownOnce.Do(func() {
		s.draining.Store(true)
		s.logger.Info("Draining sshgw proxy server")

		s.mu.Lock()
		sshLn := s.sshListener
		storeCancel := s.storeCancel
		storeDone := s.storeDone
		snapshotDone := s.snapshotDone
		acceptDone := s.acceptDone
		probeSrv := s.probeServer
		metricsSrv := s.metricsSrv
		s.mu.Unlock()

		if storeCancel != nil {
			storeCancel()
		}
		if sshLn != nil {
			_ = sshLn.Close()
		}
		if acceptDone != nil {
			<-acceptDone
		}

		drained := make(chan struct{})
		go func() {
			s.connsWG.Wait()
			close(drained)
		}()

		select {
		case <-drained:
			s.hardCancel()
			s.logger.Info("All active SSH sessions drained cleanly")
		case <-ctx.Done():
			s.logger.Warn("Drain timeout reached; closing remaining active SSH connections")
			s.hardCancel()
			s.conns.closeAll()
			<-drained
		}

		if s.wheel != nil {
			s.wheel.Stop()
		}
		if s.upstreams != nil {
			s.upstreams.closeAll()
		}
		if snapshotDone != nil {
			<-snapshotDone
		}
		if storeDone != nil {
			<-storeDone
		}
		s.store.Close()

		httpCtx, httpCancel := context.WithTimeout(context.Background(), defaultHTTPShutdownTimeout)
		defer httpCancel()
		if probeSrv != nil {
			if err := probeSrv.Shutdown(httpCtx); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if metricsSrv != nil {
			if err := metricsSrv.Shutdown(httpCtx); err != nil && firstErr == nil {
				firstErr = err
			}
		}
		if s.audit != nil {
			if err := s.audit.Close(); err != nil && firstErr == nil {
				firstErr = err
			}
		}
	})
	return firstErr
}

func (s *Server) acceptLoop(ln net.Listener) {
	for {
		rawConn, err := ln.Accept()
		if err != nil {
			if s.draining.Load() || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Warn("Failed to accept TCP connection", "error", err)
			time.Sleep(50 * time.Millisecond)
			continue
		}

		if s.draining.Load() {
			s.metrics.connDraining.Inc()
			_ = rawConn.Close()
			continue
		}

		select {
		case s.connSem <- struct{}{}:
		default:
			s.metrics.connMaxConnections.Inc()
			_ = rawConn.Close()
			continue
		}

		select {
		case s.unauthSem <- struct{}{}:
		default:
			<-s.connSem
			s.metrics.connMaxUnauth.Inc()
			_ = rawConn.Close()
			continue
		}

		if tcpConn, ok := rawConn.(*net.TCPConn); ok {
			_ = tcpConn.SetKeepAlive(true)
			_ = tcpConn.SetKeepAlivePeriod(defaultTCPKeepAlivePeriod)
		}

		shardIdx := s.nextConnID.Add(1)
		if !s.conns.track(shardIdx, rawConn) {
			<-s.unauthSem
			<-s.connSem
			s.metrics.connDraining.Inc()
			continue
		}
		s.metrics.ActiveConnections.Inc()
		s.connsWG.Go(func() {
			defer s.metrics.ActiveConnections.Dec()
			defer s.conns.untrack(shardIdx, rawConn)
			defer func() { <-s.connSem }()
			s.handleConn(rawConn, shardIdx)
		})
	}
}

func (s *Server) handleConn(rawConn net.Conn, shardIdx uint64) {
	var unauthReleaseOnce sync.Once
	var trackedPerIP netip.Addr
	releaseUnauth := func() {
		unauthReleaseOnce.Do(func() {
			if trackedPerIP.IsValid() {
				s.unauthPerIP.Release(trackedPerIP)
			}
			<-s.unauthSem
		})
	}
	defer releaseUnauth()
	defer func() { _ = rawConn.Close() }()

	conn, err := unwrapProxyProtocolCompiled(rawConn, s.proxyProto)
	if err != nil {
		s.metrics.connProxyProtoRejected.Inc()
		s.logger.Warn("Rejected connection due to PROXY protocol error",
			"peer", rawConn.RemoteAddr().String(), "error", err)
		return
	}

	clientIP, ok := extractRemoteAddrIP(conn.RemoteAddr())
	if !ok {
		s.metrics.connInvalidRemoteAddr.Inc()
		return
	}

	snap := s.store.AcquireSnapshot()
	hkState := s.store.hostKeysState()
	hasID := s.store.Identity() != nil
	if snap == nil || hkState == nil || len(hkState.signers) == 0 || !hasID {
		snap.Release()
		s.metrics.connNotReady.Inc()
		return
	}

	// Pre-handshake defenses: gateway CIDR, FailToBan, bounded RateLimit, and per-IP unauth cap.
	gwAllowed := checkSnapshotGatewayCIDR(snap, clientIP)
	snap.Release()
	if !gwAllowed {
		s.metrics.connGatewayCIDRDenied.Inc()
		s.logger.Debug("Rejected connection by gateway CIDR policy", "clientIP", clientIP.String())
		return
	}
	if !s.failToBan.Allow(clientIP) {
		s.metrics.connFailToBanDenied.Inc()
		return
	}
	if !s.rateLimiter.Allow(clientIP) {
		s.metrics.connRateLimited.Inc()
		return
	}
	if !s.unauthPerIP.Acquire(clientIP) {
		s.metrics.connMaxUnauthPerIP.Inc()
		return
	}
	trackedPerIP = clientIP

	s.metrics.connAccepted.Inc()

	if err := conn.SetDeadline(time.Now().Add(s.cfg.LoginGraceTime)); err != nil {
		return
	}

	handshakeStart := time.Now()
	downConn, downChans, downReqs, target, keyDigest, keyWire, authReason, err := s.authenticateDownstream(
		conn, clientIP, hkState,
	)
	s.metrics.HandshakeDuration.Observe(time.Since(handshakeStart).Seconds())
	releaseUnauth()

	if err != nil {
		s.metrics.incAuth(authReason)
		if authReason != authResultConfigNotReady &&
			authReason != authResultHandshakeError &&
			!s.draining.Load() {
			s.failToBan.RecordFailure(clientIP)
		}
		s.logger.Info("Downstream SSH authentication failed",
			"clientIP", clientIP.String(), "reason", authReason, "error", err)
		return
	}
	defer func() { _ = downConn.Close() }()

	s.failToBan.RecordSuccess(clientIP)
	s.metrics.authSuccess.Inc()

	// Clear login grace deadline once authenticated (after recording auth success
	// so short-lived clients closing immediately after USERAUTH_SUCCESS are
	// always counted accurately).
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}

	// A handshake that completes after Shutdown began must not open a new
	// upstream session that would only stretch the drain window.
	if s.draining.Load() {
		return
	}

	keyFP := formatKeyFingerprint(keyDigest)
	keyType := extractWireKeyType(keyWire)
	maxDurExpUnix := s.computeMaxDurationExpiry()

	sess := &activeSession{
		id:                       shardIdx,
		user:                     downConn.User(),
		clientIP:                 clientIP,
		keyDigest:                keyDigest,
		keyWire:                  keyWire,
		keyFingerprint:           keyFP,
		keyType:                  keyType,
		backend:                  target.backend,
		backendUser:              target.backendUser,
		hostKeyWire:              bytes.Clone(target.hostKeyWire),
		hostKeyDigest:            target.hostKeyDigest,
		expiresAtUnix:            target.expiresAtUnix,
		maxDurationExpiresAtUnix: maxDurExpUnix,
		forwarding:               target.forwarding,
		downConn:                 downConn,
	}
	if !s.admitActiveSession(sess) {
		return
	}
	defer func() { _ = s.activeSessions.remove(shardIdx) }()

	// Eliminate the TOCTOU window between post-auth verification and active
	// session registration if a snapshot swap landed concurrently.
	if curTarget, revReason, evalErr := s.authorizeAuthAttemptTarget(sess.user, clientIP, keyDigest, keyWire); evalErr != nil ||
		!target.matches(curTarget) {
		if s.activeSessions.remove(shardIdx) {
			if evalErr == nil {
				revReason = revokedReasonTargetChanged
			}
			s.logger.Info("Closing active SSH connection after authorization or route change",
				"user", sess.user,
				"clientIP", clientIP.String(),
				"keyFingerprint", keyFP,
				"keyType", keyType,
				"backend", sess.backend,
				"reason", revReason)
			if s.metrics != nil && s.metrics.RevokedSessions != nil {
				s.metrics.RevokedSessions.Inc()
			}
		}
		return
	}

	authCtx := sessionAuthContext{
		shardIdx:                 shardIdx,
		clientIP:                 clientIP,
		keyDigest:                keyDigest,
		keyWire:                  keyWire,
		keyFingerprint:           keyFP,
		keyType:                  keyType,
		maxDurationExpiresAtUnix: maxDurExpUnix,
		initialTarget:            target,
	}

	effFwd := s.effectiveForwarding(target.forwarding)
	if s.upstreams != nil && !effFwd.RequiresDedicatedUpstream() {
		// Multiplexed mode: upstream session and local direct-tcpip channels are
		// opened lazily on shared pooled connections; downstream teardown never
		// closes them. Routes using reverse forwarding (-R) or agent forwarding
		// (-A) bypass pooling to preserve strict 1:1 client isolation.
		s.metrics.ActiveSessions.Inc()
		defer s.metrics.ActiveSessions.Dec()
		s.logger.Info("Established proxied SSH session",
			"user", downConn.User(),
			"clientIP", clientIP.String(),
			"keyFingerprint", keyFP,
			"keyType", keyType,
			"backend", target.backend,
			"backendUser", target.backendUser,
			"upstreamMux", true)
		s.bridgeConnections(downConn, downChans, downReqs, routeOpener{pool: s.upstreams}, nil, authCtx)
		return
	}

	s.serveDedicatedUpstream(downConn, downChans, downReqs, target, shardIdx, authCtx)
}

func (s *Server) serveDedicatedUpstream(
	downConn *ssh.ServerConn,
	downChans <-chan ssh.NewChannel,
	downReqs <-chan *ssh.Request,
	target resolvedRouteTarget,
	shardIdx uint64,
	authCtx sessionAuthContext,
) {
	var (
		preSess         *preAcceptedSession
		initialDirectCh ssh.NewChannel
		noMoreSessions  bool
	)
	effFwd := s.effectiveForwarding(target.forwarding)
	canAutoWake := s.cfg.AutoWakeURL != "" && target.wakeTarget != ""
	upConn, rawUpConn, upChans, upReqs, err := s.dialUpstreamWithWake(target, shardIdx, downConn.User(), canAutoWake)
	if err != nil && s.shouldAttemptAutoWake(target, err) {
		upConn, rawUpConn, upChans, upReqs, preSess, initialDirectCh, noMoreSessions, err = s.handleAutoWakeSession(
			downChans, downReqs, target, shardIdx, effFwd,
		)
	}
	if err != nil {
		s.logger.Warn("Failed to connect to upstream SSH backend",
			"user", downConn.User(), "backend", target.backend, "error", err)
		return
	}
	defer func() {
		s.conns.untrack(shardIdx, rawUpConn)
		_ = upConn.Close()
	}()
	if !s.activeSessions.setUpConn(shardIdx, upConn) {
		// Session was revoked while dialing upstream.
		if preSess != nil && preSess.downCh != nil {
			_ = preSess.downCh.Close()
		}
		if initialDirectCh != nil {
			_ = initialDirectCh.Reject(ssh.Prohibited, "session authorization revoked")
		}
		return
	}

	s.metrics.ActiveSessions.Inc()
	defer s.metrics.ActiveSessions.Dec()

	s.logger.Info("Established proxied SSH session",
		"user", downConn.User(),
		"clientIP", authCtx.clientIP.String(),
		"keyFingerprint", authCtx.keyFingerprint,
		"keyType", authCtx.keyType,
		"backend", target.backend,
		"backendUser", target.backendUser)

	s.bridgeConnectionsWithUpstreamControl(
		downConn, downChans, downReqs,
		dedicatedUpstream{conn: upConn}, upConn, upChans, upReqs,
		authCtx, preSess, initialDirectCh, noMoreSessions,
	)
}

type revokedSessionClose struct {
	sess   *activeSession
	upConn ssh.Conn
	reason string
}

type sessionExpiryUpdate struct {
	id        uint64
	expiresAt int64
	onFire    wheelCallback
}

func checkSnapshotGatewayCIDR(snap *RouteSnapshot, clientIP netip.Addr) bool {
	if snap == nil {
		return false
	}
	if snap.IsBinary() {
		if !binaryShardCheckGatewayACL(snap.BinaryShards[0], clientIP) {
			return false
		}
		if !snap.GWAllow.Empty() || !snap.GWDeny.Empty() {
			return checkGatewayCIDR(clientIP, snap.GWAllow, snap.GWDeny)
		}
		return true
	}
	return checkGatewayCIDR(clientIP, snap.GWAllow, snap.GWDeny)
}

func (s *Server) reconcileActiveSessions(snap *RouteSnapshot) {
	if s == nil || s.activeSessions == nil {
		return
	}
	var toClose []revokedSessionClose
	var expUpdates []sessionExpiryUpdate
	for i := range s.activeSessions.shards {
		sh := &s.activeSessions.shards[i]
		sh.mu.Lock()
		if len(sh.sessions) == 0 {
			sh.mu.Unlock()
			continue
		}
		for id, sess := range sh.sessions {
			curTarget, reason, err := authorizeSnapshotAttemptTarget(snap, sess.user, sess.clientIP, sess.keyDigest, sess.keyWire)
			if err != nil {
				delete(sh.sessions, id)
				toClose = append(toClose, revokedSessionClose{
					sess:   sess,
					upConn: sess.upConn,
					reason: reason,
				})
				continue
			}
			sessTarget := resolvedRouteTarget{
				backend:       sess.backend,
				backendUser:   sess.backendUser,
				hostKeyWire:   sess.hostKeyWire,
				hostKeyDigest: sess.hostKeyDigest,
			}
			if !sessTarget.matches(curTarget) {
				delete(sh.sessions, id)
				toClose = append(toClose, revokedSessionClose{
					sess:   sess,
					upConn: sess.upConn,
					reason: revokedReasonTargetChanged,
				})
				continue
			}
			if s.effectiveForwarding(sess.forwarding).RevokedRelativeTo(s.effectiveForwarding(curTarget.forwarding)) {
				delete(sh.sessions, id)
				toClose = append(toClose, revokedSessionClose{
					sess:   sess,
					upConn: sess.upConn,
					reason: revokedReasonForwardingRevoked,
				})
				continue
			}
			sess.forwarding = curTarget.forwarding
			if curTarget.expiresAtUnix != sess.expiresAtUnix {
				sess.expiresAtUnix = curTarget.expiresAtUnix
				if sess.onTimerFire != nil {
					expUpdates = append(expUpdates, sessionExpiryUpdate{
						id:        sess.id,
						expiresAt: effectiveExpiresAtUnix(curTarget.expiresAtUnix, sess.maxDurationExpiresAtUnix),
						onFire:    sess.onTimerFire,
					})
				}
			}
		}
		sh.mu.Unlock()
	}

	for _, upd := range expUpdates {
		s.wheel.UpdateExpiry(upd.id, upd.expiresAt, s.cfg.IdleTimeout, upd.onFire)
	}

	for _, item := range toClose {
		s.activeSessions.decUserCount(item.sess.user)
		s.logger.Info("Closing active SSH connection after authorization or route change",
			"user", item.sess.user,
			"clientIP", item.sess.clientIP.String(),
			"keyFingerprint", item.sess.keyFingerprint,
			"keyType", item.sess.keyType,
			"backend", item.sess.backend,
			"reason", item.reason)
		if s.metrics != nil && s.metrics.RevokedSessions != nil {
			s.metrics.RevokedSessions.Inc()
		}
		_ = item.sess.downConn.Close()
		if item.upConn != nil {
			_ = item.upConn.Close()
		}
	}
}

// authorizeAuthAttempt enforces fail-closed 3-layer CIDR access control
// (gateway ∧ target-namespace SSHAccessPolicies ∧ route) and O(1) key digest
// verification against the latest immutable TSV routing snapshot.
func (s *Server) authorizeAuthAttempt(
	username string,
	clientIP netip.Addr,
	keyDigest [32]byte,
) (*sshgateway.CompiledRoute, string, error) {
	return authorizeSnapshotAttempt(s.store.Snapshot(), username, clientIP, keyDigest)
}

func authorizeSnapshotAttempt(
	curSnap *RouteSnapshot,
	username string,
	clientIP netip.Addr,
	keyDigest [32]byte,
) (*sshgateway.CompiledRoute, string, error) {
	if curSnap == nil {
		return nil, authResultConfigNotReady, errors.New(errMsgConfigUnavailable)
	}
	if !checkGatewayCIDR(clientIP, curSnap.GWAllow, curSnap.GWDeny) {
		(*sshgateway.BinaryShard)(nil).DummyAuthorizeKey(nil)
		return nil, authResultGatewayCIDRDenied, errors.New(errMsgGatewayDenied)
	}
	route, ok := curSnap.LookupUser(username)
	if !ok {
		(*sshgateway.BinaryShard)(nil).DummyAuthorizeKey(nil)
		return nil, authResultRouteNotFound, errors.New(errMsgAuthDenied)
	}
	if route.DenyAll || !checkAccessPolicies(clientIP, route.AccessPolicies) {
		(*sshgateway.BinaryShard)(nil).DummyAuthorizeKey(nil)
		return nil, authResultPolicyDenied, errors.New("client address denied by access policy")
	}
	if !checkRouteCIDR(clientIP, route.AllowCIDRs, route.DenyCIDRs) {
		(*sshgateway.BinaryShard)(nil).DummyAuthorizeKey(nil)
		return nil, authResultRouteCIDRDenied, errors.New("client address denied by route policy")
	}
	if route.RequireHardwareKey {
		(*sshgateway.BinaryShard)(nil).DummyAuthorizeKey(nil)
		return nil, authResultHardwareKeyRequired, errors.New("hardware-backed FIDO2 public key is required")
	}
	if !route.Keys.ContainsDigest(keyDigest) {
		return nil, authResultKeyMismatch, errors.New(errMsgKeyRejected)
	}
	return route, authResultSuccess, nil
}

func (s *Server) authorizeAuthProbe(
	username string,
	clientIP netip.Addr,
	keyDigest [32]byte,
	wireKey []byte,
) (string, error) {
	snap := s.store.AcquireSnapshot()
	if snap == nil {
		return authResultConfigNotReady, errors.New(errMsgConfigUnavailable)
	}
	defer snap.Release()

	if snap.IsBinary() {
		_, _, reason, err := authorizeBinarySnapshotAttempt(snap, username, clientIP, keyDigest, wireKey, time.Now().Unix())
		return reason, err
	}
	_, reason, err := authorizeTSVSnapshotAttempt(snap, username, clientIP, keyDigest, wireKey)
	return reason, err
}

func (s *Server) authorizeAuthAttemptTarget(
	username string,
	clientIP netip.Addr,
	keyDigest [32]byte,
	wireKey []byte,
) (resolvedRouteTarget, string, error) {
	snap := s.store.AcquireSnapshot()
	if snap == nil {
		return resolvedRouteTarget{}, authResultConfigNotReady, errors.New(errMsgConfigUnavailable)
	}
	defer snap.Release()
	return authorizeSnapshotAttemptTarget(snap, username, clientIP, keyDigest, wireKey)
}

func authorizeSnapshotAttemptTarget(
	curSnap *RouteSnapshot,
	username string,
	clientIP netip.Addr,
	keyDigest [32]byte,
	wireKey []byte,
) (resolvedRouteTarget, string, error) {
	if curSnap == nil {
		return resolvedRouteTarget{}, authResultConfigNotReady, errors.New(errMsgConfigUnavailable)
	}
	if curSnap.IsBinary() {
		sh, ref, reason, err := authorizeBinarySnapshotAttempt(curSnap, username, clientIP, keyDigest, wireKey, time.Now().Unix())
		if err != nil {
			return resolvedRouteTarget{}, reason, err
		}
		target := targetFromBinaryShard(sh, ref, username)
		if !target.valid() {
			return resolvedRouteTarget{}, authResultRouteNotFound, errors.New(errMsgAuthDenied)
		}
		return target, authResultSuccess, nil
	}
	route, reason, err := authorizeTSVSnapshotAttempt(curSnap, username, clientIP, keyDigest, wireKey)
	if err != nil {
		return resolvedRouteTarget{}, reason, err
	}
	return targetFromCompiledRoute(route), authResultSuccess, nil
}

func authorizeTSVSnapshotAttempt(
	curSnap *RouteSnapshot,
	username string,
	clientIP netip.Addr,
	keyDigest [32]byte,
	wireKey []byte,
) (*sshgateway.CompiledRoute, string, error) {
	if !checkGatewayCIDR(clientIP, curSnap.GWAllow, curSnap.GWDeny) {
		(*sshgateway.BinaryShard)(nil).DummyAuthorizeKey(wireKey)
		return nil, authResultGatewayCIDRDenied, errors.New(errMsgGatewayDenied)
	}
	route, ok := curSnap.LookupUser(username)
	if !ok {
		(*sshgateway.BinaryShard)(nil).DummyAuthorizeKey(wireKey)
		return nil, authResultRouteNotFound, errors.New(errMsgAuthDenied)
	}
	if route.DenyAll || !checkAccessPolicies(clientIP, route.AccessPolicies) {
		(*sshgateway.BinaryShard)(nil).DummyAuthorizeKey(wireKey)
		return nil, authResultPolicyDenied, errors.New("client address denied by access policy")
	}
	if !checkRouteCIDR(clientIP, route.AllowCIDRs, route.DenyCIDRs) {
		(*sshgateway.BinaryShard)(nil).DummyAuthorizeKey(wireKey)
		return nil, authResultRouteCIDRDenied, errors.New("client address denied by route policy")
	}
	if route.RequireHardwareKey && !sshgateway.IsHardwareKeyType(extractWireKeyType(wireKey)) {
		(*sshgateway.BinaryShard)(nil).DummyAuthorizeKey(wireKey)
		return nil, authResultHardwareKeyRequired, errors.New("hardware-backed FIDO2 public key is required")
	}
	if !route.Keys.ContainsDigest(keyDigest) {
		return nil, authResultKeyMismatch, errors.New(errMsgKeyRejected)
	}
	return route, authResultSuccess, nil
}

func authorizeBinarySnapshotAttempt(
	curSnap *RouteSnapshot,
	username string,
	clientIP netip.Addr,
	keyDigest [32]byte,
	wireKey []byte,
	nowUnix int64,
) (*sshgateway.BinaryShard, sshgateway.BinaryRouteRef, string, error) {
	if len(curSnap.BinaryShards) == 0 {
		return nil, sshgateway.BinaryRouteRef{}, authResultConfigNotReady, errors.New(errMsgConfigUnavailable)
	}
	if !binaryShardCheckGatewayACL(curSnap.BinaryShards[0], clientIP) {
		curSnap.BinaryShards[0].DummyAuthorizeKey(wireKey)
		return nil, sshgateway.BinaryRouteRef{}, authResultGatewayCIDRDenied, errors.New(errMsgGatewayDenied)
	}
	if (!curSnap.GWAllow.Empty() || !curSnap.GWDeny.Empty()) && !checkGatewayCIDR(clientIP, curSnap.GWAllow, curSnap.GWDeny) {
		curSnap.BinaryShards[0].DummyAuthorizeKey(wireKey)
		return nil, sshgateway.BinaryRouteRef{}, authResultGatewayCIDRDenied, errors.New(errMsgGatewayDenied)
	}
	sh, ref, ok := curSnap.LookupBinary(username)
	if !ok {
		curSnap.BinaryShards[0].DummyAuthorizeKey(wireKey)
		return nil, sshgateway.BinaryRouteRef{}, authResultRouteNotFound, errors.New(errMsgAuthDenied)
	}
	allowed, aclReason := sh.CheckACL(ref, clientIP, nowUnix)
	if !allowed {
		sh.DummyAuthorizeKey(wireKey)
		return nil, sshgateway.BinaryRouteRef{}, mapBinaryACLReason(aclReason), errors.New(aclReason)
	}
	if sh.RequireHardwareKey(ref) && !sshgateway.IsHardwareKeyType(extractWireKeyType(wireKey)) {
		sh.DummyAuthorizeKey(wireKey)
		return nil, sshgateway.BinaryRouteRef{}, authResultHardwareKeyRequired, errors.New("hardware-backed FIDO2 public key is required")
	}
	var keyMatched bool
	if len(wireKey) > 0 {
		keyMatched = sh.AuthorizeKey(ref, wireKey)
	} else {
		keyMatched = binaryShardContainsKeyDigest(sh, username, keyDigest)
	}
	if !keyMatched {
		return nil, sshgateway.BinaryRouteRef{}, authResultKeyMismatch, errors.New(errMsgKeyRejected)
	}
	return sh, ref, authResultSuccess, nil
}

func mapBinaryACLReason(aclReason string) string {
	switch {
	case strings.Contains(aclReason, "gateway"):
		return authResultGatewayCIDRDenied
	case strings.Contains(aclReason, "policy"):
		return authResultPolicyDenied
	case strings.Contains(aclReason, "route expired"):
		return authResultRouteNotFound
	default:
		return authResultRouteCIDRDenied
	}
}

func (s *Server) authenticateDownstream(
	conn net.Conn,
	clientIP netip.Addr,
	hkState *hostKeysHolder,
) (
	*ssh.ServerConn,
	<-chan ssh.NewChannel,
	<-chan *ssh.Request,
	resolvedRouteTarget,
	[32]byte,
	[]byte,
	string,
	error,
) {
	lastReason := authResultHandshakeError

	// Pure public-key authentication ONLY: PasswordCallback, KeyboardInteractiveCallback,
	// and NoClientAuth remain unset on the pre-built ServerConfig template so only
	// "publickey" is offered.
	srvCfg := hkState.baseCfg
	srvCfg.PublicKeyCallback = func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if _, isCert := key.(*ssh.Certificate); isCert {
			lastReason = authResultCertRejected
			return nil, errors.New("ssh certificates are not permitted")
		}
		wireKey := key.Marshal()
		keyDigest := sha256.Sum256(wireKey)
		reason, evalErr := s.authorizeAuthProbe(meta.User(), clientIP, keyDigest, wireKey)
		if evalErr != nil {
			lastReason = reason
			return nil, evalErr
		}
		lastReason = authResultSuccess
		// Bind the raw digest and wire key to x/crypto's per-key cached
		// Permissions so post-auth re-verification uses the key that actually
		// signed, never the last probed key.
		return &ssh.Permissions{
			Extensions: map[string]string{
				permExtKeySHA256: string(keyDigest[:]),
				permExtKeyWire:   string(wireKey),
			},
		}, nil
	}
	if s.banner != "" {
		banner := s.banner
		srvCfg.BannerCallback = func(_ ssh.ConnMetadata) string {
			return banner
		}
	}

	downConn, downChans, downReqs, err := ssh.NewServerConn(conn, &srvCfg)
	if err != nil {
		// x/crypto/ssh caches the callback result of the signature-less key
		// query, so a client that got PK_OK and then sent a bad signature (or
		// disconnected) leaves lastReason at success: never report a failed
		// handshake as a successful authentication.
		if lastReason == authResultSuccess {
			lastReason = authResultHandshakeError
		}
		return nil, nil, nil, resolvedRouteTarget{}, [32]byte{}, nil, lastReason, err
	}

	// Post-auth re-verification against the latest snapshot using the key digest
	// and wire key bound to this connection's SSH Permissions.
	keyDigest, wireKey, ok := parsePermissionsKeys(downConn.Permissions)
	if !ok {
		_ = downConn.Close()
		return nil, nil, nil, resolvedRouteTarget{}, [32]byte{}, nil, authResultKeyMismatch,
			errors.New("authentication succeeded without bound key digest")
	}
	target, reason, evalErr := s.authorizeAuthAttemptTarget(downConn.User(), clientIP, keyDigest, wireKey)
	if evalErr != nil {
		_ = downConn.Close()
		return nil, nil, nil, resolvedRouteTarget{}, [32]byte{}, nil, reason, evalErr
	}
	return downConn, downChans, downReqs, target, keyDigest, wireKey, authResultSuccess, nil
}

var (
	cloudMetadataIPv4 = netip.MustParseAddr("100.100.100.200")
	cloudMetadataIPv6 = netip.MustParseAddr("fd00:ec2::254")
)

func upstreamDialControlWithGuard(
	allowLoopback bool,
	blockedSet, localIPSet sshgateway.CIDRSet,
) func(network, address string, c syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		return validateUpstreamDialAddressWithGuard(address, allowLoopback, blockedSet, localIPSet)
	}
}

func collectGatewayLocalPrefixes(listenAddrs ...string) []netip.Prefix {
	var out []netip.Prefix
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			var ip netip.Addr
			switch v := a.(type) {
			case *net.IPNet:
				if parsed, ok := netip.AddrFromSlice(v.IP); ok {
					ip = parsed
				}
			case *net.IPAddr:
				if parsed, ok := netip.AddrFromSlice(v.IP); ok {
					ip = parsed
				}
			}
			ip = ip.Unmap()
			if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
		}
	}
	for _, rawAddr := range listenAddrs {
		host, _, err := net.SplitHostPort(rawAddr)
		if err != nil {
			continue
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			continue
		}
		ip = ip.WithZone("").Unmap()
		if !ip.IsValid() || ip.IsLoopback() || ip.IsUnspecified() {
			continue
		}
		out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
	}
	return out
}

func validateUpstreamDialAddress(address string, allowLoopback bool) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: invalid address %q: %v", errUpstreamIPForbidden, address, err)
	}
	ip := ap.Addr().Unmap()
	if !ip.IsValid() {
		return fmt.Errorf("%w: invalid IP in %q", errUpstreamIPForbidden, address)
	}
	if ip.IsUnspecified() {
		return fmt.Errorf("%w: unspecified IP %s", errUpstreamIPForbidden, ip)
	}
	if ip.IsLinkLocalUnicast() {
		return fmt.Errorf("%w: link-local unicast IP %s", errUpstreamIPForbidden, ip)
	}
	if ip == cloudMetadataIPv4 || ip == cloudMetadataIPv6 {
		return fmt.Errorf("%w: cloud metadata IP %s", errUpstreamIPForbidden, ip)
	}
	if ip.IsMulticast() || ip.IsLinkLocalMulticast() {
		return fmt.Errorf("%w: multicast IP %s", errUpstreamIPForbidden, ip)
	}
	if ip.IsLoopback() && !allowLoopback {
		return fmt.Errorf("%w: loopback IP %s", errUpstreamIPForbidden, ip)
	}
	return nil
}

func validateUpstreamDialAddressWithGuard(
	address string,
	allowLoopback bool,
	blockedSet, localIPSet sshgateway.CIDRSet,
) error {
	if err := validateUpstreamDialAddress(address, allowLoopback); err != nil {
		return err
	}
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: invalid address %q: %v", errUpstreamIPForbidden, address, err)
	}
	ip := ap.Addr().Unmap()
	if !blockedSet.Empty() && blockedSet.Contains(ip) {
		return fmt.Errorf("%w: blocked upstream IP %s", errUpstreamIPForbidden, ip)
	}
	if !localIPSet.Empty() && localIPSet.Contains(ip) {
		return fmt.Errorf("%w: gateway local IP %s", errUpstreamIPForbidden, ip)
	}
	return nil
}

func parsePermissionsKeyDigest(perms *ssh.Permissions) ([32]byte, bool) {
	var dig [32]byte
	if perms == nil || perms.Extensions == nil {
		return dig, false
	}
	raw, ok := perms.Extensions[permExtKeySHA256]
	if !ok || len(raw) != len(dig) {
		return dig, false
	}
	copy(dig[:], raw)
	return dig, true
}

func parsePermissionsKeys(perms *ssh.Permissions) ([32]byte, []byte, bool) {
	dig, ok := parsePermissionsKeyDigest(perms)
	if !ok {
		return dig, nil, false
	}
	rawWire, okWire := perms.Extensions[permExtKeyWire]
	if !okWire || len(rawWire) == 0 {
		return dig, nil, false
	}
	wire := []byte(rawWire)
	if sha256.Sum256(wire) != dig {
		return [32]byte{}, nil, false
	}
	return dig, wire, true
}

func (s *Server) prepareUpstreamDial(target resolvedRouteTarget) (ssh.Signer, string, error) {
	identity := s.store.Identity()
	if identity == nil {
		s.metrics.incUpstreamError(upstreamReasonIdentityMissing)
		return nil, "", errors.New("gateway identity key unavailable")
	}
	if !target.valid() {
		s.metrics.incUpstreamError(upstreamReasonHostKeyMissing)
		return nil, "", errors.New("route backend host key missing")
	}

	dialAddr := target.backend
	if target.resolvedClusterIP {
		ap, err := netip.ParseAddrPort(target.backend)
		if err != nil || !ap.IsValid() || ap.Port() == 0 {
			s.metrics.incUpstreamError(upstreamReasonDialFailed)
			return nil, "", fmt.Errorf("%w: invalid resolved ClusterIP target %q", errUpstreamIPForbidden, target.backend)
		}
		canon := netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String()
		if err := validateUpstreamDialAddressWithGuard(
			canon, s.cfg.AllowLoopbackUpstream, s.blockedUpstreamSet, s.localIPSet,
		); err != nil {
			s.metrics.incUpstreamError(upstreamReasonDialFailed)
			return nil, "", err
		}
		dialAddr = canon
	}
	return identity, dialAddr, nil
}

func (s *Server) completeUpstreamSSHHandshake(
	rawUpConn net.Conn,
	dialAddr string,
	target resolvedRouteTarget,
	identity ssh.Signer,
	shardIdx uint64,
) (ssh.Conn, net.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	if !s.conns.track(shardIdx, rawUpConn) {
		s.metrics.incUpstreamError(upstreamReasonDialFailed)
		return nil, nil, nil, nil, errServerShuttingDown
	}

	if err := rawUpConn.SetDeadline(time.Now().Add(s.cfg.UpstreamDialTimeout)); err != nil {
		s.conns.untrack(shardIdx, rawUpConn)
		_ = rawUpConn.Close()
		s.metrics.incUpstreamError(upstreamReasonHandshakeFailed)
		return nil, nil, nil, nil, err
	}

	hostKeyMatched := false
	clientCfg := &ssh.ClientConfig{
		ClientVersion:     proxySSHVersion,
		User:              target.backendUser,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(identity)},
		HostKeyAlgorithms: target.hostKeyAlgos,
		Timeout:           s.cfg.UpstreamDialTimeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if _, isCert := key.(*ssh.Certificate); isCert {
				return fmt.Errorf("%w: upstream ssh host certificate is not permitted", errUpstreamHostKeyMismatch)
			}
			if !target.matchHostKey(key.Marshal()) {
				return fmt.Errorf("%w for %s", errUpstreamHostKeyMismatch, target.backend)
			}
			hostKeyMatched = true
			return nil
		},
	}
	applyHardenedClientCrypto(clientCfg)

	upConn, upChans, upReqs, err := ssh.NewClientConn(rawUpConn, dialAddr, clientCfg)
	if err != nil {
		s.conns.untrack(shardIdx, rawUpConn)
		_ = rawUpConn.Close()
		reason := upstreamReasonHandshakeFailed
		if errors.Is(err, errUpstreamHostKeyMismatch) {
			reason = upstreamReasonHostKeyMismatch
		} else if hostKeyMatched && strings.Contains(err.Error(), "unable to authenticate") {
			reason = upstreamReasonAuthFailed
		}
		s.metrics.incUpstreamError(reason)
		return nil, nil, nil, nil, fmt.Errorf("upstream ssh handshake %s: %w", dialAddr, err)
	}

	if err := rawUpConn.SetDeadline(time.Time{}); err != nil {
		s.conns.untrack(shardIdx, rawUpConn)
		_ = upConn.Close()
		s.metrics.incUpstreamError(upstreamReasonHandshakeFailed)
		return nil, nil, nil, nil, err
	}
	return upConn, rawUpConn, upChans, upReqs, nil
}

func (s *Server) dialUpstream(
	target resolvedRouteTarget,
	shardIdx uint64,
) (ssh.Conn, net.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	return s.dialUpstreamOpt(target, shardIdx, false)
}

func (s *Server) dialUpstreamTCP(ctx context.Context, dialAddr string) (net.Conn, error) {
	if s.cfg.UpstreamDialContext != nil {
		return s.cfg.UpstreamDialContext(ctx, "tcp", dialAddr)
	}
	return s.dialer.DialContext(ctx, "tcp", dialAddr)
}

func (s *Server) dialUpstreamOpt(
	target resolvedRouteTarget,
	shardIdx uint64,
	suppressTCPDialMetric bool,
) (ssh.Conn, net.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	identity, dialAddr, err := s.prepareUpstreamDial(target)
	if err != nil {
		return nil, nil, nil, nil, err
	}

	dialCtx, dialCancel := context.WithTimeout(s.hardCtx, s.cfg.UpstreamDialTimeout)
	rawUpConn, err := s.dialUpstreamTCP(dialCtx, dialAddr)
	dialCancel()
	if err != nil {
		if !suppressTCPDialMetric {
			s.metrics.incUpstreamError(upstreamReasonDialFailed)
		}
		return nil, nil, nil, nil, fmt.Errorf("%w %s: %w", errUpstreamTCPDial, dialAddr, err)
	}
	return s.completeUpstreamSSHHandshake(rawUpConn, dialAddr, target, identity, shardIdx)
}

func (s *Server) dialUpstreamAfterWake(
	ctx context.Context,
	target resolvedRouteTarget,
	shardIdx uint64,
) (ssh.Conn, net.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	identity, dialAddr, err := s.prepareUpstreamDial(target)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	rawUpConn, err := s.dialUpstreamWithRetryCtx(ctx, dialAddr, 15*time.Second)
	if err != nil {
		s.metrics.incUpstreamError(upstreamReasonDialFailed)
		return nil, nil, nil, nil, fmt.Errorf("%w %s: %w", errUpstreamTCPDial, dialAddr, err)
	}
	return s.completeUpstreamSSHHandshake(rawUpConn, dialAddr, target, identity, shardIdx)
}

func (s *Server) registerConnTimer(
	shardIdx uint64,
	user, clientIP, keyFingerprint, keyType, backend string,
	routeExpiresAtUnix, maxDurationExpiresAtUnix int64,
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
) (touch func(), stop func()) {
	onFire := func(reason wheelReason) {
		switch reason {
		case wheelReasonIdle:
			s.logger.Info("Closing idle SSH connection",
				"user", user,
				"clientIP", clientIP,
				"keyFingerprint", keyFingerprint,
				"keyType", keyType,
				"idleTimeout", s.cfg.IdleTimeout)
			s.metrics.IdleTimeouts.Inc()
		case wheelReasonExpired:
			curRouteExp := routeExpiresAtUnix
			if s.activeSessions != nil {
				if liveExp, ok := s.activeSessions.routeExpiresAt(shardIdx); ok {
					curRouteExp = liveExp
				}
			}
			maxDurFired := maxDurationExpiresAtUnix > 0 && time.Now().Unix() >= maxDurationExpiresAtUnix &&
				(curRouteExp <= 0 || maxDurationExpiresAtUnix <= curRouteExp)
			if maxDurFired {
				s.logger.Info("Closing active SSH connection after reaching maximum session duration",
					"user", user,
					"clientIP", clientIP,
					"keyFingerprint", keyFingerprint,
					"keyType", keyType,
					"backend", backend,
					"maxSessionDuration", s.cfg.MaxSessionDuration)
			} else {
				s.logger.Info("Closing active SSH connection after route expiration",
					"user", user,
					"clientIP", clientIP,
					"keyFingerprint", keyFingerprint,
					"keyType", keyType,
					"backend", backend)
			}
			if s.activeSessions == nil || s.activeSessions.remove(shardIdx) {
				if s.metrics != nil {
					if maxDurFired && s.metrics.MaxSessionDurationTimeouts != nil {
						s.metrics.MaxSessionDurationTimeouts.Inc()
					}
					if s.metrics.RevokedSessions != nil {
						s.metrics.RevokedSessions.Inc()
					}
				}
			}
		}
		_ = downConn.Close()
		if upConn != nil {
			_ = upConn.Close()
		}
	}
	curRouteExp := routeExpiresAtUnix
	if s.activeSessions != nil {
		if liveExp, ok := s.activeSessions.bindTimerCallback(shardIdx, onFire); ok {
			curRouteExp = liveExp
		}
	}
	effectiveExp := effectiveExpiresAtUnix(curRouteExp, maxDurationExpiresAtUnix)
	entry := s.wheel.Register(shardIdx, s.cfg.IdleTimeout, effectiveExp, onFire)
	if entry != nil {
		touch = entry.Touch
	}
	stop = func() {
		s.wheel.Unregister(entry)
	}
	return touch, stop
}

type sessionAuthContext struct {
	shardIdx                 uint64
	clientIP                 netip.Addr
	keyDigest                [32]byte
	keyWire                  []byte
	keyFingerprint           string
	keyType                  string
	maxDurationExpiresAtUnix int64
	initialTarget            resolvedRouteTarget
}

// bridgeConnections serves one authenticated downstream connection: it answers
// downstream global requests on a single goroutine and bridges each permitted
// "session" channel through up. upConn is the dedicated upstream connection in
// 1:1 mode and nil in multiplexed mode (where shared upstream connections must
// never be closed or receive no-more-sessions on behalf of one client).
func (s *Server) bridgeConnections(
	downConn *ssh.ServerConn,
	downChans <-chan ssh.NewChannel,
	downReqs <-chan *ssh.Request,
	up upstreamSessionOpener,
	upConn ssh.Conn,
	authCtx sessionAuthContext,
) {
	s.bridgeConnectionsWithInitialSession(downConn, downChans, downReqs, up, upConn, authCtx, nil)
}

func (s *Server) bridgeConnectionsWithInitialSession(
	downConn *ssh.ServerConn,
	downChans <-chan ssh.NewChannel,
	downReqs <-chan *ssh.Request,
	up upstreamSessionOpener,
	upConn ssh.Conn,
	authCtx sessionAuthContext,
	initialSess *preAcceptedSession,
) {
	s.bridgeConnectionsWithInitialState(downConn, downChans, downReqs, up, upConn, authCtx, initialSess, false)
}

func (s *Server) bridgeConnectionsWithInitialState(
	downConn *ssh.ServerConn,
	downChans <-chan ssh.NewChannel,
	downReqs <-chan *ssh.Request,
	up upstreamSessionOpener,
	upConn ssh.Conn,
	authCtx sessionAuthContext,
	initialSess *preAcceptedSession,
	initialNoMoreSessions bool,
) {
	s.bridgeConnectionsWithUpstreamControl(
		downConn, downChans, downReqs,
		up, upConn, nil, nil,
		authCtx, initialSess, nil, initialNoMoreSessions,
	)
}

func (s *Server) bridgeConnectionsWithUpstreamControl(
	downConn *ssh.ServerConn,
	downChans <-chan ssh.NewChannel,
	downReqs <-chan *ssh.Request,
	up upstreamSessionOpener,
	upConn ssh.Conn,
	upChans <-chan ssh.NewChannel,
	upReqs <-chan *ssh.Request,
	authCtx sessionAuthContext,
	initialSess *preAcceptedSession,
	initialDirectCh ssh.NewChannel,
	initialNoMoreSessions bool,
) {
	var noMoreSessions atomic.Bool
	if initialNoMoreSessions {
		noMoreSessions.Store(true)
		if upConn != nil {
			_, _, _ = upConn.SendRequest(sshReqNoMoreSessions, false, nil)
		}
	}

	touch, stopConnTimer := s.registerConnTimer(
		authCtx.shardIdx,
		downConn.User(),
		authCtx.clientIP.String(),
		authCtx.keyFingerprint,
		authCtx.keyType,
		authCtx.initialTarget.backend,
		authCtx.initialTarget.expiresAtUnix,
		authCtx.maxDurationExpiresAtUnix,
		downConn,
		upConn,
	)
	defer stopConnTimer()

	fwdState := newConnForwardState(s.cfg.MaxForwardsPerConn, s.cfg.MaxReverseForwardsPerConn)
	var sessWG sync.WaitGroup

	var upCtrlDone chan struct{}
	if upConn != nil && (upChans != nil || upReqs != nil) {
		upCtrlDone = make(chan struct{})
		go func() {
			defer close(upCtrlDone)
			serveUpstreamControlWithHandler(upChans, upReqs, func(newCh ssh.NewChannel) {
				s.handleUpstreamForwardChannel(downConn, upConn, newCh, touch, authCtx, fwdState, &sessWG)
			})
			_ = downConn.Close()
		}()
	}

	// Handle downstream global requests: allow keepalive, no-more-sessions
	// (empty payload only), and policy-permitted loopback tcpip-forward /
	// cancel-tcpip-forward; reject everything else.
	downReqsDone := make(chan struct{})
	go func() {
		defer close(downReqsDone)
		for req := range downReqs {
			switch req.Type {
			case sshReqKeepalive:
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			case sshReqNoMoreSessions:
				if len(req.Payload) != 0 {
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
					continue
				}
				if !noMoreSessions.Swap(true) && upConn != nil {
					_, _, _ = upConn.SendRequest(req.Type, false, nil)
				}
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			case sshReqTCPIPForward, sshReqCancelTCPIPForward:
				s.handleReverseForwardGlobalReq(downConn, upConn, req, touch, authCtx, fwdState)
			default:
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	}()

	sessionSem := make(chan struct{}, s.cfg.MaxSessionsPerConn)
	if initialSess != nil {
		sessionSem <- struct{}{}
		sessWG.Go(func() {
			defer func() { <-sessionSem }()
			s.handlePreAcceptedSessionChannel(downConn, upConn, initialSess, up, touch, authCtx, fwdState)
		})
	}
	if initialDirectCh != nil {
		sessWG.Go(func() {
			s.handleDirectTCPIPChannel(downConn, upConn, initialDirectCh, up, touch, authCtx, fwdState)
		})
	}
	for newCh := range downChans {
		switch newCh.ChannelType() {
		case sshChannelSession:
			if noMoreSessions.Load() {
				_ = newCh.Reject(ssh.Prohibited, "no more sessions permitted")
				continue
			}
			if len(newCh.ExtraData()) != 0 {
				_ = newCh.Reject(ssh.Prohibited, "session channel extra data is not permitted")
				continue
			}
			select {
			case sessionSem <- struct{}{}:
			default:
				_ = newCh.Reject(ssh.ResourceShortage, "maximum concurrent sessions per connection exceeded")
				continue
			}
			sessWG.Go(func() {
				defer func() { <-sessionSem }()
				s.handleSessionChannel(downConn, upConn, newCh, up, touch, authCtx, fwdState)
			})
		case sshChannelDirectTCPIP:
			if !s.cfg.Forwarding.LocalLoopback {
				s.metrics.fwdLocalRejected.Inc()
				_ = newCh.Reject(ssh.Prohibited, "local port forwarding is disabled")
				continue
			}
			sessWG.Go(func() {
				s.handleDirectTCPIPChannel(downConn, upConn, newCh, up, touch, authCtx, fwdState)
			})
		default:
			_ = newCh.Reject(ssh.Prohibited, "channel type is not permitted")
		}
	}

	stopConnTimer()
	// Downstream transport closed: close a dedicated upstream immediately to
	// unblock active sessions and upstream control loops. Shared upstream
	// channels are closed per session as their downstream halves fail.
	if upConn != nil {
		_ = upConn.Close()
	}
	if upCtrlDone != nil {
		<-upCtrlDone
	}
	sessWG.Wait()
	_ = downConn.Close()
	<-downReqsDone
}

func (s *Server) rejectRevokedSessionChannel(
	authCtx sessionAuthContext,
	username, reason string,
	evalErr error,
	newCh ssh.NewChannel,
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
) {
	backend := authCtx.initialTarget.backend
	if evalErr != nil {
		s.logger.Info("Rejecting session channel after authorization revocation",
			"user", username,
			"clientIP", authCtx.clientIP.String(),
			"backend", backend,
			"reason", reason,
			"error", evalErr)
	} else {
		s.logger.Info("Rejecting session channel after route target change",
			"user", username,
			"clientIP", authCtx.clientIP.String(),
			"backend", backend,
			"reason", reason)
	}
	if s.activeSessions == nil || s.activeSessions.remove(authCtx.shardIdx) {
		if s.metrics != nil && s.metrics.RevokedSessions != nil {
			s.metrics.RevokedSessions.Inc()
		}
	}
	_ = newCh.Reject(ssh.Prohibited, "session authorization revoked")
	_ = downConn.Close()
	if upConn != nil {
		_ = upConn.Close()
	}
}

func (s *Server) handleSessionChannel(
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
	newCh ssh.NewChannel,
	up upstreamSessionOpener,
	touch func(),
	authCtx sessionAuthContext,
	fwdState *connForwardState,
) {
	username := downConn.User()
	curTarget, reason, evalErr := s.authorizeAuthAttemptTarget(username, authCtx.clientIP, authCtx.keyDigest, authCtx.keyWire)
	if evalErr != nil {
		s.rejectRevokedSessionChannel(authCtx, username, reason, evalErr, newCh, downConn, upConn)
		return
	}
	if upConn != nil && authCtx.initialTarget.valid() && !authCtx.initialTarget.matches(curTarget) {
		s.rejectRevokedSessionChannel(authCtx, username, revokedReasonTargetChanged, nil, newCh, downConn, upConn)
		return
	}

	meta := SessionMetadata{
		User:           username,
		ClientIP:       authCtx.clientIP.String(),
		Backend:        curTarget.backend,
		BackendUser:    curTarget.backendUser,
		KeyFingerprint: authCtx.keyFingerprint,
		KeyType:        authCtx.keyType,
	}
	var abortFn atomic.Pointer[func()]
	var rec *SessionRecorder
	if s.audit != nil {
		var err error
		rec, err = s.audit.OpenSessionWithMeta(meta, func(writeErr error) {
			s.metrics.AuditWriteErrors.Inc()
			s.logger.Error("Audit recording write failed; terminating session fail-closed",
				"user", username, "error", writeErr)
			if fn := abortFn.Load(); fn != nil && *fn != nil {
				(*fn)()
			}
		})
		if err != nil {
			s.logger.Error("Audit recording failed; rejecting session channel fail-closed",
				"user", username, "error", err)
			_ = newCh.Reject(ssh.ResourceShortage, "session audit recording unavailable")
			return
		}
		defer func() { _ = rec.Close() }()
	}

	upCh, upChReqs, release, err := up.openSession(curTarget)
	if err != nil {
		if openErr, ok := errors.AsType[*ssh.OpenChannelError](err); ok {
			_ = newCh.Reject(openErr.Reason, openErr.Message)
		} else {
			_ = newCh.Reject(ssh.ConnectionFailed, "failed to open upstream session channel")
		}
		return
	}
	defer release()

	downCh, downChReqs, err := newCh.Accept()
	if err != nil {
		_ = upCh.Close()
		return
	}
	if touch != nil {
		touch()
	}

	allowAgent := upConn != nil && s.effectiveForwarding(curTarget.forwarding).Agent
	var onAgentAccepted func()
	if allowAgent && fwdState != nil {
		onAgentAccepted = func() { fwdState.agentEnabled.Store(true) }
	}
	bridgeSessionWithBufferedReqs(
		downCh, downChReqs, nil,
		upCh, upChReqs, rec, s.logger, meta, &abortFn, touch,
		allowAgent, onAgentAccepted, s.metrics.fwdAgentRejected.Inc,
	)
}

func (s *Server) handlePreAcceptedSessionChannel(
	downConn *ssh.ServerConn,
	upConn ssh.Conn,
	preSess *preAcceptedSession,
	up upstreamSessionOpener,
	touch func(),
	authCtx sessionAuthContext,
	fwdState *connForwardState,
) {
	username := downConn.User()
	curTarget, reason, evalErr := s.authorizeAuthAttemptTarget(username, authCtx.clientIP, authCtx.keyDigest, authCtx.keyWire)
	if evalErr != nil || (upConn != nil && authCtx.initialTarget.valid() && !authCtx.initialTarget.matches(curTarget)) {
		if evalErr == nil {
			reason = revokedReasonTargetChanged
		}
		s.logger.Info("Closing pre-accepted session channel after authorization or route change",
			"user", username,
			"clientIP", authCtx.clientIP.String(),
			"backend", authCtx.initialTarget.backend,
			"reason", reason)
		if s.activeSessions == nil || s.activeSessions.remove(authCtx.shardIdx) {
			if s.metrics != nil && s.metrics.RevokedSessions != nil {
				s.metrics.RevokedSessions.Inc()
			}
		}
		_ = preSess.downCh.Close()
		_ = downConn.Close()
		if upConn != nil {
			_ = upConn.Close()
		}
		return
	}

	meta := SessionMetadata{
		User:           username,
		ClientIP:       authCtx.clientIP.String(),
		Backend:        curTarget.backend,
		BackendUser:    curTarget.backendUser,
		KeyFingerprint: authCtx.keyFingerprint,
		KeyType:        authCtx.keyType,
	}
	var abortFn atomic.Pointer[func()]
	var rec *SessionRecorder
	if s.audit != nil {
		var err error
		rec, err = s.audit.OpenSessionWithMeta(meta, func(writeErr error) {
			s.metrics.AuditWriteErrors.Inc()
			s.logger.Error("Audit recording write failed; terminating session fail-closed",
				"user", username, "error", writeErr)
			if fn := abortFn.Load(); fn != nil && *fn != nil {
				(*fn)()
			}
		})
		if err != nil {
			s.logger.Error("Audit recording failed; closing pre-accepted session channel fail-closed",
				"user", username, "error", err)
			failPreAcceptedWakeSession(preSess, "session audit recording unavailable")
			return
		}
		defer func() { _ = rec.Close() }()
	}

	upCh, upChReqs, release, err := up.openSession(curTarget)
	if err != nil {
		failPreAcceptedWakeSession(preSess, "failed to open upstream session channel")
		return
	}
	defer release()

	if touch != nil {
		touch()
	}

	allowAgent := upConn != nil && s.effectiveForwarding(curTarget.forwarding).Agent
	var onAgentAccepted func()
	if allowAgent && fwdState != nil {
		onAgentAccepted = func() { fwdState.agentEnabled.Store(true) }
	}
	bridgeSessionWithBufferedReqs(
		preSess.downCh, preSess.downChReqs, preSess.bufferedReqs,
		upCh, upChReqs, rec, s.logger, meta, &abortFn, touch,
		allowAgent, onAgentAccepted, s.metrics.fwdAgentRejected.Inc,
	)
}

// sessionStartGate orders downstream exec/shell/subsystem SSH_MSG_CHANNEL_SUCCESS
// replies ahead of upstream EOF/exit-status/CLOSE without ever holding a mutex
// across blocking network I/O (eliminating bidirectional request deadlocks).
type sessionStartGate struct {
	mu   sync.Mutex
	done chan struct{}
}

func (g *sessionStartGate) begin() {
	g.mu.Lock()
	if g.done == nil {
		g.done = make(chan struct{})
	}
	g.mu.Unlock()
}

func (g *sessionStartGate) end() {
	g.mu.Lock()
	if g.done != nil {
		close(g.done)
		g.done = nil
	}
	g.mu.Unlock()
}

func (g *sessionStartGate) wait() {
	g.mu.Lock()
	ch := g.done
	g.mu.Unlock()
	if ch != nil {
		<-ch
	}
}

// auditFirstWriter writes to the session recorder BEFORE forwarding bytes to
// the downstream client so a mid-session disk/audit failure terminates the
// session fail-closed before unrecorded output is delivered.
type auditFirstWriter struct {
	rec    *SessionRecorder
	dst    io.Writer
	stderr bool
}

func (w auditFirstWriter) Write(p []byte) (int, error) {
	var err error
	if w.stderr {
		_, err = w.rec.WriteStderr(p)
	} else {
		_, err = w.rec.Write(p)
	}
	if err != nil {
		return 0, err
	}
	return w.dst.Write(p)
}

func bridgeSessionWithBufferedReqs(
	downCh ssh.Channel,
	downChReqs <-chan *ssh.Request,
	bufferedReqs []bufferedSessionReq,
	upCh ssh.Channel,
	upChReqs <-chan *ssh.Request,
	rec *SessionRecorder,
	logger *slog.Logger,
	meta SessionMetadata,
	abortFn *atomic.Pointer[func()],
	touch func(),
	allowAgent bool,
	onAgentAccepted func(),
	onAgentRejected func(),
) {
	var closeDownOnce, closeUpOnce sync.Once
	closeDown := func() { closeDownOnce.Do(func() { _ = downCh.Close() }) }
	closeUp := func() { closeUpOnce.Do(func() { _ = upCh.Close() }) }

	abort := func() {
		closeDown()
		closeUp()
	}
	if abortFn != nil {
		abortFn.Store(&abort)
	}

	var startGate sessionStartGate

	// 1. Downstream -> Upstream stdin (adaptive pooled buffer + CloseWrite propagation).
	var stdinWG sync.WaitGroup
	stdinWG.Go(func() {
		_ = copyAdaptiveWithTouch(upCh, downCh, smallIOBufSize, touch)
		_ = upCh.CloseWrite()
	})

	// 2. Upstream -> Downstream stderr (captured by audit recorder when enabled).
	var outWG sync.WaitGroup
	outWG.Go(func() {
		var dst io.Writer = downCh.Stderr()
		if rec != nil {
			dst = auditFirstWriter{rec: rec, dst: downCh.Stderr(), stderr: true}
		}
		if err := copyAdaptiveWithTouch(dst, upCh.Stderr(), smallIOBufSize, touch); err != nil && rec != nil && rec.WriteError() != nil {
			abort()
		}
	})

	// 3. Downstream -> Upstream channel requests (strict allowlist; blocks x11-req and gates agent forwarding).
	downReqsDone := make(chan struct{})
	go func() {
		defer close(downReqsDone)
		defer startGate.end()
		if replayBufferedSessionReqs(bufferedReqs, upCh, rec, logger, meta, &startGate, touch, abort, allowAgent, onAgentAccepted, onAgentRejected) {
			forwardDownstreamSessionReqs(downChReqs, upCh, rec, logger, meta, &startGate, touch, abort, allowAgent, onAgentAccepted, onAgentRejected)
		}
		// Client closed downstream channel; close upstream to unblock any stuck reads.
		closeUp()
	}()

	// 4. Upstream -> Downstream channel requests (exit-status, exit-signal, xon-xoff, eow).
	upReqsDone := make(chan struct{})
	go func() {
		defer close(upReqsDone)
		forwardUpstreamSessionReqs(upChReqs, downCh, &startGate)
	}()

	// 5. Upstream -> Downstream stdout on the calling goroutine. When auditing,
	// output is coalesced under backpressure into bounded batches that are
	// recorded before being forwarded (fail-closed).
	if err := copySessionStdout(downCh, upCh, rec, touch); err != nil && rec != nil && rec.WriteError() != nil {
		abort()
	}

	// Wait for all upstream stdout/stderr AND any in-flight start request
	// (exec/shell/subsystem) audit recording before closing the recorder and
	// sending CloseWrite to downstream.
	outWG.Wait()
	startGate.wait()
	if rec != nil {
		_ = rec.Close()
	}
	_ = downCh.CloseWrite()
	<-upReqsDone
	startGate.wait()
	closeDown()
	closeUp()
	<-downReqsDone
	stdinWG.Wait()
}

func replayBufferedSessionReqs(
	buffered []bufferedSessionReq,
	upCh ssh.Channel,
	rec *SessionRecorder,
	logger *slog.Logger,
	meta SessionMetadata,
	startGate *sessionStartGate,
	touch func(),
	abort func(),
	allowAgent bool,
	onAgentAccepted func(),
	onAgentRejected func(),
) bool {
	for _, br := range buffered {
		req := br.req
		if !isAllowedDownstreamSessionReqFor(req.Type, allowAgent, len(req.Payload)) {
			if req.Type == sshSessionReqAuthAgent && onAgentRejected != nil {
				onAgentRejected()
			}
			if !br.replied && req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		if touch != nil {
			touch()
		}
		isStartReq := isSessionStartReq(req.Type)
		if isStartReq {
			startGate.begin()
		}
		ok, err := upCh.SendRequest(req.Type, req.WantReply, req.Payload)
		accepted := err == nil && (!req.WantReply || ok)
		if req.Type == sshSessionReqAuthAgent {
			if accepted && onAgentAccepted != nil {
				onAgentAccepted()
			} else if !accepted && onAgentRejected != nil {
				onAgentRejected()
			}
		}
		if recErr := auditSessionChannelReq(logger, rec, meta, req, accepted); recErr != nil {
			if isStartReq {
				startGate.end()
			}
			if !br.replied && req.WantReply {
				_ = req.Reply(false, nil)
			}
			if abort != nil {
				abort()
			}
			return false
		}
		if !br.replied && req.WantReply {
			_ = req.Reply(accepted, nil)
		}
		if isStartReq {
			startGate.end()
		}
		if rec != nil && accepted {
			recordWindowSizeFromReq(rec, req)
		}
	}
	return true
}

func forwardDownstreamSessionReqs(
	downChReqs <-chan *ssh.Request,
	upCh ssh.Channel,
	rec *SessionRecorder,
	logger *slog.Logger,
	meta SessionMetadata,
	startGate *sessionStartGate,
	touch func(),
	abort func(),
	allowAgent bool,
	onAgentAccepted func(),
	onAgentRejected func(),
) {
	for req := range downChReqs {
		if !isAllowedDownstreamSessionReqFor(req.Type, allowAgent, len(req.Payload)) {
			if req.Type == sshSessionReqAuthAgent && onAgentRejected != nil {
				onAgentRejected()
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		if touch != nil {
			touch()
		}
		isStartReq := isSessionStartReq(req.Type)
		if isStartReq {
			startGate.begin()
		}
		ok, err := upCh.SendRequest(req.Type, req.WantReply, req.Payload)
		accepted := err == nil && (!req.WantReply || ok)
		if req.Type == sshSessionReqAuthAgent {
			if accepted && onAgentAccepted != nil {
				onAgentAccepted()
			} else if !accepted && onAgentRejected != nil {
				onAgentRejected()
			}
		}
		if recErr := auditSessionChannelReq(logger, rec, meta, req, accepted); recErr != nil {
			if isStartReq {
				startGate.end()
			}
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			if abort != nil {
				abort()
			}
			return
		}
		if req.WantReply {
			_ = req.Reply(accepted, nil)
		}
		if isStartReq {
			startGate.end()
		}
		if rec != nil && accepted {
			recordWindowSizeFromReq(rec, req)
		}
	}
}

func auditSessionChannelReq(
	logger *slog.Logger,
	rec *SessionRecorder,
	meta SessionMetadata,
	req *ssh.Request,
	accepted bool,
) error {
	var detail string
	var logKey string
	switch req.Type {
	case sshSessionReqExec:
		var payload struct{ Cmd string }
		logKey = "command"
		if err := ssh.Unmarshal(req.Payload, &payload); err == nil {
			detail = payload.Cmd
		} else {
			detail = malformedAuditReqDetail
		}
	case sshSessionReqSubsys:
		var payload struct{ Name string }
		logKey = sshSessionReqSubsys
		if err := ssh.Unmarshal(req.Payload, &payload); err == nil {
			detail = payload.Name
		} else {
			detail = malformedAuditReqDetail
		}
	case sshSessionReqShell, sshSessionReqAuthAgent:
		// Shell and auth-agent requests carry no payload parameters.
	case sshSessionReqEnv:
		var payload struct {
			Name  string
			Value string
		}
		logKey = "name"
		// Never log or record payload.Value (env values often carry secrets/tokens).
		if err := ssh.Unmarshal(req.Payload, &payload); err == nil {
			detail = payload.Name
		} else {
			detail = malformedAuditReqDetail
		}
	default:
		return nil
	}

	if logger != nil {
		if logKey == "" {
			logger.Info(msgAuditedSSHReq,
				"type", req.Type,
				"user", meta.User,
				"clientIP", meta.ClientIP,
				"backend", meta.Backend,
				"backendUser", meta.BackendUser,
				"accepted", accepted)
		} else {
			logger.Info(msgAuditedSSHReq,
				"type", req.Type,
				logKey, sanitizeAuditLogDetail(detail),
				"user", meta.User,
				"clientIP", meta.ClientIP,
				"backend", meta.Backend,
				"backendUser", meta.BackendUser,
				"accepted", accepted)
		}
	}

	if rec != nil {
		recDetail := detail
		if !accepted {
			if recDetail == "" {
				recDetail = "[rejected]"
			} else {
				recDetail += " [rejected]"
			}
		}
		return rec.RecordEvent(req.Type, recDetail)
	}
	return nil
}

func sanitizeAuditLogDetail(s string) string {
	const maxLogDetailLen = 512
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(min(len(s), maxLogDetailLen))
	truncated := false
	for _, r := range s {
		if b.Len() >= maxLogDetailLen {
			truncated = true
			break
		}
		if r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
			continue
		}
		b.WriteRune(r)
	}
	if truncated {
		b.WriteString("...")
	}
	return b.String()
}

func forwardUpstreamSessionReqs(
	upChReqs <-chan *ssh.Request,
	downCh ssh.Channel,
	startGate *sessionStartGate,
) {
	for req := range upChReqs {
		if !isAllowedUpstreamSessionReq(req.Type) {
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
			continue
		}
		if req.Type == "exit-status" || req.Type == "exit-signal" {
			startGate.wait()
		}
		ok, err := downCh.SendRequest(req.Type, req.WantReply, req.Payload)
		if req.WantReply {
			_ = req.Reply(err == nil && ok, nil)
		}
	}
}

func copySessionStdout(downCh ssh.Channel, upCh ssh.Channel, rec *SessionRecorder, touch func()) error {
	if rec != nil {
		return copyAuditedCoalescedWithTouch(downCh, upCh, rec, touch)
	}
	return copyAdaptiveWithTouch(downCh, upCh, mediumIOBufSize, touch)
}

func isSessionStartReq(reqType string) bool {
	return reqType == sshSessionReqExec || reqType == sshSessionReqShell || reqType == sshSessionReqSubsys
}

func isAllowedDownstreamSessionReqFor(reqType string, allowAgent bool, payloadLen int) bool {
	if reqType == sshSessionReqAuthAgent {
		return allowAgent && payloadLen == 0
	}
	switch reqType {
	case sshSessionReqPtyReq, sshSessionReqShell, sshSessionReqExec, sshSessionReqSubsys,
		sshSessionReqWinChg, sshSessionReqEnv, "signal", "break", "xon-xoff":
		return true
	default:
		// Explicitly blocks x11-req and any unknown request.
		return false
	}
}

func isAllowedUpstreamSessionReq(reqType string) bool {
	switch reqType {
	case "exit-status", "exit-signal", "xon-xoff", "eow@openssh.com", sshReqKeepalive:
		return true
	default:
		return false
	}
}

func recordWindowSizeFromReq(rec *SessionRecorder, req *ssh.Request) {
	switch req.Type {
	case sshSessionReqPtyReq:
		var pty struct {
			Term   string
			Cols   uint32
			Rows   uint32
			Width  uint32
			Height uint32
			Modes  string
		}
		if err := ssh.Unmarshal(req.Payload, &pty); err == nil {
			rec.SetWindowSize(int(min(pty.Cols, maxTermDim)), int(min(pty.Rows, maxTermDim)))
		}
	case sshSessionReqWinChg:
		var win struct {
			Cols   uint32
			Rows   uint32
			Width  uint32
			Height uint32
		}
		if err := ssh.Unmarshal(req.Payload, &win); err == nil {
			rec.SetWindowSize(int(min(win.Cols, maxTermDim)), int(min(win.Rows, maxTermDim)))
		}
	}
}

func acquireIOBuf(size int) (*[]byte, *sync.Pool) {
	switch size {
	case smallIOBufSize:
		return smallIOBufPool.Get().(*[]byte), &smallIOBufPool
	case mediumIOBufSize:
		return mediumIOBufPool.Get().(*[]byte), &mediumIOBufPool
	default:
		return bulkIOBufPool.Get().(*[]byte), &bulkIOBufPool
	}
}

func copyAdaptiveWithTouch(dst io.Writer, src io.Reader, initSize int, onData func()) error {
	waitReadableIfSocket(src)
	ab := newAdaptiveIOBuf(initSize)
	defer ab.release()

	for {
		buf := ab.slice()
		n, readErr := src.Read(buf)
		if n > 0 {
			if err := writeAll(dst, buf[:n]); err != nil {
				return err
			}
			if onData != nil {
				onData()
			}
			ab.observe(n)
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			return readErr
		}
	}
}

func writeAll(dst io.Writer, p []byte) error {
	for len(p) > 0 {
		nw, err := dst.Write(p)
		if nw > 0 {
			p = p[nw:]
		}
		if err != nil {
			return err
		}
		if nw == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}
