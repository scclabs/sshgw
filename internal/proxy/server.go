package proxy

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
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
	defaultMaxSessionsPerConn   = 16
	defaultMaxAuthTries         = 6
	defaultTCPKeepAlivePeriod   = 30 * time.Second
	defaultHTTPShutdownTimeout  = 5 * time.Second
	proxySSHVersion             = "SSH-2.0-sshgw"

	sshReqKeepalive      = "keepalive@openssh.com"
	sshReqNoMoreSessions = "no-more-sessions@openssh.com"
	sshReqHostkeys       = "hostkeys-00@openssh.com"
	sshReqHostkeysProve  = "hostkeys-prove-00@openssh.com"
	sshChannelSession    = "session"
)

// ServerConfig configures the native sshgw SSH gateway proxy engine.
type ServerConfig struct {
	ListenAddr           string
	ProbeAddr            string
	MetricsAddr          string
	ConfigDir            string
	HostKeyDir           string
	IdentityKeyPath      string
	ConfigPollInterval   time.Duration
	SecretPollInterval   time.Duration
	ShardSyncGrace       time.Duration
	LoginGraceTime       time.Duration
	UpstreamDialTimeout  time.Duration
	ShutdownDrainTimeout time.Duration
	MaxConnections       int
	MaxUnauthConnections int
	BannerText           string
	ProxyProtocol        ProxyProtocolConfig
	FailToBan            FailToBanConfig
	Audit                AuditConfig
	Logger               *slog.Logger
}

// Server is the native Go SSH proxy data plane powered by golang.org/x/crypto/ssh.
// It enforces pure public-key authentication, 3-layer CIDR access control, bounded
// rate limiting and fail-to-ban, strict PROXY protocol parsing, strict session-only
// channel allowlisting, lock-free hot reloads, and graceful SIGTERM session draining.
type Server struct {
	cfg         ServerConfig
	logger      *slog.Logger
	metrics     *Metrics
	rateLimiter *RateLimiter
	failToBan   *FailToBan
	audit       *AuditManager
	store       *Store

	connSem   chan struct{}
	unauthSem chan struct{}

	draining atomic.Bool

	mu           sync.Mutex
	started      bool
	sshListener  net.Listener
	probeServer  *http.Server
	probeAddr    string
	metricsSrv   *http.Server
	metricsAddr  string
	storeCancel  context.CancelFunc
	storeDone    chan struct{}
	acceptDone   chan struct{}
	activeConns  map[io.Closer]struct{}
	connsWG      sync.WaitGroup
	shutdownOnce sync.Once
}

// NewServer constructs a native SSH proxy Server from cfg.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = defaultListenAddr
	}
	if cfg.LoginGraceTime <= 0 {
		cfg.LoginGraceTime = defaultLoginGraceTime
	}
	if cfg.UpstreamDialTimeout <= 0 {
		cfg.UpstreamDialTimeout = defaultUpstreamDialTimeout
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
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}

	auditMgr, err := NewAuditManager(cfg.Audit)
	if err != nil {
		return nil, fmt.Errorf("initialize audit manager: %w", err)
	}

	metrics := NewMetrics()
	rateLimiter := NewRateLimiter(nil)
	failToBan := NewFailToBan(cfg.FailToBan, cfg.Logger, nil)
	store := NewStore(StoreConfig{
		ConfigDir:          cfg.ConfigDir,
		HostKeyDir:         cfg.HostKeyDir,
		IdentityKeyPath:    cfg.IdentityKeyPath,
		ConfigPollInterval: cfg.ConfigPollInterval,
		SecretPollInterval: cfg.SecretPollInterval,
		ShardSyncGrace:     cfg.ShardSyncGrace,
		RateLimiter:        rateLimiter,
		Metrics:            metrics,
		Logger:             cfg.Logger,
	})

	return &Server{
		cfg:         cfg,
		logger:      cfg.Logger,
		metrics:     metrics,
		rateLimiter: rateLimiter,
		failToBan:   failToBan,
		audit:       auditMgr,
		store:       store,
		connSem:     make(chan struct{}, cfg.MaxConnections),
		unauthSem:   make(chan struct{}, cfg.MaxUnauthConnections),
		activeConns: make(map[io.Closer]struct{}),
	}, nil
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

// Start loads initial configuration and begins accepting SSH, probe, and metrics traffic.
func (s *Server) Start(ctx context.Context) error {
	s.mu.Lock()
	if s.started {
		s.mu.Unlock()
		return errors.New("proxy server already started")
	}
	s.started = true
	s.mu.Unlock()

	s.store.LoadAll()

	sshLn, err := net.Listen("tcp", s.cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("listen ssh %s: %w", s.cfg.ListenAddr, err)
	}

	var probeLn net.Listener
	if s.cfg.ProbeAddr != "" {
		probeLn, err = net.Listen("tcp", s.cfg.ProbeAddr)
		if err != nil {
			_ = sshLn.Close()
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
			return fmt.Errorf("listen metrics %s: %w", s.cfg.MetricsAddr, err)
		}
	}

	storeCtx, storeCancel := context.WithCancel(ctx)
	storeDone := make(chan struct{})
	acceptDone := make(chan struct{})

	s.mu.Lock()
	s.sshListener = sshLn
	s.storeCancel = storeCancel
	s.storeDone = storeDone
	s.acceptDone = acceptDone

	if probeLn != nil {
		s.probeAddr = probeLn.Addr().String()
		s.probeServer = &http.Server{
			Handler:           newProbeMux(s.Ready),
			ReadHeaderTimeout: 5 * time.Second,
		}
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
		s.metricsSrv = &http.Server{
			Handler:           mux,
			ReadHeaderTimeout: 5 * time.Second,
		}
		go func() {
			if serveErr := s.metricsSrv.Serve(metricsLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
				s.logger.Error("Metrics HTTP server exited unexpectedly", "error", serveErr)
			}
		}()
	}
	s.mu.Unlock()

	go func() {
		defer close(storeDone)
		s.store.Run(storeCtx)
	}()

	go func() {
		defer close(acceptDone)
		s.acceptLoop(sshLn)
	}()

	s.logger.Info("Started sshgw proxy server",
		"listenAddr", sshLn.Addr().String(),
		"probeAddr", s.probeAddr,
		"metricsAddr", s.metricsAddr)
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
// active sessions to finish until ctx expires, force-closes any remaining
// connections, and shuts down auxiliary HTTP servers.
func (s *Server) Shutdown(ctx context.Context) error {
	var firstErr error
	s.shutdownOnce.Do(func() {
		s.draining.Store(true)
		s.logger.Info("Draining sshgw proxy server")

		s.mu.Lock()
		sshLn := s.sshListener
		storeCancel := s.storeCancel
		storeDone := s.storeDone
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
			s.logger.Info("All active SSH sessions drained cleanly")
		case <-ctx.Done():
			s.logger.Warn("Drain timeout reached; closing remaining active SSH connections")
			s.closeAllActiveConns()
			<-drained
		}

		if storeDone != nil {
			<-storeDone
		}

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
			s.metrics.ConnectionsTotal.WithLabelValues("draining").Inc()
			_ = rawConn.Close()
			continue
		}

		select {
		case s.connSem <- struct{}{}:
		default:
			s.metrics.ConnectionsTotal.WithLabelValues("max_connections").Inc()
			_ = rawConn.Close()
			continue
		}

		select {
		case s.unauthSem <- struct{}{}:
		default:
			<-s.connSem
			s.metrics.ConnectionsTotal.WithLabelValues("max_unauth_connections").Inc()
			_ = rawConn.Close()
			continue
		}

		if tcpConn, ok := rawConn.(*net.TCPConn); ok {
			_ = tcpConn.SetKeepAlive(true)
			_ = tcpConn.SetKeepAlivePeriod(defaultTCPKeepAlivePeriod)
		}

		s.trackConn(rawConn)
		s.metrics.ActiveConnections.Inc()
		s.connsWG.Add(1)
		go func(c net.Conn) {
			defer s.connsWG.Done()
			defer s.metrics.ActiveConnections.Dec()
			defer s.untrackConn(c)
			defer func() { <-s.connSem }()
			s.handleConn(c)
		}(rawConn)
	}
}

func (s *Server) trackConn(c io.Closer) {
	s.mu.Lock()
	s.activeConns[c] = struct{}{}
	s.mu.Unlock()
}

func (s *Server) untrackConn(c io.Closer) {
	s.mu.Lock()
	delete(s.activeConns, c)
	s.mu.Unlock()
}

func (s *Server) closeAllActiveConns() {
	s.mu.Lock()
	conns := make([]io.Closer, 0, len(s.activeConns))
	for c := range s.activeConns {
		conns = append(conns, c)
	}
	s.mu.Unlock()
	for _, c := range conns {
		_ = c.Close()
	}
}

func (s *Server) handleConn(rawConn net.Conn) {
	var unauthReleaseOnce sync.Once
	releaseUnauth := func() {
		unauthReleaseOnce.Do(func() {
			<-s.unauthSem
		})
	}
	defer releaseUnauth()
	defer func() { _ = rawConn.Close() }()

	conn, err := unwrapProxyProtocol(rawConn, s.cfg.ProxyProtocol)
	if err != nil {
		s.metrics.ConnectionsTotal.WithLabelValues("proxy_protocol_rejected").Inc()
		s.logger.Warn("Rejected connection due to PROXY protocol error",
			"peer", rawConn.RemoteAddr().String(), "error", err)
		return
	}

	clientIP, ok := extractRemoteAddrIP(conn.RemoteAddr())
	if !ok {
		s.metrics.ConnectionsTotal.WithLabelValues("invalid_remote_addr").Inc()
		return
	}

	snap := s.store.Snapshot()
	hostKeys := s.store.HostKeys()
	if snap == nil || len(hostKeys) == 0 {
		s.metrics.ConnectionsTotal.WithLabelValues("not_ready").Inc()
		return
	}

	// Pre-handshake defenses: gateway CIDR, FailToBan, and bounded per-IP RateLimit.
	if !checkGatewayCIDR(clientIP, snap.GWAllow, snap.GWDeny) {
		s.metrics.ConnectionsTotal.WithLabelValues("gateway_cidr_denied").Inc()
		s.logger.Debug("Rejected connection by gateway CIDR policy", "clientIP", clientIP.String())
		return
	}
	if !s.failToBan.Allow(clientIP) {
		s.metrics.ConnectionsTotal.WithLabelValues("failtoban_denied").Inc()
		return
	}
	if !s.rateLimiter.Allow(clientIP) {
		s.metrics.ConnectionsTotal.WithLabelValues("rate_limited").Inc()
		return
	}

	s.metrics.ConnectionsTotal.WithLabelValues("accepted").Inc()

	if err := conn.SetDeadline(time.Now().Add(s.cfg.LoginGraceTime)); err != nil {
		return
	}

	handshakeStart := time.Now()
	downConn, downChans, downReqs, route, authReason, err := s.authenticateDownstream(conn, clientIP, hostKeys)
	s.metrics.HandshakeDuration.Observe(time.Since(handshakeStart).Seconds())
	releaseUnauth()

	if err != nil {
		s.metrics.AuthTotal.WithLabelValues(authReason).Inc()
		s.failToBan.RecordFailure(clientIP)
		s.logger.Info("Downstream SSH authentication failed",
			"clientIP", clientIP.String(), "reason", authReason, "error", err)
		return
	}
	defer func() { _ = downConn.Close() }()

	// Clear login grace deadline once authenticated.
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return
	}

	s.metrics.AuthTotal.WithLabelValues("success").Inc()

	upConn, upChans, upReqs, err := s.dialUpstream(route)
	if err != nil {
		s.logger.Warn("Failed to connect to upstream SSH backend",
			"user", downConn.User(), "backend", route.Backend, "error", err)
		return
	}
	s.trackConn(upConn)
	defer func() {
		s.untrackConn(upConn)
		_ = upConn.Close()
	}()

	s.metrics.ActiveSessions.Inc()
	defer s.metrics.ActiveSessions.Dec()

	s.logger.Info("Established proxied SSH session",
		"user", downConn.User(),
		"clientIP", clientIP.String(),
		"backend", route.Backend,
		"backendUser", route.BackendUser)

	s.bridgeConnections(downConn, downChans, downReqs, upConn, upChans, upReqs)
}

func (s *Server) authenticateDownstream(
	conn net.Conn,
	clientIP netip.Addr,
	hostKeys []ssh.Signer,
) (*ssh.ServerConn, <-chan ssh.NewChannel, <-chan *ssh.Request, *sshgateway.ParsedRoute, string, error) {
	var matchedRoute *sshgateway.ParsedRoute
	lastReason := "handshake_error"

	// Pure public-key authentication ONLY: PasswordCallback, KeyboardInteractiveCallback,
	// and NoClientAuth are intentionally unset so only "publickey" is offered.
	srvCfg := &ssh.ServerConfig{
		ServerVersion: proxySSHVersion,
		MaxAuthTries:  defaultMaxAuthTries,
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			matchedRoute = nil
			if _, isCert := key.(*ssh.Certificate); isCert {
				lastReason = "cert_rejected"
				return nil, errors.New("ssh certificates are not permitted")
			}

			curSnap := s.store.Snapshot()
			if curSnap == nil {
				lastReason = "config_not_ready"
				return nil, errors.New("gateway route configuration unavailable")
			}

			// Re-evaluate gateway CIDR against latest snapshot in case policy updated mid-handshake.
			if !checkGatewayCIDR(clientIP, curSnap.GWAllow, curSnap.GWDeny) {
				lastReason = "gateway_cidr_denied"
				return nil, errors.New("client address denied by gateway policy")
			}

			route, ok := curSnap.Users[meta.User()]
			if !ok {
				lastReason = "route_not_found"
				return nil, errors.New("authentication denied")
			}
			if !checkAccessPolicies(clientIP, route.AccessPolicies) {
				lastReason = "policy_denied"
				return nil, errors.New("client address denied by access policy")
			}
			if !checkRouteCIDR(clientIP, route.AllowedCIDRs, route.DeniedCIDRs) {
				lastReason = "route_cidr_denied"
				return nil, errors.New("client address denied by route policy")
			}

			if _, keyOK := route.WireKeys[string(key.Marshal())]; !keyOK {
				lastReason = "key_mismatch"
				return nil, errors.New("public key rejected")
			}

			matchedRoute = route
			lastReason = "success"
			return &ssh.Permissions{
				Extensions: map[string]string{
					"sshgw-backend": route.Backend,
				},
			}, nil
		},
	}

	if s.cfg.BannerText != "" {
		banner := s.cfg.BannerText
		if !strings.HasSuffix(banner, "\n") {
			banner += "\n"
		}
		srvCfg.BannerCallback = func(_ ssh.ConnMetadata) string {
			return banner
		}
	}

	for _, signer := range hostKeys {
		srvCfg.AddHostKey(signer)
	}

	downConn, downChans, downReqs, err := ssh.NewServerConn(conn, srvCfg)
	if err != nil {
		return nil, nil, nil, nil, lastReason, err
	}
	if matchedRoute == nil {
		_ = downConn.Close()
		return nil, nil, nil, nil, "route_not_found", errors.New("authentication succeeded without matched route")
	}
	return downConn, downChans, downReqs, matchedRoute, "success", nil
}

func (s *Server) dialUpstream(route *sshgateway.ParsedRoute) (ssh.Conn, <-chan ssh.NewChannel, <-chan *ssh.Request, error) {
	identity := s.store.Identity()
	if identity == nil {
		s.metrics.UpstreamErrors.WithLabelValues("identity_missing").Inc()
		return nil, nil, nil, errors.New("gateway identity key unavailable")
	}
	if route.HostKey == nil {
		s.metrics.UpstreamErrors.WithLabelValues("hostkey_missing").Inc()
		return nil, nil, nil, errors.New("route backend host key missing")
	}

	expectedWire := route.HostKey.Marshal()
	dialer := &net.Dialer{
		Timeout:   s.cfg.UpstreamDialTimeout,
		KeepAlive: defaultTCPKeepAlivePeriod,
	}
	rawUpConn, err := dialer.Dial("tcp", route.Backend)
	if err != nil {
		s.metrics.UpstreamErrors.WithLabelValues("dial_failed").Inc()
		return nil, nil, nil, fmt.Errorf("dial upstream %s: %w", route.Backend, err)
	}

	if err := rawUpConn.SetDeadline(time.Now().Add(s.cfg.UpstreamDialTimeout)); err != nil {
		_ = rawUpConn.Close()
		s.metrics.UpstreamErrors.WithLabelValues("handshake_failed").Inc()
		return nil, nil, nil, err
	}

	hostKeyMatched := false
	clientCfg := &ssh.ClientConfig{
		ClientVersion:     proxySSHVersion,
		User:              route.BackendUser,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(identity)},
		HostKeyAlgorithms: hostKeyAlgorithmsFor(route.HostKey.Type()),
		Timeout:           s.cfg.UpstreamDialTimeout,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if _, isCert := key.(*ssh.Certificate); isCert {
				return errors.New("upstream ssh host certificate is not permitted")
			}
			if !bytes.Equal(key.Marshal(), expectedWire) {
				return fmt.Errorf("upstream host key mismatch for %s", route.Backend)
			}
			hostKeyMatched = true
			return nil
		},
	}

	upConn, upChans, upReqs, err := ssh.NewClientConn(rawUpConn, route.Backend, clientCfg)
	if err != nil {
		_ = rawUpConn.Close()
		reason := "handshake_failed"
		if !hostKeyMatched && strings.Contains(err.Error(), "host key") {
			reason = "hostkey_mismatch"
		} else if hostKeyMatched && strings.Contains(err.Error(), "unable to authenticate") {
			reason = "auth_failed"
		}
		s.metrics.UpstreamErrors.WithLabelValues(reason).Inc()
		return nil, nil, nil, fmt.Errorf("upstream ssh handshake %s: %w", route.Backend, err)
	}

	if err := rawUpConn.SetDeadline(time.Time{}); err != nil {
		_ = upConn.Close()
		s.metrics.UpstreamErrors.WithLabelValues("handshake_failed").Inc()
		return nil, nil, nil, err
	}
	return upConn, upChans, upReqs, nil
}

// hostKeyAlgorithmsFor constrains SSH host key negotiation to the algorithm family
// of the route's pinned host key so multi-key backends always present the pinned key.
func hostKeyAlgorithmsFor(keyType string) []string {
	if keyType == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	}
	return []string{keyType}
}

func (s *Server) bridgeConnections(
	downConn *ssh.ServerConn,
	downChans <-chan ssh.NewChannel,
	downReqs <-chan *ssh.Request,
	upConn ssh.Conn,
	upChans <-chan ssh.NewChannel,
	upReqs <-chan *ssh.Request,
) {
	var wg sync.WaitGroup

	// Reject all server-initiated channels from upstream (disables remote forwarding, x11, agent).
	wg.Go(func() {
		for newCh := range upChans {
			_ = newCh.Reject(ssh.Prohibited, "upstream-initiated channels are disabled")
		}
	})

	// Handle upstream global requests: drop hostkeys-00@openssh.com so backend host keys
	// are never leaked to clients, answer keepalives, reject everything else.
	wg.Go(func() {
		for req := range upReqs {
			switch req.Type {
			case sshReqHostkeys, sshReqHostkeysProve:
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			case sshReqKeepalive:
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			default:
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	})

	// Handle downstream global requests: allow keepalive and no-more-sessions;
	// reject tcpip-forward / streamlocal-forward and all other global requests.
	wg.Go(func() {
		for req := range downReqs {
			switch req.Type {
			case sshReqKeepalive:
				if req.WantReply {
					_ = req.Reply(true, nil)
				}
			case sshReqNoMoreSessions:
				ok, payload, err := upConn.SendRequest(req.Type, req.WantReply, req.Payload)
				if req.WantReply {
					_ = req.Reply(err == nil && ok, payload)
				}
			default:
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
			}
		}
	})

	// Close the opposite SSH connection as soon as either side closes so no goroutine hangs.
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = upConn.Wait()
		_ = downConn.Close()
	}()
	go func() {
		defer wg.Done()
		_ = downConn.Wait()
		_ = upConn.Close()
	}()

	sessionSem := make(chan struct{}, defaultMaxSessionsPerConn)
	var sessWG sync.WaitGroup
	for newCh := range downChans {
		if newCh.ChannelType() != sshChannelSession {
			_ = newCh.Reject(ssh.Prohibited, "only session channels are permitted")
			continue
		}
		select {
		case sessionSem <- struct{}{}:
		default:
			_ = newCh.Reject(ssh.ResourceShortage, "maximum concurrent sessions per connection exceeded")
			continue
		}
		sessWG.Add(1)
		go func(ch ssh.NewChannel) {
			defer sessWG.Done()
			defer func() { <-sessionSem }()
			s.handleSessionChannel(downConn.User(), ch, upConn)
		}(newCh)
	}

	sessWG.Wait()
	_ = upConn.Close()
	_ = downConn.Close()
	wg.Wait()
}

func (s *Server) handleSessionChannel(username string, newCh ssh.NewChannel, upConn ssh.Conn) {
	var rec *SessionRecorder
	if s.audit != nil {
		var err error
		rec, err = s.audit.OpenSession(username)
		if err != nil {
			s.logger.Error("Audit recording failed; rejecting session channel fail-closed",
				"user", username, "error", err)
			_ = newCh.Reject(ssh.ResourceShortage, "session audit recording unavailable")
			return
		}
		defer func() { _ = rec.Close() }()
	}

	upCh, upChReqs, err := upConn.OpenChannel(sshChannelSession, newCh.ExtraData())
	if err != nil {
		if openErr, ok := errors.AsType[*ssh.OpenChannelError](err); ok {
			_ = newCh.Reject(openErr.Reason, openErr.Message)
		} else {
			_ = newCh.Reject(ssh.ConnectionFailed, "failed to open upstream session channel")
		}
		return
	}

	downCh, downChReqs, err := newCh.Accept()
	if err != nil {
		_ = upCh.Close()
		return
	}

	bridgeSession(downCh, downChReqs, upCh, upChReqs, rec)
}

func bridgeSession(
	downCh ssh.Channel,
	downChReqs <-chan *ssh.Request,
	upCh ssh.Channel,
	upChReqs <-chan *ssh.Request,
	rec *SessionRecorder,
) {
	var closeDownOnce, closeUpOnce sync.Once
	closeDown := func() { closeDownOnce.Do(func() { _ = downCh.Close() }) }
	closeUp := func() { closeUpOnce.Do(func() { _ = upCh.Close() }) }

	// reqMu serializes downstream request replies (e.g. exec/shell/subsystem
	// SSH_MSG_CHANNEL_SUCCESS) ahead of upstream exit-status/EOF/CLOSE so fast
	// commands can never close the downstream channel before the exec reply lands.
	var reqMu sync.Mutex

	// 1. Downstream -> Upstream stdin (with half-close CloseWrite propagation).
	var stdinWG sync.WaitGroup
	stdinWG.Go(func() {
		_, _ = io.Copy(upCh, downCh)
		_ = upCh.CloseWrite()
	})

	// 2. Upstream -> Downstream stdout & stderr (with CloseWrite once both hit EOF).
	var outWG sync.WaitGroup
	outWG.Add(2)
	go func() {
		defer outWG.Done()
		var dst io.Writer = downCh
		if rec != nil {
			dst = io.MultiWriter(downCh, rec)
		}
		_, _ = io.Copy(dst, upCh)
	}()
	go func() {
		defer outWG.Done()
		_, _ = io.Copy(downCh.Stderr(), upCh.Stderr())
	}()

	outDone := make(chan struct{})
	go func() {
		outWG.Wait()
		reqMu.Lock()
		_ = downCh.CloseWrite()
		reqMu.Unlock()
		close(outDone)
	}()

	// 3. Downstream -> Upstream channel requests (strict allowlist; blocks x11-req & agent forwarding).
	downReqsDone := make(chan struct{})
	go func() {
		defer close(downReqsDone)
		for req := range downChReqs {
			if !isAllowedDownstreamSessionReq(req.Type) {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			var ok bool
			var err error
			if req.WantReply {
				reqMu.Lock()
				ok, err = upCh.SendRequest(req.Type, true, req.Payload)
				_ = req.Reply(err == nil && ok, nil)
				reqMu.Unlock()
			} else {
				ok, err = upCh.SendRequest(req.Type, false, req.Payload)
			}
			if rec != nil && err == nil && (!req.WantReply || ok) {
				recordWindowSizeFromReq(rec, req)
			}
		}
		// Client closed downstream channel; close upstream to unblock any stuck reads.
		closeUp()
	}()

	// 4. Upstream -> Downstream channel requests (exit-status, exit-signal, xon-xoff, eow).
	upReqsDone := make(chan struct{})
	go func() {
		defer close(upReqsDone)
		for req := range upChReqs {
			if !isAllowedUpstreamSessionReq(req.Type) {
				if req.WantReply {
					_ = req.Reply(false, nil)
				}
				continue
			}
			if !req.WantReply {
				reqMu.Lock()
				_, _ = downCh.SendRequest(req.Type, false, req.Payload)
				reqMu.Unlock()
				continue
			}
			ok, err := downCh.SendRequest(req.Type, true, req.Payload)
			_ = req.Reply(err == nil && ok, nil)
		}
	}()

	// Wait for all upstream output AND upstream requests (including exit-status/exit-signal)
	// before closing the downstream channel so exit status is never truncated.
	<-outDone
	<-upReqsDone
	reqMu.Lock()
	closeDown()
	reqMu.Unlock()
	closeUp()
	<-downReqsDone
	stdinWG.Wait()
}

func isAllowedDownstreamSessionReq(reqType string) bool {
	switch reqType {
	case "pty-req", "shell", "exec", "subsystem", "window-change", "env", "signal", "break", "xon-xoff":
		return true
	default:
		// Explicitly blocks x11-req, auth-agent-req@openssh.com, and any unknown request.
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
	case "pty-req":
		var pty struct {
			Term   string
			Cols   uint32
			Rows   uint32
			Width  uint32
			Height uint32
			Modes  string
		}
		if err := ssh.Unmarshal(req.Payload, &pty); err == nil {
			rec.SetWindowSize(int(pty.Cols), int(pty.Rows))
		}
	case "window-change":
		var win struct {
			Cols   uint32
			Rows   uint32
			Width  uint32
			Height uint32
		}
		if err := ssh.Unmarshal(req.Payload, &win); err == nil {
			rec.SetWindowSize(int(win.Cols), int(win.Rows))
		}
	}
}
