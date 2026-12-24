package proxy

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	neturl "net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	// DefaultIdentityKeyPath is the default container mount path for the backend identity key.
	DefaultIdentityKeyPath = "/etc/sshgw/identity/" + sshgateway.SSHIdentityPrivateKeyKey
	// DefaultMaxUnauthPerIP bounds concurrent unauthenticated handshakes per source IP bucket.
	DefaultMaxUnauthPerIP = 32
	// DefaultFailToBanMaxTrackedIPs bounds the number of tracked IP buckets in FailToBan.
	DefaultFailToBanMaxTrackedIPs = 16384
	// DefaultSnapshotPollInterval is the default polling interval for pulling signed snapshots.
	DefaultSnapshotPollInterval = 5 * time.Second

	minCgroupMemLimitBytes = 16 << 20
	maxCgroupMemLimitBytes = 1 << 50
	cgroupMemLimitPercent  = 85
)

// RunCLI parses flags, initializes the proxy server, and runs until shutdown.
// It returns a POSIX exit code (0 on clean shutdown or --help, non-zero on error).
func RunCLI(args []string) int {
	cfg, logger, err := ParseCLIArgsWithOutput(args, os.Stderr, os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		if logger == nil {
			logger = slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
		}
		logger.Error("Invalid proxy flags", "error", err)
		return 1
	}

	if k8sPrefix, ok := kubernetesServiceHostPrefix(); ok {
		if !slices.Contains(cfg.BlockedUpstreamCIDRs, k8sPrefix) {
			cfg.BlockedUpstreamCIDRs = append(cfg.BlockedUpstreamCIDRs, k8sPrefix)
		}
	}

	configureMemoryLimit(logger)

	srv, err := NewServer(cfg)
	if err != nil {
		logger.Error("Failed to initialize sshgw proxy server", "error", err)
		return 1
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if err := srv.Run(ctx); err != nil {
		logger.Error("Failed to run sshgw proxy server", "error", err)
		return 1
	}
	return 0
}

// ParseCLIArgs parses sshgw proxy CLI arguments and returns a validated ServerConfig and logger.
func ParseCLIArgs(args []string, errOut io.Writer) (ServerConfig, *slog.Logger, error) {
	return ParseCLIArgsWithOutput(args, errOut, os.Stderr)
}

// ParseCLIArgsWithOutput parses proxy CLI arguments with configurable flag help and log outputs.
func ParseCLIArgsWithOutput(args []string, errOut, logOut io.Writer) (ServerConfig, *slog.Logger, error) {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	if errOut != nil {
		fs.SetOutput(errOut)
	}
	if logOut == nil {
		logOut = os.Stderr
	}

	var (
		listenAddr                   string
		probeAddr                    string
		metricsAddr                  string
		configDir                    string
		hostKeyDir                   string
		identityKeyPath              string
		loginGraceTime               time.Duration
		upstreamDialTimeout          time.Duration
		shutdownDrainTimeout         time.Duration
		idleTimeout                  time.Duration
		maxSessionDuration           time.Duration
		maxConcurrentSessionsPerUser int
		maxConnections               int
		maxUnauthConnections         int
		maxUnauthPerIP               int
		maxSessionsPerConn           int
		maxForwardsPerConn           int
		maxReverseForwardsPerConn    int
		forwardingLocal              string
		forwardingRemote             string
		forwardingAgent              bool
		upstreamMux                  bool
		upstreamMuxMaxSessions       int
		upstreamMuxIdle              time.Duration
		bannerText                   string
		logLevel                     string
		logFormat                    string
		proxyProtoAllowed            string
		proxyProtoTimeout            time.Duration
		failToBanEnabled             bool
		failToBanMaxFailures         int
		failToBanBanDuration         time.Duration
		failToBanMaxTrackedIPs       int
		failToBanLogOnly             bool
		failToBanIgnoreCIDRs         string
		auditDir                     string
		auditFormat                  string
		auditGatewaySubdir           string
		auditUsernameSubdir          bool
		auditMaxSessionBytes         int64
		auditMaxOpenFiles            int
		snapshotURL                  string
		snapshotVerifyPubKey         string
		snapshotCacheDir             string
		snapshotAuthTokenFile        string
		snapshotPollInterval         time.Duration
		wakeEndpoint                 string
		wakeAuthTokenFile            string
		wakeTimeout                  time.Duration
		wakeMaxConcurrent            int
		blockedUpstreamIPs           string
		autoWakeURL                  string
		autoWakeTokenFile            string
		autoWakeTimeout              time.Duration
		autoWakeMaxConcurrent        int
	)

	fs.StringVar(&listenAddr, "listen-addr", ":2222", "SSH TCP listen address.")
	fs.StringVar(&probeAddr, "probe-addr", ":18081", "HTTP /healthz and /readyz probe listen address.")
	fs.StringVar(&metricsAddr, "metrics-addr", "", "Optional HTTP /metrics listen address.")
	fs.StringVar(&configDir, "config-dir", "/etc/sshgw/config", "Directory holding sharded routes-NN.dat files.")
	fs.StringVar(&hostKeyDir, "host-key-dir", "/etc/sshgw/hostkeys", "Directory holding ssh_host_* private keys.")
	fs.StringVar(&identityKeyPath, "identity-key", DefaultIdentityKeyPath,
		"Path to the backend identity private key.")
	fs.DurationVar(&loginGraceTime, "login-grace-time", 30*time.Second,
		"Maximum duration allowed for downstream SSH handshake and public-key authentication.")
	fs.DurationVar(&upstreamDialTimeout, "upstream-dial-timeout", 10*time.Second,
		"Maximum duration allowed for dialing and handshaking with an upstream SSH backend.")
	fs.StringVar(&autoWakeURL, "auto-wake-url", "",
		"Optional base HTTP(S) URL of the scale-to-zero wake service (e.g. http://devbox-wake.devbox-system.svc:8082).")
	fs.StringVar(&autoWakeTokenFile, "auto-wake-token-file", "",
		"Optional file containing a Bearer token for authenticating auto-wake requests.")
	fs.DurationVar(&autoWakeTimeout, "auto-wake-timeout", 120*time.Second,
		"Maximum duration to wait for an auto-wake request to report the backend Ready.")
	fs.IntVar(&autoWakeMaxConcurrent, "auto-wake-max-concurrent", DefaultAutoWakeMaxConcurrent,
		"Maximum concurrent distinct in-flight auto-wake requests.")
	fs.DurationVar(&shutdownDrainTimeout, "shutdown-drain-timeout", 290*time.Second,
		"Maximum duration to drain active SSH sessions after SIGTERM/SIGINT.")
	fs.DurationVar(&idleTimeout, "idle-timeout", 0,
		"Maximum idle duration for an authenticated SSH connection with no session activity (0 disables).")
	fs.DurationVar(&maxSessionDuration, "max-session-duration", 0,
		"Hard upper bound on how long an authenticated SSH connection may stay open regardless of activity (0 disables).")
	fs.IntVar(&maxConcurrentSessionsPerUser, "max-concurrent-sessions-per-user", 0,
		"Maximum concurrent authenticated SSH connections per username (0 disables).")
	fs.IntVar(&maxConnections, "max-connections", 4096, "Maximum concurrent TCP connections.")
	fs.IntVar(&maxUnauthConnections, "max-unauth-connections", 512,
		"Maximum concurrent unauthenticated SSH handshakes.")
	fs.IntVar(&maxUnauthPerIP, "max-unauth-per-ip", DefaultMaxUnauthPerIP,
		"Maximum concurrent unauthenticated SSH handshakes per source IP (/32 IPv4, /64 IPv6).")
	fs.IntVar(&maxSessionsPerConn, "max-sessions-per-connection", 16,
		"Maximum concurrent session channels per downstream SSH connection.")
	fs.IntVar(&maxForwardsPerConn, "max-forwards-per-connection", defaultMaxForwardsPerConn,
		"Maximum concurrent forwarded channels (direct-tcpip, forwarded-tcpip, agent) per downstream SSH connection.")
	fs.IntVar(&maxReverseForwardsPerConn, "max-reverse-forwards-per-connection", defaultMaxReverseForwardsPerConn,
		"Maximum active tcpip-forward reverse listeners per downstream SSH connection.")
	fs.StringVar(&forwardingLocal, "forwarding-local", "disabled",
		"Gateway-level ceiling for local TCP port forwarding (disabled or loopback-only).")
	fs.StringVar(&forwardingRemote, "forwarding-remote", "disabled",
		"Gateway-level ceiling for reverse TCP port forwarding (disabled or loopback-only).")
	fs.BoolVar(&forwardingAgent, "forwarding-agent", false,
		"Gateway-level ceiling permitting SSH agent forwarding on routes that opt in.")
	fs.BoolVar(&upstreamMux, "upstream-mux", false,
		"Share authenticated upstream SSH connections across downstream sessions to the same backend, "+
			"user, pinned host key, and gateway identity.")
	fs.IntVar(&upstreamMuxMaxSessions, "upstream-mux-max-sessions", 8,
		"Maximum concurrent session channels per shared upstream SSH connection (keep below backend sshd MaxSessions).")
	fs.DurationVar(&upstreamMuxIdle, "upstream-mux-idle-timeout", 60*time.Second,
		"Idle duration after which a shared upstream SSH connection without sessions is closed.")
	fs.StringVar(&bannerText, "banner-text", "", "Optional SSH pre-authentication banner text.")
	fs.StringVar(&logLevel, "log-level", "info", "Log level (debug, info, warn, error).")
	fs.StringVar(&logFormat, "log-format", "json", "Log format (json, text).")
	fs.StringVar(&proxyProtoAllowed, "proxy-protocol-allowed", "",
		"Comma-separated CIDR allowlist enabling strict HAProxy PROXY protocol v1/v2.")
	fs.DurationVar(&proxyProtoTimeout, "proxy-protocol-timeout", 200*time.Millisecond,
		"Read timeout for the PROXY protocol header.")
	fs.BoolVar(&failToBanEnabled, "failtoban-enabled", false, "Enable bounded-memory brute-force banning.")
	fs.IntVar(&failToBanMaxFailures, "failtoban-max-failures", 5,
		"Consecutive auth failures before banning a source IP (/32 IPv4, /64 IPv6).")
	fs.DurationVar(&failToBanBanDuration, "failtoban-ban-duration", time.Hour,
		"Ban duration after exceeding --failtoban-max-failures.")
	fs.IntVar(&failToBanMaxTrackedIPs, "failtoban-max-tracked-ips", DefaultFailToBanMaxTrackedIPs,
		"Maximum tracked source IP buckets in FailToBan.")
	fs.BoolVar(&failToBanLogOnly, "failtoban-log-only", false, "Log FailToBan matches without rejecting.")
	fs.StringVar(&failToBanIgnoreCIDRs, "failtoban-ignore-cidrs", "",
		"Comma-separated CIDRs exempt from FailToBan.")
	fs.StringVar(&auditDir, "audit-dir", "", "Directory for session screen recordings (enables audit when set).")
	fs.StringVar(&auditFormat, "audit-format", AuditFormatAsciicast,
		"Session recording format (asciicast, typescript).")
	fs.StringVar(&auditGatewaySubdir, "audit-gateway-subdir", "",
		"Optional gateway subdirectory under --audit-dir for multi-gateway isolation.")
	fs.BoolVar(&auditUsernameSubdir, "audit-username-subdir", false,
		"Store session recordings in per-username subdirectories.")
	fs.Int64Var(&auditMaxSessionBytes, "audit-max-session-bytes", DefaultAuditMaxSessionBytes,
		"Maximum size of one session recording; sessions exceeding it are terminated (0 disables the cap).")
	fs.IntVar(&auditMaxOpenFiles, "audit-max-open-files", DefaultAuditMaxOpenFiles,
		"Maximum concurrent open audit recording files.")
	fs.StringVar(&snapshotURL, "snapshot-url", "",
		"Optional HTTP/HTTPS manifest URL for pulling signed binary shard snapshots.")
	fs.StringVar(&snapshotVerifyPubKey, "snapshot-verify-pubkey", "",
		"Ed25519 public key (file path, base64, hex, or ssh-ed25519) verifying pulled snapshot manifests.")
	fs.StringVar(&snapshotCacheDir, "snapshot-cache-dir", "",
		"Local cache directory (tmpfs LKG) for verified pulled binary shard snapshots.")
	fs.StringVar(&snapshotAuthTokenFile, "snapshot-auth-token-file", "",
		"Optional file containing a Bearer token for authenticating snapshot pull requests.")
	fs.DurationVar(&snapshotPollInterval, "snapshot-poll-interval", DefaultSnapshotPollInterval,
		"Polling interval for checking updated snapshot manifests.")
	fs.StringVar(&wakeEndpoint, "wake-endpoint", "",
		"Optional WakeServer base URL triggered strictly post-auth when an upstream backend is unreachable.")
	fs.StringVar(&wakeAuthTokenFile, "wake-auth-token-file", "",
		"Optional file containing a Bearer token for authenticating post-auth wake requests.")
	fs.DurationVar(&wakeTimeout, "wake-timeout", 60*time.Second,
		"HTTP timeout for post-auth wake requests.")
	fs.IntVar(&wakeMaxConcurrent, "wake-max-concurrent", 32,
		"Maximum concurrent post-auth wake requests.")
	fs.StringVar(&blockedUpstreamIPs, "blocked-upstream-ips", "",
		"Comma-separated upstream IP addresses or CIDRs blocked from proxy dialing.")

	if err := fs.Parse(args); err != nil {
		return ServerConfig{}, nil, err
	}
	if fs.NArg() > 0 {
		return ServerConfig{}, nil, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	logger, err := newProxyLogger(logLevel, logFormat, logOut)
	if err != nil {
		return ServerConfig{}, nil, err
	}

	if err := validateProxyLimits(
		loginGraceTime, upstreamDialTimeout, shutdownDrainTimeout, proxyProtoTimeout,
		failToBanBanDuration, snapshotPollInterval,
		maxConnections, maxUnauthConnections, maxUnauthPerIP, failToBanMaxFailures,
		failToBanMaxTrackedIPs, auditMaxOpenFiles,
	); err != nil {
		return ServerConfig{}, logger, err
	}
	if err := validateSessionLimits(
		maxSessionsPerConn, maxForwardsPerConn, maxReverseForwardsPerConn, upstreamMuxMaxSessions, upstreamMuxIdle,
	); err != nil {
		return ServerConfig{}, logger, err
	}
	fwdPolicy, err := parseForwardingCLIFlags(forwardingLocal, forwardingRemote, forwardingAgent)
	if err != nil {
		return ServerConfig{}, logger, err
	}

	parsedAuditFormat, err := validateAuditAndIdleFlags(idleTimeout, maxSessionDuration, maxConcurrentSessionsPerUser, auditMaxSessionBytes, auditFormat, auditGatewaySubdir)
	if err != nil {
		return ServerConfig{}, logger, err
	}

	ppPrefixes, ftbIgnore, blockedPrefixes, err := parseNetworkCLIFlags(
		fs, proxyProtoAllowed, failToBanIgnoreCIDRs, blockedUpstreamIPs,
	)
	if err != nil {
		return ServerConfig{}, logger, err
	}

	trimmedSnapshotURL, trimmedSnapshotPubKey, trimmedSnapshotCacheDir, err := parseSnapshotCLIFlags(
		snapshotURL, snapshotVerifyPubKey, snapshotCacheDir,
	)
	if err != nil {
		return ServerConfig{}, logger, err
	}

	var snapshotAuthToken string
	if p := strings.TrimSpace(snapshotAuthTokenFile); p != "" {
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			return ServerConfig{}, logger, fmt.Errorf("invalid --snapshot-auth-token-file: %w", readErr)
		}
		snapshotAuthToken = strings.TrimSpace(string(raw))
	}
	var wakeAuthToken string
	if p := strings.TrimSpace(wakeAuthTokenFile); p != "" {
		raw, readErr := os.ReadFile(p)
		if readErr != nil {
			return ServerConfig{}, logger, fmt.Errorf("invalid --wake-auth-token-file: %w", readErr)
		}
		wakeAuthToken = strings.TrimSpace(string(raw))
	}
	trimmedWakeEndpoint := strings.TrimSpace(wakeEndpoint)
	if trimmedWakeEndpoint != "" {
		u, parseErr := neturl.Parse(trimmedWakeEndpoint)
		if parseErr != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Host == "" {
			return ServerConfig{}, logger, fmt.Errorf("invalid --wake-endpoint %q", wakeEndpoint)
		}
	}
	trimmedAutoWakeURL, trimmedAutoWakeTokenFile, autoWakeToken, err := parseAutoWakeCLIFlags(
		autoWakeURL, autoWakeTokenFile, autoWakeTimeout, autoWakeMaxConcurrent,
	)
	if err != nil {
		return ServerConfig{}, logger, err
	}

	trimmedAuditDir := strings.TrimSpace(auditDir)
	return ServerConfig{
		ListenAddr:                   listenAddr,
		ProbeAddr:                    probeAddr,
		MetricsAddr:                  metricsAddr,
		ConfigDir:                    configDir,
		HostKeyDir:                   hostKeyDir,
		IdentityKeyPath:              identityKeyPath,
		LoginGraceTime:               loginGraceTime,
		UpstreamDialTimeout:          upstreamDialTimeout,
		AutoWakeURL:                  trimmedAutoWakeURL,
		AutoWakeToken:                autoWakeToken,
		AutoWakeTokenFile:            trimmedAutoWakeTokenFile,
		AutoWakeTimeout:              autoWakeTimeout,
		AutoWakeMaxConcurrent:        autoWakeMaxConcurrent,
		ShutdownDrainTimeout:         shutdownDrainTimeout,
		IdleTimeout:                  idleTimeout,
		MaxSessionDuration:           maxSessionDuration,
		MaxConcurrentSessionsPerUser: maxConcurrentSessionsPerUser,
		MaxConnections:               maxConnections,
		MaxUnauthConnections:         maxUnauthConnections,
		MaxUnauthPerIP:               maxUnauthPerIP,
		MaxSessionsPerConn:           maxSessionsPerConn,
		MaxForwardsPerConn:           maxForwardsPerConn,
		MaxReverseForwardsPerConn:    maxReverseForwardsPerConn,
		Forwarding:                   fwdPolicy,
		UpstreamMux: UpstreamMuxConfig{
			Enabled:            upstreamMux,
			MaxSessionsPerConn: upstreamMuxMaxSessions,
			IdleTimeout:        upstreamMuxIdle,
		},
		BannerText: bannerText,
		ProxyProtocol: ProxyProtocolConfig{
			Enabled:           len(ppPrefixes) > 0,
			AllowedPrefixes:   ppPrefixes,
			ReadHeaderTimeout: proxyProtoTimeout,
		},
		FailToBan: FailToBanConfig{
			Enabled:       failToBanEnabled,
			MaxFailures:   failToBanMaxFailures,
			BanDuration:   failToBanBanDuration,
			MaxTrackedIPs: failToBanMaxTrackedIPs,
			LogOnly:       failToBanLogOnly,
			IgnoreCIDRs:   ftbIgnore,
		},
		Audit: AuditConfig{
			Enabled:          trimmedAuditDir != "",
			Dir:              trimmedAuditDir,
			Format:           parsedAuditFormat,
			GatewaySubdir:    auditGatewaySubdir,
			UsernameAsSubdir: auditUsernameSubdir,
			MaxSessionBytes:  auditMaxSessionBytes,
			MaxOpenFiles:     auditMaxOpenFiles,
		},
		SnapshotURL:          trimmedSnapshotURL,
		SnapshotVerifyPubKey: trimmedSnapshotPubKey,
		SnapshotCacheDir:     trimmedSnapshotCacheDir,
		SnapshotAuthToken:    snapshotAuthToken,
		SnapshotPollInterval: snapshotPollInterval,
		WakeEndpoint:         trimmedWakeEndpoint,
		WakeAuthToken:        wakeAuthToken,
		WakeTimeout:          wakeTimeout,
		WakeMaxConcurrent:    wakeMaxConcurrent,
		BlockedUpstreamCIDRs: blockedPrefixes,
		Logger:               logger,
	}, logger, nil
}

func validateAuditAndIdleFlags(
	idleTimeout, maxSessionDuration time.Duration,
	maxConcurrentSessionsPerUser int,
	auditMaxSessionBytes int64,
	auditFormat, auditGatewaySubdir string,
) (string, error) {
	if idleTimeout < 0 {
		return "", errors.New("invalid --idle-timeout: must be >= 0")
	}
	if maxSessionDuration < 0 {
		return "", errors.New("invalid --max-session-duration: must be >= 0")
	}
	if maxConcurrentSessionsPerUser < 0 {
		return "", errors.New("invalid --max-concurrent-sessions-per-user: must be >= 0")
	}
	if auditMaxSessionBytes < 0 {
		return "", errors.New("invalid --audit-max-session-bytes: must be >= 0")
	}
	parsedAuditFormat, err := parseAuditFormat(auditFormat)
	if err != nil {
		return "", err
	}
	if err := ValidateAuditGatewaySubdir(auditGatewaySubdir); err != nil {
		return "", fmt.Errorf("invalid --audit-gateway-subdir flag: %w", err)
	}
	return parsedAuditFormat, nil
}

func parseNetworkCLIFlags(
	fs *flag.FlagSet,
	proxyProtoAllowed, failToBanIgnoreCIDRs, blockedUpstreamIPs string,
) (ppPrefixes, ftbIgnore, blockedPrefixes []netip.Prefix, err error) {
	ppPrefixes, err = ParseCIDRCSVFlag(proxyProtoAllowed)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid --proxy-protocol-allowed flag: %w", err)
	}
	for _, pfx := range ppPrefixes {
		if pfx.Bits() == 0 {
			return nil, nil, nil,
				fmt.Errorf("invalid --proxy-protocol-allowed flag: wildcard prefix %s is not permitted", pfx)
		}
	}
	if isFlagSet(fs, "proxy-protocol-allowed") && len(ppPrefixes) == 0 {
		return nil, nil, nil,
			errors.New("invalid --proxy-protocol-allowed flag: must contain at least one CIDR or IP")
	}

	ftbIgnore, err = ParseCIDRCSVFlag(failToBanIgnoreCIDRs)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid --failtoban-ignore-cidrs flag: %w", err)
	}

	blockedPrefixes, err = ParseCIDRCSVFlag(blockedUpstreamIPs)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid --blocked-upstream-ips flag: %w", err)
	}
	if isFlagSet(fs, "blocked-upstream-ips") && len(blockedPrefixes) == 0 {
		return nil, nil, nil,
			errors.New("invalid --blocked-upstream-ips flag: must contain at least one CIDR or IP")
	}
	return ppPrefixes, ftbIgnore, blockedPrefixes, nil
}

// DefaultSnapshotCacheDir returns the writable temporary directory used when
// --snapshot-url is configured without an explicit --snapshot-cache-dir.
func DefaultSnapshotCacheDir() string {
	return filepath.Join(os.TempDir(), "sshgw-snapshot")
}

func parseSnapshotCLIFlags(
	snapshotURL, snapshotVerifyPubKey, snapshotCacheDir string,
) (trimmedURL, trimmedPubKey, trimmedCacheDir string, err error) {
	trimmedURL = strings.TrimSpace(snapshotURL)
	trimmedPubKey = strings.TrimSpace(snapshotVerifyPubKey)
	trimmedCacheDir = strings.TrimSpace(snapshotCacheDir)
	if trimmedURL == "" {
		return "", trimmedPubKey, trimmedCacheDir, nil
	}
	parsedURL, err := neturl.Parse(trimmedURL)
	if err != nil || (parsedURL.Scheme != "http" && parsedURL.Scheme != "https") || parsedURL.Host == "" {
		return "", "", "", fmt.Errorf("invalid --snapshot-url %q: must be a valid http or https URL", snapshotURL)
	}
	if trimmedPubKey == "" {
		return "", "", "", errors.New("--snapshot-verify-pubkey is required when --snapshot-url is set")
	}
	if trimmedCacheDir == "" {
		trimmedCacheDir = DefaultSnapshotCacheDir()
	}
	return trimmedURL, trimmedPubKey, trimmedCacheDir, nil
}

func parseAutoWakeCLIFlags(
	autoWakeURL, autoWakeTokenFile string,
	autoWakeTimeout time.Duration,
	autoWakeMaxConcurrent int,
) (trimmedURL, trimmedTokenFile, token string, err error) {
	if autoWakeTimeout <= 0 || autoWakeTimeout > maxAutoWakeTimeout {
		return "", "", "", fmt.Errorf("--auto-wake-timeout must be within (0s, %s], got %s", maxAutoWakeTimeout, autoWakeTimeout)
	}
	if autoWakeMaxConcurrent <= 0 {
		return "", "", "", fmt.Errorf("--auto-wake-max-concurrent must be positive, got %d", autoWakeMaxConcurrent)
	}
	trimmedURL = strings.TrimRight(strings.TrimSpace(autoWakeURL), "/")
	if trimmedURL != "" {
		u, parseErr := neturl.Parse(trimmedURL)
		if parseErr != nil || (u.Scheme != schemeHTTP && u.Scheme != schemeHTTPS) || u.Host == "" ||
			u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			return "", "", "", fmt.Errorf("invalid --auto-wake-url %q: must be an http or https base URL without userinfo, query, or fragment", autoWakeURL)
		}
	}
	trimmedTokenFile = strings.TrimSpace(autoWakeTokenFile)
	if trimmedTokenFile != "" {
		tok, readErr := readBearerTokenFile(trimmedTokenFile)
		if readErr != nil {
			return "", "", "", fmt.Errorf("invalid --auto-wake-token-file: %w", readErr)
		}
		return trimmedURL, trimmedTokenFile, tok, nil
	}
	envTok := strings.TrimSpace(os.Getenv("SSHGW_AUTO_WAKE_TOKEN"))
	if strings.ContainsAny(envTok, "\r\n") {
		return "", "", "", errors.New("invalid SSHGW_AUTO_WAKE_TOKEN: token must not contain newline characters")
	}
	return trimmedURL, "", envTok, nil
}

func kubernetesServiceHostPrefix() (netip.Prefix, bool) {
	raw := strings.TrimSpace(os.Getenv("KUBERNETES_SERVICE_HOST"))
	if raw == "" {
		return netip.Prefix{}, false
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Prefix{}, false
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), true
}

func validateProxyLimits(
	loginGrace, upstreamDial, shutdownDrain, proxyProtoTimeout, ftbBanDur, snapshotPollInterval time.Duration,
	maxConns, maxUnauth, maxUnauthPerIP, ftbMaxFailures, ftbMaxTracked, auditMaxOpenFiles int,
) error {
	durations := [...]struct {
		name string
		val  time.Duration
	}{
		{"login-grace-time", loginGrace},
		{"upstream-dial-timeout", upstreamDial},
		{"shutdown-drain-timeout", shutdownDrain},
		{"proxy-protocol-timeout", proxyProtoTimeout},
		{"failtoban-ban-duration", ftbBanDur},
		{"snapshot-poll-interval", snapshotPollInterval},
	}
	for _, d := range durations {
		if d.val <= 0 {
			return fmt.Errorf("--%s must be positive, got %s", d.name, d.val)
		}
	}
	ints := [...]struct {
		name string
		val  int
	}{
		{"max-connections", maxConns},
		{"max-unauth-connections", maxUnauth},
		{"max-unauth-per-ip", maxUnauthPerIP},
		{"failtoban-max-failures", ftbMaxFailures},
		{"failtoban-max-tracked-ips", ftbMaxTracked},
		{"audit-max-open-files", auditMaxOpenFiles},
	}
	for _, iv := range ints {
		if iv.val <= 0 {
			return fmt.Errorf("--%s must be positive, got %d", iv.name, iv.val)
		}
	}
	return nil
}

func parseForwardingCLIFlags(localRaw, remoteRaw string, agent bool) (sshgateway.ForwardingPolicy, error) {
	localLoopback, err := parseForwardingModeFlag("--forwarding-local", localRaw)
	if err != nil {
		return sshgateway.ForwardingPolicy{}, err
	}
	remoteLoopback, err := parseForwardingModeFlag("--forwarding-remote", remoteRaw)
	if err != nil {
		return sshgateway.ForwardingPolicy{}, err
	}
	return sshgateway.ForwardingPolicy{
		LocalLoopback:  localLoopback,
		RemoteLoopback: remoteLoopback,
		Agent:          agent,
	}, nil
}

func parseForwardingModeFlag(flagName, raw string) (bool, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "disabled":
		return false, nil
	case "loopback-only", "loopbackonly":
		return true, nil
	default:
		return false, fmt.Errorf("invalid %s %q (want disabled or loopback-only)", flagName, raw)
	}
}

func validateSessionLimits(
	maxSessionsPerConn, maxForwardsPerConn, maxReverseForwardsPerConn, muxMaxSessions int,
	muxIdle time.Duration,
) error {
	if maxSessionsPerConn < 1 || maxSessionsPerConn > 256 {
		return fmt.Errorf("--max-sessions-per-connection must be within [1, 256], got %d", maxSessionsPerConn)
	}
	if maxForwardsPerConn < 1 || maxForwardsPerConn > maxForwardsPerConnLimit {
		return fmt.Errorf("--max-forwards-per-connection must be within [1, %d], got %d", maxForwardsPerConnLimit, maxForwardsPerConn)
	}
	if maxReverseForwardsPerConn < 1 || maxReverseForwardsPerConn > maxReverseForwardsPerConnLimit {
		return fmt.Errorf("--max-reverse-forwards-per-connection must be within [1, %d], got %d", maxReverseForwardsPerConnLimit, maxReverseForwardsPerConn)
	}
	if muxMaxSessions < 1 || muxMaxSessions > 64 {
		return fmt.Errorf("--upstream-mux-max-sessions must be within [1, 64], got %d", muxMaxSessions)
	}
	if muxIdle <= 0 {
		return fmt.Errorf("--upstream-mux-idle-timeout must be positive, got %s", muxIdle)
	}
	return nil
}

func isFlagSet(fs *flag.FlagSet, name string) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == name {
			found = true
		}
	})
	return found
}

func newProxyLogger(levelStr, format string, out io.Writer) (*slog.Logger, error) {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(levelStr)) {
	case "debug":
		lvl = slog.LevelDebug
	case "info":
		lvl = slog.LevelInfo
	case "warn":
		lvl = slog.LevelWarn
	case "error":
		lvl = slog.LevelError
	default:
		return nil, fmt.Errorf("invalid --log-level %q (want debug, info, warn, or error)", levelStr)
	}
	opts := &slog.HandlerOptions{Level: lvl}
	switch strings.ToLower(strings.TrimSpace(format)) {
	case "json":
		return slog.New(slog.NewJSONHandler(out, opts)), nil
	case "text":
		return slog.New(slog.NewTextHandler(out, opts)), nil
	default:
		return nil, fmt.Errorf("invalid --log-format %q (want json or text)", format)
	}
}

func parseAuditFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case AuditFormatAsciicast:
		return AuditFormatAsciicast, nil
	case AuditFormatTypescript:
		return AuditFormatTypescript, nil
	default:
		return "", fmt.Errorf("invalid --audit-format %q (want asciicast or typescript)", raw)
	}
}

// ParseCIDRCSVFlag parses a comma-separated list of IP addresses or CIDR prefixes.
func ParseCIDRCSVFlag(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	tokens := make([]string, 0, strings.Count(raw, ",")+1)
	for tok := range strings.SplitSeq(raw, ",") {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			return nil, fmt.Errorf("empty entry in CIDR list %q", raw)
		}
		tokens = append(tokens, tok)
	}
	cidrs, err := sshgateway.ParseIPOrCIDRToCIDRList(tokens)
	if err != nil {
		return nil, err
	}
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		pfx, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, err
		}
		out = append(out, pfx)
	}
	return out, nil
}

// ParseCgroupMemoryLimit parses cgroup memory.max / memory.limit_in_bytes contents and
// computes an 85% GOMEMLIMIT target.
func ParseCgroupMemoryLimit(raw []byte) (rawLimit, softLimit int64, ok bool) {
	s := strings.TrimSpace(string(raw))
	if s == "" || s == "max" {
		return 0, 0, false
	}
	limit, err := strconv.ParseInt(s, 10, 64)
	if err != nil || limit < minCgroupMemLimitBytes || limit >= maxCgroupMemLimitBytes {
		return 0, 0, false
	}
	return limit, (limit * cgroupMemLimitPercent) / 100, true
}

func configureMemoryLimit(logger *slog.Logger) {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) != "" {
		return
	}
	for _, cfgPath := range [...]string{
		"/sys/fs/cgroup/memory.max",
		"/sys/fs/cgroup/memory/memory.limit_in_bytes",
	} {
		raw, err := os.ReadFile(cfgPath)
		if err != nil {
			continue
		}
		rawLimit, softLimit, ok := ParseCgroupMemoryLimit(raw)
		if !ok {
			continue
		}
		debug.SetMemoryLimit(softLimit)
		logger.Info(
			"Configured Go soft memory limit from cgroup",
			"path", cfgPath,
			"cgroupBytes", rawLimit,
			"gomemlimitBytes", softLimit,
		)
		return
	}
}
