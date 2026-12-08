package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/scclabs/sshgw/internal/proxy"
	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	defaultIdentityKeyPath        = "/etc/sshgw/identity/" + sshgateway.SSHIdentityPrivateKeyKey
	defaultMaxUnauthPerIP         = 32
	defaultFailToBanMaxTrackedIPs = 16384
	minCgroupMemLimitBytes        = 16 << 20
	maxCgroupMemLimitBytes        = 1 << 50
	cgroupMemLimitPercent         = 85
)

func runProxy(args []string) {
	cfg, logger, err := parseProxyArgs(args, os.Stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		if logger == nil {
			logger = slog.New(slog.NewJSONHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
		}
		logger.Error("Invalid proxy flags", "error", err)
		os.Exit(1)
	}

	configureMemoryLimit(logger)

	srv, err := proxy.NewServer(cfg)
	if err != nil {
		logger.Error("Failed to initialize sshgw proxy server", "error", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	if err := srv.Run(ctx); err != nil {
		logger.Error("Failed to run sshgw proxy server", "error", err)
		os.Exit(1)
	}
}

func parseProxyArgs(args []string, errOut io.Writer) (proxy.ServerConfig, *slog.Logger, error) {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	if errOut != nil {
		fs.SetOutput(errOut)
	}

	var (
		listenAddr             string
		probeAddr              string
		metricsAddr            string
		configDir              string
		hostKeyDir             string
		identityKeyPath        string
		loginGraceTime         time.Duration
		upstreamDialTimeout    time.Duration
		shutdownDrainTimeout   time.Duration
		idleTimeout            time.Duration
		maxConnections         int
		maxUnauthConnections   int
		maxUnauthPerIP         int
		maxSessionsPerConn     int
		upstreamMux            bool
		upstreamMuxMaxSessions int
		upstreamMuxIdle        time.Duration
		bannerText             string
		logLevel               string
		logFormat              string
		proxyProtoAllowed      string
		proxyProtoTimeout      time.Duration
		failToBanEnabled       bool
		failToBanMaxFailures   int
		failToBanBanDuration   time.Duration
		failToBanMaxTrackedIPs int
		failToBanLogOnly       bool
		failToBanIgnoreCIDRs   string
		auditDir               string
		auditFormat            string
		auditGatewaySubdir     string
		auditUsernameSubdir    bool
		auditMaxSessionBytes   int64
	)

	fs.StringVar(&listenAddr, "listen-addr", ":2222", "SSH TCP listen address.")
	fs.StringVar(&probeAddr, "probe-addr", ":18081", "HTTP /healthz and /readyz probe listen address.")
	fs.StringVar(&metricsAddr, "metrics-addr", "", "Optional HTTP /metrics listen address.")
	fs.StringVar(&configDir, "config-dir", "/etc/sshgw/config", "Directory holding sharded routes-NN.dat files.")
	fs.StringVar(&hostKeyDir, "host-key-dir", "/etc/sshgw/hostkeys", "Directory holding ssh_host_* private keys.")
	fs.StringVar(&identityKeyPath, "identity-key", defaultIdentityKeyPath,
		"Path to the backend identity private key.")
	fs.DurationVar(&loginGraceTime, "login-grace-time", 30*time.Second,
		"Maximum duration allowed for downstream SSH handshake and public-key authentication.")
	fs.DurationVar(&upstreamDialTimeout, "upstream-dial-timeout", 10*time.Second,
		"Maximum duration allowed for dialing and handshaking with an upstream SSH backend.")
	fs.DurationVar(&shutdownDrainTimeout, "shutdown-drain-timeout", 290*time.Second,
		"Maximum duration to drain active SSH sessions after SIGTERM/SIGINT.")
	fs.DurationVar(&idleTimeout, "idle-timeout", 0,
		"Maximum idle duration for an authenticated SSH connection with no session activity (0 disables).")
	fs.IntVar(&maxConnections, "max-connections", 4096, "Maximum concurrent TCP connections.")
	fs.IntVar(&maxUnauthConnections, "max-unauth-connections", 512,
		"Maximum concurrent unauthenticated SSH handshakes.")
	fs.IntVar(&maxUnauthPerIP, "max-unauth-per-ip", defaultMaxUnauthPerIP,
		"Maximum concurrent unauthenticated SSH handshakes per source IP (/32 IPv4, /64 IPv6).")
	fs.IntVar(&maxSessionsPerConn, "max-sessions-per-connection", 16,
		"Maximum concurrent session channels per downstream SSH connection.")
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
	fs.IntVar(&failToBanMaxTrackedIPs, "failtoban-max-tracked-ips", defaultFailToBanMaxTrackedIPs,
		"Maximum tracked source IP buckets in FailToBan.")
	fs.BoolVar(&failToBanLogOnly, "failtoban-log-only", false, "Log FailToBan matches without rejecting.")
	fs.StringVar(&failToBanIgnoreCIDRs, "failtoban-ignore-cidrs", "",
		"Comma-separated CIDRs exempt from FailToBan.")
	fs.StringVar(&auditDir, "audit-dir", "", "Directory for session screen recordings (enables audit when set).")
	fs.StringVar(&auditFormat, "audit-format", proxy.AuditFormatAsciicast,
		"Session recording format (asciicast, typescript).")
	fs.StringVar(&auditGatewaySubdir, "audit-gateway-subdir", "",
		"Optional gateway subdirectory under --audit-dir for multi-gateway isolation.")
	fs.BoolVar(&auditUsernameSubdir, "audit-username-subdir", false,
		"Store session recordings in per-username subdirectories.")
	fs.Int64Var(&auditMaxSessionBytes, "audit-max-session-bytes", proxy.DefaultAuditMaxSessionBytes,
		"Maximum size of one session recording; sessions exceeding it are terminated (0 disables the cap).")

	if err := fs.Parse(args); err != nil {
		return proxy.ServerConfig{}, nil, err
	}
	if fs.NArg() > 0 {
		return proxy.ServerConfig{}, nil, fmt.Errorf("unexpected positional arguments: %v", fs.Args())
	}

	logger, err := newProxyLogger(logLevel, logFormat)
	if err != nil {
		return proxy.ServerConfig{}, nil, err
	}

	if err := validateProxyLimits(
		loginGraceTime, upstreamDialTimeout, shutdownDrainTimeout, proxyProtoTimeout, failToBanBanDuration,
		maxConnections, maxUnauthConnections, maxUnauthPerIP, failToBanMaxFailures, failToBanMaxTrackedIPs,
	); err != nil {
		return proxy.ServerConfig{}, logger, err
	}
	if err := validateSessionLimits(
		maxSessionsPerConn, upstreamMuxMaxSessions, upstreamMuxIdle,
	); err != nil {
		return proxy.ServerConfig{}, logger, err
	}

	if idleTimeout < 0 {
		return proxy.ServerConfig{}, logger, errors.New("invalid --idle-timeout: must be >= 0")
	}
	if auditMaxSessionBytes < 0 {
		return proxy.ServerConfig{}, logger, errors.New("invalid --audit-max-session-bytes: must be >= 0")
	}

	parsedAuditFormat, err := parseAuditFormat(auditFormat)
	if err != nil {
		return proxy.ServerConfig{}, logger, err
	}
	if err := proxy.ValidateAuditGatewaySubdir(auditGatewaySubdir); err != nil {
		return proxy.ServerConfig{}, logger, fmt.Errorf("invalid --audit-gateway-subdir flag: %w", err)
	}

	ppPrefixes, err := parseCIDRCSVFlag(proxyProtoAllowed)
	if err != nil {
		return proxy.ServerConfig{}, logger, fmt.Errorf("invalid --proxy-protocol-allowed flag: %w", err)
	}
	for _, pfx := range ppPrefixes {
		if pfx.Bits() == 0 {
			return proxy.ServerConfig{}, logger,
				fmt.Errorf("invalid --proxy-protocol-allowed flag: wildcard prefix %s is not permitted", pfx)
		}
	}
	if isProxyProtoAllowedSet(fs) && len(ppPrefixes) == 0 {
		return proxy.ServerConfig{}, logger,
			errors.New("invalid --proxy-protocol-allowed flag: must contain at least one CIDR or IP")
	}
	ftbIgnore, err := parseCIDRCSVFlag(failToBanIgnoreCIDRs)
	if err != nil {
		return proxy.ServerConfig{}, logger, fmt.Errorf("invalid --failtoban-ignore-cidrs flag: %w", err)
	}

	trimmedAuditDir := strings.TrimSpace(auditDir)
	return proxy.ServerConfig{
		ListenAddr:           listenAddr,
		ProbeAddr:            probeAddr,
		MetricsAddr:          metricsAddr,
		ConfigDir:            configDir,
		HostKeyDir:           hostKeyDir,
		IdentityKeyPath:      identityKeyPath,
		LoginGraceTime:       loginGraceTime,
		UpstreamDialTimeout:  upstreamDialTimeout,
		ShutdownDrainTimeout: shutdownDrainTimeout,
		IdleTimeout:          idleTimeout,
		MaxConnections:       maxConnections,
		MaxUnauthConnections: maxUnauthConnections,
		MaxUnauthPerIP:       maxUnauthPerIP,
		MaxSessionsPerConn:   maxSessionsPerConn,
		UpstreamMux: proxy.UpstreamMuxConfig{
			Enabled:            upstreamMux,
			MaxSessionsPerConn: upstreamMuxMaxSessions,
			IdleTimeout:        upstreamMuxIdle,
		},
		BannerText: bannerText,
		ProxyProtocol: proxy.ProxyProtocolConfig{
			Enabled:           len(ppPrefixes) > 0,
			AllowedPrefixes:   ppPrefixes,
			ReadHeaderTimeout: proxyProtoTimeout,
		},
		FailToBan: proxy.FailToBanConfig{
			Enabled:       failToBanEnabled,
			MaxFailures:   failToBanMaxFailures,
			BanDuration:   failToBanBanDuration,
			MaxTrackedIPs: failToBanMaxTrackedIPs,
			LogOnly:       failToBanLogOnly,
			IgnoreCIDRs:   ftbIgnore,
		},
		Audit: proxy.AuditConfig{
			Enabled:          trimmedAuditDir != "",
			Dir:              trimmedAuditDir,
			Format:           parsedAuditFormat,
			GatewaySubdir:    auditGatewaySubdir,
			UsernameAsSubdir: auditUsernameSubdir,
			MaxSessionBytes:  auditMaxSessionBytes,
		},
		Logger: logger,
	}, logger, nil
}

func validateProxyLimits(
	loginGrace, upstreamDial, shutdownDrain, proxyProtoTimeout, ftbBanDur time.Duration,
	maxConns, maxUnauth, maxUnauthPerIP, ftbMaxFailures, ftbMaxTracked int,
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
	}
	for _, iv := range ints {
		if iv.val <= 0 {
			return fmt.Errorf("--%s must be positive, got %d", iv.name, iv.val)
		}
	}
	return nil
}

func validateSessionLimits(maxSessionsPerConn, muxMaxSessions int, muxIdle time.Duration) error {
	if maxSessionsPerConn < 1 || maxSessionsPerConn > 256 {
		return fmt.Errorf("--max-sessions-per-connection must be within [1, 256], got %d", maxSessionsPerConn)
	}
	if muxMaxSessions < 1 || muxMaxSessions > 64 {
		return fmt.Errorf("--upstream-mux-max-sessions must be within [1, 64], got %d", muxMaxSessions)
	}
	if muxIdle <= 0 {
		return fmt.Errorf("--upstream-mux-idle-timeout must be positive, got %s", muxIdle)
	}
	return nil
}

func isProxyProtoAllowedSet(fs *flag.FlagSet) bool {
	found := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "proxy-protocol-allowed" {
			found = true
		}
	})
	return found
}

func newProxyLogger(levelStr, format string) (*slog.Logger, error) {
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
		return slog.New(slog.NewJSONHandler(os.Stderr, opts)), nil
	case "text":
		return slog.New(slog.NewTextHandler(os.Stderr, opts)), nil
	default:
		return nil, fmt.Errorf("invalid --log-format %q (want json or text)", format)
	}
}

func parseAuditFormat(raw string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case proxy.AuditFormatAsciicast:
		return proxy.AuditFormatAsciicast, nil
	case proxy.AuditFormatTypescript:
		return proxy.AuditFormatTypescript, nil
	default:
		return "", fmt.Errorf("invalid --audit-format %q (want asciicast or typescript)", raw)
	}
}

func parseCIDRCSVFlag(raw string) ([]netip.Prefix, error) {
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

func parseCgroupMemoryLimit(raw []byte) (rawLimit, softLimit int64, ok bool) {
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
	for _, path := range [...]string{
		"/sys/fs/cgroup/memory.max",
		"/sys/fs/cgroup/memory/memory.limit_in_bytes",
	} {
		raw, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		rawLimit, softLimit, ok := parseCgroupMemoryLimit(raw)
		if !ok {
			continue
		}
		debug.SetMemoryLimit(softLimit)
		logger.Info(
			"Configured Go soft memory limit from cgroup",
			"path", path,
			"cgroup_bytes", rawLimit,
			"gomemlimit_bytes", softLimit,
		)
		return
	}
}
