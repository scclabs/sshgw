package main

import (
	"context"
	"flag"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/scclabs/sshgw/internal/proxy"
)

func runProxy(args []string) {
	fs := flag.NewFlagSet("proxy", flag.ExitOnError)

	var (
		listenAddr           string
		probeAddr            string
		metricsAddr          string
		configDir            string
		hostKeyDir           string
		identityKeyPath      string
		loginGraceTime       time.Duration
		upstreamDialTimeout  time.Duration
		shutdownDrainTimeout time.Duration
		maxConnections       int
		maxUnauthConnections int
		bannerText           string
		logLevel             string
		logFormat            string
		proxyProtoAllowed    string
		proxyProtoTimeout    time.Duration
		failToBanEnabled     bool
		failToBanMaxFailures int
		failToBanBanDuration time.Duration
		failToBanLogOnly     bool
		failToBanIgnoreCIDRs string
		auditDir             string
		auditFormat          string
		auditUsernameSubdir  bool
	)

	fs.StringVar(&listenAddr, "listen-addr", ":2222", "SSH TCP listen address.")
	fs.StringVar(&probeAddr, "probe-addr", ":18081", "HTTP /healthz and /readyz probe listen address.")
	fs.StringVar(&metricsAddr, "metrics-addr", "", "Optional HTTP /metrics listen address.")
	fs.StringVar(&configDir, "config-dir", "/etc/sshgw/config", "Directory holding sharded routes-NN.dat files.")
	fs.StringVar(&hostKeyDir, "host-key-dir", "/etc/sshgw/hostkeys", "Directory holding ssh_host_* private keys.")
	fs.StringVar(&identityKeyPath, "identity-key", "/etc/sshgw/identity/id_ed25519",
		"Path to the backend identity private key.")
	fs.DurationVar(&loginGraceTime, "login-grace-time", 30*time.Second,
		"Maximum duration allowed for downstream SSH handshake and public-key authentication.")
	fs.DurationVar(&upstreamDialTimeout, "upstream-dial-timeout", 10*time.Second,
		"Maximum duration allowed for dialing and handshaking with an upstream SSH backend.")
	fs.DurationVar(&shutdownDrainTimeout, "shutdown-drain-timeout", 290*time.Second,
		"Maximum duration to drain active SSH sessions after SIGTERM/SIGINT.")
	fs.IntVar(&maxConnections, "max-connections", 4096, "Maximum concurrent TCP connections.")
	fs.IntVar(&maxUnauthConnections, "max-unauth-connections", 512,
		"Maximum concurrent unauthenticated SSH handshakes.")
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
	fs.BoolVar(&failToBanLogOnly, "failtoban-log-only", false, "Log FailToBan matches without rejecting.")
	fs.StringVar(&failToBanIgnoreCIDRs, "failtoban-ignore-cidrs", "",
		"Comma-separated CIDRs exempt from FailToBan.")
	fs.StringVar(&auditDir, "audit-dir", "", "Directory for session screen recordings (enables audit when set).")
	fs.StringVar(&auditFormat, "audit-format", proxy.AuditFormatAsciicast,
		"Session recording format (asciicast, typescript).")
	fs.BoolVar(&auditUsernameSubdir, "audit-username-subdir", false,
		"Store session recordings in per-username subdirectories.")

	_ = fs.Parse(args)

	logger := newProxyLogger(logLevel, logFormat)

	ppPrefixes, err := parseCIDRCSVFlag(proxyProtoAllowed)
	if err != nil {
		logger.Error("Invalid --proxy-protocol-allowed flag", "error", err)
		os.Exit(1)
	}
	ftbIgnore, err := parseCIDRCSVFlag(failToBanIgnoreCIDRs)
	if err != nil {
		logger.Error("Invalid --failtoban-ignore-cidrs flag", "error", err)
		os.Exit(1)
	}

	srv, err := proxy.NewServer(proxy.ServerConfig{
		ListenAddr:           listenAddr,
		ProbeAddr:            probeAddr,
		MetricsAddr:          metricsAddr,
		ConfigDir:            configDir,
		HostKeyDir:           hostKeyDir,
		IdentityKeyPath:      identityKeyPath,
		LoginGraceTime:       loginGraceTime,
		UpstreamDialTimeout:  upstreamDialTimeout,
		ShutdownDrainTimeout: shutdownDrainTimeout,
		MaxConnections:       maxConnections,
		MaxUnauthConnections: maxUnauthConnections,
		BannerText:           bannerText,
		ProxyProtocol: proxy.ProxyProtocolConfig{
			Enabled:           len(ppPrefixes) > 0,
			AllowedPrefixes:   ppPrefixes,
			ReadHeaderTimeout: proxyProtoTimeout,
		},
		FailToBan: proxy.FailToBanConfig{
			Enabled:     failToBanEnabled,
			MaxFailures: failToBanMaxFailures,
			BanDuration: failToBanBanDuration,
			LogOnly:     failToBanLogOnly,
			IgnoreCIDRs: ftbIgnore,
		},
		Audit: proxy.AuditConfig{
			Enabled:          strings.TrimSpace(auditDir) != "",
			Dir:              strings.TrimSpace(auditDir),
			Format:           auditFormat,
			UsernameAsSubdir: auditUsernameSubdir,
		},
		Logger: logger,
	})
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

func newProxyLogger(levelStr, format string) *slog.Logger {
	var lvl slog.Level
	switch strings.ToLower(strings.TrimSpace(levelStr)) {
	case "debug", "trace":
		lvl = slog.LevelDebug
	case "warn", "warning":
		lvl = slog.LevelWarn
	case "error", "fatal", "panic":
		lvl = slog.LevelError
	default:
		lvl = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: lvl}
	if strings.EqualFold(strings.TrimSpace(format), "text") {
		return slog.New(slog.NewTextHandler(os.Stderr, opts))
	}
	return slog.New(slog.NewJSONHandler(os.Stderr, opts))
}

func parseCIDRCSVFlag(raw string) ([]netip.Prefix, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	parts := strings.Split(raw, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, tok := range parts {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if pfx, err := netip.ParsePrefix(tok); err == nil {
			if pfx.Addr().Is4In6() {
				if pfx.Bits() < 96 {
					return nil, fmt.Errorf("invalid IPv4-mapped CIDR %q", tok)
				}
				pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
			}
			out = append(out, pfx.Masked())
			continue
		}
		if ip, err := netip.ParseAddr(tok); err == nil && ip.Zone() == "" {
			ip = ip.Unmap()
			out = append(out, netip.PrefixFrom(ip, ip.BitLen()))
			continue
		}
		return nil, fmt.Errorf("invalid CIDR or IP %q", tok)
	}
	return out, nil
}
