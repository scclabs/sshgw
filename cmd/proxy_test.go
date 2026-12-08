package main

import (
	"errors"
	"flag"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/scclabs/sshgw/internal/proxy"
)

const (
	testFlagProxyProtoAllowed    = "--proxy-protocol-allowed"
	testFlagFailToBanIgnore      = "--failtoban-ignore-cidrs"
	testFlagIdleTimeout          = "--idle-timeout"
	testFlagAuditMaxSessionBytes = "--audit-max-session-bytes"
	testFlagAuditGatewaySubdir   = "--audit-gateway-subdir"
	testCIDR10                   = "10.0.0.0/8"
	testWantPositive             = "must be positive"
	testWantNonNegative          = "must be >= 0"
	testWantWildcardPrefix       = "wildcard prefix"
	testWantInvalidAuditSubdir   = "invalid --audit-gateway-subdir"
	testFlagSnapshotURL          = "--snapshot-url"
)

func assertDefaultProxyConfig(t *testing.T, cfg proxy.ServerConfig) {
	t.Helper()
	if cfg.IdentityKeyPath != proxy.DefaultIdentityKeyPath {
		t.Fatalf("IdentityKeyPath = %q, want %q", cfg.IdentityKeyPath, proxy.DefaultIdentityKeyPath)
	}
	if cfg.MaxConnections != 4096 || cfg.MaxUnauthConnections != 512 || cfg.MaxUnauthPerIP != 32 {
		t.Fatalf("unexpected default connection caps: %+v", cfg)
	}
	if cfg.FailToBan.MaxTrackedIPs != proxy.DefaultFailToBanMaxTrackedIPs || cfg.FailToBan.Enabled {
		t.Fatalf("unexpected default FailToBan: %+v", cfg.FailToBan)
	}
	if cfg.Audit.MaxOpenFiles != proxy.DefaultAuditMaxOpenFiles {
		t.Fatalf("Audit.MaxOpenFiles = %d, want %d", cfg.Audit.MaxOpenFiles, proxy.DefaultAuditMaxOpenFiles)
	}
	if cfg.SnapshotPollInterval != proxy.DefaultSnapshotPollInterval {
		t.Fatalf("SnapshotPollInterval = %s, want %s",
			cfg.SnapshotPollInterval, proxy.DefaultSnapshotPollInterval)
	}
	if cfg.ProxyProtocol.Enabled || cfg.Audit.Enabled {
		t.Fatalf("expected proxy protocol and audit disabled by default")
	}
}

func assertFullProxyConfig(t *testing.T, cfg proxy.ServerConfig) {
	t.Helper()
	if cfg.ListenAddr != ":2200" || cfg.ProbeAddr != ":18082" || cfg.MetricsAddr != ":9090" {
		t.Fatalf("unexpected listen addrs: %+v", cfg)
	}
	if cfg.MaxUnauthPerIP != 16 || cfg.FailToBan.MaxTrackedIPs != 4096 || !cfg.FailToBan.LogOnly {
		t.Fatalf("unexpected limits/failtoban: maxUnauthPerIP=%d ftb=%+v", cfg.MaxUnauthPerIP, cfg.FailToBan)
	}
	if cfg.MaxSessionsPerConn != 4 || !cfg.UpstreamMux.Enabled || cfg.UpstreamMux.MaxSessionsPerConn != 6 ||
		cfg.UpstreamMux.IdleTimeout != 2*time.Minute {
		t.Fatalf("unexpected session/mux limits: sessions=%d mux=%+v", cfg.MaxSessionsPerConn, cfg.UpstreamMux)
	}
	wantPP := []netip.Prefix{netip.MustParsePrefix(testCIDR10), netip.MustParsePrefix("192.0.2.1/32")}
	if !cfg.ProxyProtocol.Enabled || !slices.Equal(cfg.ProxyProtocol.AllowedPrefixes, wantPP) ||
		cfg.ProxyProtocol.ReadHeaderTimeout != 500*time.Millisecond {
		t.Fatalf("unexpected ProxyProtocol: %+v", cfg.ProxyProtocol)
	}
	wantIgnore := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("2001:db8::/32")}
	if !slices.Equal(cfg.FailToBan.IgnoreCIDRs, wantIgnore) {
		t.Fatalf("FailToBan.IgnoreCIDRs = %v, want %v", cfg.FailToBan.IgnoreCIDRs, wantIgnore)
	}
	if !cfg.Audit.Enabled || cfg.Audit.Dir != "/var/log/rec" ||
		cfg.Audit.Format != proxy.AuditFormatTypescript ||
		cfg.Audit.GatewaySubdir != "gw-primary" || !cfg.Audit.UsernameAsSubdir ||
		cfg.Audit.MaxOpenFiles != 2048 {
		t.Fatalf("unexpected Audit: %+v", cfg.Audit)
	}
	if cfg.SnapshotURL != "https://snapshot.internal/manifest.json" ||
		cfg.SnapshotVerifyPubKey != "/etc/sshgw/snapshot.pub" ||
		cfg.SnapshotCacheDir != "/dev/shm/sshgw" ||
		cfg.SnapshotPollInterval != 10*time.Second {
		t.Fatalf("unexpected Snapshot config: %+v", cfg)
	}
	wantBlocked := []netip.Prefix{netip.MustParsePrefix("10.96.0.1/32"), netip.MustParsePrefix("198.51.100.0/24")}
	if !slices.Equal(cfg.BlockedUpstreamCIDRs, wantBlocked) {
		t.Fatalf("BlockedUpstreamCIDRs = %v, want %v", cfg.BlockedUpstreamCIDRs, wantBlocked)
	}
	if cfg.AllowLoopbackUpstream {
		t.Fatal("AllowLoopbackUpstream must default to false from CLI args")
	}
}

func TestParseProxyArgsDefaultsAndFlags(t *testing.T) {
	cfg, logger, err := proxy.ParseCLIArgs(nil, io.Discard)
	if err != nil {
		t.Fatalf("ParseCLIArgs(nil) error = %v", err)
	}
	if logger == nil {
		t.Fatal("ParseCLIArgs(nil) returned nil logger")
	}
	assertDefaultProxyConfig(t, cfg)

	args := []string{
		"--listen-addr", ":2200",
		"--probe-addr", ":18082",
		"--metrics-addr", ":9090",
		"--config-dir", "/tmp/cfg",
		"--host-key-dir", "/tmp/hk",
		"--identity-key", "/tmp/id",
		"--login-grace-time", "15s",
		"--upstream-dial-timeout", "5s",
		"--shutdown-drain-timeout", "60s",
		"--max-connections", "1024",
		"--max-unauth-connections", "128",
		"--max-unauth-per-ip", "16",
		"--max-sessions-per-connection", "4",
		"--upstream-mux",
		"--upstream-mux-max-sessions", "6",
		"--upstream-mux-idle-timeout", "2m",
		"--banner-text", "hello",
		"--log-level", "debug",
		"--log-format", "text",
		testFlagProxyProtoAllowed, testCIDR10 + ", 192.0.2.1",
		"--proxy-protocol-timeout", "500ms",
		"--failtoban-enabled",
		"--failtoban-max-failures", "3",
		"--failtoban-ban-duration", "10m",
		"--failtoban-max-tracked-ips", "4096",
		"--failtoban-log-only",
		testFlagFailToBanIgnore, "::ffff:10.0.0.1,2001:db8::/32",
		"--audit-dir", "/var/log/rec",
		"--audit-format", "typescript",
		testFlagAuditGatewaySubdir, "gw-primary",
		"--audit-username-subdir",
		"--audit-max-open-files", "2048",
		testFlagSnapshotURL, "https://snapshot.internal/manifest.json",
		"--snapshot-verify-pubkey", "/etc/sshgw/snapshot.pub",
		"--snapshot-cache-dir", "/dev/shm/sshgw",
		"--snapshot-poll-interval", "10s",
		"--blocked-upstream-ips", "10.96.0.1,198.51.100.0/24",
	}
	cfg, _, err = proxy.ParseCLIArgs(args, io.Discard)
	if err != nil {
		t.Fatalf("ParseCLIArgs(full) error = %v", err)
	}
	assertFullProxyConfig(t, cfg)
}

func TestParseProxyArgsIdleAndAuditCap(t *testing.T) {
	defCfg, _, err := proxy.ParseCLIArgs(nil, io.Discard)
	if err != nil {
		t.Fatalf("ParseCLIArgs(nil) error = %v", err)
	}
	if defCfg.IdleTimeout != 0 {
		t.Fatalf("IdleTimeout = %s, want 0", defCfg.IdleTimeout)
	}
	if defCfg.Audit.MaxSessionBytes != proxy.DefaultAuditMaxSessionBytes {
		t.Fatalf("Audit.MaxSessionBytes = %d, want %d",
			defCfg.Audit.MaxSessionBytes, proxy.DefaultAuditMaxSessionBytes)
	}

	cfg, _, err := proxy.ParseCLIArgs([]string{
		testFlagIdleTimeout, "15m",
		testFlagAuditMaxSessionBytes, "1048576",
	}, io.Discard)
	if err != nil {
		t.Fatalf("ParseCLIArgs(idle+auditCap) error = %v", err)
	}
	if cfg.IdleTimeout != 15*time.Minute || cfg.Audit.MaxSessionBytes != 1048576 {
		t.Fatalf("unexpected idle/auditCap: idle=%s auditMax=%d",
			cfg.IdleTimeout, cfg.Audit.MaxSessionBytes)
	}

	// Explicit 0 disables idle timeout and per-session audit byte limit.
	zeroCfg, _, err := proxy.ParseCLIArgs([]string{
		testFlagIdleTimeout, "0s",
		testFlagAuditMaxSessionBytes, "0",
	}, io.Discard)
	if err != nil {
		t.Fatalf("ParseCLIArgs(zero limits) error = %v", err)
	}
	if zeroCfg.IdleTimeout != 0 || zeroCfg.Audit.MaxSessionBytes != 0 {
		t.Fatalf("unexpected zero limits: idle=%s auditMax=%d",
			zeroCfg.IdleTimeout, zeroCfg.Audit.MaxSessionBytes)
	}
}

func TestParseProxyArgsRejectsInvalidInputs(t *testing.T) {
	if _, _, err := proxy.ParseCLIArgs([]string{"--help"}, io.Discard); !errors.Is(err, flag.ErrHelp) {
		t.Fatalf("ParseCLIArgs(--help) error = %v, want flag.ErrHelp", err)
	}

	cases := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{name: "extra positional arg", args: []string{"extra"}, wantErr: "positional"},
		{name: "unknown flag", args: []string{"--no-such-flag"}, wantErr: "flag provided"},
		{name: "invalid log level", args: []string{"--log-level", "trace"}, wantErr: "invalid --log-level"},
		{name: "invalid log format", args: []string{"--log-format", "yaml"}, wantErr: "invalid --log-format"},
		{name: "invalid audit format", args: []string{"--audit-format", "xml"}, wantErr: "invalid --audit-format"},
		{name: "zero login grace", args: []string{"--login-grace-time", "0s"}, wantErr: testWantPositive},
		{name: "negative dial timeout", args: []string{"--upstream-dial-timeout", "-1s"}, wantErr: testWantPositive},
		{name: "zero drain timeout", args: []string{"--shutdown-drain-timeout", "0s"}, wantErr: testWantPositive},
		{name: "zero proxy timeout", args: []string{"--proxy-protocol-timeout", "0s"}, wantErr: testWantPositive},
		{name: "negative ban dur", args: []string{"--failtoban-ban-duration", "-1m"}, wantErr: testWantPositive},
		{name: "zero snapshot poll", args: []string{"--snapshot-poll-interval", "0s"}, wantErr: testWantPositive},
		{name: "zero max conns", args: []string{"--max-connections", "0"}, wantErr: testWantPositive},
		{name: "negative unauth", args: []string{"--max-unauth-connections", "-1"}, wantErr: testWantPositive},
		{name: "zero unauth per ip", args: []string{"--max-unauth-per-ip", "0"}, wantErr: testWantPositive},
		{name: "zero max failures", args: []string{"--failtoban-max-failures", "0"}, wantErr: testWantPositive},
		{name: "zero sessions per conn", args: []string{"--max-sessions-per-connection", "0"}, wantErr: "within"},
		{name: "huge mux sessions", args: []string{"--upstream-mux-max-sessions", "65"}, wantErr: "within"},
		{name: "zero mux idle", args: []string{"--upstream-mux-idle-timeout", "0s"}, wantErr: testWantPositive},
		{name: "zero ftb tracked ips", args: []string{"--failtoban-max-tracked-ips", "0"}, wantErr: testWantPositive},
		{name: "zero audit max open files", args: []string{"--audit-max-open-files", "0"}, wantErr: testWantPositive},
		{name: "negative idle timeout", args: []string{testFlagIdleTimeout, "-1s"}, wantErr: testWantNonNegative},
		{
			name:    "negative audit max session bytes",
			args:    []string{testFlagAuditMaxSessionBytes, "-1"},
			wantErr: testWantNonNegative,
		},
		{
			name:    "explicit empty proxy protocol allowed",
			args:    []string{testFlagProxyProtoAllowed, ""},
			wantErr: "at least one CIDR",
		},
		{
			name:    "comma-only proxy protocol allowed",
			args:    []string{testFlagProxyProtoAllowed, ","},
			wantErr: "empty entry",
		},
		{
			name:    "trailing comma failtoban ignore",
			args:    []string{testFlagFailToBanIgnore, testCIDR10 + ","},
			wantErr: "empty entry",
		},
		{
			name:    "explicit empty blocked upstream ips",
			args:    []string{"--blocked-upstream-ips", ""},
			wantErr: "at least one CIDR",
		},
		{
			name:    "invalid snapshot url",
			args:    []string{testFlagSnapshotURL, "ftp://bad/manifest"},
			wantErr: "invalid --snapshot-url",
		},
		{
			name:    "snapshot url without verify pubkey",
			args:    []string{testFlagSnapshotURL, "https://snap.example/manifest.json"},
			wantErr: "--snapshot-verify-pubkey is required",
		},
		{
			name:    "4in6 below 96",
			args:    []string{testFlagProxyProtoAllowed, "::ffff:0:0/64"},
			wantErr: "invalid --proxy-protocol-allowed",
		},
		{
			name:    "ipv6 zone rejected",
			args:    []string{testFlagFailToBanIgnore, "fe80::1%eth0"},
			wantErr: "invalid --failtoban-ignore-cidrs",
		},
		{
			name:    "wildcard ipv4 /0 rejected in proxy protocol",
			args:    []string{testFlagProxyProtoAllowed, "0.0.0.0/0"},
			wantErr: testWantWildcardPrefix,
		},
		{
			name:    "wildcard ipv6 /0 rejected in proxy protocol",
			args:    []string{testFlagProxyProtoAllowed, "::/0"},
			wantErr: testWantWildcardPrefix,
		},
		{
			name:    "wildcard 4in6 /96 rejected in proxy protocol",
			args:    []string{testFlagProxyProtoAllowed, "::ffff:0.0.0.0/96"},
			wantErr: testWantWildcardPrefix,
		},
		{
			name:    "mixed wildcard /0 rejected in proxy protocol",
			args:    []string{testFlagProxyProtoAllowed, testCIDR10 + ",0.0.0.0/0"},
			wantErr: testWantWildcardPrefix,
		},
		{
			name:    "audit gateway subdir slash rejected",
			args:    []string{testFlagAuditGatewaySubdir, "a/b"},
			wantErr: testWantInvalidAuditSubdir,
		},
		{
			name:    "audit gateway subdir backslash rejected",
			args:    []string{testFlagAuditGatewaySubdir, `a\b`},
			wantErr: testWantInvalidAuditSubdir,
		},
		{
			name:    "audit gateway subdir traversal rejected",
			args:    []string{testFlagAuditGatewaySubdir, ".."},
			wantErr: testWantInvalidAuditSubdir,
		},
		{
			name:    "audit gateway subdir uppercase rejected",
			args:    []string{testFlagAuditGatewaySubdir, "MainGW"},
			wantErr: testWantInvalidAuditSubdir,
		},
		{
			name:    "audit gateway subdir leading dash rejected",
			args:    []string{testFlagAuditGatewaySubdir, "-gw"},
			wantErr: testWantInvalidAuditSubdir,
		},
		{
			name:    "audit gateway subdir trailing dash rejected",
			args:    []string{testFlagAuditGatewaySubdir, "gw-"},
			wantErr: testWantInvalidAuditSubdir,
		},
		{
			name:    "audit gateway subdir over 63 chars rejected",
			args:    []string{testFlagAuditGatewaySubdir, strings.Repeat("a", 64)},
			wantErr: testWantInvalidAuditSubdir,
		},
		{
			name:    "allow loopback upstream is not a CLI flag",
			args:    []string{"--allow-loopback-upstream"},
			wantErr: "flag provided",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := proxy.ParseCLIArgs(tc.args, io.Discard)
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("ParseCLIArgs(%v) error = %v, want containing %q", tc.args, err, tc.wantErr)
			}
		})
	}
}

func TestParseCgroupMemoryLimit(t *testing.T) {
	tests := []struct {
		name     string
		raw      string
		wantOK   bool
		wantRaw  int64
		wantSoft int64
	}{
		{
			name:     "cgroup v2 512Mi",
			raw:      "536870912\n",
			wantOK:   true,
			wantRaw:  536870912,
			wantSoft: (536870912 * 85) / 100,
		},
		{name: "cgroup v2 max", raw: "max\n", wantOK: false},
		{name: "cgroup v1 unlimited sentinel", raw: "9223372036854771712\n", wantOK: false},
		{name: "too small", raw: "1048576\n", wantOK: false},
		{name: "empty", raw: "  \n", wantOK: false},
		{name: "garbage", raw: "abc\n", wantOK: false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw, soft, ok := proxy.ParseCgroupMemoryLimit([]byte(tc.raw))
			if ok != tc.wantOK || raw != tc.wantRaw || soft != tc.wantSoft {
				t.Fatalf("ParseCgroupMemoryLimit(%q) = (%d, %d, %v), want (%d, %d, %v)",
					tc.raw, raw, soft, ok, tc.wantRaw, tc.wantSoft, tc.wantOK)
			}
		})
	}
}

func BenchmarkParseCIDRCSVFlag(b *testing.B) {
	raw := testCIDR10 + ", 172.16.0.0/12, 192.168.0.0/16, ::ffff:203.0.113.10, 2001:db8::/32"
	b.ReportAllocs()
	for b.Loop() {
		pfxs, err := proxy.ParseCIDRCSVFlag(raw)
		if err != nil || len(pfxs) != 5 {
			b.Fatalf("unexpected result: %v, %v", pfxs, err)
		}
	}
}
