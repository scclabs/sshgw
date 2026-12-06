package sshgateway

import (
	"bytes"
	"cmp"
	"encoding/base64"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// ConfigKey is the key of the sshpiper configuration in the ConfigMap of a gateway.
const ConfigKey = "sshpiperd.yaml"

// ConfigVersion is the version of the configuration format of sshpiper's yaml
// plugin.
const ConfigVersion = "1.0"

// Reasons of a route that cannot be served. They are the reasons of the
// Accepted and ResolvedRefs conditions of the route.
const (
	ReasonInvalid               = "Invalid"
	ReasonBackendNotFound       = "BackendNotFound"
	ReasonHostKeyNotFound       = "HostKeyNotFound"
	ReasonInvalidAuthorizedKeys = "InvalidAuthorizedKeys"
	ReasonInvalidCIDR           = "InvalidCIDR"
	ReasonUsernameConflict      = "UsernameConflict"
)

// Route is an SSHRoute as the gateway plans it. Backends are resolved by the
// caller, so this package never reads the cluster.
type Route struct {
	Namespace string
	Name      string
	// Created orders routes: the route created first keeps a contested username.
	Created time.Time
	Rules   []Rule
}

// Rule is one SSHRouteRule with its backend resolved.
type Rule struct {
	Usernames      []string
	AuthorizedKeys []string
	AllowedCIDRs   []string
	DeniedCIDRs    []string
	// Backend is the host:port of the sshd the rule forwards to.
	Backend string
	// BackendUser is the account the connection is forwarded as on the backend.
	// The client username selects the route; the backend sees this account.
	BackendUser string
	// HostKey is the host key of that sshd; nil when the backend has none.
	HostKey ssh.PublicKey
}

// Problem explains why a route cannot be served.
type Problem struct {
	Reason  string
	Message string
}

// Config is the configuration of sshpiper's yaml plugin: the routing table of a
// gateway. The plugin reads it on every connection.
type Config struct {
	Version string       `json:"version"`
	Pipes   []ConfigPipe `json:"pipes"`
}

// ConfigPipe admits the logins of its From entries and forwards them to To.
type ConfigPipe struct {
	From []ConfigFrom `json:"from"`
	To   ConfigTo     `json:"to"`
}

// ConfigFrom admits one client username with the keys that may log in as it.
type ConfigFrom struct {
	Username string `json:"username"`
	// AuthorizedKeysData is the base64 of the authorized_keys the username accepts.
	AuthorizedKeysData string `json:"authorized_keys_data"`
}

// ConfigTo is the backend a login is forwarded to.
type ConfigTo struct {
	Host     string `json:"host"`
	Username string `json:"username"`
	// KnownHostsData is the base64 of the known_hosts line that pins the host key of the backend.
	KnownHostsData string `json:"known_hosts_data"`
	// PrivateKey is the file of the key the gateway logs in to the backend with.
	PrivateKey string `json:"private_key"`
}

// Plan is the desired state of one gateway: its configuration and the problems
// of the routes left out of it, keyed by "namespace/name".
type Plan struct {
	Config   Config
	Problems map[string]Problem
}

// IsValidUsername reports whether name satisfies the POSIX SSH username
// pattern ^[a-z_][a-z0-9_-]{0,31}$ without regexp overhead.
func IsValidUsername(name string) bool {
	if len(name) == 0 || len(name) > 32 {
		return false
	}
	c0 := name[0]
	if (c0 < 'a' || c0 > 'z') && c0 != '_' {
		return false
	}
	for i := 1; i < len(name); i++ {
		c := name[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// ParsePort parses a strict decimal TCP port in [1, 65535], rejecting signs
// or non-digit characters such as "+22".
func ParsePort(s string) (int, bool) {
	if len(s) == 0 || len(s) > 5 {
		return 0, false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	port, err := strconv.Atoi(s)
	if err != nil || port < 1 || port > 65535 {
		return 0, false
	}
	return port, true
}

// isValidBackendAddr checks that addr is a safe host:port without whitespace,
// userinfo (@), or control characters.
func isValidBackendAddr(addr string) bool {
	if addr == "" || hasDisallowedControlChars(addr) || strings.ContainsAny(addr, " \t\r\n@/") {
		return false
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || host == "" {
		return false
	}
	_, ok := ParsePort(portStr)
	return ok
}

type preparedRule struct {
	rule       Rule
	authorized string
}

// prepareRoute validates route against claimed (if non-nil) and pre-renders
// authorized_keys_data in a single pass.
func prepareRoute(route Route, claimed map[string]bool) ([]preparedRule, Problem, bool) {
	if len(route.Rules) == 0 {
		return nil, Problem{ReasonInvalid, "the route has no rules"}, true
	}
	seen := make(map[string]bool, len(route.Rules))
	prepared := make([]preparedRule, 0, len(route.Rules))
	for _, rule := range route.Rules {
		if rule.Backend == "" {
			return nil, Problem{ReasonBackendNotFound, "the backend Service does not exist"}, true
		}
		if !isValidBackendAddr(rule.Backend) {
			return nil, Problem{ReasonInvalid, "backend address is invalid"}, true
		}
		if !IsValidUsername(rule.BackendUser) {
			return nil, Problem{ReasonInvalid, fmt.Sprintf("backend username %q is invalid", rule.BackendUser)}, true
		}
		if rule.HostKey == nil {
			return nil, Problem{ReasonHostKeyNotFound, "the backend has no SSH host key"}, true
		}
		if len(rule.AuthorizedKeys) == 0 {
			return nil, Problem{ReasonInvalidAuthorizedKeys, "at least one authorized key is required"}, true
		}
		if len(rule.Usernames) == 0 {
			return nil, Problem{ReasonInvalid, "rule must match at least one username"}, true
		}
		normKeys := make([]string, 0, len(rule.AuthorizedKeys))
		for _, k := range rule.AuthorizedKeys {
			norm, err := NormalizeAuthorizedKey(k)
			if err != nil {
				return nil, Problem{ReasonInvalidAuthorizedKeys, fmt.Sprintf("authorized key: %v", err)}, true
			}
			normKeys = append(normKeys, norm)
		}
		fromOpt, err := FormatAuthorizedKeysFromOption(rule.AllowedCIDRs, rule.DeniedCIDRs)
		if err != nil {
			return nil, Problem{ReasonInvalidCIDR, fmt.Sprintf("source CIDR ACL: %v", err)}, true
		}
		for _, u := range rule.Usernames {
			if !IsValidUsername(u) {
				return nil, Problem{ReasonInvalid, fmt.Sprintf("username %q is invalid", u)}, true
			}
			if (claimed != nil && claimed[u]) || seen[u] {
				return nil, Problem{ReasonUsernameConflict, fmt.Sprintf("username %q is used by another route", u)}, true
			}
			seen[u] = true
		}
		prepared = append(prepared, preparedRule{
			rule:       rule,
			authorized: encodeAuthorizedKeys(normKeys, fromOpt),
		})
	}
	return prepared, Problem{}, false
}

func encodeAuthorizedKeys(normKeys []string, fromOpt string) string {
	total := len(normKeys)
	for _, k := range normKeys {
		total += len(k)
	}
	if fromOpt != "" {
		total += len(normKeys) * (len(fromOpt) + 1)
	}
	buf := make([]byte, 0, total)
	for _, k := range normKeys {
		if fromOpt != "" {
			buf = append(buf, fromOpt...)
			buf = append(buf, ' ')
		}
		buf = append(buf, k...)
		buf = append(buf, '\n')
	}
	return base64.StdEncoding.EncodeToString(buf)
}

// ValidateRoute checks a single route's local validity (backends, host keys,
// authorized keys, CIDRs, usernames, and intra-route username uniqueness).
func ValidateRoute(route Route) (Problem, bool) {
	_, p, bad := prepareRoute(route, nil)
	return p, bad
}

// Build plans the configuration of a gateway from its routes. privateKey is the
// file the gateway logs in to backends with. A route is served only if all its
// rules are: any problem rejects the whole route.
func Build(privateKey string, routes []Route) Plan {
	if len(routes) == 0 {
		return Plan{Config: Config{Version: ConfigVersion, Pipes: []ConfigPipe{}}, Problems: map[string]Problem{}}
	}
	ordered := slices.Clone(routes)
	slices.SortStableFunc(ordered, func(a, b Route) int {
		return cmp.Or(a.Created.Compare(b.Created), strings.Compare(key(a), key(b)))
	})

	plan := Plan{
		Config:   Config{Version: ConfigVersion, Pipes: make([]ConfigPipe, 0, len(ordered))},
		Problems: map[string]Problem{},
	}
	claimed := make(map[string]bool, len(ordered))
	for _, route := range ordered {
		prepared, p, bad := prepareRoute(route, claimed)
		if bad {
			plan.Problems[key(route)] = p
			continue
		}
		for _, pr := range prepared {
			for _, u := range pr.rule.Usernames {
				claimed[u] = true
			}
			plan.Config.Pipes = append(plan.Config.Pipes, buildPipe(pr, privateKey))
		}
	}
	return plan
}

// Marshal returns the configuration as the YAML file sshpiper's yaml plugin reads.
func (c Config) Marshal() ([]byte, error) {
	var b bytes.Buffer
	if len(c.Pipes) == 0 {
		b.Grow(32)
		b.WriteString("pipes: []\nversion: ")
		writeYAMLScalar(&b, c.Version)
		b.WriteByte('\n')
		return b.Bytes(), nil
	}
	b.Grow(24 + len(c.Pipes)*512)
	b.WriteString("pipes:\n")
	for _, p := range c.Pipes {
		b.WriteString("- from:\n")
		for _, f := range p.From {
			b.WriteString("  - authorized_keys_data: ")
			writeYAMLScalar(&b, f.AuthorizedKeysData)
			b.WriteString("\n    username: ")
			writeYAMLScalar(&b, f.Username)
			b.WriteByte('\n')
		}
		b.WriteString("  to:\n    host: ")
		writeYAMLScalar(&b, p.To.Host)
		b.WriteString("\n    known_hosts_data: ")
		writeYAMLScalar(&b, p.To.KnownHostsData)
		b.WriteString("\n    private_key: ")
		writeYAMLScalar(&b, p.To.PrivateKey)
		b.WriteString("\n    username: ")
		writeYAMLScalar(&b, p.To.Username)
		b.WriteByte('\n')
	}
	b.WriteString("version: ")
	writeYAMLScalar(&b, c.Version)
	b.WriteByte('\n')
	return b.Bytes(), nil
}

// writeYAMLScalar writes s as a double-quoted YAML scalar when s could be
// interpreted ambiguously (empty, numeric/bool-like, leading/trailing spaces,
// or YAML syntax characters) and plain otherwise.
func writeYAMLScalar(b *bytes.Buffer, s string) {
	if needsYAMLQuotes(s) {
		b.WriteByte('"')
		for i := range len(s) {
			switch c := s[i]; c {
			case '\\', '"':
				b.WriteByte('\\')
				b.WriteByte(c)
			case '\n':
				b.WriteString(`\n`)
			case '\r':
				b.WriteString(`\r`)
			case '\t':
				b.WriteString(`\t`)
			default:
				if c < 0x20 || c == 0x7f {
					fmt.Fprintf(b, `\x%02x`, c)
				} else {
					b.WriteByte(c)
				}
			}
		}
		b.WriteByte('"')
		return
	}
	b.WriteString(s)
}

var yamlUnsafeFirstByte = func() [256]bool {
	var t [256]bool
	for _, b := range []byte("-?:[]{}#&*!|>'\"%@` \t+.") {
		t[b] = true
	}
	for c := byte('0'); c <= '9'; c++ {
		t[c] = true
	}
	return t
}()

func needsYAMLQuotes(s string) bool {
	if s == "" || yamlUnsafeFirstByte[s[0]] {
		return true
	}
	if last := s[len(s)-1]; last == ' ' || last == '\t' {
		return true
	}
	switch strings.ToLower(s) {
	case "true", "false", "yes", "no", "on", "off", "y", "n", "null", "~":
		return true
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == ':' || c == '#' {
			return true
		}
	}
	return false
}

func key(route Route) string { return route.Namespace + "/" + route.Name }

// buildPipe constructs one ConfigPipe from a validated and pre-encoded rule.
func buildPipe(pr preparedRule, privateKey string) ConfigPipe {
	froms := make([]ConfigFrom, 0, len(pr.rule.Usernames))
	for _, u := range pr.rule.Usernames {
		froms = append(froms, ConfigFrom{Username: u, AuthorizedKeysData: pr.authorized})
	}
	return ConfigPipe{
		From: froms,
		To: ConfigTo{
			Host:           pr.rule.Backend,
			Username:       pr.rule.BackendUser,
			KnownHostsData: KnownHostsData(pr.rule.Backend, pr.rule.HostKey),
			PrivateKey:     privateKey,
		},
	}
}
