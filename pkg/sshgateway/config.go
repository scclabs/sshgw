package sshgateway

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Sharding and per-rule limits for splitting large gateway routing tables
// across multiple ConfigMaps while staying comfortably under the 1 MiB etcd
// limit and preventing single-tenant DoS.
const (
	// DefaultMaxShardBytes is the default per-shard byte budget (768 KiB).
	DefaultMaxShardBytes = 768 * 1024
	// MaxConfigShards caps the total number of ConfigMap shards per gateway.
	MaxConfigShards = 32
	// MaxRuleBytes caps the serialized route entry size of any single rule (64 KiB)
	// so an abusive route is rejected individually instead of freezing a gateway.
	MaxRuleBytes = 64 * 1024
	// MaxTotalConfigBytes caps total planned gateway config bytes across all shards.
	MaxTotalConfigBytes = MaxConfigShards * DefaultMaxShardBytes
	// DefaultRateLimitMaxTrackedIPs bounds the in-memory per-IP rate-limit table
	// when MaxTrackedIPs is unset.
	DefaultRateLimitMaxTrackedIPs = 8192
)

// ErrConfigTooLarge is returned by MarshalSharded when the serialized routing
// table cannot fit within MaxConfigShards shards or a single rule exceeds the
// shard byte limit.
var ErrConfigTooLarge = errors.New("gateway route config exceeds maximum shard limit")

// Reasons of a route that cannot be served. They are the reasons of the
// Accepted and ResolvedRefs conditions of the route.
const (
	ReasonInvalid                      = "Invalid"
	ReasonBackendNotFound              = "BackendNotFound"
	ReasonHostKeyNotFound              = "HostKeyNotFound"
	ReasonRefNotPermitted              = "RefNotPermitted"
	ReasonAuthorizedKeysSourceNotFound = "AuthorizedKeysSourceNotFound"
	ReasonInvalidAuthorizedKeys        = "InvalidAuthorizedKeys"
	ReasonInvalidCIDR                  = "InvalidCIDR"
	ReasonUsernameConflict             = "UsernameConflict"
	ReasonDisabled                     = "Disabled"
	ReasonExpired                      = "Expired"
	ReasonConfigTooLarge               = "ConfigTooLarge"
)

const msgAuthorizedKeyRequired = "at least one authorized key is required"

// Route is an SSHRoute as the gateway plans it. Backends are resolved by the
// caller, so this package never reads the cluster.
type Route struct {
	Namespace string
	Name      string
	// Created orders routes: the route created first keeps a contested username.
	Created   time.Time
	Disabled  bool
	Expired   bool
	ExpiredAt time.Time
	// ExpiresAtUnix carries the active future expiration timestamp in UNIX
	// seconds (0 when none) so only the accepted route's expiry is emitted into
	// RouteEntry without post-build cross-route username map lookups.
	ExpiresAtUnix int64
	Rules         []Rule
}

// AccessPolicy enforces an independent source-CIDR policy on a route rule
// (for example, a namespace-level SSHAccessPolicy). All policies attached to a
// rule are intersected (AND): every policy must allow the client source IP.
type AccessPolicy struct {
	// AllowListMode requires the client IP to match AllowedCIDRs. When true and
	// AllowedCIDRs is empty (e.g. all temporary entries expired or the policy is
	// malformed), the policy fails closed and denies all connections ("NONE").
	AllowListMode bool
	AllowedCIDRs  []string
	DeniedCIDRs   []string
}

// ForwardingPolicy represents effective per-route SSH forwarding permissions.
// The zero value disables all forwarding (fail-closed).
type ForwardingPolicy struct {
	// LocalLoopback permits direct-tcpip (-L) forwarding strictly to loopback
	// destinations (localhost, 127.0.0.0/8, ::1) proxied through upstream SSH.
	LocalLoopback bool
	// RemoteLoopback permits tcpip-forward (-R) reverse port forwarding strictly
	// bound to loopback addresses ("", localhost, 127.0.0.1, ::1).
	RemoteLoopback bool
	// Agent permits SSH agent forwarding (auth-agent-req@openssh.com, -A).
	Agent bool
}

// Any reports whether at least one forwarding capability is enabled.
func (f ForwardingPolicy) Any() bool {
	return f.LocalLoopback || f.RemoteLoopback || f.Agent
}

// RequiresDedicatedUpstream reports whether the forwarding policy requires a
// dedicated 1:1 upstream SSH connection (cannot share a multiplexed upstream
// connection because the backend initiates reverse channels back to the client).
func (f ForwardingPolicy) RequiresDedicatedUpstream() bool {
	return f.RemoteLoopback || f.Agent
}

// Intersect returns the fail-closed intersection of f and ceiling.
func (f ForwardingPolicy) Intersect(ceiling ForwardingPolicy) ForwardingPolicy {
	return ForwardingPolicy{
		LocalLoopback:  f.LocalLoopback && ceiling.LocalLoopback,
		RemoteLoopback: f.RemoteLoopback && ceiling.RemoteLoopback,
		Agent:          f.Agent && ceiling.Agent,
	}
}

// RevokedRelativeTo reports whether any capability enabled in f is no longer
// permitted in next.
func (f ForwardingPolicy) RevokedRelativeTo(next ForwardingPolicy) bool {
	return (f.LocalLoopback && !next.LocalLoopback) ||
		(f.RemoteLoopback && !next.RemoteLoopback) ||
		(f.Agent && !next.Agent)
}

// Bits returns a stable bitmask representation for hashing and binary encoding.
func (f ForwardingPolicy) Bits() uint8 {
	var b uint8
	if f.LocalLoopback {
		b |= 1 << 0
	}
	if f.RemoteLoopback {
		b |= 1 << 1
	}
	if f.Agent {
		b |= 1 << 2
	}
	return b
}

// RateLimit configures bounded-memory per-IP connection rate limiting enforced
// by the native sshgw proxy engine at connection accept time.
type RateLimit struct {
	MaxConnections int
	WindowSeconds  int
	MaxTrackedIPs  int
	IgnoreCIDRs    []string
}

// Rule is one SSHRouteRule with its backend resolved.
type Rule struct {
	Disabled       bool
	Usernames      []string
	AuthorizedKeys []string
	// AuthorizedKeySets holds pre-validated key sets parsed via
	// ParseAuthorizedKeySet (for authorizedKeysFrom sources) to avoid redundant
	// key parsing across routes.
	AuthorizedKeySets []AuthorizedKeySet
	AllowedCIDRs      []string
	DeniedCIDRs       []string
	// AccessPolicies holds additional independent source-CIDR policies (such as
	// target-namespace SSHAccessPolicies) intersected with AllowedCIDRs/DeniedCIDRs.
	AccessPolicies []AccessPolicy
	// RefNotPermitted indicates a cross-namespace backend reference was not
	// permitted by any SSHReferenceGrant.
	RefNotPermitted bool
	// BackendInvalid indicates the referenced backend Service is invalid (for
	// example type ExternalName or lacking a pod selector) and must not
	// reserve usernames.
	BackendInvalid bool
	// BackendError holds an optional diagnostic detail when backend Service
	// resolution failed.
	BackendError string
	// BackendRef is an optional human-readable backend target (e.g. "ns/svc")
	// used in diagnostic messages.
	BackendRef string
	// Backend is the host:port of the sshd the rule forwards to.
	Backend string
	// ResolvedClusterIP records whether Backend was pre-resolved to a direct
	// ClusterIP:port literal.
	ResolvedClusterIP bool
	// BackendUser is the account the connection is forwarded as on the backend.
	// The client username selects the route; the backend sees this account.
	BackendUser string
	// HostKey is the host key of that sshd; nil when the backend has none.
	HostKey ssh.PublicKey
	// HostKeyError holds an optional diagnostic detail when host key parsing
	// failed (inline hostKey or <service>-hostkey Secret).
	HostKeyError string
	// HostKeyInlineInvalid indicates an invalid inline spec.rules[].backendRefs[].hostKey
	// (treated as non-reservable spec error rather than a transient missing Secret).
	HostKeyInlineInvalid bool
	// AuthKeysSourceError is non-empty when an authorizedKeysFrom ConfigMap,
	// Secret, or data key is missing.
	AuthKeysSourceError string
	// AuthKeysParseError is non-empty when an authorizedKeysFrom source fails
	// key parsing or validation.
	AuthKeysParseError string
	// RequireHardwareKey restricts public-key authentication for this rule to
	// FIDO2/U2F hardware-backed key types (sk-ssh-ed25519@openssh.com and
	// sk-ecdsa-sha2-nistp256@openssh.com).
	RequireHardwareKey bool
	// WakeTarget optionally holds "<namespace>/<backendName>" when the route
	// opts into scale-to-zero auto-wake.
	WakeTarget string
	// Forwarding requests optional SSH forwarding capabilities for this rule.
	// Intersected with BuildOptions.ForwardingCeiling during planning.
	Forwarding ForwardingPolicy
}

// Problem explains why a route cannot be served.
type Problem struct {
	Reason  string
	Message string
}

// ConfigShard is one serialized route-table shard ("routes-00.dat".."routes-31.dat").
type ConfigShard struct {
	Index    int
	FileName string
	Data     []byte
}

// BuildOptions configures gateway route table planning.
type BuildOptions struct {
	// MaxUsernamesPerNamespace caps distinct claimed usernames per route
	// namespace in deterministic route order. Zero or negative means unlimited.
	MaxUsernamesPerNamespace int
	// RequireHardwareKey enforces FIDO2/U2F hardware-backed public keys across
	// every route planned for the gateway.
	RequireHardwareKey bool
	// ForwardingCeiling bounds which forwarding capabilities routes on this
	// gateway may activate (zero value disables all forwarding, fail-closed).
	ForwardingCeiling ForwardingPolicy
}

// Plan is the desired routing state of one gateway: its accepted RouteEntries,
// optional gateway-level CIDR/rate-limit settings, problems of rejected routes
// (keyed by "namespace/name"), and accepted route count.
type Plan struct {
	Routes              []RouteEntry
	Problems            map[string]Problem
	ClaimedUsernames    map[string]bool
	AcceptedRoutes      int
	GatewayAllowedCIDRs []string
	GatewayDeniedCIDRs  []string
	GatewayRateLimit    *RateLimit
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

func isASCIIAlphaNum(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// IsValidHostname reports whether host is a non-unspecified IP literal or an
// RFC 1123 DNS hostname (up to 253 bytes, 1..63 byte labels).
func IsValidHostname(host string) bool {
	if host == "" || len(host) > 253 || hasDisallowedControlChars(host) ||
		strings.ContainsAny(host, " \t\r\n@/*[]") {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == "" && !addr.IsUnspecified()
	}
	if strings.ContainsRune(host, ':') {
		return false
	}
	h := host
	if len(h) > 1 && h[len(h)-1] == '.' {
		h = h[:len(h)-1]
	}
	if h == "" || len(h) > 253 {
		return false
	}
	lastLabel := ""
	for label := range strings.SplitSeq(h, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if !isASCIIAlphaNum(label[0]) || !isASCIIAlphaNum(label[len(label)-1]) {
			return false
		}
		for i := 1; i < len(label)-1; i++ {
			if !isASCIIAlphaNum(label[i]) && label[i] != '-' {
				return false
			}
		}
		lastLabel = label
	}
	return !isAllDigits(lastLabel)
}

func isValidBackendAddr(addr string) bool {
	if addr == "" || hasDisallowedControlChars(addr) || strings.ContainsAny(addr, " \t\r\n@/") {
		return false
	}
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil || !IsValidHostname(host) {
		return false
	}
	_, ok := ParsePort(portStr)
	return ok
}

// RouteValidationError describes a single validation failure on a route rule
// or its inputs, pairing a machine-readable Reason with a Message.
type RouteValidationError struct {
	Reason  string
	Message string
}

// Error implements the error interface.
func (e RouteValidationError) Error() string {
	if e.Reason == "" {
		return e.Message
	}
	if e.Message == "" {
		return e.Reason
	}
	return e.Reason + ": " + e.Message
}

// Problem converts the validation error into a Problem value.
func (e RouteValidationError) Problem() Problem {
	return Problem(e)
}

// RouteInputs holds raw or pre-resolved rule inputs validated uniformly by
// ValidateRouteInputs.
type RouteInputs struct {
	Usernames         []string
	Hostname          string
	Port              int
	BackendUser       string
	AuthorizedKeys    []string
	AuthorizedKeySets []AuthorizedKeySet
	AllowedCIDRs      []string
	DeniedCIDRs       []string
	AccessPolicies    []AccessPolicy
	HostKey           ssh.PublicKey
	// AllowEmptyKeys permits an empty key list while an authorizedKeysFrom
	// source reference is transiently missing or blocked.
	AllowEmptyKeys bool
	// RequireHardwareKey enforces FIDO2/U2F hardware-backed public keys only.
	RequireHardwareKey bool
}

// ValidateRouteInputs validates a route rule's local inputs (hostname, port,
// backend/client usernames, authorized keys up to 256 distinct keys, CIDRs,
// access policies, and the 64 KiB rule budget). On failure it returns a
// RouteValidationError.
func ValidateRouteInputs(in RouteInputs) error {
	if !IsValidHostname(in.Hostname) {
		return RouteValidationError{
			Reason:  ReasonInvalid,
			Message: fmt.Sprintf("backend hostname %q is invalid", in.Hostname),
		}
	}
	if in.Port < 1 || in.Port > 65535 {
		return RouteValidationError{
			Reason:  ReasonInvalid,
			Message: fmt.Sprintf("backend port %d is out of range [1, 65535]", in.Port),
		}
	}
	if !IsValidUsername(in.BackendUser) {
		return RouteValidationError{
			Reason:  ReasonInvalid,
			Message: fmt.Sprintf("backend username %q is invalid", in.BackendUser),
		}
	}
	var wireBytes int
	if !in.AllowEmptyKeys || len(in.AuthorizedKeys) > 0 || len(in.AuthorizedKeySets) > 0 {
		var keyProb Problem
		var keyBad bool
		_, _, wireBytes, keyProb, keyBad = prepareRuleAuthorizedKeys(
			in.AuthorizedKeys, in.AuthorizedKeySets, in.RequireHardwareKey,
		)
		if keyBad {
			return RouteValidationError(keyProb)
		}
	}
	cleanAllowed, cleanDenied, _, policyKeys, prob, bad := validateRuleUsernamesAndACLs(
		in.Usernames, in.AllowedCIDRs, in.DeniedCIDRs, in.AccessPolicies, nil, nil, nil,
	)
	if bad {
		return RouteValidationError(prob)
	}
	backend := net.JoinHostPort(in.Hostname, strconv.Itoa(in.Port))
	if budgetProb, over := checkRuleBudget(
		in.Usernames, backend, in.BackendUser, wireBytes, len(AuthorizedKeyLine(in.HostKey)),
		cleanAllowed, cleanDenied, policyKeys,
	); over {
		return RouteValidationError(budgetProb)
	}
	return nil
}

// ValidateRouteRule validates one Rule (cluster refs, backend host:port,
// usernames, authorized keys up to 256 distinct keys, CIDRs, access policies,
// and 64 KiB rule budget). On failure it returns a RouteValidationError.
func ValidateRouteRule(rule Rule) error {
	_, p, bad, _ := prepareRule(rule, nil, nil, nil)
	if bad {
		return RouteValidationError(p)
	}
	return nil
}

type preparedRule struct {
	rule           Rule
	wireKeysB64    []string
	keysetSig      string
	hostKeyLine    string
	allowedCIDRs   []string
	deniedCIDRs    []string
	accessPolicies []AccessPolicy
	policyKeys     []string
}

type buildCache struct {
	cidr1 map[string][]string
	cidr2 map[[2]string][]string
}

func newBuildCache() *buildCache {
	return &buildCache{
		cidr1: make(map[string][]string, 32),
		cidr2: make(map[[2]string][]string, 32),
	}
}

func parseCIDRListCached(raw []string, bc *buildCache) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if bc != nil {
		switch len(raw) {
		case 1:
			if cached, ok := bc.cidr1[raw[0]]; ok {
				return cached, nil
			}
			parsed, err := ParseCIDRList(raw)
			if err != nil {
				return nil, err
			}
			bc.cidr1[raw[0]] = parsed
			return parsed, nil
		case 2:
			k := [2]string{raw[0], raw[1]}
			if cached, ok := bc.cidr2[k]; ok {
				return cached, nil
			}
			parsed, err := ParseCIDRList(raw)
			if err != nil {
				return nil, err
			}
			bc.cidr2[k] = parsed
			return parsed, nil
		}
	}
	return ParseCIDRList(raw)
}

func prepareRoute(
	route Route,
	claimed map[string]bool,
	bc *buildCache,
	requireHardwareKey bool,
) (single preparedRule, multi []preparedRule, count int, prob Problem, bad, canReserve bool) {
	if route.Disabled {
		return preparedRule{}, nil, 0,
			Problem{Reason: ReasonDisabled, Message: "the route is disabled"},
			true, disabledRouteCanReserve(route, claimed, bc, requireHardwareKey)
	}
	if route.Expired {
		msg := "the route has expired"
		if !route.ExpiredAt.IsZero() {
			msg = fmt.Sprintf("the route expired at %s", route.ExpiredAt.UTC().Format(time.RFC3339))
		}
		return preparedRule{}, nil, 0, Problem{Reason: ReasonExpired, Message: msg}, true, false
	}
	if len(route.Rules) == 0 {
		return preparedRule{}, nil, 0,
			Problem{Reason: ReasonInvalid, Message: "the route has no rules"}, true, false
	}

	// Fast path: single active rule avoids allocating a []preparedRule slice.
	if len(route.Rules) == 1 {
		r := route.Rules[0]
		if requireHardwareKey {
			r.RequireHardwareKey = true
		}
		if r.Disabled {
			return preparedRule{}, nil, 0,
				Problem{Reason: ReasonDisabled, Message: "all rules in the route are disabled"},
				true, disabledRouteCanReserve(route, claimed, bc, requireHardwareKey)
		}
		var seen map[string]bool
		if len(r.Usernames) > 1 {
			seen = make(map[string]bool, len(r.Usernames))
		}
		pr, p, ruleBad, ruleReserve := prepareRule(r, claimed, seen, bc)
		if ruleBad {
			return preparedRule{}, nil, 0, p, true, ruleReserve
		}
		return pr, nil, 1, Problem{}, false, false
	}

	seen := make(map[string]bool, len(route.Rules))
	prepared := make([]preparedRule, 0, len(route.Rules))
	var firstProb Problem
	hasBad := false
	reservable := true
	activeCount := 0

	for i := range route.Rules {
		if route.Rules[i].Disabled {
			continue
		}
		activeCount++
		r := route.Rules[i]
		if requireHardwareKey {
			r.RequireHardwareKey = true
		}
		pr, p, ruleBad, ruleReserve := prepareRule(r, claimed, seen, bc)
		if ruleBad {
			if !hasBad {
				firstProb = p
				hasBad = true
			}
			if !ruleReserve {
				reservable = false
			}
			continue
		}
		if !hasBad {
			prepared = append(prepared, pr)
		}
	}
	if activeCount == 0 {
		return preparedRule{}, nil, 0,
			Problem{Reason: ReasonDisabled, Message: "all rules in the route are disabled"},
			true, disabledRouteCanReserve(route, claimed, bc, requireHardwareKey)
	}
	if hasBad {
		return preparedRule{}, nil, 0, firstProb, true, reservable
	}
	return preparedRule{}, prepared, len(prepared), Problem{}, false, false
}

func checkRuleRefs(rule Rule) (Problem, bool, bool) {
	if rule.RefNotPermitted {
		msg := "cross-namespace backend reference is not permitted by any SSHReferenceGrant"
		if rule.BackendRef != "" {
			msg = fmt.Sprintf("backend reference %q is not permitted by any SSHReferenceGrant", rule.BackendRef)
		}
		return Problem{Reason: ReasonRefNotPermitted, Message: msg}, true, false
	}
	if rule.Backend == "" {
		msg := "the backend Service does not exist"
		if rule.BackendError != "" {
			msg = rule.BackendError
		} else if rule.BackendRef != "" {
			msg = fmt.Sprintf("the backend Service %q does not exist", rule.BackendRef)
		}
		return Problem{Reason: ReasonBackendNotFound, Message: msg}, true, !rule.BackendInvalid
	}
	if !isValidBackendAddr(rule.Backend) {
		return Problem{Reason: ReasonInvalid, Message: "backend address is invalid"}, true, false
	}
	if !IsValidUsername(rule.BackendUser) {
		return Problem{
			Reason:  ReasonInvalid,
			Message: fmt.Sprintf("backend username %q is invalid", rule.BackendUser),
		}, true, false
	}
	if rule.HostKey == nil {
		msg := "the backend has no SSH host key"
		if rule.HostKeyError != "" {
			msg = rule.HostKeyError
		}
		return Problem{Reason: ReasonHostKeyNotFound, Message: msg}, true, !rule.HostKeyInlineInvalid
	}
	if rule.AuthKeysSourceError != "" {
		return Problem{Reason: ReasonAuthorizedKeysSourceNotFound, Message: rule.AuthKeysSourceError}, true, true
	}
	if rule.AuthKeysParseError != "" {
		return Problem{Reason: ReasonInvalidAuthorizedKeys, Message: rule.AuthKeysParseError}, true, false
	}
	return Problem{}, false, false
}

func validateRuleUsernamesAndACLs(
	usernames, allowedCIDRs, deniedCIDRs []string,
	accessPolicies []AccessPolicy,
	claimed, seen map[string]bool,
	bc *buildCache,
) (cleanAllowed, cleanDenied []string, cleanPolicies []AccessPolicy, policyKeys []string, prob Problem, bad bool) {
	if len(usernames) == 0 {
		return nil, nil, nil, nil, Problem{
			Reason:  ReasonInvalid,
			Message: "rule must match at least one username",
		}, true
	}
	var err error
	cleanAllowed, err = parseCIDRListCached(allowedCIDRs, bc)
	if err != nil {
		return nil, nil, nil, nil, Problem{
			Reason:  ReasonInvalidCIDR,
			Message: fmt.Sprintf("source CIDR ACL: %v", err),
		}, true
	}
	cleanDenied, err = parseCIDRListCached(deniedCIDRs, bc)
	if err != nil {
		return nil, nil, nil, nil, Problem{
			Reason:  ReasonInvalidCIDR,
			Message: fmt.Sprintf("source CIDR ACL: %v", err),
		}, true
	}
	cleanPolicies, policyKeys, err = prepareAccessPolicies(accessPolicies, bc)
	if err != nil {
		return nil, nil, nil, nil, Problem{
			Reason:  ReasonInvalidCIDR,
			Message: fmt.Sprintf("access policy CIDR ACL: %v", err),
		}, true
	}
	if seen == nil && len(usernames) > 1 {
		seen = make(map[string]bool, len(usernames))
	}
	for _, u := range usernames {
		if !IsValidUsername(u) {
			return nil, nil, nil, nil, Problem{
				Reason:  ReasonInvalid,
				Message: fmt.Sprintf("username %q is invalid", u),
			}, true
		}
		if seen != nil && seen[u] {
			return nil, nil, nil, nil, Problem{
				Reason:  ReasonUsernameConflict,
				Message: fmt.Sprintf("duplicate username %q in route", u),
			}, true
		}
		if claimed != nil && claimed[u] {
			return nil, nil, nil, nil, Problem{
				Reason:  ReasonUsernameConflict,
				Message: fmt.Sprintf("username %q is used by another route", u),
			}, true
		}
		if seen != nil {
			seen[u] = true
		}
	}
	return cleanAllowed, cleanDenied, cleanPolicies, policyKeys, Problem{}, false
}

func checkRuleBudget(
	usernames []string,
	backend, backendUser string,
	wireBytes, hostKeyLen int,
	allowCIDRs, denyCIDRs, policyKeys []string,
) (Problem, bool) {
	estBytes := estimateSingleRuleBytes(
		usernames, backend, backendUser, wireBytes, hostKeyLen,
		allowCIDRs, denyCIDRs, policyKeys,
	)
	if estBytes > MaxRuleBytes {
		return Problem{
			Reason: ReasonConfigTooLarge,
			Message: fmt.Sprintf(
				"rule entry size (%d bytes) exceeds maximum of %d bytes",
				estBytes, MaxRuleBytes,
			),
		}, true
	}
	return Problem{}, false
}

func prepareRule(
	rule Rule,
	claimed, seen map[string]bool,
	bc *buildCache,
) (preparedRule, Problem, bool, bool) {
	refProb, refBad, refReservable := checkRuleRefs(rule)
	wireB64, keysetSig, wireBytes, keyProb, keyBad := prepareRuleAuthorizedKeys(
		rule.AuthorizedKeys, rule.AuthorizedKeySets, rule.RequireHardwareKey,
	)
	if refBad {
		// Even when a reference is transiently missing, never reserve usernames if
		// the rule also has non-reservable local validation errors (including
		// malformed inline authorizedKeys paired with a missing authorizedKeysFrom).
		keysOKForReserve := !keyBad ||
			(rule.AuthKeysSourceError != "" && len(rule.AuthorizedKeys) == 0 && len(rule.AuthorizedKeySets) == 0)
		canReserve := refReservable &&
			rule.AuthKeysParseError == "" &&
			keysOKForReserve &&
			ruleLocalFieldsValid(rule, claimed, seen, bc)
		return preparedRule{}, refProb, true, canReserve
	}
	if keyBad {
		return preparedRule{}, keyProb, true, false
	}
	cleanAllowed, cleanDenied, cleanPolicies, policyKeys, prob, bad := validateRuleUsernamesAndACLs(
		rule.Usernames, rule.AllowedCIDRs, rule.DeniedCIDRs, rule.AccessPolicies,
		claimed, seen, bc,
	)
	if bad {
		return preparedRule{}, prob, true, false
	}
	hkLine := AuthorizedKeyLine(rule.HostKey)
	if budgetProb, over := checkRuleBudget(
		rule.Usernames, rule.Backend, rule.BackendUser,
		wireBytes, len(hkLine), cleanAllowed, cleanDenied, policyKeys,
	); over {
		return preparedRule{}, budgetProb, true, false
	}
	return preparedRule{
		rule:           rule,
		wireKeysB64:    wireB64,
		keysetSig:      keysetSig,
		hostKeyLine:    hkLine,
		allowedCIDRs:   cleanAllowed,
		deniedCIDRs:    cleanDenied,
		accessPolicies: cleanPolicies,
		policyKeys:     policyKeys,
	}, Problem{}, false, false
}

func ruleLocalFieldsValid(rule Rule, claimed, seen map[string]bool, bc *buildCache) bool {
	if len(rule.Usernames) == 0 || !IsValidUsername(rule.BackendUser) {
		return false
	}
	if _, err := parseCIDRListCached(rule.AllowedCIDRs, bc); err != nil {
		return false
	}
	if _, err := parseCIDRListCached(rule.DeniedCIDRs, bc); err != nil {
		return false
	}
	if _, _, err := prepareAccessPolicies(rule.AccessPolicies, bc); err != nil {
		return false
	}
	for _, u := range rule.Usernames {
		if !IsValidUsername(u) || (seen != nil && seen[u]) || (claimed != nil && claimed[u]) {
			return false
		}
		if seen != nil {
			seen[u] = true
		}
	}
	return true
}

func disabledRuleCanReserve(rule Rule, claimed, seen map[string]bool, bc *buildCache) bool {
	if rule.RefNotPermitted || rule.BackendInvalid || rule.HostKeyInlineInvalid ||
		rule.AuthKeysSourceError != "" || rule.AuthKeysParseError != "" {
		return false
	}
	if rule.Backend == "" && rule.BackendRef == "" {
		return false
	}
	if rule.Backend != "" && !isValidBackendAddr(rule.Backend) {
		return false
	}
	if _, _, _, _, keyBad := prepareRuleAuthorizedKeys(
		rule.AuthorizedKeys, rule.AuthorizedKeySets, rule.RequireHardwareKey,
	); keyBad {
		return false
	}
	return ruleLocalFieldsValid(rule, claimed, seen, bc)
}

func disabledRouteCanReserve(route Route, claimed map[string]bool, bc *buildCache, requireHardwareKey bool) bool {
	if len(route.Rules) == 0 {
		return false
	}
	seen := make(map[string]bool, len(route.Rules))
	for i := range route.Rules {
		r := route.Rules[i]
		if requireHardwareKey {
			r.RequireHardwareKey = true
		}
		if !disabledRuleCanReserve(r, claimed, seen, bc) {
			return false
		}
	}
	return true
}

func estimateSingleRuleBytes(
	usernames []string,
	backend, backendUser string,
	wireBytes, hostKeyLen int,
	allowCIDRs, denyCIDRs, policyKeys []string,
) int {
	n := 48 + len(backend) + len(backendUser) + wireBytes + hostKeyLen
	for _, u := range usernames {
		n += len(u) + 1
	}
	for _, c := range allowCIDRs {
		n += len(c) + 1
	}
	for _, c := range denyCIDRs {
		n += len(c) + 1
	}
	for _, pk := range policyKeys {
		n += 16 + len(pk)
	}
	return n
}

func prepareAccessPolicies(in []AccessPolicy, bc *buildCache) ([]AccessPolicy, []string, error) {
	if len(in) == 0 {
		return nil, nil, nil
	}
	out := make([]AccessPolicy, 0, len(in))
	keys := make([]string, 0, len(in))
	for i := range in {
		allow, err := parseCIDRListCached(in[i].AllowedCIDRs, bc)
		if err != nil {
			return nil, nil, err
		}
		deny, err := parseCIDRListCached(in[i].DeniedCIDRs, bc)
		if err != nil {
			return nil, nil, err
		}
		if !in[i].AllowListMode && len(allow) == 0 && len(deny) == 0 {
			continue
		}
		pol := AccessPolicy{
			AllowListMode: in[i].AllowListMode,
			AllowedCIDRs:  allow,
			DeniedCIDRs:   deny,
		}
		out = append(out, pol)
		keys = append(keys, accessPolicyKey(pol))
	}
	if len(out) == 0 {
		return nil, nil, nil
	}
	return out, keys, nil
}

func hardwareKeyRequiredProblem() Problem {
	return Problem{
		Reason: ReasonInvalidAuthorizedKeys,
		Message: "hardware-backed FIDO2 public key (" +
			"sk-ssh-ed25519@openssh.com or sk-ecdsa-sha2-nistp256@openssh.com) is required",
	}
}

func prepareRuleAuthorizedKeys(
	rawKeys []string,
	keySets []AuthorizedKeySet,
	requireHardwareKey bool,
) ([]string, string, int, Problem, bool) {
	if len(rawKeys) == 0 && len(keySets) == 0 {
		return nil, "", 0, Problem{
			Reason:  ReasonInvalidAuthorizedKeys,
			Message: msgAuthorizedKeyRequired,
		}, true
	}
	// Fast path: single inline key reuses the cached immutable 1-element slice.
	if len(rawKeys) == 1 && len(keySets) == 0 {
		ck, err := normalizeAuthorizedKeyCached(rawKeys[0])
		if err != nil {
			return nil, "", 0, Problem{
				Reason:  ReasonInvalidAuthorizedKeys,
				Message: fmt.Sprintf("authorized key: %v", err),
			}, true
		}
		if requireHardwareKey && !ck.isHardwareKey {
			return nil, "", 0, hardwareKeyRequiredProblem(), true
		}
		return ck.singleWireKeys, ck.wireKeyB64, len(ck.wireKeyB64), Problem{}, false
	}
	// Fast path: single pre-validated AuthorizedKeySet.
	if len(rawKeys) == 0 && len(keySets) == 1 {
		ks := keySets[0]
		if len(ks.wireKeysB64) == 0 {
			return nil, "", 0, Problem{
				Reason:  ReasonInvalidAuthorizedKeys,
				Message: msgAuthorizedKeyRequired,
			}, true
		}
		if len(ks.wireKeysB64) > MaxAuthorizedKeysPerRule {
			return nil, "", 0, tooManyKeysProblem(), true
		}
		if requireHardwareKey && !ks.allHardwareKeys {
			return nil, "", 0, hardwareKeyRequiredProblem(), true
		}
		return ks.wireKeysB64, ks.keysetSig, ks.wireBytes, Problem{}, false
	}
	return mergeRuleKeys(rawKeys, keySets, requireHardwareKey)
}

func mergeRuleKeys(
	rawKeys []string,
	keySets []AuthorizedKeySet,
	requireHardwareKey bool,
) ([]string, string, int, Problem, bool) {
	totalIn := len(rawKeys)
	for i := range keySets {
		totalIn += len(keySets[i].wireKeysB64)
	}
	capHint := min(totalIn, MaxAuthorizedKeysPerRule)
	wireB64 := make([]string, 0, capHint)
	seenKeys := make(map[string]struct{}, capHint)
	wireBytes := 0

	addWire := func(b64 string) (Problem, bool) {
		if _, dup := seenKeys[b64]; dup {
			return Problem{}, false
		}
		if len(wireB64) >= MaxAuthorizedKeysPerRule {
			return tooManyKeysProblem(), true
		}
		seenKeys[b64] = struct{}{}
		wireB64 = append(wireB64, b64)
		if wireBytes > 0 {
			wireBytes++
		}
		wireBytes += len(b64)
		return Problem{}, false
	}

	for _, k := range rawKeys {
		ck, err := normalizeAuthorizedKeyCached(k)
		if err != nil {
			return nil, "", 0, Problem{
				Reason:  ReasonInvalidAuthorizedKeys,
				Message: fmt.Sprintf("authorized key: %v", err),
			}, true
		}
		if requireHardwareKey && !ck.isHardwareKey {
			return nil, "", 0, hardwareKeyRequiredProblem(), true
		}
		if p, bad := addWire(ck.wireKeyB64); bad {
			return nil, "", 0, p, true
		}
	}
	for i := range keySets {
		if requireHardwareKey && !keySets[i].allHardwareKeys {
			return nil, "", 0, hardwareKeyRequiredProblem(), true
		}
		for _, b64 := range keySets[i].wireKeysB64 {
			if p, bad := addWire(b64); bad {
				return nil, "", 0, p, true
			}
		}
	}
	if len(wireB64) == 0 {
		return nil, "", 0, Problem{
			Reason:  ReasonInvalidAuthorizedKeys,
			Message: msgAuthorizedKeyRequired,
		}, true
	}
	return wireB64, strings.Join(wireB64, ","), wireBytes, Problem{}, false
}

func tooManyKeysProblem() Problem {
	return Problem{
		Reason: ReasonInvalidAuthorizedKeys,
		Message: fmt.Sprintf(
			"rule has more than %d distinct authorized keys",
			MaxAuthorizedKeysPerRule,
		),
	}
}

// ValidateRoute checks a single route's local validity (disabled/expired state,
// reference grants, backends, host keys, authorized keys, CIDRs, usernames,
// intra-route username uniqueness, and per-rule size budget).
func ValidateRoute(route Route) (Problem, bool) {
	_, _, _, p, bad, _ := prepareRoute(route, nil, nil, false)
	return p, bad
}

// ValidateRouteWithOptions checks a single route's local validity with gateway
// policy options such as RequireHardwareKey.
func ValidateRouteWithOptions(route Route, opts BuildOptions) (Problem, bool) {
	_, _, _, p, bad, _ := prepareRoute(route, nil, nil, opts.RequireHardwareKey)
	return p, bad
}

func collectReservedUsernames(route Route, claimed map[string]bool, bc *buildCache) []string {
	seen := make(map[string]bool, len(route.Rules))
	var added []string
	if route.Disabled {
		for i := range route.Rules {
			for _, u := range route.Rules[i].Usernames {
				if IsValidUsername(u) && !claimed[u] && !seen[u] {
					seen[u] = true
					added = append(added, u)
				}
			}
		}
		return added
	}
	for i := range route.Rules {
		if route.Rules[i].Disabled {
			continue
		}
		for _, u := range route.Rules[i].Usernames {
			if IsValidUsername(u) && !claimed[u] && !seen[u] {
				seen[u] = true
				added = append(added, u)
			}
		}
	}
	return append(added, collectDisabledReservedUsernames(route, claimed, bc)...)
}

func collectDisabledReservedUsernames(route Route, claimed map[string]bool, bc *buildCache) []string {
	hasDisabled := false
	for i := range route.Rules {
		if route.Rules[i].Disabled {
			hasDisabled = true
			break
		}
	}
	if !hasDisabled {
		return nil
	}
	seen := make(map[string]bool, len(route.Rules))
	for i := range route.Rules {
		if !route.Rules[i].Disabled {
			for _, u := range route.Rules[i].Usernames {
				seen[u] = true
			}
		}
	}
	var added []string
	for i := range route.Rules {
		if !route.Rules[i].Disabled {
			continue
		}
		if !disabledRuleCanReserve(route.Rules[i], claimed, seen, bc) {
			continue
		}
		added = append(added, route.Rules[i].Usernames...)
	}
	return added
}

func reserveRouteUsernames(route Route, claimed map[string]bool, bc *buildCache) int {
	added := collectReservedUsernames(route, claimed, bc)
	for _, u := range added {
		claimed[u] = true
	}
	return len(added)
}

func countPreparedUsernames(single preparedRule, multi []preparedRule) int {
	if len(multi) == 0 {
		return len(single.rule.Usernames)
	}
	n := 0
	for i := range multi {
		n += len(multi[i].rule.Usernames)
	}
	return n
}

func namespaceQuotaProblem(namespace string, limit int) Problem {
	return Problem{
		Reason: ReasonInvalid,
		Message: fmt.Sprintf(
			"namespace %q exceeds maxUsernamesPerNamespace (%d)",
			namespace, limit,
		),
	}
}

// Build plans the routing table of a gateway from its routes. A route is served
// only if all its active rules are valid: any problem rejects the whole route.
// Older disabled or transiently unresolved routes (with valid local fields and
// no unauthorized references) still reserve their usernames against hijacking
// by newer routes; expired routes release them.
func Build(routes []Route) Plan {
	return BuildWithOptions(routes, BuildOptions{})
}

// BuildWithOptions plans the routing table of a gateway with additional
// planning constraints such as per-namespace username quotas.
func BuildWithOptions(routes []Route, opts BuildOptions) Plan {
	plan, _ := buildPlan(routes, opts)
	return plan
}

// CheckRouteConflictAndQuota evaluates whether route conflicts on a username
// claimed by older routes or pushes route.Namespace past
// opts.MaxUsernamesPerNamespace.
func CheckRouteConflictAndQuota(route Route, older []Route, opts BuildOptions) Problem {
	plan, nsClaimCount := buildPlan(older, opts)
	claimed := plan.ClaimedUsernames
	for i := range route.Rules {
		if route.Rules[i].Disabled {
			continue
		}
		for _, u := range route.Rules[i].Usernames {
			if claimed != nil && claimed[u] {
				return Problem{
					Reason:  ReasonUsernameConflict,
					Message: fmt.Sprintf("username %q is used by another route", u),
				}
			}
		}
	}
	if opts.MaxUsernamesPerNamespace > 0 && !route.Expired && !route.Disabled {
		needed := len(collectReservedUsernames(route, claimed, nil))
		if nsClaimCount[route.Namespace]+needed > opts.MaxUsernamesPerNamespace {
			return namespaceQuotaProblem(route.Namespace, opts.MaxUsernamesPerNamespace)
		}
	}
	return Problem{}
}

func buildPlan(routes []Route, opts BuildOptions) (Plan, map[string]int) {
	if len(routes) == 0 {
		return Plan{
			Problems: map[string]Problem{},
		}, nil
	}
	ordered := slices.Clone(routes)
	slices.SortStableFunc(ordered, func(a, b Route) int {
		if c := a.Created.Compare(b.Created); c != 0 {
			return c
		}
		if c := strings.Compare(a.Namespace, b.Namespace); c != 0 {
			return c
		}
		return strings.Compare(a.Name, b.Name)
	})

	plan := Plan{
		Problems: map[string]Problem{},
		Routes:   make([]RouteEntry, 0, len(ordered)),
	}
	claimed := make(map[string]bool, len(ordered))
	var nsClaimCount map[string]int
	if opts.MaxUsernamesPerNamespace > 0 {
		nsClaimCount = make(map[string]int)
	}
	seenKeySets := make(map[string]struct{}, 64)
	seenHostKeys := make(map[string]struct{}, 64)
	seenPolicies := make(map[string]struct{}, 16)
	bc := newBuildCache()
	allUsernames := make([]string, 0, len(ordered))
	totalEstBytes := 96 // shard 0 revision + gateway header line

	appendPrepared := func(routeKey string, expiresAtUnix int64, pr preparedRule) int {
		for _, u := range pr.rule.Usernames {
			claimed[u] = true
		}
		seenKeySets[pr.keysetSig] = struct{}{}
		seenHostKeys[pr.hostKeyLine] = struct{}{}
		for _, pk := range pr.policyKeys {
			seenPolicies[pk] = struct{}{}
		}
		uStart := len(allUsernames)
		allUsernames = append(allUsernames, pr.rule.Usernames...)
		uEnd := len(allUsernames)
		plan.Routes = append(plan.Routes, RouteEntry{
			RouteKey:           routeKey,
			Usernames:          allUsernames[uStart:uEnd:uEnd],
			Backend:            pr.rule.Backend,
			BackendUser:        pr.rule.BackendUser,
			ExpiresAtUnix:      expiresAtUnix,
			ResolvedClusterIP:  pr.rule.ResolvedClusterIP,
			WireKeysB64:        pr.wireKeysB64,
			HostKeyLine:        pr.hostKeyLine,
			AllowedCIDRs:       pr.allowedCIDRs,
			DeniedCIDRs:        pr.deniedCIDRs,
			AccessPolicies:     pr.accessPolicies,
			RequireHardwareKey: pr.rule.RequireHardwareKey,
			WakeTarget:         pr.rule.WakeTarget,
			Forwarding:         pr.rule.Forwarding.Intersect(opts.ForwardingCeiling),
		})
		return len(pr.rule.Usernames)
	}

	for i := range ordered {
		route := ordered[i]
		single, multi, count, p, bad, canReserve := prepareRoute(route, claimed, bc, opts.RequireHardwareKey)
		if bad {
			plan.Problems[key(route)] = p
			if !route.Expired && canReserve {
				added := collectReservedUsernames(route, claimed, bc)
				if opts.MaxUsernamesPerNamespace <= 0 ||
					nsClaimCount[route.Namespace]+len(added) <= opts.MaxUsernamesPerNamespace {
					for _, u := range added {
						claimed[u] = true
					}
					if nsClaimCount != nil {
						nsClaimCount[route.Namespace] += len(added)
					}
				}
			}
			continue
		}
		if count == 0 {
			continue
		}
		var disabledAdded []string
		if !route.Expired {
			disabledAdded = collectDisabledReservedUsernames(route, claimed, bc)
		}
		if opts.MaxUsernamesPerNamespace > 0 {
			newUsers := countPreparedUsernames(single, multi) + len(disabledAdded)
			if nsClaimCount[route.Namespace]+newUsers > opts.MaxUsernamesPerNamespace {
				plan.Problems[key(route)] = namespaceQuotaProblem(
					route.Namespace, opts.MaxUsernamesPerNamespace,
				)
				continue
			}
		}
		var routeEst int
		if len(multi) == 0 {
			routeEst = estimateRouteDeltaBytes(single, seenKeySets, seenHostKeys, seenPolicies)
		} else {
			for j := range multi {
				routeEst += estimateRouteDeltaBytes(multi[j], seenKeySets, seenHostKeys, seenPolicies)
			}
		}
		if totalEstBytes+routeEst > MaxTotalConfigBytes {
			plan.Problems[key(route)] = Problem{
				Reason: ReasonConfigTooLarge,
				Message: fmt.Sprintf(
					"gateway config exceeds maximum total size of %d bytes",
					MaxTotalConfigBytes,
				),
			}
			// An older route rejected only for size still owns its usernames:
			// a newer route must not take them over.
			if !route.Expired {
				n := reserveRouteUsernames(route, claimed, bc)
				if nsClaimCount != nil {
					nsClaimCount[route.Namespace] += n
				}
			}
			continue
		}
		totalEstBytes += routeEst
		plan.AcceptedRoutes++
		rk := key(route)
		var addedCount int
		if len(multi) == 0 {
			addedCount += appendPrepared(rk, route.ExpiresAtUnix, single)
		} else {
			for j := range multi {
				addedCount += appendPrepared(rk, route.ExpiresAtUnix, multi[j])
			}
		}
		for _, u := range disabledAdded {
			claimed[u] = true
		}
		if nsClaimCount != nil {
			nsClaimCount[route.Namespace] += addedCount + len(disabledAdded)
		}
	}

	fitShardBuckets(&plan)
	plan.ClaimedUsernames = claimed
	return plan, nsClaimCount
}

func accessPolicyKey(p AccessPolicy) string {
	var b strings.Builder
	if p.AllowListMode {
		b.WriteByte('A')
	} else {
		b.WriteByte('D')
	}
	b.WriteByte('\x00')
	for i, c := range p.AllowedCIDRs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(c)
	}
	b.WriteByte('\x00')
	for i, c := range p.DeniedCIDRs {
		if i > 0 {
			b.WriteByte(',')
		}
		b.WriteString(c)
	}
	return b.String()
}

func estimateRouteDeltaBytes(
	pr preparedRule,
	seenKeySets, seenHostKeys, seenPolicies map[string]struct{},
) int {
	n := 20 + len(pr.rule.Backend) + len(pr.rule.BackendUser) + len(pr.rule.WakeTarget)
	if pr.rule.RequireHardwareKey {
		n += 3
	}
	if pr.rule.Forwarding.Any() {
		n += 9
	}
	for _, u := range pr.rule.Usernames {
		n += len(u) + 1
	}
	for _, c := range pr.allowedCIDRs {
		n += len(c) + 1
	}
	for _, c := range pr.deniedCIDRs {
		n += len(c) + 1
	}
	if _, ok := seenKeySets[pr.keysetSig]; !ok {
		n += 10 + len(pr.keysetSig)
	}
	if _, ok := seenHostKeys[pr.hostKeyLine]; !ok {
		n += 10 + len(pr.hostKeyLine)
	}
	for _, pk := range pr.policyKeys {
		n += 4
		if _, ok := seenPolicies[pk]; !ok {
			n += 12 + len(pk)
		}
	}
	return n
}

func key(route Route) string { return route.Namespace + "/" + route.Name }
