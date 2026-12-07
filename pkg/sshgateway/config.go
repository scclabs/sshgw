package sshgateway

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// ConfigKey is the key of the primary sshpiper configuration in the ConfigMap
// of a gateway (shard 0).
const ConfigKey = "sshpiperd.yaml"

// ConfigVersion is the version of the configuration format of sshpiper's yaml
// plugin.
const ConfigVersion = "1.0"

// Sharding and per-pipe limits for splitting large sshpiper YAML configurations
// across multiple ConfigMaps while staying comfortably under the 1 MiB etcd
// limit and preventing single-tenant DoS.
const (
	// DefaultMaxShardBytes is the default per-shard byte budget (768 KiB).
	DefaultMaxShardBytes = 768 * 1024
	// MaxConfigShards caps the total number of ConfigMap shards per gateway.
	MaxConfigShards = 32
	// MaxPipeBytes caps the serialized YAML size of any single rule/pipe (64 KiB)
	// so an abusive route is rejected individually instead of freezing a gateway.
	MaxPipeBytes = 64 * 1024
	// MaxTotalConfigBytes caps total planned gateway YAML bytes across all shards.
	MaxTotalConfigBytes = MaxConfigShards * DefaultMaxShardBytes
	// DefaultRateLimitMaxTrackedIPs bounds the in-memory per-IP rate-limit table
	// in router.lua when MaxTrackedIPs is unset.
	DefaultRateLimitMaxTrackedIPs = 8192
)

// ErrConfigTooLarge is returned by Config.MarshalSharded when the serialized
// sshpiper configuration cannot fit within MaxConfigShards shards or a single
// pipe exceeds the shard byte limit.
var ErrConfigTooLarge = errors.New("sshpiper config exceeds maximum shard limit")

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

const (
	yamlPipesHeader          = "pipes:\n"
	yamlVersionPrefix        = "version: "
	anchorMinBytes           = 128
	maxAnchorAliases         = 8
	defaultPrivateKeyPathLen = 40
	hexDigits                = "0123456789abcdef"
	msgAuthorizedKeyRequired = "at least one authorized key is required"
)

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
	// ReserveOnly reserves the route's syntactically valid usernames against
	// newer routes without emitting active pipes.
	ReserveOnly bool
	Rules       []Rule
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

// RateLimit configures bounded-memory per-IP connection rate limiting enforced
// by router.lua in sshpiper_on_new_connection.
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
	// key parsing and base64 encoding across routes.
	AuthorizedKeySets []AuthorizedKeySet
	AllowedCIDRs      []string
	DeniedCIDRs       []string
	// AccessPolicies holds additional independent source-CIDR policies (such as
	// target-namespace SSHAccessPolicies) intersected with AllowedCIDRs/DeniedCIDRs.
	AccessPolicies []AccessPolicy
	// RefNotPermitted indicates a cross-namespace backend reference was not
	// permitted by any SSHReferenceGrant.
	RefNotPermitted bool
	// BackendRef is an optional human-readable backend target (e.g. "ns/svc")
	// used in diagnostic messages.
	BackendRef string
	// Backend is the host:port of the sshd the rule forwards to.
	Backend string
	// BackendUser is the account the connection is forwarded as on the backend.
	// The client username selects the route; the backend sees this account.
	BackendUser string
	// HostKey is the host key of that sshd; nil when the backend has none.
	HostKey ssh.PublicKey
	// AuthKeysSourceError is non-empty when an authorizedKeysFrom ConfigMap,
	// Secret, or data key is missing.
	AuthKeysSourceError string
	// AuthKeysParseError is non-empty when an authorizedKeysFrom source fails
	// key parsing or validation.
	AuthKeysParseError string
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

// ConfigShard is one YAML configuration shard for sshpiper's yaml plugin.
type ConfigShard struct {
	Index    int
	FileName string
	Data     []byte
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

// Plan is the desired state of one gateway: its YAML Config (retained for Go
// callers), its compact LuaRoutes for the primary Lua router plugin, optional
// gateway-level CIDRs, the problems of the routes left out of it (keyed by
// "namespace/name"), and the count of accepted routes.
type Plan struct {
	Config         Config
	Problems       map[string]Problem
	AcceptedRoutes int
	// LuaRoutes holds accepted route rules in deterministic route order for
	// compact hash-sharded serialization to /sshpiperd/plugins/lua.
	LuaRoutes []LuaRouteEntry
	// GatewayAllowedCIDRs and GatewayDeniedCIDRs hold optional gateway-level
	// source CIDR policies serialized into shard 0 ("routes-00.dat").
	GatewayAllowedCIDRs []string
	GatewayDeniedCIDRs  []string
	// GatewayRateLimit holds optional gateway-level per-IP connection rate
	// limiting serialized into shard 0 ("routes-00.dat").
	GatewayRateLimit *RateLimit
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
	rule           Rule
	authorized     string
	wireKeysHex    []string
	allowedCIDRs   []string
	deniedCIDRs    []string
	accessPolicies []AccessPolicy
	estBytes       int
}

type wireHexCache struct {
	byCanonical map[string]string
	singleSlice map[string][]string
	byKeySetEnc map[string][]string
}

func newWireHexCache() *wireHexCache {
	return &wireHexCache{
		byCanonical: make(map[string]string, 64),
		singleSlice: make(map[string][]string, 64),
		byKeySetEnc: make(map[string][]string, 16),
	}
}

func (w *wireHexCache) hexOf(canonical string, pub ssh.PublicKey) string {
	if h, ok := w.byCanonical[canonical]; ok {
		return h
	}
	var h string
	if pub != nil {
		h = hex.EncodeToString(pub.Marshal())
	} else {
		_, b64, ok := strings.Cut(canonical, " ")
		if ok {
			if raw, err := base64.StdEncoding.DecodeString(b64); err == nil {
				h = hex.EncodeToString(raw)
			}
		}
	}
	w.byCanonical[canonical] = h
	return h
}

func (w *wireHexCache) single(canonical string, pub ssh.PublicKey) []string {
	if s, ok := w.singleSlice[canonical]; ok {
		return s
	}
	s := []string{w.hexOf(canonical, pub)}
	w.singleSlice[canonical] = s
	return s
}

func (w *wireHexCache) keySet(ks AuthorizedKeySet) []string {
	if ks.encoded != "" {
		if s, ok := w.byKeySetEnc[ks.encoded]; ok {
			return s
		}
	}
	out := make([]string, len(ks.keys))
	for i, norm := range ks.keys {
		out[i] = w.hexOf(norm, nil)
	}
	if ks.encoded != "" {
		w.byKeySetEnc[ks.encoded] = out
	}
	return out
}

func knownHostsLine(addr string, key ssh.PublicKey) string {
	return knownhosts.Normalize(addr) + " " + AuthorizedKeyLine(key)
}

func prepareRoute(
	route Route,
	claimed map[string]bool,
	encode bool,
	privateKeyLen int,
	wcache *wireHexCache,
) ([]preparedRule, Problem, bool) {
	if route.Disabled {
		return nil, Problem{Reason: ReasonDisabled, Message: "the route is disabled"}, true
	}
	if route.Expired {
		msg := "the route has expired"
		if !route.ExpiredAt.IsZero() {
			msg = fmt.Sprintf("the route expired at %s", route.ExpiredAt.UTC().Format(time.RFC3339))
		}
		return nil, Problem{Reason: ReasonExpired, Message: msg}, true
	}
	if route.ReserveOnly {
		return nil, Problem{Reason: ReasonDisabled, Message: "the route is reserved"}, true
	}
	if len(route.Rules) == 0 {
		return nil, Problem{Reason: ReasonInvalid, Message: "the route has no rules"}, true
	}

	var seen map[string]bool
	if len(route.Rules) > 1 || len(route.Rules[0].Usernames) > 1 {
		seen = make(map[string]bool, len(route.Rules))
	}
	prepared := make([]preparedRule, 0, len(route.Rules))
	for i := range route.Rules {
		if route.Rules[i].Disabled {
			continue
		}
		pr, p, bad := prepareRule(route.Rules[i], claimed, seen, encode, privateKeyLen, wcache)
		if bad {
			return nil, p, true
		}
		prepared = append(prepared, pr)
	}
	if len(prepared) == 0 {
		return nil, Problem{Reason: ReasonDisabled, Message: "all rules in the route are disabled"}, true
	}
	return prepared, Problem{}, false
}

func checkRuleRefs(rule Rule) (Problem, bool) {
	if rule.RefNotPermitted {
		msg := "cross-namespace backend reference is not permitted by any SSHReferenceGrant"
		if rule.BackendRef != "" {
			msg = fmt.Sprintf("backend reference %q is not permitted by any SSHReferenceGrant", rule.BackendRef)
		}
		return Problem{Reason: ReasonRefNotPermitted, Message: msg}, true
	}
	if rule.Backend == "" {
		msg := "the backend Service does not exist"
		if rule.BackendRef != "" {
			msg = fmt.Sprintf("the backend Service %q does not exist", rule.BackendRef)
		}
		return Problem{Reason: ReasonBackendNotFound, Message: msg}, true
	}
	if !isValidBackendAddr(rule.Backend) {
		return Problem{Reason: ReasonInvalid, Message: "backend address is invalid"}, true
	}
	if !IsValidUsername(rule.BackendUser) {
		return Problem{
			Reason:  ReasonInvalid,
			Message: fmt.Sprintf("backend username %q is invalid", rule.BackendUser),
		}, true
	}
	if rule.HostKey == nil {
		return Problem{Reason: ReasonHostKeyNotFound, Message: "the backend has no SSH host key"}, true
	}
	if rule.AuthKeysSourceError != "" {
		return Problem{Reason: ReasonAuthorizedKeysSourceNotFound, Message: rule.AuthKeysSourceError}, true
	}
	if rule.AuthKeysParseError != "" {
		return Problem{Reason: ReasonInvalidAuthorizedKeys, Message: rule.AuthKeysParseError}, true
	}
	return Problem{}, false
}

func prepareRule(
	rule Rule,
	claimed, seen map[string]bool,
	encode bool,
	privateKeyLen int,
	wcache *wireHexCache,
) (preparedRule, Problem, bool) {
	if p, bad := checkRuleRefs(rule); bad {
		return preparedRule{}, p, true
	}
	authEncoded, wireHex, authB64Len, p, bad := prepareRuleAuthorizedKeys(
		rule.AuthorizedKeys, rule.AuthorizedKeySets, encode, wcache,
	)
	if bad {
		return preparedRule{}, p, true
	}
	if len(rule.Usernames) == 0 {
		return preparedRule{}, Problem{
			Reason:  ReasonInvalid,
			Message: "rule must match at least one username",
		}, true
	}
	cleanAllowed, err := ParseCIDRList(rule.AllowedCIDRs)
	if err != nil {
		return preparedRule{}, Problem{
			Reason:  ReasonInvalidCIDR,
			Message: fmt.Sprintf("source CIDR ACL: %v", err),
		}, true
	}
	cleanDenied, err := ParseCIDRList(rule.DeniedCIDRs)
	if err != nil {
		return preparedRule{}, Problem{
			Reason:  ReasonInvalidCIDR,
			Message: fmt.Sprintf("source CIDR ACL: %v", err),
		}, true
	}
	cleanPolicies, err := prepareAccessPolicies(rule.AccessPolicies)
	if err != nil {
		return preparedRule{}, Problem{
			Reason:  ReasonInvalidCIDR,
			Message: fmt.Sprintf("access policy CIDR ACL: %v", err),
		}, true
	}
	for _, u := range rule.Usernames {
		if !IsValidUsername(u) {
			return preparedRule{}, Problem{
				Reason:  ReasonInvalid,
				Message: fmt.Sprintf("username %q is invalid", u),
			}, true
		}
		if seen != nil && seen[u] {
			return preparedRule{}, Problem{
				Reason:  ReasonUsernameConflict,
				Message: fmt.Sprintf("duplicate username %q in route", u),
			}, true
		}
		if claimed != nil && claimed[u] {
			return preparedRule{}, Problem{
				Reason:  ReasonUsernameConflict,
				Message: fmt.Sprintf("username %q is used by another route", u),
			}, true
		}
		if seen != nil {
			seen[u] = true
		}
	}

	khLineLen := len(rule.Backend) + 2 + 1 + len(AuthorizedKeyLine(rule.HostKey)) + 1
	khB64Len := base64.StdEncoding.EncodedLen(khLineLen)
	estBytes := estimateRulePipeBytes(
		rule.Usernames, authB64Len, rule.Backend, rule.BackendUser, khB64Len, privateKeyLen,
	)
	if estBytes > MaxPipeBytes {
		return preparedRule{}, Problem{
			Reason:  ReasonConfigTooLarge,
			Message: fmt.Sprintf("rule pipe size (%d bytes) exceeds maximum of %d bytes", estBytes, MaxPipeBytes),
		}, true
	}
	return preparedRule{
		rule:           rule,
		authorized:     authEncoded,
		wireKeysHex:    wireHex,
		allowedCIDRs:   cleanAllowed,
		deniedCIDRs:    cleanDenied,
		accessPolicies: cleanPolicies,
		estBytes:       estBytes,
	}, Problem{}, false
}

func prepareAccessPolicies(in []AccessPolicy) ([]AccessPolicy, error) {
	if len(in) == 0 {
		return nil, nil
	}
	out := make([]AccessPolicy, 0, len(in))
	for i := range in {
		allow, err := ParseCIDRList(in[i].AllowedCIDRs)
		if err != nil {
			return nil, err
		}
		deny, err := ParseCIDRList(in[i].DeniedCIDRs)
		if err != nil {
			return nil, err
		}
		if !in[i].AllowListMode && len(allow) == 0 && len(deny) == 0 {
			continue
		}
		out = append(out, AccessPolicy{
			AllowListMode: in[i].AllowListMode,
			AllowedCIDRs:  allow,
			DeniedCIDRs:   deny,
		})
	}
	if len(out) == 0 {
		return nil, nil
	}
	return out, nil
}

func prepareRuleAuthorizedKeys(
	rawKeys []string,
	keySets []AuthorizedKeySet,
	encode bool,
	wcache *wireHexCache,
) (string, []string, int, Problem, bool) {
	if len(rawKeys) == 0 && len(keySets) == 0 {
		return "", nil, 0, Problem{
			Reason:  ReasonInvalidAuthorizedKeys,
			Message: msgAuthorizedKeyRequired,
		}, true
	}
	// Fast path: single inline key (0 slice/map/base64 allocs on cache hit).
	if len(rawKeys) == 1 && len(keySets) == 0 {
		ck, err := normalizeAuthorizedKeyCached(rawKeys[0])
		if err != nil {
			return "", nil, 0, Problem{
				Reason:  ReasonInvalidAuthorizedKeys,
				Message: fmt.Sprintf("authorized key: %v", err),
			}, true
		}
		if encode {
			var wh []string
			if wcache != nil {
				wh = wcache.single(ck.canonicalLine, ck.pub)
			}
			return ck.singleKeyB64, wh, len(ck.singleKeyB64), Problem{}, false
		}
		return "", nil, len(ck.singleKeyB64), Problem{}, false
	}
	// Fast path: single pre-validated AuthorizedKeySet (0 parsing, 0 base64).
	if len(rawKeys) == 0 && len(keySets) == 1 {
		ks := keySets[0]
		if len(ks.keys) == 0 {
			return "", nil, 0, Problem{
				Reason:  ReasonInvalidAuthorizedKeys,
				Message: msgAuthorizedKeyRequired,
			}, true
		}
		if len(ks.keys) > MaxAuthorizedKeysPerRule {
			return "", nil, 0, tooManyKeysProblem(), true
		}
		if encode {
			var wh []string
			if wcache != nil {
				wh = wcache.keySet(ks)
			}
			return ks.encoded, wh, len(ks.encoded), Problem{}, false
		}
		return "", nil, len(ks.encoded), Problem{}, false
	}
	return mergeAndEncodeRuleKeys(rawKeys, keySets, encode, wcache)
}

func mergeAndEncodeRuleKeys(
	rawKeys []string,
	keySets []AuthorizedKeySet,
	encode bool,
	wcache *wireHexCache,
) (string, []string, int, Problem, bool) {
	totalIn := len(rawKeys)
	for i := range keySets {
		totalIn += len(keySets[i].keys)
	}
	capHint := min(totalIn, MaxAuthorizedKeysPerRule)
	normKeys := make([]string, 0, capHint)
	var wireHex []string
	if encode && wcache != nil {
		wireHex = make([]string, 0, capHint)
	}
	seenKeys := make(map[string]struct{}, capHint)
	rawBytes := 0

	addCanonical := func(norm string, pub ssh.PublicKey) (Problem, bool) {
		if _, dup := seenKeys[norm]; dup {
			return Problem{}, false
		}
		if len(normKeys) >= MaxAuthorizedKeysPerRule {
			return tooManyKeysProblem(), true
		}
		seenKeys[norm] = struct{}{}
		normKeys = append(normKeys, norm)
		if wireHex != nil {
			wireHex = append(wireHex, wcache.hexOf(norm, pub))
		}
		rawBytes += len(norm) + 1
		return Problem{}, false
	}

	for _, k := range rawKeys {
		ck, err := normalizeAuthorizedKeyCached(k)
		if err != nil {
			return "", nil, 0, Problem{
				Reason:  ReasonInvalidAuthorizedKeys,
				Message: fmt.Sprintf("authorized key: %v", err),
			}, true
		}
		if p, bad := addCanonical(ck.canonicalLine, ck.pub); bad {
			return "", nil, 0, p, true
		}
	}
	for i := range keySets {
		for _, norm := range keySets[i].keys {
			if p, bad := addCanonical(norm, nil); bad {
				return "", nil, 0, p, true
			}
		}
	}
	if len(normKeys) == 0 {
		return "", nil, 0, Problem{
			Reason:  ReasonInvalidAuthorizedKeys,
			Message: msgAuthorizedKeyRequired,
		}, true
	}
	b64Len := base64.StdEncoding.EncodedLen(rawBytes)
	if !encode {
		return "", nil, b64Len, Problem{}, false
	}
	return encodeAuthorizedKeysRaw(normKeys, rawBytes), wireHex, b64Len, Problem{}, false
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

func encodeAuthorizedKeysRaw(normKeys []string, rawBytes int) string {
	buf := make([]byte, 0, rawBytes)
	for _, k := range normKeys {
		buf = append(buf, k...)
		buf = append(buf, '\n')
	}
	return base64.StdEncoding.EncodeToString(buf)
}

func estimateRulePipeBytes(
	usernames []string,
	authB64Len int,
	host, backendUser string,
	khB64Len, privateKeyLen int,
) int {
	n := len(usernames)
	userBytes := n * 18
	for _, u := range usernames {
		userBytes += len(u)
	}
	var authBytes int
	if authB64Len >= anchorMinBytes && n >= 2 {
		fullCopies := (n + maxAnchorAliases) / (maxAnchorAliases + 1)
		aliasCopies := n - fullCopies
		authBytes = fullCopies*(34+authB64Len) + aliasCopies*31
	} else {
		authBytes = n * (28 + authB64Len)
	}
	return 87 + len(host) + khB64Len + privateKeyLen + len(backendUser) + userBytes + authBytes
}

// ValidateRoute checks a single route's local validity (disabled/expired state,
// reference grants, backends, host keys, authorized keys, CIDRs, usernames,
// intra-route username uniqueness, and per-pipe size budget) without base64
// encoding authorized keys.
func ValidateRoute(route Route) (Problem, bool) {
	_, p, bad := prepareRoute(route, nil, false, defaultPrivateKeyPathLen, nil)
	return p, bad
}

func shouldReserveOnReason(reason string) bool {
	switch reason {
	case ReasonDisabled,
		ReasonBackendNotFound,
		ReasonHostKeyNotFound,
		ReasonAuthorizedKeysSourceNotFound:
		return true
	default:
		return false
	}
}

func reserveRouteUsernames(route Route, claimed map[string]bool) {
	for i := range route.Rules {
		for _, u := range route.Rules[i].Usernames {
			if IsValidUsername(u) {
				claimed[u] = true
			}
		}
	}
}

func reserveDisabledRuleUsernames(route Route, claimed map[string]bool) {
	for i := range route.Rules {
		if !route.Rules[i].Disabled {
			continue
		}
		for _, u := range route.Rules[i].Usernames {
			if IsValidUsername(u) {
				claimed[u] = true
			}
		}
	}
}

// Build plans the configuration of a gateway from its routes. privateKey is the
// file the gateway logs in to backends with. A route is served only if all its
// active rules are valid: any problem rejects the whole route. Older disabled
// or transiently unresolved routes still reserve their syntactically valid
// usernames against hijacking by newer routes; expired routes release them.
func Build(privateKey string, routes []Route) Plan {
	if len(routes) == 0 {
		return Plan{
			Config:   Config{Version: ConfigVersion, Pipes: []ConfigPipe{}},
			Problems: map[string]Problem{},
		}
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
		Config:    Config{Version: ConfigVersion, Pipes: make([]ConfigPipe, 0, len(ordered))},
		Problems:  map[string]Problem{},
		LuaRoutes: make([]LuaRouteEntry, 0, len(ordered)),
	}
	claimed := make(map[string]bool, len(ordered))
	wcache := newWireHexCache()
	seenKeySets := make(map[string]struct{}, 64)
	seenHostKeys := make(map[string]struct{}, 64)
	seenPolicies := make(map[string]struct{}, 16)
	totalEstBytes := 96 // shard 0 revision header + gateway header line

	for i := range ordered {
		route := ordered[i]
		prepared, p, bad := prepareRoute(route, claimed, true, len(privateKey), wcache)
		if bad {
			plan.Problems[key(route)] = p
			if !route.Expired && (route.ReserveOnly || shouldReserveOnReason(p.Reason)) {
				reserveRouteUsernames(route, claimed)
			}
			continue
		}
		if len(prepared) == 0 {
			continue
		}
		routeEst := 0
		for j := range prepared {
			routeEst += estimateLuaRouteDeltaBytes(prepared[j], seenKeySets, seenHostKeys, seenPolicies)
		}
		if totalEstBytes+routeEst > MaxTotalConfigBytes {
			plan.Problems[key(route)] = Problem{
				Reason: ReasonConfigTooLarge,
				Message: fmt.Sprintf(
					"gateway config exceeds maximum total size of %d bytes",
					MaxTotalConfigBytes,
				),
			}
			continue
		}
		totalEstBytes += routeEst
		plan.AcceptedRoutes++
		for j := range prepared {
			pr := prepared[j]
			for _, u := range pr.rule.Usernames {
				claimed[u] = true
			}
			khLine := knownHostsLine(pr.rule.Backend, pr.rule.HostKey)
			seenKeySets[pr.authorized] = struct{}{}
			seenHostKeys[khLine] = struct{}{}
			for k := range pr.accessPolicies {
				seenPolicies[accessPolicyKey(pr.accessPolicies[k])] = struct{}{}
			}
			plan.Config.Pipes = append(plan.Config.Pipes, buildPipe(pr, privateKey))
			plan.LuaRoutes = append(plan.LuaRoutes, LuaRouteEntry{
				Usernames:      slices.Clone(pr.rule.Usernames),
				Backend:        pr.rule.Backend,
				BackendUser:    pr.rule.BackendUser,
				WireKeysHex:    pr.wireKeysHex,
				KnownHostsLine: khLine,
				AllowedCIDRs:   pr.allowedCIDRs,
				DeniedCIDRs:    pr.deniedCIDRs,
				AccessPolicies: pr.accessPolicies,
			})
		}
		if !route.Expired {
			reserveDisabledRuleUsernames(route, claimed)
		}
	}

	return plan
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

// estimateLuaRouteDeltaBytes estimates the incremental routes-NN.dat byte cost
// of a single prepared rule, accounting for per-shard keyset (K), hostkey (H),
// and policy (P) deduplication so large shared-key gateways scale to 100k+ routes.
func estimateLuaRouteDeltaBytes(
	pr preparedRule,
	seenKeySets, seenHostKeys, seenPolicies map[string]struct{},
) int {
	n := 16 + len(pr.rule.Backend) + len(pr.rule.BackendUser)
	for _, u := range pr.rule.Usernames {
		n += len(u) + 1
	}
	for _, c := range pr.allowedCIDRs {
		n += len(c) + 1
	}
	for _, c := range pr.deniedCIDRs {
		n += len(c) + 1
	}
	if _, ok := seenKeySets[pr.authorized]; !ok {
		n += 8
		for _, k := range pr.wireKeysHex {
			n += len(k) + 1
		}
	}
	khLine := knownHostsLine(pr.rule.Backend, pr.rule.HostKey)
	if _, ok := seenHostKeys[khLine]; !ok {
		n += 8 + len(khLine)
	}
	for i := range pr.accessPolicies {
		p := &pr.accessPolicies[i]
		n += 4 // policy ID reference on R row
		pk := accessPolicyKey(*p)
		if _, ok := seenPolicies[pk]; !ok {
			n += 12 + len(pk)
		}
	}
	return n
}

// ShardFileName returns the YAML filename for shard index.
// Shard 0 uses ConfigKey ("sshpiperd.yaml") for backward compatibility;
// subsequent shards use zero-padded names ("sshpiperd-shard-01.yaml", ...).
func ShardFileName(index int) string {
	if index <= 0 {
		return ConfigKey
	}
	return fmt.Sprintf("sshpiperd-shard-%02d.yaml", index)
}

// PipeShardKey returns the deterministic sharding key for a pipe.
func PipeShardKey(p ConfigPipe) string {
	if len(p.From) > 0 && p.From[0].Username != "" {
		return p.From[0].Username
	}
	return p.To.Host + "/" + p.To.Username
}

// ShardIndexForKey deterministically maps key to a shard index in
// [0, shardCount) using FNV-1a 32-bit hashing.
func ShardIndexForKey(key string, shardCount int) int {
	if shardCount <= 1 {
		return 0
	}
	const (
		offset32 uint32 = 2166136261
		prime32  uint32 = 16777619
	)
	h := offset32
	for i := range len(key) {
		h ^= uint32(key[i])
		h *= prime32
	}
	return int(h % uint32(shardCount))
}

// MarshalShard encodes a single shard's pipes into a valid sshpiper YAML
// document using ConfigVersion and bounded anchor deduplication.
func MarshalShard(pipes []ConfigPipe) ([]byte, error) {
	return (Config{Version: ConfigVersion, Pipes: pipes}).Marshal()
}

// Marshal returns the configuration as the YAML file sshpiper's yaml plugin
// reads, applying bounded YAML anchors to deduplicate repeated authorized keys.
func (c Config) Marshal() ([]byte, error) {
	footer := versionFooter(c.Version)
	data, _ := marshalPipesWithLimit(c.Pipes, footer, 0)
	return data, nil
}

// MarshalSharded encodes the configuration into one or more valid sshpiper YAML
// documents, each at most maxShardBytes bytes, using deterministic power-of-2
// hash partitioning (1, 2, 4, 8, 16, 32 shards up to MaxConfigShards).
// When maxShardBytes <= 0, DefaultMaxShardBytes is used. Single-shard output
// uses ShardFileName(0) ("sshpiperd.yaml") and matches Marshal byte-for-byte.
// ErrConfigTooLarge is returned if a single pipe exceeds maxShardBytes or more
// than MaxConfigShards shards are required.
func (c Config) MarshalSharded(maxShardBytes int) ([]ConfigShard, error) {
	if maxShardBytes <= 0 {
		maxShardBytes = DefaultMaxShardBytes
	}
	footer := versionFooter(c.Version)
	overhead := len(yamlPipesHeader) + len(footer)
	if len(c.Pipes) == 0 {
		data, ok := marshalPipesWithLimit(nil, footer, maxShardBytes)
		if !ok {
			return nil, fmt.Errorf(
				"%w: empty config (%d bytes) exceeds shard limit (%d bytes)",
				ErrConfigTooLarge, len(data), maxShardBytes,
			)
		}
		return []ConfigShard{{Index: 0, FileName: ShardFileName(0), Data: data}}, nil
	}
	if maxShardBytes <= overhead {
		return nil, fmt.Errorf(
			"%w: shard limit (%d bytes) is too small for YAML framing (%d bytes)",
			ErrConfigTooLarge, maxShardBytes, overhead,
		)
	}

	minTotal := 0
	for i := range c.Pipes {
		mp := minPipeYAMLBytes(c.Pipes[i])
		if overhead+mp > maxShardBytes {
			return nil, fmt.Errorf(
				"%w: single pipe (%d bytes) exceeds shard limit (%d bytes)",
				ErrConfigTooLarge, overhead+mp, maxShardBytes,
			)
		}
		minTotal += mp
	}

	shardCount := 1
	for shardCount < MaxConfigShards && overhead+minTotal > shardCount*maxShardBytes {
		shardCount *= 2
	}

	for shardCount <= MaxConfigShards {
		if shardCount == 1 {
			if data, ok := marshalPipesWithLimit(c.Pipes, footer, maxShardBytes); ok {
				return []ConfigShard{{Index: 0, FileName: ShardFileName(0), Data: data}}, nil
			}
			if len(c.Pipes) == 1 {
				return nil, singlePipeTooLargeErr(c.Pipes[0], footer, maxShardBytes)
			}
			shardCount = 2
			continue
		}
		shards, singleErr, ok := marshalHashBuckets(c.Pipes, footer, shardCount, maxShardBytes)
		if singleErr != nil {
			return nil, singleErr
		}
		if ok {
			return shards, nil
		}
		shardCount *= 2
	}

	for i := range c.Pipes {
		if _, ok := marshalPipesWithLimit(c.Pipes[i:i+1], footer, maxShardBytes); !ok {
			return nil, singlePipeTooLargeErr(c.Pipes[i], footer, maxShardBytes)
		}
	}
	return nil, fmt.Errorf("%w: requires more than %d shards", ErrConfigTooLarge, MaxConfigShards)
}

func marshalHashBuckets(
	pipes []ConfigPipe,
	footer []byte,
	shardCount, maxShardBytes int,
) ([]ConfigShard, error, bool) {
	counts := make([]int, shardCount)
	for i := range pipes {
		counts[ShardIndexForKey(PipeShardKey(pipes[i]), shardCount)]++
	}
	buckets := make([][]ConfigPipe, shardCount)
	for i := range shardCount {
		if counts[i] > 0 {
			buckets[i] = make([]ConfigPipe, 0, counts[i])
		}
	}
	for i := range pipes {
		idx := ShardIndexForKey(PipeShardKey(pipes[i]), shardCount)
		buckets[idx] = append(buckets[idx], pipes[i])
	}

	shards := make([]ConfigShard, shardCount)
	for i := range shardCount {
		data, ok := marshalPipesWithLimit(buckets[i], footer, maxShardBytes)
		if !ok {
			if len(buckets[i]) == 1 {
				return nil, singlePipeTooLargeErr(buckets[i][0], footer, maxShardBytes), false
			}
			return nil, nil, false
		}
		shards[i] = ConfigShard{
			Index:    i,
			FileName: ShardFileName(i),
			Data:     data,
		}
	}
	return shards, nil, true
}

func singlePipeTooLargeErr(p ConfigPipe, footer []byte, maxShardBytes int) error {
	full, _ := marshalPipesWithLimit([]ConfigPipe{p}, footer, 0)
	return fmt.Errorf(
		"%w: single pipe (%d bytes) exceeds shard limit (%d bytes)",
		ErrConfigTooLarge, len(full), maxShardBytes,
	)
}

func minPipeYAMLBytes(p ConfigPipe) int {
	n := 79 + len(p.To.Host) + len(p.To.KnownHostsData) + len(p.To.PrivateKey) + len(p.To.Username)
	for i, f := range p.From {
		n += 42 + len(f.Username)
		if i == 0 || len(f.AuthorizedKeysData) < anchorMinBytes {
			n += len(f.AuthorizedKeysData)
		} else {
			n += 3 // minimum "*k0"
		}
	}
	return n
}

func versionFooter(version string) []byte {
	var b bytes.Buffer
	b.Grow(len(yamlVersionPrefix) + len(version) + 4)
	b.WriteString(yamlVersionPrefix)
	writeYAMLScalar(&b, version)
	b.WriteByte('\n')
	return b.Bytes()
}

type anchorState struct {
	name        string
	aliasesUsed int
	remaining   int
}

func countAnchorCandidates(pipes []ConfigPipe) (map[string]int, int) {
	totalFroms := 0
	for i := range pipes {
		totalFroms += len(pipes[i].From)
	}
	if totalFroms < 2 {
		return nil, totalFroms
	}
	var counts map[string]int
	for i := range pipes {
		for _, f := range pipes[i].From {
			if len(f.AuthorizedKeysData) >= anchorMinBytes {
				if counts == nil {
					counts = make(map[string]int, min(totalFroms, 64))
				}
				counts[f.AuthorizedKeysData]++
			}
		}
	}
	return counts, totalFroms
}

func marshalPipesWithLimit(pipes []ConfigPipe, footer []byte, maxBytes int) ([]byte, bool) {
	var b bytes.Buffer
	if len(pipes) == 0 {
		b.Grow(10 + len(footer))
		b.WriteString("pipes: []\n")
		b.Write(footer)
		return b.Bytes(), maxBytes <= 0 || b.Len() <= maxBytes
	}

	counts, _ := countAnchorCandidates(pipes)
	est := len(yamlPipesHeader) + len(footer) + len(pipes)*448
	if maxBytes > 0 && est > maxBytes {
		est = maxBytes
	}
	b.Grow(est)
	b.WriteString(yamlPipesHeader)

	var (
		anchors      map[string]*anchorState
		nextAnchorID int
	)
	if counts != nil {
		anchors = make(map[string]*anchorState, min(len(counts), 64))
	}

	for i := range pipes {
		writePipeYAML(&b, pipes[i], counts, anchors, &nextAnchorID)
		if maxBytes > 0 && b.Len()+len(footer) > maxBytes {
			return nil, false
		}
	}
	b.Write(footer)
	return b.Bytes(), true
}

func writePipeYAML(
	b *bytes.Buffer,
	p ConfigPipe,
	counts map[string]int,
	anchors map[string]*anchorState,
	nextAnchorID *int,
) {
	b.WriteString("- from:\n")
	for _, f := range p.From {
		b.WriteString("  - authorized_keys_data: ")
		writeAuthorizedKeysField(b, f.AuthorizedKeysData, counts, anchors, nextAnchorID)
		b.WriteString("\n    username: ")
		writeYAMLScalar(b, f.Username)
		b.WriteByte('\n')
	}
	b.WriteString("  to:\n    host: ")
	writeYAMLScalar(b, p.To.Host)
	b.WriteString("\n    known_hosts_data: ")
	writeYAMLScalar(b, p.To.KnownHostsData)
	b.WriteString("\n    private_key: ")
	writeYAMLScalar(b, p.To.PrivateKey)
	b.WriteString("\n    username: ")
	writeYAMLScalar(b, p.To.Username)
	b.WriteByte('\n')
}

func writeAuthorizedKeysField(
	b *bytes.Buffer,
	val string,
	counts map[string]int,
	anchors map[string]*anchorState,
	nextAnchorID *int,
) {
	if counts == nil || len(val) < anchorMinBytes {
		writeYAMLScalar(b, val)
		return
	}
	total := counts[val]
	if total < 2 {
		writeYAMLScalar(b, val)
		return
	}
	st, ok := anchors[val]
	if !ok {
		name := "k" + strconv.Itoa(*nextAnchorID)
		*nextAnchorID++
		anchors[val] = &anchorState{name: name, remaining: total - 1}
		b.WriteByte('&')
		b.WriteString(name)
		b.WriteByte(' ')
		writeYAMLScalar(b, val)
		return
	}
	if st.aliasesUsed < maxAnchorAliases {
		st.aliasesUsed++
		st.remaining--
		b.WriteByte('*')
		b.WriteString(st.name)
		return
	}
	st.remaining--
	if st.remaining >= 1 {
		name := "k" + strconv.Itoa(*nextAnchorID)
		*nextAnchorID++
		st.name = name
		st.aliasesUsed = 0
		b.WriteByte('&')
		b.WriteString(name)
		b.WriteByte(' ')
		writeYAMLScalar(b, val)
		return
	}
	writeYAMLScalar(b, val)
}

// writeYAMLScalar writes s as a double-quoted YAML 1.2 scalar when s could be
// interpreted ambiguously (empty, numeric/bool-like, leading/trailing spaces,
// YAML syntax characters, or Unicode line breaks) and plain otherwise.
func writeYAMLScalar(b *bytes.Buffer, s string) {
	if !needsYAMLQuotes(s) {
		b.WriteString(s)
		return
	}
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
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
			switch {
			case c < 0x20 || c == 0x7f:
				writeHexEscape(b, c)
			case c == 0xc2 && i+1 < len(s) && s[i+1] == 0x85:
				b.WriteString(`\u0085`)
				i++
			case c == 0xe2 && i+2 < len(s) && s[i+1] == 0x80 && (s[i+2] == 0xa8 || s[i+2] == 0xa9):
				if s[i+2] == 0xa8 {
					b.WriteString(`\u2028`)
				} else {
					b.WriteString(`\u2029`)
				}
				i += 2
			default:
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
}

func writeHexEscape(b *bytes.Buffer, c byte) {
	b.WriteString(`\x`)
	b.WriteByte(hexDigits[c>>4])
	b.WriteByte(hexDigits[c&0x0f])
}

var yamlUnsafeFirstByte = func() [256]bool {
	var t [256]bool
	for _, b := range []byte("-?:[]{}#&*!|>'\"%@` \t+.=") {
		t[b] = true
	}
	for c := byte('0'); c <= '9'; c++ {
		t[c] = true
	}
	return t
}()

func isYAMLKeyword(s string) bool {
	switch len(s) {
	case 1:
		return s == "y" || s == "Y" || s == "n" || s == "N" || s == "~"
	case 2:
		return strings.EqualFold(s, "no") || strings.EqualFold(s, "on")
	case 3:
		return strings.EqualFold(s, "yes") || strings.EqualFold(s, "off")
	case 4:
		return strings.EqualFold(s, "true") || strings.EqualFold(s, "null")
	case 5:
		return strings.EqualFold(s, "false")
	default:
		return false
	}
}

func needsYAMLQuotes(s string) bool {
	if s == "" || yamlUnsafeFirstByte[s[0]] {
		return true
	}
	if last := s[len(s)-1]; last == ' ' || last == '\t' {
		return true
	}
	if len(s) <= 5 && isYAMLKeyword(s) {
		return true
	}
	for i := range len(s) {
		c := s[i]
		if c < 0x20 || c == 0x7f || c == ':' || c == '#' {
			return true
		}
		if c >= 0x80 {
			if c == 0xc2 && i+1 < len(s) && s[i+1] == 0x85 {
				return true
			}
			if c == 0xe2 && i+2 < len(s) && s[i+1] == 0x80 && (s[i+2] == 0xa8 || s[i+2] == 0xa9) {
				return true
			}
		}
	}
	return false
}

func key(route Route) string { return route.Namespace + "/" + route.Name }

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
