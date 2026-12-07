package sshgateway

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
)

// RouteShardFileName returns the compact route-table filename for shard index
// (e.g. "routes-00.dat" .. "routes-31.dat").
func RouteShardFileName(index int) string {
	if index < 0 {
		index = 0
	}
	return fmt.Sprintf("routes-%02d.dat", index)
}

// RouteEntry describes one accepted SSHRoute rule for compact sharded
// serialization to the native sshgw proxy engine.
type RouteEntry struct {
	Usernames      []string
	Backend        string
	BackendUser    string
	WireKeysB64    []string
	HostKeyLine    string
	AllowedCIDRs   []string
	DeniedCIDRs    []string
	AccessPolicies []AccessPolicy
}

// ShardOptions holds shard-0 gateway-level CIDR ACLs and optional per-IP
// connection rate-limiting serialized into routes-00.dat.
type ShardOptions struct {
	GatewayAllowedCIDRs []string
	GatewayDeniedCIDRs  []string
	GatewayRateLimit    *RateLimit
}

// ShardKey returns the deterministic sharding key for a RouteEntry.
func ShardKey(e RouteEntry) string {
	if len(e.Usernames) > 0 {
		return e.Usernames[0]
	}
	return ""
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

const policyDenyAllToken = "NONE"

type shardPolicyRow struct {
	allowToken string
	denyCSV    string
}

type shardRouteRow struct {
	usernamesCSV string
	backend      string
	backendUser  string
	keysetID     int
	hostKeyID    int
	allowCSV     string
	denyCSV      string
	policyIDsCSV string
}

// MarshalShard encodes a single compact shard ("routes-NN.dat") for the native
// sshgw proxy engine. Line 1 is the 64-char lowercase SHA-256 hex digest of
// lines 2+. Shard 0 emits "G\t<shardCount>\t<gwAllow>\t<gwDeny>" (and optional
// "L" rate-limit metadata); non-zero shards emit "S\t<shardCount>\t<shardIndex>"
// so the proxy can detect kubelet sync skew across shard count transitions.
func MarshalShard(
	shardIndex, shardCount int,
	opts ShardOptions,
	entries []RouteEntry,
) ([]byte, error) {
	if shardCount < 1 || shardCount > MaxConfigShards {
		return nil, fmt.Errorf("marshal shard: invalid shardCount %d", shardCount)
	}
	if shardIndex < 0 || shardIndex >= shardCount {
		return nil, fmt.Errorf("marshal shard: invalid shardIndex %d for shardCount %d", shardIndex, shardCount)
	}

	var gwAllowCSV, gwDenyCSV, rateLimitLine string
	if shardIndex == 0 {
		var err error
		gwAllowCSV, err = joinCleanCSV(opts.GatewayAllowedCIDRs, "gateway allowedCIDR")
		if err != nil {
			return nil, err
		}
		gwDenyCSV, err = joinCleanCSV(opts.GatewayDeniedCIDRs, "gateway deniedCIDR")
		if err != nil {
			return nil, err
		}
		rateLimitLine, err = formatRateLimitLine(opts.GatewayRateLimit)
		if err != nil {
			return nil, err
		}
	}

	keysets, hostKeys, policies, rows, err := prepareShardRecords(entries)
	if err != nil {
		return nil, err
	}

	var body strings.Builder
	body.Grow(estimatePreparedShardBytes(
		shardIndex, gwAllowCSV, gwDenyCSV, rateLimitLine, keysets, hostKeys, policies, rows,
	))

	if shardIndex == 0 {
		body.WriteString("G\t")
		body.WriteString(strconv.Itoa(shardCount))
		body.WriteByte('\t')
		body.WriteString(gwAllowCSV)
		body.WriteByte('\t')
		body.WriteString(gwDenyCSV)
		body.WriteByte('\n')
		if rateLimitLine != "" {
			body.WriteString(rateLimitLine)
			body.WriteByte('\n')
		}
	} else {
		body.WriteString("S\t")
		body.WriteString(strconv.Itoa(shardCount))
		body.WriteByte('\t')
		body.WriteString(strconv.Itoa(shardIndex))
		body.WriteByte('\n')
	}

	for id, ks := range keysets {
		body.WriteString("K\t")
		body.WriteString(strconv.Itoa(id))
		body.WriteByte('\t')
		body.WriteString(ks)
		body.WriteByte('\n')
	}
	for id, hk := range hostKeys {
		body.WriteString("H\t")
		body.WriteString(strconv.Itoa(id))
		body.WriteByte('\t')
		body.WriteString(hk)
		body.WriteByte('\n')
	}
	for id, pol := range policies {
		body.WriteString("P\t")
		body.WriteString(strconv.Itoa(id))
		body.WriteByte('\t')
		body.WriteString(pol.allowToken)
		body.WriteByte('\t')
		body.WriteString(pol.denyCSV)
		body.WriteByte('\n')
	}
	for i := range rows {
		r := &rows[i]
		body.WriteString("R\t")
		body.WriteString(r.usernamesCSV)
		body.WriteByte('\t')
		body.WriteString(r.backend)
		body.WriteByte('\t')
		body.WriteString(r.backendUser)
		body.WriteByte('\t')
		body.WriteString(strconv.Itoa(r.keysetID))
		body.WriteByte('\t')
		body.WriteString(strconv.Itoa(r.hostKeyID))
		body.WriteByte('\t')
		body.WriteString(r.allowCSV)
		body.WriteByte('\t')
		body.WriteString(r.denyCSV)
		if r.policyIDsCSV != "" {
			body.WriteByte('\t')
			body.WriteString(r.policyIDsCSV)
		}
		body.WriteByte('\n')
	}

	bodyStr := body.String()
	sum := sha256.Sum256([]byte(bodyStr))
	out := make([]byte, 64+1+len(bodyStr))
	hex.Encode(out[:64], sum[:])
	out[64] = '\n'
	copy(out[65:], bodyStr)
	return out, nil
}

func formatRateLimitLine(rl *RateLimit) (string, error) {
	if rl == nil || rl.MaxConnections <= 0 {
		return "", nil
	}
	if rl.WindowSeconds <= 0 {
		return "", fmt.Errorf("marshal shard: invalid rateLimit windowSeconds %d", rl.WindowSeconds)
	}
	maxIPs := rl.MaxTrackedIPs
	if maxIPs <= 0 {
		maxIPs = DefaultRateLimitMaxTrackedIPs
	}
	ignoreCIDRs, err := ParseIPOrCIDRToCIDRList(rl.IgnoreCIDRs)
	if err != nil {
		return "", fmt.Errorf("marshal shard: invalid rateLimit ignoreCIDRs: %w", err)
	}
	ignoreCSV, err := joinCleanCSV(ignoreCIDRs, "rateLimit ignoreCIDR")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("L\t%d\t%d\t%d\t%s", rl.MaxConnections, rl.WindowSeconds, maxIPs, ignoreCSV), nil
}

func prepareShardRecords(
	entries []RouteEntry,
) ([]string, []string, []shardPolicyRow, []shardRouteRow, error) {
	if len(entries) == 0 {
		return nil, nil, nil, nil, nil
	}
	keysetMap := make(map[string]int, min(len(entries), 256))
	hostKeyMap := make(map[string]int, min(len(entries), 256))
	policyMap := make(map[string]int, 16)
	keysets := make([]string, 0, min(len(entries), 256))
	hostKeys := make([]string, 0, min(len(entries), 256))
	var policies []shardPolicyRow
	rows := make([]shardRouteRow, 0, len(entries))

	for i := range entries {
		e := &entries[i]
		if len(e.Usernames) == 0 {
			return nil, nil, nil, nil, errors.New("marshal shard: route entry has no usernames")
		}
		usersCSV, err := joinCleanCSV(e.Usernames, "username")
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if e.Backend == "" || hasForbiddenTSVChars(e.Backend) {
			return nil, nil, nil, nil, fmt.Errorf("marshal shard: invalid backend %q", e.Backend)
		}
		if e.BackendUser == "" || hasForbiddenTSVChars(e.BackendUser) {
			return nil, nil, nil, nil, fmt.Errorf("marshal shard: invalid backendUser %q", e.BackendUser)
		}
		if len(e.WireKeysB64) == 0 {
			return nil, nil, nil, nil, errors.New("marshal shard: route entry has no wire keys")
		}
		ksVal, err := joinWireKeysB64(e.WireKeysB64)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if e.HostKeyLine == "" || hasForbiddenTSVChars(e.HostKeyLine) {
			return nil, nil, nil, nil, fmt.Errorf("marshal shard: invalid hostKeyLine %q", e.HostKeyLine)
		}
		allowCSV, err := joinCleanCSV(e.AllowedCIDRs, "allowedCIDR")
		if err != nil {
			return nil, nil, nil, nil, err
		}
		denyCSV, err := joinCleanCSV(e.DeniedCIDRs, "deniedCIDR")
		if err != nil {
			return nil, nil, nil, nil, err
		}
		policyIDsCSV, nextPolicies, err := encodeRoutePolicies(e.AccessPolicies, policyMap, policies)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		policies = nextPolicies

		kid, ok := keysetMap[ksVal]
		if !ok {
			kid = len(keysets)
			keysetMap[ksVal] = kid
			keysets = append(keysets, ksVal)
		}
		hid, ok := hostKeyMap[e.HostKeyLine]
		if !ok {
			hid = len(hostKeys)
			hostKeyMap[e.HostKeyLine] = hid
			hostKeys = append(hostKeys, e.HostKeyLine)
		}
		rows = append(rows, shardRouteRow{
			usernamesCSV: usersCSV,
			backend:      e.Backend,
			backendUser:  e.BackendUser,
			keysetID:     kid,
			hostKeyID:    hid,
			allowCSV:     allowCSV,
			denyCSV:      denyCSV,
			policyIDsCSV: policyIDsCSV,
		})
	}
	return keysets, hostKeys, policies, rows, nil
}

func encodeRoutePolicies(
	in []AccessPolicy,
	policyMap map[string]int,
	policies []shardPolicyRow,
) (string, []shardPolicyRow, error) {
	if len(in) == 0 {
		return "", policies, nil
	}
	var b strings.Builder
	var seen map[int]struct{}
	if len(in) > 1 {
		seen = make(map[int]struct{}, len(in))
	}
	for i := range in {
		p := &in[i]
		if !p.AllowListMode && len(p.AllowedCIDRs) == 0 && len(p.DeniedCIDRs) == 0 {
			continue
		}
		var allowToken string
		if p.AllowListMode && len(p.AllowedCIDRs) == 0 {
			allowToken = policyDenyAllToken
		} else {
			var err error
			allowToken, err = joinCleanCSV(p.AllowedCIDRs, "policy allowedCIDR")
			if err != nil {
				return "", nil, err
			}
			if allowToken == policyDenyAllToken {
				return "", nil, errors.New("marshal shard: invalid policy allowedCIDR NONE")
			}
		}
		denyCSV, err := joinCleanCSV(p.DeniedCIDRs, "policy deniedCIDR")
		if err != nil {
			return "", nil, err
		}
		dedupKey := allowToken + "\t" + denyCSV
		pid, ok := policyMap[dedupKey]
		if !ok {
			pid = len(policies)
			policyMap[dedupKey] = pid
			policies = append(policies, shardPolicyRow{allowToken: allowToken, denyCSV: denyCSV})
		}
		if seen != nil {
			if _, dup := seen[pid]; dup {
				continue
			}
			seen[pid] = struct{}{}
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(strconv.Itoa(pid))
	}
	return b.String(), policies, nil
}

func estimatePreparedShardBytes(
	shardIndex int,
	gwAllowCSV, gwDenyCSV, rateLimitLine string,
	keysets, hostKeys []string,
	policies []shardPolicyRow,
	rows []shardRouteRow,
) int {
	n := 16
	if shardIndex == 0 {
		n += len(gwAllowCSV) + len(gwDenyCSV)
		if rateLimitLine != "" {
			n += len(rateLimitLine) + 1
		}
	}
	for _, ks := range keysets {
		n += 12 + len(ks)
	}
	for _, hk := range hostKeys {
		n += 12 + len(hk)
	}
	for i := range policies {
		n += 12 + len(policies[i].allowToken) + len(policies[i].denyCSV)
	}
	for i := range rows {
		r := &rows[i]
		n += 24 + len(r.usernamesCSV) + len(r.backend) + len(r.backendUser) +
			len(r.allowCSV) + len(r.denyCSV) + len(r.policyIDsCSV) + 1
	}
	return n
}

func hasForbiddenTSVChars(s string) bool {
	return strings.ContainsAny(s, "\t\r\n")
}

func joinCleanCSV(items []string, field string) (string, error) {
	if len(items) == 0 {
		return "", nil
	}
	for _, item := range items {
		if item == "" || strings.ContainsAny(item, "\t\r\n,") {
			return "", fmt.Errorf("marshal shard: invalid %s %q", field, item)
		}
	}
	if len(items) == 1 {
		return items[0], nil
	}
	return strings.Join(items, ","), nil
}

func joinWireKeysB64(keys []string) (string, error) {
	for _, k := range keys {
		if !isValidStdBase64Key(k) {
			return "", fmt.Errorf("marshal shard: invalid wire key base64 %q", k)
		}
	}
	if len(keys) == 1 {
		return keys[0], nil
	}
	return strings.Join(keys, ","), nil
}

func isValidStdBase64Key(s string) bool {
	if len(s) == 0 || len(s)%4 != 0 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		ok := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') || c == '+' || c == '/' || c == '='
		if !ok {
			return false
		}
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(raw) > 0
}

// MarshalSharded hash-partitions plan.Routes into a power-of-two number of
// compact shards (1..MaxConfigShards), each at most maxShardBytes bytes.
// When plan.Routes is empty, shard 0 ("routes-00.dat") carrying the gateway
// header (and optional rate-limit line) is still emitted.
func MarshalSharded(plan Plan, maxShardBytes int) ([]ConfigShard, error) {
	if maxShardBytes <= 0 {
		maxShardBytes = DefaultMaxShardBytes
	}
	opts := ShardOptions{
		GatewayAllowedCIDRs: plan.GatewayAllowedCIDRs,
		GatewayDeniedCIDRs:  plan.GatewayDeniedCIDRs,
		GatewayRateLimit:    plan.GatewayRateLimit,
	}
	entries := plan.Routes
	if len(entries) == 0 {
		data, err := MarshalShard(0, 1, opts, nil)
		if err != nil {
			return nil, err
		}
		if len(data) > maxShardBytes {
			return nil, fmt.Errorf(
				"%w: empty shard (%d bytes) exceeds %d-byte limit",
				ErrConfigTooLarge, len(data), maxShardBytes,
			)
		}
		return []ConfigShard{{
			Index:    0,
			FileName: RouteShardFileName(0),
			Data:     data,
		}}, nil
	}

	estTotal := EstimateRouteEntriesBytes(entries, opts)
	shardCount := 1
	for shardCount < MaxConfigShards && estTotal > shardCount*maxShardBytes {
		shardCount *= 2
	}

	for {
		shards, overflow, err := tryMarshalShards(entries, opts, shardCount, maxShardBytes)
		if err != nil {
			return nil, err
		}
		if !overflow {
			return shards, nil
		}
		if shardCount >= MaxConfigShards {
			return nil, fmt.Errorf(
				"%w: route config exceeds %d-byte shard limit at maximum %d shards",
				ErrConfigTooLarge, maxShardBytes, MaxConfigShards,
			)
		}
		shardCount *= 2
	}
}

func tryMarshalShards(
	entries []RouteEntry,
	opts ShardOptions,
	shardCount, maxShardBytes int,
) ([]ConfigShard, bool, error) {
	buckets := make([][]RouteEntry, shardCount)
	perCap := max(len(entries)/shardCount+4, 4)
	for i := range buckets {
		buckets[i] = make([]RouteEntry, 0, perCap)
	}
	for i := range entries {
		idx := ShardIndexForKey(ShardKey(entries[i]), shardCount)
		buckets[idx] = append(buckets[idx], entries[i])
	}

	shards := make([]ConfigShard, shardCount)
	for i := range shardCount {
		var shardOpts ShardOptions
		if i == 0 {
			shardOpts = opts
		}
		data, err := MarshalShard(i, shardCount, shardOpts, buckets[i])
		if err != nil {
			return nil, false, err
		}
		if len(data) > maxShardBytes {
			return nil, true, nil
		}
		shards[i] = ConfigShard{
			Index:    i,
			FileName: RouteShardFileName(i),
			Data:     data,
		}
	}
	return shards, false, nil
}

// EstimateRouteEntriesBytes estimates total serialized shard bytes across
// entries using full keyset, hostkey, and policy deduplication.
func EstimateRouteEntriesBytes(entries []RouteEntry, opts ShardOptions) int {
	total := 128
	for _, c := range opts.GatewayAllowedCIDRs {
		total += len(c) + 1
	}
	for _, c := range opts.GatewayDeniedCIDRs {
		total += len(c) + 1
	}
	if opts.GatewayRateLimit != nil && opts.GatewayRateLimit.MaxConnections > 0 {
		total += 32
		for _, c := range opts.GatewayRateLimit.IgnoreCIDRs {
			total += len(c) + 5
		}
	}
	seenKeys := make(map[[32]byte]struct{}, min(len(entries), 128))
	seenHosts := make(map[string]struct{}, min(len(entries), 128))
	seenPolicies := make(map[string]struct{}, 16)
	h := sha256.New()
	for i := range entries {
		e := &entries[i]
		total += 28 + len(e.Backend) + len(e.BackendUser)
		for _, u := range e.Usernames {
			total += len(u) + 1
		}
		for _, c := range e.AllowedCIDRs {
			total += len(c) + 1
		}
		for _, c := range e.DeniedCIDRs {
			total += len(c) + 1
		}
		if len(e.WireKeysB64) > 0 {
			h.Reset()
			keyLen := 0
			for _, k := range e.WireKeysB64 {
				_, _ = h.Write([]byte(k))
				_, _ = h.Write([]byte{','})
				keyLen += len(k) + 1
			}
			var dig [32]byte
			h.Sum(dig[:0])
			if _, ok := seenKeys[dig]; !ok {
				seenKeys[dig] = struct{}{}
				total += 12 + keyLen
			}
		}
		if _, ok := seenHosts[e.HostKeyLine]; !ok {
			seenHosts[e.HostKeyLine] = struct{}{}
			total += 12 + len(e.HostKeyLine)
		}
		for j := range e.AccessPolicies {
			total += 4
			pk := accessPolicyKey(e.AccessPolicies[j])
			if _, ok := seenPolicies[pk]; !ok {
				seenPolicies[pk] = struct{}{}
				total += 12 + len(pk)
			}
		}
	}
	return total
}

// ParsedAccessPolicy is a pre-parsed namespace access policy for O(1) CIDR evaluation.
type ParsedAccessPolicy struct {
	DenyAll bool
	Allow   []netip.Prefix
	Deny    []netip.Prefix
}

// ParsedRateLimit is a pre-parsed gateway connection rate limit configuration.
type ParsedRateLimit struct {
	MaxConnections int
	WindowSeconds  int
	MaxTrackedIPs  int
	IgnoreCIDRs    []netip.Prefix
}

// ParsedRoute is one compiled route entry inside a ParsedShard.
type ParsedRoute struct {
	Usernames      []string
	Backend        string
	BackendUser    string
	WireKeys       map[string]struct{} // keyed by raw ssh.PublicKey.Marshal() bytes
	HostKey        ssh.PublicKey
	AllowedCIDRs   []netip.Prefix
	DeniedCIDRs    []netip.Prefix
	AccessPolicies []*ParsedAccessPolicy
}

// ParsedShard is the validated, decoded form of a single "routes-NN.dat" shard.
type ParsedShard struct {
	Revision       string
	ShardIndex     int
	ShardCount     int
	GatewayAllowed []netip.Prefix
	GatewayDenied  []netip.Prefix
	RateLimit      *ParsedRateLimit
	Routes         []*ParsedRoute
}

// ReadShardRevision extracts and validates the 64-char hex SHA-256 revision
// line from the start of a shard payload without parsing the body.
func ReadShardRevision(data []byte) (string, error) {
	rawLine, _, ok := bytes.Cut(data, []byte{'\n'})
	if !ok {
		return "", errors.New("missing revision header newline")
	}
	line := bytes.TrimSuffix(rawLine, []byte{'\r'})
	if len(line) != 64 || !isLowerHex(line) {
		return "", errors.New("malformed revision header")
	}
	return string(line), nil
}

func isLowerHex(b []byte) bool {
	for _, c := range b {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// ParseShard validates SHA-256 integrity, header metadata, and every record of
// a compact route shard ("routes-NN.dat"). Any corruption or schema mismatch
// returns an error so callers fail closed cleanly.
func ParseShard(data []byte, expectedIndex int) (*ParsedShard, error) {
	rev, err := ReadShardRevision(data)
	if err != nil {
		return nil, fmt.Errorf("parse shard %d: %w", expectedIndex, err)
	}
	nl := bytes.IndexByte(data, '\n')
	body := data[nl+1:]
	sum := sha256.Sum256(body)
	var sumHex [64]byte
	hex.Encode(sumHex[:], sum[:])
	if string(sumHex[:]) != rev {
		return nil, fmt.Errorf("parse shard %d: revision digest mismatch", expectedIndex)
	}

	p := &shardParser{
		expectedIndex: expectedIndex,
		cidrCache:     make(map[string][]netip.Prefix, 16),
		keysets:       make(map[string]map[string]struct{}, 64),
		hostKeys:      make(map[string]ssh.PublicKey, 64),
		policies:      make(map[string]*ParsedAccessPolicy, 16),
		seenUsers:     make(map[string]struct{}, 64),
		out: &ParsedShard{
			Revision:   rev,
			ShardIndex: expectedIndex,
		},
	}
	if err := p.parseBody(string(body)); err != nil {
		return nil, fmt.Errorf("parse shard %d: %w", expectedIndex, err)
	}
	return p.out, nil
}

type shardParser struct {
	expectedIndex int
	cidrCache     map[string][]netip.Prefix
	keysets       map[string]map[string]struct{}
	hostKeys      map[string]ssh.PublicKey
	policies      map[string]*ParsedAccessPolicy
	seenUsers     map[string]struct{}
	out           *ParsedShard
}

func (p *shardParser) parseBody(body string) error {
	headerParsed := false
	for rawLine := range strings.SplitSeq(body, "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		if line == "" {
			continue
		}
		cols := strings.Split(line, "\t")
		if !headerParsed {
			if err := p.parseHeader(cols); err != nil {
				return err
			}
			headerParsed = true
			continue
		}
		if err := p.parseRecord(cols); err != nil {
			return err
		}
	}
	if !headerParsed {
		return errors.New("missing shard header line")
	}
	return nil
}

func (p *shardParser) parseHeader(cols []string) error {
	if p.expectedIndex == 0 {
		if len(cols) != 4 || cols[0] != "G" {
			return errors.New("malformed shard 0 header line")
		}
		sc, err := parseBoundedInt(cols[1], 1, MaxConfigShards)
		if err != nil {
			return fmt.Errorf("invalid shard count: %w", err)
		}
		allow, err := p.parseCIDRCSV(cols[2])
		if err != nil {
			return fmt.Errorf("invalid gateway allowedCIDRs: %w", err)
		}
		deny, err := p.parseCIDRCSV(cols[3])
		if err != nil {
			return fmt.Errorf("invalid gateway deniedCIDRs: %w", err)
		}
		p.out.ShardCount = sc
		p.out.GatewayAllowed = allow
		p.out.GatewayDenied = deny
		return nil
	}
	if len(cols) != 3 || cols[0] != "S" {
		return errors.New("malformed shard metadata header line")
	}
	sc, err := parseBoundedInt(cols[1], 1, MaxConfigShards)
	if err != nil {
		return fmt.Errorf("invalid shard count: %w", err)
	}
	idx, err := parseBoundedInt(cols[2], 0, MaxConfigShards-1)
	if err != nil || idx != p.expectedIndex {
		return fmt.Errorf("shard index mismatch (got %q, want %d)", cols[2], p.expectedIndex)
	}
	p.out.ShardCount = sc
	return nil
}

func (p *shardParser) parseRecord(cols []string) error {
	switch cols[0] {
	case "L":
		return p.parseRateLimitRecord(cols)
	case "K":
		return p.parseKeysetRecord(cols)
	case "H":
		return p.parseHostKeyRecord(cols)
	case "P":
		return p.parsePolicyRecord(cols)
	case "R":
		return p.parseRouteRecord(cols)
	default:
		return fmt.Errorf("unexpected record tag %q", cols[0])
	}
}

func (p *shardParser) parseRateLimitRecord(cols []string) error {
	if p.expectedIndex != 0 || p.out.RateLimit != nil || len(cols) != 5 {
		return errors.New("malformed rate limit line")
	}
	maxConn, err := parseBoundedInt(cols[1], 1, 1_000_000)
	if err != nil {
		return fmt.Errorf("invalid rate limit maxConnections: %w", err)
	}
	winSec, err := parseBoundedInt(cols[2], 1, 86400)
	if err != nil {
		return fmt.Errorf("invalid rate limit window: %w", err)
	}
	maxIPs, err := parseBoundedInt(cols[3], 1, 1_000_000)
	if err != nil {
		return fmt.Errorf("invalid rate limit maxTrackedIPs: %w", err)
	}
	ignore, err := p.parseCIDRCSV(cols[4])
	if err != nil {
		return fmt.Errorf("invalid rate limit ignoreCIDRs: %w", err)
	}
	p.out.RateLimit = &ParsedRateLimit{
		MaxConnections: maxConn,
		WindowSeconds:  winSec,
		MaxTrackedIPs:  maxIPs,
		IgnoreCIDRs:    ignore,
	}
	return nil
}

func (p *shardParser) parseKeysetRecord(cols []string) error {
	if len(cols) != 3 || cols[1] == "" || cols[2] == "" {
		return errors.New("malformed keyset line")
	}
	parts := strings.Split(cols[2], ",")
	ks := make(map[string]struct{}, len(parts))
	for _, b64 := range parts {
		if b64 == "" {
			return errors.New("empty key in keyset line")
		}
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(raw) == 0 {
			return errors.New("invalid base64 wire key in keyset line")
		}
		ks[string(raw)] = struct{}{}
	}
	p.keysets[cols[1]] = ks
	return nil
}

func (p *shardParser) parseHostKeyRecord(cols []string) error {
	if len(cols) != 3 || cols[1] == "" || cols[2] == "" {
		return errors.New("malformed hostkey line")
	}
	pub, err := ParsePublicKey(cols[2])
	if err != nil {
		return fmt.Errorf("invalid hostkey line: %w", err)
	}
	p.hostKeys[cols[1]] = pub
	return nil
}

func (p *shardParser) parsePolicyRecord(cols []string) error {
	if len(cols) != 4 || cols[1] == "" {
		return errors.New("malformed policy line")
	}
	denyAll := cols[2] == policyDenyAllToken
	var (
		allow []netip.Prefix
		err   error
	)
	if !denyAll {
		allow, err = p.parseCIDRCSV(cols[2])
		if err != nil {
			return fmt.Errorf("invalid policy allow CIDRs: %w", err)
		}
	}
	deny, err := p.parseCIDRCSV(cols[3])
	if err != nil {
		return fmt.Errorf("invalid policy deny CIDRs: %w", err)
	}
	p.policies[cols[1]] = &ParsedAccessPolicy{
		DenyAll: denyAll,
		Allow:   allow,
		Deny:    deny,
	}
	return nil
}

func (p *shardParser) parseRouteRecord(cols []string) error {
	if (len(cols) != 8 && len(cols) != 9) || cols[1] == "" || cols[2] == "" || cols[3] == "" {
		return errors.New("malformed route line")
	}
	ks, ok := p.keysets[cols[4]]
	if !ok {
		return fmt.Errorf("route references unknown keyset %q", cols[4])
	}
	hk, ok := p.hostKeys[cols[5]]
	if !ok {
		return fmt.Errorf("route references unknown hostkey %q", cols[5])
	}
	allow, err := p.parseCIDRCSV(cols[6])
	if err != nil {
		return fmt.Errorf("invalid route allowedCIDRs: %w", err)
	}
	deny, err := p.parseCIDRCSV(cols[7])
	if err != nil {
		return fmt.Errorf("invalid route deniedCIDRs: %w", err)
	}
	var pols []*ParsedAccessPolicy
	if len(cols) == 9 {
		if cols[8] == "" {
			return errors.New("malformed route policy list")
		}
		ids := strings.Split(cols[8], ",")
		pols = make([]*ParsedAccessPolicy, 0, len(ids))
		for _, id := range ids {
			pol, exists := p.policies[id]
			if !exists {
				return fmt.Errorf("route references unknown policy %q", id)
			}
			pols = append(pols, pol)
		}
	}
	users := strings.Split(cols[1], ",")
	for _, u := range users {
		if !IsValidUsername(u) {
			return fmt.Errorf("invalid username %q in route line", u)
		}
		if _, dup := p.seenUsers[u]; dup {
			return fmt.Errorf("duplicate username %q in shard", u)
		}
		p.seenUsers[u] = struct{}{}
	}
	p.out.Routes = append(p.out.Routes, &ParsedRoute{
		Usernames:      users,
		Backend:        cols[2],
		BackendUser:    cols[3],
		WireKeys:       ks,
		HostKey:        hk,
		AllowedCIDRs:   allow,
		DeniedCIDRs:    deny,
		AccessPolicies: pols,
	})
	return nil
}

func (p *shardParser) parseCIDRCSV(csv string) ([]netip.Prefix, error) {
	if csv == "" {
		return nil, nil
	}
	if cached, ok := p.cidrCache[csv]; ok {
		return cached, nil
	}
	parts := strings.Split(csv, ",")
	out := make([]netip.Prefix, 0, len(parts))
	for _, tok := range parts {
		if tok == "" {
			return nil, errors.New("empty CIDR entry")
		}
		pfx, err := netip.ParsePrefix(tok)
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", tok, err)
		}
		if pfx.Addr().Is4In6() {
			if pfx.Bits() < 96 {
				return nil, fmt.Errorf("invalid IPv4-mapped CIDR %q", tok)
			}
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		out = append(out, pfx.Masked())
	}
	p.cidrCache[csv] = out
	return out, nil
}

func parseBoundedInt(s string, minVal, maxVal int) (int, error) {
	if s == "" {
		return 0, errors.New("empty integer")
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("non-digit character in %q", s)
		}
	}
	v, err := strconv.Atoi(s)
	if err != nil || v < minVal || v > maxVal {
		return 0, fmt.Errorf("value %q out of range [%d,%d]", s, minVal, maxVal)
	}
	return v, nil
}
