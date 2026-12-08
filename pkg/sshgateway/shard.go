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

const (
	policyDenyAllToken      = "NONE"
	maxRateLimitTrackedIPs  = 65536
	maxRateLimitConnections = 1_000_000
	maxRateLimitWindowSec   = 86400
	dedupMinLen             = 5
	errFmtDuplicateUsername = "duplicate username %q in shard"
)

var (
	hostKeyAlgosRSA       = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA}
	hostKeyAlgosED25519   = []string{ssh.KeyAlgoED25519}
	hostKeyAlgosECDSA256  = []string{ssh.KeyAlgoECDSA256}
	hostKeyAlgosECDSA384  = []string{ssh.KeyAlgoECDSA384}
	hostKeyAlgosECDSA521  = []string{ssh.KeyAlgoECDSA521}
	hostKeyAlgosSKED25519 = []string{ssh.KeyAlgoSKED25519}
	hostKeyAlgosSKECDSA   = []string{ssh.KeyAlgoSKECDSA256}
)

// HostKeyAlgorithmsFor constrains SSH host key negotiation to the algorithm
// family of a pinned host key so multi-key backends always present that key.
func HostKeyAlgorithmsFor(keyType string) []string {
	switch keyType {
	case ssh.KeyAlgoRSA:
		return hostKeyAlgosRSA
	case ssh.KeyAlgoED25519:
		return hostKeyAlgosED25519
	case ssh.KeyAlgoECDSA256:
		return hostKeyAlgosECDSA256
	case ssh.KeyAlgoECDSA384:
		return hostKeyAlgosECDSA384
	case ssh.KeyAlgoECDSA521:
		return hostKeyAlgosECDSA521
	case ssh.KeyAlgoSKED25519:
		return hostKeyAlgosSKED25519
	case ssh.KeyAlgoSKECDSA256:
		return hostKeyAlgosSKECDSA
	default:
		return []string{keyType}
	}
}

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
	// RouteKey is the "<namespace>/<name>" of the SSHRoute that produced this
	// entry. It is planning metadata only: it is never serialized into shards
	// nor part of the shard content hash.
	RouteKey       string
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

type preparedShardTables struct {
	keysets  []string
	hostKeys []string
	backends []string
	cidrs    []string
	policies []shardPolicyRow
	rows     []shardRouteRow
}

// MarshalShard encodes a single compact shard ("routes-NN.dat") for the native
// sshgw proxy engine. Line 1 is the 64-char lowercase SHA-256 hex digest of
// lines 2+. Shard 0 emits "G\t<shardCount>\t<gwAllow>\t<gwDeny>" (and optional
// "L" rate-limit metadata); non-zero shards emit "S\t<shardCount>\t<shardIndex>"
// so the proxy can detect kubelet sync skew across shard count transitions.
// Repeated backends ("B") and CIDR lists ("C") are deduplicated automatically
// when referenced multiple times in the shard.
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

	tables, err := prepareShardRecords(entries)
	if err != nil {
		return nil, err
	}

	est := estimatePreparedShardBytes(shardIndex, gwAllowCSV, gwDenyCSV, rateLimitLine, &tables)
	// Allocate a single buffer with 65 leading bytes reserved for "<64-hex-sha256>\n".
	out := make([]byte, 65, 65+est)

	if shardIndex == 0 {
		out = append(out, "G\t"...)
		out = strconv.AppendInt(out, int64(shardCount), 10)
		out = append(out, '\t')
		out = append(out, gwAllowCSV...)
		out = append(out, '\t')
		out = append(out, gwDenyCSV...)
		out = append(out, '\n')
		if rateLimitLine != "" {
			out = append(out, rateLimitLine...)
			out = append(out, '\n')
		}
	} else {
		out = append(out, "S\t"...)
		out = strconv.AppendInt(out, int64(shardCount), 10)
		out = append(out, '\t')
		out = strconv.AppendInt(out, int64(shardIndex), 10)
		out = append(out, '\n')
	}

	out = appendShardTables(out, &tables)

	sum := sha256.Sum256(out[65:])
	hex.Encode(out[:64], sum[:])
	out[64] = '\n'
	return out, nil
}

func appendShardTables(out []byte, t *preparedShardTables) []byte {
	for id, ks := range t.keysets {
		out = append(out, "K\t"...)
		out = strconv.AppendInt(out, int64(id), 10)
		out = append(out, '\t')
		out = append(out, ks...)
		out = append(out, '\n')
	}
	for id, hk := range t.hostKeys {
		out = append(out, "H\t"...)
		out = strconv.AppendInt(out, int64(id), 10)
		out = append(out, '\t')
		out = append(out, hk...)
		out = append(out, '\n')
	}
	for id, b := range t.backends {
		out = append(out, "B\t"...)
		out = strconv.AppendInt(out, int64(id), 10)
		out = append(out, '\t')
		out = append(out, b...)
		out = append(out, '\n')
	}
	for id, c := range t.cidrs {
		out = append(out, "C\t"...)
		out = strconv.AppendInt(out, int64(id), 10)
		out = append(out, '\t')
		out = append(out, c...)
		out = append(out, '\n')
	}
	for id, pol := range t.policies {
		out = append(out, "P\t"...)
		out = strconv.AppendInt(out, int64(id), 10)
		out = append(out, '\t')
		out = append(out, pol.allowToken...)
		out = append(out, '\t')
		out = append(out, pol.denyCSV...)
		out = append(out, '\n')
	}
	for i := range t.rows {
		r := &t.rows[i]
		out = append(out, "R\t"...)
		out = append(out, r.usernamesCSV...)
		out = append(out, '\t')
		out = append(out, r.backend...)
		out = append(out, '\t')
		out = append(out, r.backendUser...)
		out = append(out, '\t')
		out = strconv.AppendInt(out, int64(r.keysetID), 10)
		out = append(out, '\t')
		out = strconv.AppendInt(out, int64(r.hostKeyID), 10)
		out = append(out, '\t')
		out = append(out, r.allowCSV...)
		out = append(out, '\t')
		out = append(out, r.denyCSV...)
		if r.policyIDsCSV != "" {
			out = append(out, '\t')
			out = append(out, r.policyIDsCSV...)
		}
		out = append(out, '\n')
	}
	return out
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

func prepareShardRecords(entries []RouteEntry) (preparedShardTables, error) {
	if len(entries) == 0 {
		return preparedShardTables{}, nil
	}
	hint := min(len(entries), 256)
	keysetMap := make(map[string]int, hint)
	hostKeyMap := make(map[string]int, hint)
	policyMap := make(map[string]int, 16)
	var backendCounts, cidrCounts map[string]int
	if len(entries) >= 2 {
		backendCounts = make(map[string]int, hint)
		cidrCounts = make(map[string]int, min(len(entries), 64))
	}

	tables := preparedShardTables{
		keysets:  make([]string, 0, hint),
		hostKeys: make([]string, 0, hint),
		rows:     make([]shardRouteRow, 0, len(entries)),
	}

	for i := range entries {
		e := &entries[i]
		if len(e.Usernames) == 0 {
			return preparedShardTables{}, errors.New("marshal shard: route entry has no usernames")
		}
		usersCSV, err := joinCleanCSV(e.Usernames, "username")
		if err != nil {
			return preparedShardTables{}, err
		}
		if e.Backend == "" || hasForbiddenTSVChars(e.Backend) || e.Backend[0] == '@' {
			return preparedShardTables{}, fmt.Errorf("marshal shard: invalid backend %q", e.Backend)
		}
		if e.BackendUser == "" || hasForbiddenTSVChars(e.BackendUser) {
			return preparedShardTables{}, fmt.Errorf("marshal shard: invalid backendUser %q", e.BackendUser)
		}
		if len(e.WireKeysB64) == 0 {
			return preparedShardTables{}, errors.New("marshal shard: route entry has no wire keys")
		}
		ksVal, err := joinWireKeysB64(e.WireKeysB64)
		if err != nil {
			return preparedShardTables{}, err
		}
		if e.HostKeyLine == "" || hasForbiddenTSVChars(e.HostKeyLine) {
			return preparedShardTables{}, fmt.Errorf("marshal shard: invalid hostKeyLine %q", e.HostKeyLine)
		}
		allowCSV, err := joinCleanCSV(e.AllowedCIDRs, "allowedCIDR")
		if err != nil {
			return preparedShardTables{}, err
		}
		denyCSV, err := joinCleanCSV(e.DeniedCIDRs, "deniedCIDR")
		if err != nil {
			return preparedShardTables{}, err
		}
		policyIDsCSV, nextPolicies, err := encodeRoutePolicies(e.AccessPolicies, policyMap, tables.policies)
		if err != nil {
			return preparedShardTables{}, err
		}
		tables.policies = nextPolicies

		kid, ok := keysetMap[ksVal]
		if !ok {
			kid = len(tables.keysets)
			keysetMap[ksVal] = kid
			tables.keysets = append(tables.keysets, ksVal)
		}
		hid, ok := hostKeyMap[e.HostKeyLine]
		if !ok {
			hid = len(tables.hostKeys)
			hostKeyMap[e.HostKeyLine] = hid
			tables.hostKeys = append(tables.hostKeys, e.HostKeyLine)
		}
		if backendCounts != nil {
			backendCounts[e.Backend]++
			if allowCSV != "" {
				cidrCounts[allowCSV]++
			}
			if denyCSV != "" {
				cidrCounts[denyCSV]++
			}
		}
		tables.rows = append(tables.rows, shardRouteRow{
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

	if backendCounts != nil {
		dedupeBackendsAndCIDRs(&tables, backendCounts, cidrCounts)
	}
	return tables, nil
}

func dedupeBackendsAndCIDRs(
	tables *preparedShardTables,
	backendCounts, cidrCounts map[string]int,
) {
	backendRefs := make(map[string]string, len(backendCounts))
	cidrRefs := make(map[string]string, len(cidrCounts))
	for i := range tables.rows {
		r := &tables.rows[i]
		if len(r.backend) >= dedupMinLen && backendCounts[r.backend] >= 2 {
			ref, ok := backendRefs[r.backend]
			if !ok {
				id := len(tables.backends)
				tables.backends = append(tables.backends, r.backend)
				ref = "@" + strconv.Itoa(id)
				backendRefs[r.backend] = ref
			}
			r.backend = ref
		}
		if len(r.allowCSV) >= dedupMinLen && cidrCounts[r.allowCSV] >= 2 {
			r.allowCSV = internCIDRTableRef(r.allowCSV, cidrRefs, &tables.cidrs)
		}
		if len(r.denyCSV) >= dedupMinLen && cidrCounts[r.denyCSV] >= 2 {
			r.denyCSV = internCIDRTableRef(r.denyCSV, cidrRefs, &tables.cidrs)
		}
	}
}

func internCIDRTableRef(csv string, refs map[string]string, table *[]string) string {
	ref, ok := refs[csv]
	if !ok {
		id := len(*table)
		*table = append(*table, csv)
		ref = "@" + strconv.Itoa(id)
		refs[csv] = ref
	}
	return ref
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
	t *preparedShardTables,
) int {
	n := 16
	if shardIndex == 0 {
		n += len(gwAllowCSV) + len(gwDenyCSV)
		if rateLimitLine != "" {
			n += len(rateLimitLine) + 1
		}
	}
	for _, ks := range t.keysets {
		n += 12 + len(ks)
	}
	for _, hk := range t.hostKeys {
		n += 12 + len(hk)
	}
	for _, b := range t.backends {
		n += 12 + len(b)
	}
	for _, c := range t.cidrs {
		n += 12 + len(c)
	}
	for i := range t.policies {
		n += 12 + len(t.policies[i].allowToken) + len(t.policies[i].denyCSV)
	}
	for i := range t.rows {
		r := &t.rows[i]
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
		if item == "" || strings.ContainsAny(item, "\t\r\n,@") {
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
	if len(s) <= 2048 {
		var src [2048]byte
		var dst [1536]byte
		copy(src[:len(s)], s)
		n, err := base64.StdEncoding.Decode(dst[:], src[:len(s)])
		return err == nil && n > 0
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

func hashStringSliceFNV128(items []string) ([2]uint64, int) {
	const (
		offset1 uint64 = 14695981039346656037
		prime1  uint64 = 1099511628211
		offset2 uint64 = 0x6c62272e07bb0142
		prime2  uint64 = 0x100000001b3
	)
	h1, h2 := offset1, offset2
	totalLen := 0
	for _, s := range items {
		totalLen += len(s) + 1
		for i := range len(s) {
			c := uint64(s[i])
			h1 ^= c
			h1 *= prime1
			h2 ^= c + 0x9e3779b97f4a7c15
			h2 *= prime2
		}
		h1 ^= ','
		h1 *= prime1
		h2 ^= ','
		h2 *= prime2
	}
	return [2]uint64{h1, h2}, totalLen
}

// EstimateRouteEntriesBytes estimates total serialized shard bytes across
// entries using fast zero-alloc keyset, hostkey, backend, CIDR, and policy
// deduplication matching MarshalShard's B/C table thresholds.
func EstimateRouteEntriesBytes(entries []RouteEntry, opts ShardOptions) int {
	total := estimateShardOptionsBytes(opts)
	hint := min(len(entries), 128)
	seenKeys := make(map[[2]uint64]struct{}, hint)
	seenHosts := make(map[string]struct{}, hint)
	seenBackends := make(map[string]uint8, hint)
	seenCIDRs := make(map[[2]uint64]uint8, 32)
	seenPolicies := make(map[string]struct{}, 16)

	for i := range entries {
		e := &entries[i]
		total += 14 + len(e.BackendUser)
		if len(e.Backend) < dedupMinLen {
			total += len(e.Backend)
		} else {
			switch seenBackends[e.Backend] {
			case 0:
				seenBackends[e.Backend] = 1
				total += len(e.Backend)
			case 1:
				seenBackends[e.Backend] = 2
				total += 10
			default:
				total += 3
			}
		}
		for _, u := range e.Usernames {
			total += len(u) + 1
		}
		total += estimateDedupCIDRBytes(seenCIDRs, e.AllowedCIDRs)
		total += estimateDedupCIDRBytes(seenCIDRs, e.DeniedCIDRs)
		if len(e.WireKeysB64) > 0 {
			kh, keyLen := hashStringSliceFNV128(e.WireKeysB64)
			if _, ok := seenKeys[kh]; !ok {
				seenKeys[kh] = struct{}{}
				total += 10 + keyLen
			}
		}
		if _, ok := seenHosts[e.HostKeyLine]; !ok {
			seenHosts[e.HostKeyLine] = struct{}{}
			total += 10 + len(e.HostKeyLine)
		}
		for j := range e.AccessPolicies {
			total += 4
			pk := accessPolicyKey(e.AccessPolicies[j])
			if _, ok := seenPolicies[pk]; !ok {
				seenPolicies[pk] = struct{}{}
				total += 10 + len(pk)
			}
		}
	}
	return total
}

func estimateShardOptionsBytes(opts ShardOptions) int {
	total := 72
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
	return total
}

// entriesEstimator maintains the route-entry part of EstimateRouteEntriesBytes
// under entry insertions and removals. The estimate only depends on the
// multiset of entries (deduplication costs are functions of per-key counts),
// so incremental maintenance yields exactly the batch result.
type entriesEstimator struct {
	total    int
	backends map[string]int
	cidrs    map[[2]uint64]estimatorGroup
	keys     map[[2]uint64]estimatorGroup
	hosts    map[string]int
	policies map[string]int
}

type estimatorGroup struct {
	count int
	base  int
}

func newEntriesEstimator() entriesEstimator {
	return entriesEstimator{
		backends: make(map[string]int),
		cidrs:    make(map[[2]uint64]estimatorGroup),
		keys:     make(map[[2]uint64]estimatorGroup),
		hosts:    make(map[string]int),
		policies: make(map[string]int),
	}
}

// dedupTableCost is the byte cost of count occurrences of a deduplicated value
// of length base: inline on first use, a table entry plus reference on the
// second, and a short reference afterwards.
func dedupTableCost(count, base int) int {
	switch {
	case count <= 0:
		return 0
	case count == 1:
		return base
	default:
		return base + 10 + 3*(count-2)
	}
}

func (est *entriesEstimator) add(e *RouteEntry)    { est.apply(e, 1) }
func (est *entriesEstimator) remove(e *RouteEntry) { est.apply(e, -1) }

func (est *entriesEstimator) apply(e *RouteEntry, delta int) {
	n := 14 + len(e.BackendUser) + 4*len(e.AccessPolicies)
	for _, u := range e.Usernames {
		n += len(u) + 1
	}
	if len(e.Backend) < dedupMinLen {
		n += len(e.Backend)
	} else {
		c := est.backends[e.Backend]
		n2 := c + delta
		est.total += dedupTableCost(n2, len(e.Backend)) - dedupTableCost(c, len(e.Backend))
		setOrDelete(est.backends, e.Backend, n2)
	}
	est.total += delta * n
	est.applyCIDRs(e.AllowedCIDRs, delta)
	est.applyCIDRs(e.DeniedCIDRs, delta)
	if len(e.WireKeysB64) > 0 {
		kh, keyLen := hashStringSliceFNV128(e.WireKeysB64)
		g := est.keys[kh]
		if g.count == 0 {
			g.base = 10 + keyLen
		}
		est.total += distinctCost(g.count+delta, g.base) - distinctCost(g.count, g.base)
		g.count += delta
		if g.count <= 0 {
			delete(est.keys, kh)
		} else {
			est.keys[kh] = g
		}
	}
	hc := est.hosts[e.HostKeyLine]
	est.total += distinctCost(hc+delta, 10+len(e.HostKeyLine)) - distinctCost(hc, 10+len(e.HostKeyLine))
	setOrDelete(est.hosts, e.HostKeyLine, hc+delta)
	for j := range e.AccessPolicies {
		pk := accessPolicyKey(e.AccessPolicies[j])
		pc := est.policies[pk]
		est.total += distinctCost(pc+delta, 10+len(pk)) - distinctCost(pc, 10+len(pk))
		setOrDelete(est.policies, pk, pc+delta)
	}
}

func (est *entriesEstimator) applyCIDRs(items []string, delta int) {
	if len(items) == 0 {
		return
	}
	ch, cLen := hashStringSliceFNV128(items)
	if cLen-1 < dedupMinLen {
		est.total += delta * cLen
		return
	}
	g := est.cidrs[ch]
	if g.count == 0 {
		g.base = cLen
	}
	est.total += dedupTableCost(g.count+delta, g.base) - dedupTableCost(g.count, g.base)
	g.count += delta
	if g.count <= 0 {
		delete(est.cidrs, ch)
	} else {
		est.cidrs[ch] = g
	}
}

func distinctCost(count, base int) int {
	if count <= 0 {
		return 0
	}
	return base
}

func setOrDelete[K comparable](m map[K]int, k K, v int) {
	if v <= 0 {
		delete(m, k)
		return
	}
	m[k] = v
}

func estimateDedupCIDRBytes(seen map[[2]uint64]uint8, items []string) int {
	if len(items) == 0 {
		return 0
	}
	ch, cLen := hashStringSliceFNV128(items)
	if cLen-1 < dedupMinLen {
		return cLen
	}
	switch seen[ch] {
	case 0:
		seen[ch] = 1
		return cLen
	case 1:
		seen[ch] = 2
		return 10
	default:
		return 3
	}
}

// ParsedAccessPolicy is a pre-parsed namespace access policy.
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

// ParsedRoute is one decoded route entry inside a ParsedShard.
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

// CompiledAccessPolicy is a pointer-free compiled namespace access policy for
// O(log N) CIDR evaluation in the data plane.
type CompiledAccessPolicy struct {
	DenyAll bool
	Allow   CIDRSet
	Deny    CIDRSet
}

// CompiledRateLimit is a compiled gateway connection rate-limit configuration.
type CompiledRateLimit struct {
	MaxConnections int
	WindowSeconds  int
	MaxTrackedIPs  int
	IgnoreCIDRs    CIDRSet
}

// CompiledRoute is the minimal-RAM, GC-friendly compiled route representation
// used by the sshgw data-plane proxy hot path.
type CompiledRoute struct {
	Backend        string
	BackendUser    string
	Keys           KeySet
	HostKeyWire    []byte
	HostKeyAlgos   []string
	AllowCIDRs     CIDRSet
	DenyCIDRs      CIDRSet
	AccessPolicies []*CompiledAccessPolicy
	DenyAll        bool
}

// CompiledShard is the validated, zero-retention compiled form of one
// "routes-NN.dat" shard ready for O(N/S) incremental snapshot swaps.
type CompiledShard struct {
	Revision        string
	ShardIndex      int
	ShardCount      int
	RouteCount      int
	UserCount       int
	GatewayAllowed  CIDRSet
	GatewayDenied   CIDRSet
	RateLimit       *CompiledRateLimit
	PrimaryUsers    map[string]*CompiledRoute
	CrossShardUsers map[string]*CompiledRoute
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

func verifyShardDigest(data []byte, expectedIndex int) (string, []byte, error) {
	rev, err := ReadShardRevision(data)
	if err != nil {
		return "", nil, fmt.Errorf("parse shard %d: %w", expectedIndex, err)
	}
	nl := bytes.IndexByte(data, '\n')
	body := data[nl+1:]
	sum := sha256.Sum256(body)
	var sumHex [64]byte
	hex.Encode(sumHex[:], sum[:])
	if string(sumHex[:]) != rev {
		return "", nil, fmt.Errorf("parse shard %d: revision digest mismatch", expectedIndex)
	}
	return rev, body, nil
}

// ParseShard validates SHA-256 integrity, header metadata, public-key safety,
// and every record of a compact route shard ("routes-NN.dat"). Any corruption,
// invalid key, or schema mismatch returns an error so callers fail closed.
func ParseShard(data []byte, expectedIndex int) (*ParsedShard, error) {
	rev, body, err := verifyShardDigest(data, expectedIndex)
	if err != nil {
		return nil, err
	}
	p := newShardParser(expectedIndex, rev, body, false)
	if err := p.parseBody(body); err != nil {
		return nil, fmt.Errorf("parse shard %d: %w", expectedIndex, err)
	}
	return p.parsedOut, nil
}

// CompileShard validates SHA-256 integrity, header metadata, public-key safety,
// and every record of a compact route shard ("routes-NN.dat"), compiling
// directly into a compact, pointer-free CompiledShard with zero raw-TSV heap
// retention and pre-built per-shard user lookup maps.
func CompileShard(data []byte, expectedIndex int) (*CompiledShard, error) {
	rev, body, err := verifyShardDigest(data, expectedIndex)
	if err != nil {
		return nil, err
	}
	p := newShardParser(expectedIndex, rev, body, true)
	if err := p.parseBody(body); err != nil {
		return nil, fmt.Errorf("parse shard %d: %w", expectedIndex, err)
	}
	return p.compiledOut, nil
}

type compiledHostKey struct {
	wire  []byte
	algos []string
}

type shardParser struct {
	expectedIndex int
	compact       bool

	// Compact usernames-only string slab (frees 100% of raw TSV body).
	userText string
	userOff  int

	// String interning tables (deduped across routes without pinning body).
	backendIntern map[string]string
	userIntern    map[string]string

	// Parsed shard tables (mode-specific maps populated only for active mode).
	cidrCache      map[string][]netip.Prefix
	cidrSetCache   map[string]CIDRSet
	backendTable   map[string]string
	cidrTable      map[string][]netip.Prefix
	cidrSetTable   map[string]CIDRSet
	keysets        map[string]map[string]struct{}
	compiledKeys   map[string]KeySet
	hostKeys       map[string]ssh.PublicKey
	compiledHosts  map[string]compiledHostKey
	policies       map[string]*ParsedAccessPolicy
	compiledPols   map[string]*CompiledAccessPolicy
	seenUsers      map[string]struct{}
	routeSlab      []ParsedRoute
	compiledSlab   []CompiledRoute
	userSliceSlab  []string
	userSliceOff   int
	routeSlabIndex int

	parsedOut   *ParsedShard
	compiledOut *CompiledShard
}

func prescanShardBody(body []byte) (routeCount, userCount int, userText string) {
	var userBuf []byte
	headerSeen := false
	rem := body
	for len(rem) > 0 {
		var rawLine []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			rawLine = rem[:nl]
			rem = rem[nl+1:]
		} else {
			rawLine = rem
			rem = nil
		}
		line := bytes.TrimSuffix(rawLine, []byte{'\r'})
		if len(line) == 0 {
			continue
		}
		if !headerSeen {
			headerSeen = true
			continue
		}
		if len(line) >= 2 && line[0] == 'R' && line[1] == '\t' {
			routeCount++
			afterTag := line[2:]
			if tab := bytes.IndexByte(afterTag, '\t'); tab > 0 {
				uCol := afterTag[:tab]
				userCount += 1 + bytes.Count(uCol, []byte{','})
				userBuf = append(userBuf, uCol...)
			}
		}
	}
	if len(userBuf) > 0 {
		userText = string(userBuf)
	}
	return routeCount, userCount, userText
}

func newShardParser(expectedIndex int, rev string, body []byte, compact bool) *shardParser {
	routeCount, userCount, userText := prescanShardBody(body)
	p := &shardParser{
		expectedIndex: expectedIndex,
		compact:       compact,
		userText:      userText,
		backendIntern: make(map[string]string, min(max(routeCount/4, 16), 256)),
		userIntern:    make(map[string]string, 16),
		backendTable:  make(map[string]string, 16),
	}
	if compact {
		p.cidrSetCache = make(map[string]CIDRSet, 16)
		p.cidrSetTable = make(map[string]CIDRSet, 16)
		p.compiledKeys = make(map[string]KeySet, 64)
		p.compiledHosts = make(map[string]compiledHostKey, 64)
		p.compiledPols = make(map[string]*CompiledAccessPolicy, 16)
		p.compiledSlab = make([]CompiledRoute, routeCount)
		p.compiledOut = &CompiledShard{
			Revision:     rev,
			ShardIndex:   expectedIndex,
			PrimaryUsers: make(map[string]*CompiledRoute, userCount),
		}
	} else {
		p.cidrCache = make(map[string][]netip.Prefix, 16)
		p.cidrTable = make(map[string][]netip.Prefix, 16)
		p.keysets = make(map[string]map[string]struct{}, 64)
		p.hostKeys = make(map[string]ssh.PublicKey, 64)
		p.policies = make(map[string]*ParsedAccessPolicy, 16)
		p.seenUsers = make(map[string]struct{}, userCount)
		p.routeSlab = make([]ParsedRoute, routeCount)
		p.userSliceSlab = make([]string, userCount)
		p.parsedOut = &ParsedShard{
			Revision:   rev,
			ShardIndex: expectedIndex,
			Routes:     make([]*ParsedRoute, 0, routeCount),
		}
	}
	return p
}

func splitTabCols(line []byte, out *[9][]byte) (int, bool) {
	n := 0
	rem := line
	for {
		if n >= len(out) {
			return 0, false
		}
		if tab := bytes.IndexByte(rem, '\t'); tab >= 0 {
			out[n] = rem[:tab]
			n++
			rem = rem[tab+1:]
			continue
		}
		out[n] = rem
		n++
		return n, true
	}
}

func (p *shardParser) parseBody(body []byte) error {
	headerParsed := false
	var cols [9][]byte
	rem := body
	for len(rem) > 0 {
		var rawLine []byte
		if nl := bytes.IndexByte(rem, '\n'); nl >= 0 {
			rawLine = rem[:nl]
			rem = rem[nl+1:]
		} else {
			rawLine = rem
			rem = nil
		}
		line := bytes.TrimSuffix(rawLine, []byte{'\r'})
		if len(line) == 0 {
			continue
		}
		nCols, ok := splitTabCols(line, &cols)
		if !ok {
			return errors.New("record has too many columns")
		}
		if !headerParsed {
			if err := p.parseHeader(cols[:nCols]); err != nil {
				return err
			}
			headerParsed = true
			continue
		}
		if err := p.parseRecord(cols[:nCols]); err != nil {
			return err
		}
	}
	if !headerParsed {
		return errors.New("missing shard header line")
	}
	return nil
}

func (p *shardParser) parseHeader(cols [][]byte) error {
	if p.expectedIndex == 0 {
		if len(cols) != 4 || string(cols[0]) != "G" {
			return errors.New("malformed shard 0 header line")
		}
		sc, err := parseBoundedIntBytes(cols[1], 1, MaxConfigShards)
		if err != nil {
			return fmt.Errorf("invalid shard count: %w", err)
		}
		if p.compact {
			allow, err := p.parseCIDRSetBytes(cols[2])
			if err != nil {
				return fmt.Errorf("invalid gateway allowedCIDRs: %w", err)
			}
			deny, err := p.parseCIDRSetBytes(cols[3])
			if err != nil {
				return fmt.Errorf("invalid gateway deniedCIDRs: %w", err)
			}
			p.compiledOut.ShardCount = sc
			p.compiledOut.GatewayAllowed = allow
			p.compiledOut.GatewayDenied = deny
			return nil
		}
		allow, err := p.parseCIDRCSVBytes(cols[2])
		if err != nil {
			return fmt.Errorf("invalid gateway allowedCIDRs: %w", err)
		}
		deny, err := p.parseCIDRCSVBytes(cols[3])
		if err != nil {
			return fmt.Errorf("invalid gateway deniedCIDRs: %w", err)
		}
		p.parsedOut.ShardCount = sc
		p.parsedOut.GatewayAllowed = allow
		p.parsedOut.GatewayDenied = deny
		return nil
	}
	if len(cols) != 3 || string(cols[0]) != "S" {
		return errors.New("malformed shard metadata header line")
	}
	sc, err := parseBoundedIntBytes(cols[1], 1, MaxConfigShards)
	if err != nil {
		return fmt.Errorf("invalid shard count: %w", err)
	}
	idx, err := parseBoundedIntBytes(cols[2], 0, sc-1)
	if err != nil || idx != p.expectedIndex {
		return fmt.Errorf("shard index mismatch (got %q, want %d)", string(cols[2]), p.expectedIndex)
	}
	if p.compact {
		p.compiledOut.ShardCount = sc
	} else {
		p.parsedOut.ShardCount = sc
	}
	return nil
}

func (p *shardParser) parseRecord(cols [][]byte) error {
	if len(cols[0]) != 1 {
		return fmt.Errorf("unexpected record tag %q", string(cols[0]))
	}
	switch cols[0][0] {
	case 'L':
		return p.parseRateLimitRecord(cols)
	case 'K':
		return p.parseKeysetRecord(cols)
	case 'H':
		return p.parseHostKeyRecord(cols)
	case 'B':
		return p.parseBackendRecord(cols)
	case 'C':
		return p.parseCIDRTableRecord(cols)
	case 'P':
		return p.parsePolicyRecord(cols)
	case 'R':
		return p.parseRouteRecord(cols)
	default:
		return fmt.Errorf("unexpected record tag %q", string(cols[0]))
	}
}

func (p *shardParser) parseRateLimitRecord(cols [][]byte) error {
	hasRL := (p.compact && p.compiledOut.RateLimit != nil) || (!p.compact && p.parsedOut.RateLimit != nil)
	if p.expectedIndex != 0 || hasRL || len(cols) != 5 {
		return errors.New("malformed rate limit line")
	}
	maxConn, err := parseBoundedIntBytes(cols[1], 1, maxRateLimitConnections)
	if err != nil {
		return fmt.Errorf("invalid rate limit maxConnections: %w", err)
	}
	winSec, err := parseBoundedIntBytes(cols[2], 1, maxRateLimitWindowSec)
	if err != nil {
		return fmt.Errorf("invalid rate limit window: %w", err)
	}
	maxIPs, err := parseBoundedIntBytes(cols[3], 1, maxRateLimitTrackedIPs)
	if err != nil {
		return fmt.Errorf("invalid rate limit maxTrackedIPs: %w", err)
	}
	if p.compact {
		ignore, err := p.parseCIDRSetBytes(cols[4])
		if err != nil {
			return fmt.Errorf("invalid rate limit ignoreCIDRs: %w", err)
		}
		p.compiledOut.RateLimit = &CompiledRateLimit{
			MaxConnections: maxConn,
			WindowSeconds:  winSec,
			MaxTrackedIPs:  maxIPs,
			IgnoreCIDRs:    ignore,
		}
		return nil
	}
	ignore, err := p.parseCIDRCSVBytes(cols[4])
	if err != nil {
		return fmt.Errorf("invalid rate limit ignoreCIDRs: %w", err)
	}
	p.parsedOut.RateLimit = &ParsedRateLimit{
		MaxConnections: maxConn,
		WindowSeconds:  winSec,
		MaxTrackedIPs:  maxIPs,
		IgnoreCIDRs:    ignore,
	}
	return nil
}

func (p *shardParser) parseKeysetRecord(cols [][]byte) error {
	if len(cols) != 3 || len(cols[1]) == 0 || len(cols[2]) == 0 {
		return errors.New("malformed keyset line")
	}
	id := string(cols[1])
	if p.compact {
		if _, dup := p.compiledKeys[id]; dup {
			return fmt.Errorf("duplicate keyset id %q", id)
		}
	} else {
		if _, dup := p.keysets[id]; dup {
			return fmt.Errorf("duplicate keyset id %q", id)
		}
	}

	keyCount := 1 + bytes.Count(cols[2], []byte{','})
	if keyCount > MaxAuthorizedKeysPerRule {
		return fmt.Errorf("keyset %q exceeds maximum of %d keys", id, MaxAuthorizedKeysPerRule)
	}

	var digests [][32]byte
	var wireMap map[string]struct{}
	if p.compact {
		digests = make([][32]byte, 0, keyCount)
	} else {
		wireMap = make(map[string]struct{}, keyCount)
	}

	var decBuf [1536]byte
	rem := cols[2]
	for {
		var tok []byte
		comma := bytes.IndexByte(rem, ',')
		if comma >= 0 {
			tok = rem[:comma]
			rem = rem[comma+1:]
		} else {
			tok = rem
			rem = nil
		}
		if len(tok) == 0 {
			return errors.New("empty key in keyset line")
		}
		raw, err := decodeBase64WireKey(tok, decBuf[:])
		if err != nil {
			return errors.New("invalid base64 wire key in keyset line")
		}
		dig, err := validateWireKeyCached(raw)
		if err != nil {
			return fmt.Errorf("invalid public key in keyset %q: %w", id, err)
		}
		if p.compact {
			digests = append(digests, dig)
		} else {
			wireMap[string(raw)] = struct{}{}
		}
		if comma < 0 {
			break
		}
	}

	if p.compact {
		p.compiledKeys[id] = NewKeySetFromDigests(digests)
	} else {
		p.keysets[id] = wireMap
	}
	return nil
}

func decodeBase64WireKey(tok, scratch []byte) ([]byte, error) {
	maxLen := base64.StdEncoding.DecodedLen(len(tok))
	dst := scratch
	if maxLen > len(dst) {
		dst = make([]byte, maxLen)
	}
	n, err := base64.StdEncoding.Decode(dst, tok)
	if err != nil || n == 0 {
		return nil, errors.New("invalid base64")
	}
	return dst[:n], nil
}

func (p *shardParser) parseHostKeyRecord(cols [][]byte) error {
	if len(cols) != 3 || len(cols[1]) == 0 || len(cols[2]) == 0 {
		return errors.New("malformed hostkey line")
	}
	id := string(cols[1])
	if p.compact {
		if _, dup := p.compiledHosts[id]; dup {
			return fmt.Errorf("duplicate hostkey id %q", id)
		}
	} else {
		if _, dup := p.hostKeys[id]; dup {
			return fmt.Errorf("duplicate hostkey id %q", id)
		}
	}
	pub, err := ParsePublicKey(string(cols[2]))
	if err != nil {
		return fmt.Errorf("invalid hostkey line: %w", err)
	}
	if p.compact {
		p.compiledHosts[id] = compiledHostKey{
			wire:  pub.Marshal(),
			algos: HostKeyAlgorithmsFor(pub.Type()),
		}
	} else {
		p.hostKeys[id] = pub
	}
	return nil
}

func (p *shardParser) parseBackendRecord(cols [][]byte) error {
	if len(cols) != 3 || len(cols[1]) == 0 || len(cols[2]) == 0 {
		return errors.New("malformed backend line")
	}
	id := string(cols[1])
	if _, dup := p.backendTable[id]; dup {
		return fmt.Errorf("duplicate backend id %q", id)
	}
	backend := p.internBackend(cols[2])
	if !isValidBackendAddr(backend) {
		return fmt.Errorf("invalid backend address %q", backend)
	}
	p.backendTable[id] = backend
	return nil
}

func (p *shardParser) parseCIDRTableRecord(cols [][]byte) error {
	if len(cols) != 3 || len(cols[1]) == 0 || len(cols[2]) == 0 {
		return errors.New("malformed CIDR table line")
	}
	id := string(cols[1])
	if p.compact {
		if _, dup := p.cidrSetTable[id]; dup {
			return fmt.Errorf("duplicate CIDR table id %q", id)
		}
		cs, err := p.parseCIDRSetBytes(cols[2])
		if err != nil {
			return fmt.Errorf("invalid CIDR table entry %q: %w", id, err)
		}
		p.cidrSetTable[id] = cs
		return nil
	}
	if _, dup := p.cidrTable[id]; dup {
		return fmt.Errorf("duplicate CIDR table id %q", id)
	}
	pfxs, err := p.parseCIDRCSVBytes(cols[2])
	if err != nil {
		return fmt.Errorf("invalid CIDR table entry %q: %w", id, err)
	}
	p.cidrTable[id] = pfxs
	return nil
}

func (p *shardParser) parsePolicyRecord(cols [][]byte) error {
	if len(cols) != 4 || len(cols[1]) == 0 {
		return errors.New("malformed policy line")
	}
	id := string(cols[1])
	denyAll := string(cols[2]) == policyDenyAllToken

	if p.compact {
		if _, dup := p.compiledPols[id]; dup {
			return fmt.Errorf("duplicate policy id %q", id)
		}
		var allow CIDRSet
		var err error
		if !denyAll {
			allow, err = p.parseCIDRSetBytes(cols[2])
			if err != nil {
				return fmt.Errorf("invalid policy allow CIDRs: %w", err)
			}
		}
		deny, err := p.parseCIDRSetBytes(cols[3])
		if err != nil {
			return fmt.Errorf("invalid policy deny CIDRs: %w", err)
		}
		p.compiledPols[id] = &CompiledAccessPolicy{
			DenyAll: denyAll,
			Allow:   allow,
			Deny:    deny,
		}
		return nil
	}

	if _, dup := p.policies[id]; dup {
		return fmt.Errorf("duplicate policy id %q", id)
	}
	var allow []netip.Prefix
	var err error
	if !denyAll {
		allow, err = p.parseCIDRCSVBytes(cols[2])
		if err != nil {
			return fmt.Errorf("invalid policy allow CIDRs: %w", err)
		}
	}
	deny, err := p.parseCIDRCSVBytes(cols[3])
	if err != nil {
		return fmt.Errorf("invalid policy deny CIDRs: %w", err)
	}
	p.policies[id] = &ParsedAccessPolicy{
		DenyAll: denyAll,
		Allow:   allow,
		Deny:    deny,
	}
	return nil
}

func (p *shardParser) resolveBackendCol(col []byte) (string, error) {
	if len(col) > 0 && col[0] == '@' {
		refID := col[1:]
		backend, ok := p.backendTable[string(refID)]
		if !ok {
			return "", fmt.Errorf("route references unknown backend %q", string(refID))
		}
		return backend, nil
	}
	backend := p.internBackend(col)
	if !isValidBackendAddr(backend) {
		return "", fmt.Errorf("invalid backend address %q", backend)
	}
	return backend, nil
}

func (p *shardParser) internBackend(col []byte) string {
	if s, ok := p.backendIntern[string(col)]; ok {
		return s
	}
	s := string(col)
	p.backendIntern[s] = s
	return s
}

func (p *shardParser) internUser(col []byte) string {
	if s, ok := p.userIntern[string(col)]; ok {
		return s
	}
	s := string(col)
	p.userIntern[s] = s
	return s
}

func (p *shardParser) consumeUsersCol(col []byte) string {
	n := len(col)
	if p.userOff+n <= len(p.userText) {
		s := p.userText[p.userOff : p.userOff+n]
		p.userOff += n
		return s
	}
	return string(col)
}

func (p *shardParser) parseRouteRecord(cols [][]byte) error {
	if (len(cols) != 8 && len(cols) != 9) || len(cols[1]) == 0 || len(cols[2]) == 0 || len(cols[3]) == 0 {
		return errors.New("malformed route line")
	}
	backend, err := p.resolveBackendCol(cols[2])
	if err != nil {
		return err
	}
	backendUser := p.internUser(cols[3])
	if !IsValidUsername(backendUser) {
		return fmt.Errorf("invalid backend username %q in route line", backendUser)
	}
	if p.compact {
		return p.parseCompactRouteRecord(cols, backend, backendUser)
	}
	return p.parseParsedRouteRecord(cols, backend, backendUser)
}

func (p *shardParser) parseCompactRouteRecord(cols [][]byte, backend, backendUser string) error {
	ks, ok := p.compiledKeys[string(cols[4])]
	if !ok {
		return fmt.Errorf("route references unknown keyset %q", string(cols[4]))
	}
	hk, ok := p.compiledHosts[string(cols[5])]
	if !ok {
		return fmt.Errorf("route references unknown hostkey %q", string(cols[5]))
	}
	allow, err := p.resolveCIDRSetCol(cols[6])
	if err != nil {
		return fmt.Errorf("invalid route allowedCIDRs: %w", err)
	}
	deny, err := p.resolveCIDRSetCol(cols[7])
	if err != nil {
		return fmt.Errorf("invalid route deniedCIDRs: %w", err)
	}
	var pols []*CompiledAccessPolicy
	denyAll := false
	if len(cols) == 9 {
		pols, err = resolvePolicyIDs(cols[8], p.compiledPols)
		if err != nil {
			return err
		}
		for _, pol := range pols {
			if pol.DenyAll {
				denyAll = true
				break
			}
		}
	}

	var routePtr *CompiledRoute
	if p.routeSlabIndex < len(p.compiledSlab) {
		routePtr = &p.compiledSlab[p.routeSlabIndex]
		p.routeSlabIndex++
	} else {
		routePtr = &CompiledRoute{}
	}
	*routePtr = CompiledRoute{
		Backend:        backend,
		BackendUser:    backendUser,
		Keys:           ks,
		HostKeyWire:    hk.wire,
		HostKeyAlgos:   hk.algos,
		AllowCIDRs:     allow,
		DenyCIDRs:      deny,
		AccessPolicies: pols,
		DenyAll:        denyAll,
	}

	uStr := p.consumeUsersCol(cols[1])
	shardCount := p.compiledOut.ShardCount
	for u := range strings.SplitSeq(uStr, ",") {
		if !IsValidUsername(u) {
			return fmt.Errorf("invalid username %q in route line", u)
		}
		if _, dup := p.compiledOut.PrimaryUsers[u]; dup {
			return fmt.Errorf(errFmtDuplicateUsername, u)
		}
		if p.compiledOut.CrossShardUsers != nil {
			if _, dup := p.compiledOut.CrossShardUsers[u]; dup {
				return fmt.Errorf(errFmtDuplicateUsername, u)
			}
		}
		if ShardIndexForKey(u, shardCount) == p.expectedIndex {
			p.compiledOut.PrimaryUsers[u] = routePtr
		} else {
			if p.compiledOut.CrossShardUsers == nil {
				p.compiledOut.CrossShardUsers = make(map[string]*CompiledRoute, 8)
			}
			p.compiledOut.CrossShardUsers[u] = routePtr
		}
		p.compiledOut.UserCount++
	}
	p.compiledOut.RouteCount++
	return nil
}

func (p *shardParser) parseParsedRouteRecord(cols [][]byte, backend, backendUser string) error {
	ks, ok := p.keysets[string(cols[4])]
	if !ok {
		return fmt.Errorf("route references unknown keyset %q", string(cols[4]))
	}
	hk, ok := p.hostKeys[string(cols[5])]
	if !ok {
		return fmt.Errorf("route references unknown hostkey %q", string(cols[5]))
	}
	allow, err := p.resolveCIDRCSVCol(cols[6])
	if err != nil {
		return fmt.Errorf("invalid route allowedCIDRs: %w", err)
	}
	deny, err := p.resolveCIDRCSVCol(cols[7])
	if err != nil {
		return fmt.Errorf("invalid route deniedCIDRs: %w", err)
	}
	var pols []*ParsedAccessPolicy
	if len(cols) == 9 {
		pols, err = resolvePolicyIDs(cols[8], p.policies)
		if err != nil {
			return err
		}
	}

	uStr := p.consumeUsersCol(cols[1])
	uCount := 1 + strings.Count(uStr, ",")
	var users []string
	if p.userSliceOff+uCount <= len(p.userSliceSlab) {
		users = p.userSliceSlab[p.userSliceOff : p.userSliceOff : p.userSliceOff+uCount]
		p.userSliceOff += uCount
	} else {
		users = make([]string, 0, uCount)
	}
	for u := range strings.SplitSeq(uStr, ",") {
		if !IsValidUsername(u) {
			return fmt.Errorf("invalid username %q in route line", u)
		}
		if _, dup := p.seenUsers[u]; dup {
			return fmt.Errorf(errFmtDuplicateUsername, u)
		}
		p.seenUsers[u] = struct{}{}
		users = append(users, u)
	}

	var routePtr *ParsedRoute
	if p.routeSlabIndex < len(p.routeSlab) {
		routePtr = &p.routeSlab[p.routeSlabIndex]
		p.routeSlabIndex++
	} else {
		routePtr = &ParsedRoute{}
	}
	*routePtr = ParsedRoute{
		Usernames:      users,
		Backend:        backend,
		BackendUser:    backendUser,
		WireKeys:       ks,
		HostKey:        hk,
		AllowedCIDRs:   allow,
		DeniedCIDRs:    deny,
		AccessPolicies: pols,
	}
	p.parsedOut.Routes = append(p.parsedOut.Routes, routePtr)
	return nil
}

func resolvePolicyIDs[T any](col []byte, table map[string]T) ([]T, error) {
	if len(col) == 0 {
		return nil, errors.New("malformed route policy list")
	}
	count := 1 + bytes.Count(col, []byte{','})
	pols := make([]T, 0, count)
	rem := col
	for {
		var tok []byte
		comma := bytes.IndexByte(rem, ',')
		if comma >= 0 {
			tok = rem[:comma]
			rem = rem[comma+1:]
		} else {
			tok = rem
			rem = nil
		}
		pol, exists := table[string(tok)]
		if !exists {
			return nil, fmt.Errorf("route references unknown policy %q", string(tok))
		}
		pols = append(pols, pol)
		if comma < 0 {
			break
		}
	}
	return pols, nil
}

func (p *shardParser) resolveCIDRSetCol(col []byte) (CIDRSet, error) {
	if len(col) == 0 {
		return CIDRSet{}, nil
	}
	if col[0] == '@' {
		refID := col[1:]
		cs, ok := p.cidrSetTable[string(refID)]
		if !ok {
			return CIDRSet{}, fmt.Errorf("route references unknown CIDR table %q", string(refID))
		}
		return cs, nil
	}
	return p.parseCIDRSetBytes(col)
}

func (p *shardParser) resolveCIDRCSVCol(col []byte) ([]netip.Prefix, error) {
	if len(col) == 0 {
		return nil, nil
	}
	if col[0] == '@' {
		refID := col[1:]
		pfxs, ok := p.cidrTable[string(refID)]
		if !ok {
			return nil, fmt.Errorf("route references unknown CIDR table %q", string(refID))
		}
		return pfxs, nil
	}
	return p.parseCIDRCSVBytes(col)
}

func (p *shardParser) parseCIDRSetBytes(csv []byte) (CIDRSet, error) {
	if len(csv) == 0 {
		return CIDRSet{}, nil
	}
	if cached, ok := p.cidrSetCache[string(csv)]; ok {
		return cached, nil
	}
	pfxs, err := parseCIDRListBytes(csv)
	if err != nil {
		return CIDRSet{}, err
	}
	cs := NewCIDRSet(pfxs)
	p.cidrSetCache[string(csv)] = cs
	return cs, nil
}

func (p *shardParser) parseCIDRCSVBytes(csv []byte) ([]netip.Prefix, error) {
	if len(csv) == 0 {
		return nil, nil
	}
	if cached, ok := p.cidrCache[string(csv)]; ok {
		return cached, nil
	}
	out, err := parseCIDRListBytes(csv)
	if err != nil {
		return nil, err
	}
	p.cidrCache[string(csv)] = out
	return out, nil
}

func parseCIDRListBytes(csv []byte) ([]netip.Prefix, error) {
	count := 1 + bytes.Count(csv, []byte{','})
	out := make([]netip.Prefix, 0, count)
	rem := csv
	for {
		var tok []byte
		comma := bytes.IndexByte(rem, ',')
		if comma >= 0 {
			tok = rem[:comma]
			rem = rem[comma+1:]
		} else {
			tok = rem
			rem = nil
		}
		if len(tok) == 0 {
			return nil, errors.New("empty CIDR entry")
		}
		pfx, err := netip.ParsePrefix(string(tok))
		if err != nil {
			return nil, fmt.Errorf("invalid CIDR %q: %w", string(tok), err)
		}
		if pfx.Addr().Is4In6() {
			if pfx.Bits() < 96 {
				return nil, fmt.Errorf("invalid IPv4-mapped CIDR %q", string(tok))
			}
			pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
		}
		out = append(out, pfx.Masked())
		if comma < 0 {
			break
		}
	}
	return out, nil
}

func parseBoundedIntBytes(b []byte, minVal, maxVal int) (int, error) {
	if len(b) == 0 {
		return 0, errors.New("empty integer")
	}
	v := 0
	for _, c := range b {
		if c < '0' || c > '9' {
			return 0, fmt.Errorf("non-digit character in %q", string(b))
		}
		v = v*10 + int(c-'0')
		if v > maxVal {
			return 0, fmt.Errorf("value %q out of range [%d,%d]", string(b), minVal, maxVal)
		}
	}
	if v < minVal {
		return 0, fmt.Errorf("value %q out of range [%d,%d]", string(b), minVal, maxVal)
	}
	return v, nil
}
