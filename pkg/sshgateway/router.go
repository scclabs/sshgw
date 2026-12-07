package sshgateway

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// RouterScriptFileName is the filename of the primary pure-publickey Lua router
// script mounted from shard 0's ConfigMap.
const RouterScriptFileName = "router.lua"

// RouteShardFileName returns the compact route-table filename for shard index
// (e.g. "routes-00.dat" .. "routes-31.dat").
func RouteShardFileName(index int) string {
	if index < 0 {
		index = 0
	}
	return fmt.Sprintf("routes-%02d.dat", index)
}

// LuaRouteEntry describes one accepted SSHRoute rule for compact serialization
// to the primary sshpiper Lua router plugin.
type LuaRouteEntry struct {
	Usernames      []string
	Backend        string
	BackendUser    string
	WireKeysHex    []string
	KnownHostsLine string
	AllowedCIDRs   []string
	DeniedCIDRs    []string
	AccessPolicies []AccessPolicy
}

// LuaShardOptions holds shard-0 gateway-level CIDR ACLs and optional per-IP
// connection rate-limiting serialized into routes-00.dat.
type LuaShardOptions struct {
	GatewayAllowedCIDRs []string
	GatewayDeniedCIDRs  []string
	GatewayRateLimit    *RateLimit
}

// LuaShardKey returns the deterministic sharding key for a LuaRouteEntry.
func LuaShardKey(e LuaRouteEntry) string {
	if len(e.Usernames) > 0 {
		return e.Usernames[0]
	}
	return ""
}

const luaPolicyDenyAllToken = "NONE"

type luaPolicyRow struct {
	allowToken string
	denyCSV    string
}

type luaRouteRow struct {
	usernamesCSV string
	backend      string
	backendUser  string
	keysetID     int
	hostKeyID    int
	allowCSV     string
	denyCSV      string
	policyIDsCSV string
}

// MarshalLuaShard encodes a single compact shard ("routes-NN.dat") for the Lua
// router plugin. Line 1 is the 64-char lowercase SHA-256 hex digest of lines
// 2+. Shard 0 emits a header line "G\t<gwAllow>\t<gwDeny>\t<shardCount>" before
// deduplicated keyset ("K"), hostkey ("H"), policy ("P"), and route ("R") records.
func MarshalLuaShard(
	shardIndex, shardCount int,
	gatewayAllowed, gatewayDenied []string,
	entries []LuaRouteEntry,
) ([]byte, error) {
	return MarshalLuaShardWithOptions(shardIndex, shardCount, LuaShardOptions{
		GatewayAllowedCIDRs: gatewayAllowed,
		GatewayDeniedCIDRs:  gatewayDenied,
	}, entries)
}

// MarshalLuaShardWithOptions encodes a single compact shard ("routes-NN.dat")
// including optional shard-0 gateway rate-limit ("L") metadata and per-shard
// deduplicated access-policy ("P") records.
func MarshalLuaShardWithOptions(
	shardIndex, shardCount int,
	opts LuaShardOptions,
	entries []LuaRouteEntry,
) ([]byte, error) {
	if shardCount < 1 || shardCount > MaxConfigShards {
		return nil, fmt.Errorf("marshal lua shard: invalid shardCount %d", shardCount)
	}
	if shardIndex < 0 || shardIndex >= shardCount {
		return nil, fmt.Errorf("marshal lua shard: invalid shardIndex %d for shardCount %d", shardIndex, shardCount)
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
		rateLimitLine, err = formatLuaRateLimitLine(opts.GatewayRateLimit)
		if err != nil {
			return nil, err
		}
	}

	keysets, hostKeys, policies, rows, err := prepareLuaShardRecords(entries)
	if err != nil {
		return nil, err
	}

	var body strings.Builder
	body.Grow(estimatePreparedLuaShardBytes(
		shardIndex, gwAllowCSV, gwDenyCSV, rateLimitLine, keysets, hostKeys, policies, rows,
	))

	if shardIndex == 0 {
		body.WriteString("G\t")
		body.WriteString(gwAllowCSV)
		body.WriteByte('\t')
		body.WriteString(gwDenyCSV)
		body.WriteByte('\t')
		body.WriteString(strconv.Itoa(shardCount))
		body.WriteByte('\n')
		if rateLimitLine != "" {
			body.WriteString(rateLimitLine)
			body.WriteByte('\n')
		}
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

func formatLuaRateLimitLine(rl *RateLimit) (string, error) {
	if rl == nil || rl.MaxConnections <= 0 {
		return "", nil
	}
	if rl.WindowSeconds <= 0 {
		return "", fmt.Errorf("marshal lua shard: invalid rateLimit windowSeconds %d", rl.WindowSeconds)
	}
	maxIPs := rl.MaxTrackedIPs
	if maxIPs <= 0 {
		maxIPs = DefaultRateLimitMaxTrackedIPs
	}
	ignoreCIDRs, err := ParseIPOrCIDRToCIDRList(rl.IgnoreCIDRs)
	if err != nil {
		return "", fmt.Errorf("marshal lua shard: invalid rateLimit ignoreCIDRs: %w", err)
	}
	ignoreCSV, err := joinCleanCSV(ignoreCIDRs, "rateLimit ignoreCIDR")
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("L\t%d\t%d\t%d\t%s", rl.MaxConnections, rl.WindowSeconds, maxIPs, ignoreCSV), nil
}

func prepareLuaShardRecords(
	entries []LuaRouteEntry,
) ([]string, []string, []luaPolicyRow, []luaRouteRow, error) {
	if len(entries) == 0 {
		return nil, nil, nil, nil, nil
	}
	keysetMap := make(map[string]int, min(len(entries), 256))
	hostKeyMap := make(map[string]int, min(len(entries), 256))
	policyMap := make(map[string]int, 16)
	keysets := make([]string, 0, min(len(entries), 256))
	hostKeys := make([]string, 0, min(len(entries), 256))
	var policies []luaPolicyRow
	rows := make([]luaRouteRow, 0, len(entries))

	for i := range entries {
		e := &entries[i]
		if len(e.Usernames) == 0 {
			return nil, nil, nil, nil, errors.New("marshal lua shard: route entry has no usernames")
		}
		usersCSV, err := joinCleanCSV(e.Usernames, "username")
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if e.Backend == "" || hasForbiddenTSVChars(e.Backend) {
			return nil, nil, nil, nil, fmt.Errorf("marshal lua shard: invalid backend %q", e.Backend)
		}
		if e.BackendUser == "" || hasForbiddenTSVChars(e.BackendUser) {
			return nil, nil, nil, nil, fmt.Errorf("marshal lua shard: invalid backendUser %q", e.BackendUser)
		}
		if len(e.WireKeysHex) == 0 {
			return nil, nil, nil, nil, errors.New("marshal lua shard: route entry has no wire keys")
		}
		ksVal, err := joinWireKeysHex(e.WireKeysHex)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if e.KnownHostsLine == "" || hasForbiddenTSVChars(e.KnownHostsLine) {
			return nil, nil, nil, nil, fmt.Errorf("marshal lua shard: invalid knownHostsLine %q", e.KnownHostsLine)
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
		hid, ok := hostKeyMap[e.KnownHostsLine]
		if !ok {
			hid = len(hostKeys)
			hostKeyMap[e.KnownHostsLine] = hid
			hostKeys = append(hostKeys, e.KnownHostsLine)
		}
		rows = append(rows, luaRouteRow{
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
	policies []luaPolicyRow,
) (string, []luaPolicyRow, error) {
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
			allowToken = luaPolicyDenyAllToken
		} else {
			var err error
			allowToken, err = joinCleanCSV(p.AllowedCIDRs, "policy allowedCIDR")
			if err != nil {
				return "", nil, err
			}
			if allowToken == luaPolicyDenyAllToken {
				return "", nil, errors.New("marshal lua shard: invalid policy allowedCIDR NONE")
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
			policies = append(policies, luaPolicyRow{allowToken: allowToken, denyCSV: denyCSV})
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

func estimatePreparedLuaShardBytes(
	shardIndex int,
	gwAllowCSV, gwDenyCSV, rateLimitLine string,
	keysets, hostKeys []string,
	policies []luaPolicyRow,
	rows []luaRouteRow,
) int {
	n := 0
	if shardIndex == 0 {
		n += 16 + len(gwAllowCSV) + len(gwDenyCSV)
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
			return "", fmt.Errorf("marshal lua shard: invalid %s %q", field, item)
		}
	}
	if len(items) == 1 {
		return items[0], nil
	}
	return strings.Join(items, ","), nil
}

func joinWireKeysHex(keys []string) (string, error) {
	for _, k := range keys {
		if !isValidLowerHexKey(k) {
			return "", fmt.Errorf("marshal lua shard: invalid wire key hex %q", k)
		}
	}
	if len(keys) == 1 {
		return keys[0], nil
	}
	return strings.Join(keys, ","), nil
}

func isValidLowerHexKey(s string) bool {
	if len(s) == 0 || len(s)%2 != 0 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// MarshalLuaSharded hash-partitions plan.LuaRoutes into a power-of-two number
// of compact shards (1..MaxConfigShards), each at most maxShardBytes bytes.
// When plan.LuaRoutes is empty, a single shard 0 ("routes-00.dat") carrying the
// gateway header line (and optional rate-limit line) is still emitted.
func MarshalLuaSharded(plan Plan, maxShardBytes int) ([]ConfigShard, error) {
	if maxShardBytes <= 0 {
		maxShardBytes = DefaultMaxShardBytes
	}
	opts := LuaShardOptions{
		GatewayAllowedCIDRs: plan.GatewayAllowedCIDRs,
		GatewayDeniedCIDRs:  plan.GatewayDeniedCIDRs,
		GatewayRateLimit:    plan.GatewayRateLimit,
	}
	entries := plan.LuaRoutes
	if len(entries) == 0 {
		data, err := MarshalLuaShardWithOptions(0, 1, opts, nil)
		if err != nil {
			return nil, err
		}
		if len(data) > maxShardBytes {
			return nil, fmt.Errorf(
				"%w: empty lua shard (%d bytes) exceeds %d-byte limit",
				ErrConfigTooLarge, len(data), maxShardBytes,
			)
		}
		return []ConfigShard{{
			Index:    0,
			FileName: RouteShardFileName(0),
			Data:     data,
		}}, nil
	}

	estTotal := estimateLuaRouteEntriesBytes(entries, opts)
	shardCount := 1
	for shardCount < MaxConfigShards && estTotal > shardCount*maxShardBytes {
		shardCount *= 2
	}

	for {
		shards, overflow, err := tryMarshalLuaShards(plan, opts, shardCount, maxShardBytes)
		if err != nil {
			return nil, err
		}
		if !overflow {
			return shards, nil
		}
		if shardCount >= MaxConfigShards {
			return nil, fmt.Errorf(
				"%w: lua route config exceeds %d-byte shard limit at maximum %d shards",
				ErrConfigTooLarge, maxShardBytes, MaxConfigShards,
			)
		}
		shardCount *= 2
	}
}

func tryMarshalLuaShards(
	plan Plan,
	opts LuaShardOptions,
	shardCount, maxShardBytes int,
) ([]ConfigShard, bool, error) {
	buckets := make([][]LuaRouteEntry, shardCount)
	perCap := max(len(plan.LuaRoutes)/shardCount+4, 4)
	for i := range buckets {
		buckets[i] = make([]LuaRouteEntry, 0, perCap)
	}
	for i := range plan.LuaRoutes {
		idx := ShardIndexForKey(LuaShardKey(plan.LuaRoutes[i]), shardCount)
		buckets[idx] = append(buckets[idx], plan.LuaRoutes[i])
	}

	shards := make([]ConfigShard, shardCount)
	for i := range shardCount {
		var shardOpts LuaShardOptions
		if i == 0 {
			shardOpts = opts
		}
		data, err := MarshalLuaShardWithOptions(i, shardCount, shardOpts, buckets[i])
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

func estimateLuaRouteEntriesBytes(entries []LuaRouteEntry, opts LuaShardOptions) int {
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
	// Deduplicate keyset/hostkey/policy lengths across entries for a tight estimate.
	seenKeys := make(map[string]struct{}, min(len(entries), 128))
	seenHosts := make(map[string]struct{}, min(len(entries), 128))
	seenPolicies := make(map[string]struct{}, 16)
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
		if len(e.WireKeysHex) > 0 {
			first := e.WireKeysHex[0]
			if _, ok := seenKeys[first]; !ok {
				seenKeys[first] = struct{}{}
				for _, k := range e.WireKeysHex {
					total += len(k) + 1
				}
				total += 12
			}
		}
		if _, ok := seenHosts[e.KnownHostsLine]; !ok {
			seenHosts[e.KnownHostsLine] = struct{}{}
			total += 12 + len(e.KnownHostsLine)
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

// RouterLuaScript returns a self-contained pure-Lua-5.1 / gopher-lua primary
// router script for sshpiperd's /sshpiperd/plugins/lua plugin. It defines ONLY
// sshpiper_on_new_connection, sshpiper_on_next_auth_methods (always returning
// {"publickey"}), and sshpiper_on_publickey, enforcing gateway and per-route
// IPv4/IPv6 CIDR ACLs, O(1) username + raw SSH wire public key lookup, per-shard
// incremental 1s hot-reload, and 5s identity key hot-reload.
func RouterLuaScript(configDir, identityPath string) string {
	dir := configDir
	if len(dir) > 1 {
		dir = strings.TrimRight(dir, "/")
		if dir == "" {
			dir = "/"
		}
	}
	var b strings.Builder
	b.Grow(len(routerLuaScriptBody) + len(dir) + len(identityPath) + 96)
	b.WriteString("local CONFIG_DIR = ")
	writeLuaQuotedString(&b, dir)
	b.WriteString("\nlocal IDENTITY_PATH = ")
	writeLuaQuotedString(&b, identityPath)
	b.WriteByte('\n')
	b.WriteString(routerLuaScriptBody)
	return b.String()
}

func writeLuaQuotedString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for i := range len(s) {
		c := s[i]
		switch c {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if c < 0x20 || c >= 0x7f {
				fmt.Fprintf(b, `\%03d`, c)
			} else {
				b.WriteByte(c)
			}
		}
	}
	b.WriteByte('"')
}

const routerLuaScriptBody = `local MAX_SHARDS = 32
local IDENTITY_TTL = 5

local POW2 = {}
do
  local v = 1
  for i = 0, 32 do
    POW2[i] = v
    v = v * 2
  end
end

local state = {
  checked_at = -1,
  shard_count = 0,
  shard_revs = {},
  shard_users = {},
  users = {},
  gw_allow = nil,
  gw_deny = nil,
  gw_rate = nil,
  gw_rate_sig = "",
  rl_buckets = {},
  rl_count = 0,
  host_ip_loaded = false,
  host_ip_fam = nil,
  host_ip_val = nil,
  load_err = "route config not loaded",
  id_checked_at = -1,
  identity_pem = nil,
  identity_err = "identity key not loaded",
}

local function shard_path(idx)
  return string.format("%s/routes-%02d.dat", CONFIG_DIR, idx)
end

local function strip_cr(line)
  if line and line:sub(-1) == "\r" then
    return line:sub(1, -2)
  end
  return line
end

local function split_tabs_into(s, out)
  local n = 0
  local pos = 1
  while true do
    local idx = s:find("\t", pos, true)
    n = n + 1
    if not idx then
      out[n] = s:sub(pos)
      break
    end
    out[n] = s:sub(pos, idx - 1)
    pos = idx + 1
  end
  return n
end

local function decode_hex(hex_str)
  if type(hex_str) ~= "string" or #hex_str == 0 or (#hex_str % 2) ~= 0 then
    return nil
  end
  if not hex_str:match("^%x+$") then
    return nil
  end
  local raw = hex_str:gsub("%x%x", function(h)
    return string.char(tonumber(h, 16))
  end)
  if #raw ~= (#hex_str / 2) then
    return nil
  end
  return raw
end

local function extract_ip(addr)
  if type(addr) ~= "string" or addr == "" then
    return nil
  end
  local ip
  if addr:sub(1, 1) == "[" then
    local rest
    ip, rest = addr:match("^%[([^%]]+)%](.*)$")
    if not ip or (rest ~= "" and not rest:match("^:%d+$")) then
      return nil
    end
  else
    local first = addr:find(":", 1, true)
    if first then
      if addr:find(":", first + 1, true) then
        ip = addr
      else
        local port = addr:sub(first + 1)
        if not port:match("^%d+$") then
          return nil
        end
        ip = addr:sub(1, first - 1)
      end
    else
      ip = addr
    end
  end
  local pct = ip:find("%", 1, true)
  if pct then
    ip = ip:sub(1, pct - 1)
  end
  if ip == "" then
    return nil
  end
  return ip
end

local function parse_ipv4(s)
  local a, b, c, d = s:match("^(%d+)%.(%d+)%.(%d+)%.(%d+)$")
  if not a then
    return nil
  end
  a, b, c, d = tonumber(a), tonumber(b), tonumber(c), tonumber(d)
  if a > 255 or b > 255 or c > 255 or d > 255 then
    return nil
  end
  return ((a * 256 + b) * 256 + c) * 256 + d
end

local function parse_ipv6_part(part, out)
  if part == "" then
    return true
  end
  local pos = 1
  local len = #part
  while pos <= len do
    local colon = part:find(":", pos, true)
    local tok
    if colon then
      tok = part:sub(pos, colon - 1)
      pos = colon + 1
      if pos > len then
        return false
      end
    else
      tok = part:sub(pos)
      pos = len + 1
    end
    if tok == "" then
      return false
    end
    if tok:find(".", 1, true) then
      if pos <= len then
        return false
      end
      local v4 = parse_ipv4(tok)
      if not v4 then
        return false
      end
      local hi = math.floor(v4 / 65536)
      out[#out + 1] = hi
      out[#out + 1] = v4 - hi * 65536
      return true
    end
    if #tok > 4 or not tok:match("^%x+$") then
      return false
    end
    out[#out + 1] = tonumber(tok, 16)
  end
  return true
end

local function parse_ipv6(s)
  if not s:find(":", 1, true) then
    return nil
  end
  local dcolon = s:find("::", 1, true)
  local groups = {}
  if dcolon then
    if s:find("::", dcolon + 2, true) then
      return nil
    end
    local left_str = s:sub(1, dcolon - 1)
    local right_str = s:sub(dcolon + 2)
    local left = {}
    local right = {}
    if not parse_ipv6_part(left_str, left) then
      return nil
    end
    if not parse_ipv6_part(right_str, right) then
      return nil
    end
    local missing = 8 - #left - #right
    if missing < 1 then
      return nil
    end
    for i = 1, #left do
      groups[#groups + 1] = left[i]
    end
    for _ = 1, missing do
      groups[#groups + 1] = 0
    end
    for i = 1, #right do
      groups[#groups + 1] = right[i]
    end
  else
    if not parse_ipv6_part(s, groups) then
      return nil
    end
    if #groups ~= 8 then
      return nil
    end
  end
  return groups
end

local function is_v4_mapped(groups)
  return groups[1] == 0 and groups[2] == 0 and groups[3] == 0 and
    groups[4] == 0 and groups[5] == 0 and groups[6] == 0xffff
end

local function parse_ip(s)
  if s:find(":", 1, true) then
    local groups = parse_ipv6(s)
    if not groups then
      return nil, nil
    end
    if is_v4_mapped(groups) then
      return 4, groups[7] * 65536 + groups[8]
    end
    return 6, groups
  end
  local v4 = parse_ipv4(s)
  if not v4 then
    return nil, nil
  end
  return 4, v4
end

local function parse_cidr(s)
  local slash = s:find("/", 1, true)
  if not slash then
    return nil
  end
  local ip_part = s:sub(1, slash - 1)
  local bits_str = s:sub(slash + 1)
  if not bits_str:match("^%d+$") then
    return nil
  end
  local bits = tonumber(bits_str)
  if ip_part:find(":", 1, true) then
    local groups = parse_ipv6(ip_part)
    if not groups or bits < 0 or bits > 128 then
      return nil
    end
    if is_v4_mapped(groups) then
      if bits < 96 then
        return nil
      end
      local v4 = groups[7] * 65536 + groups[8]
      local v4bits = bits - 96
      local shift = POW2[32 - v4bits]
      return { 4, shift, math.floor(v4 / shift) }
    end
    local full = math.floor(bits / 16)
    local rem = bits - full * 16
    if rem > 0 then
      local rem_shift = POW2[16 - rem]
      return { 6, full, groups, rem_shift, math.floor(groups[full + 1] / rem_shift) }
    end
    return { 6, full, groups }
  end
  local v4 = parse_ipv4(ip_part)
  if not v4 or bits < 0 or bits > 32 then
    return nil
  end
  local shift = POW2[32 - bits]
  return { 4, shift, math.floor(v4 / shift) }
end

local function parse_cidr_list(csv)
  if csv == "" then
    return nil, true
  end
  local list = {}
  local pos = 1
  local len = #csv
  while pos <= len do
    local comma = csv:find(",", pos, true)
    local tok
    if comma then
      tok = csv:sub(pos, comma - 1)
      pos = comma + 1
      if pos > len then
        return nil, false
      end
    else
      tok = csv:sub(pos)
      pos = len + 1
    end
    local parsed = parse_cidr(tok)
    if not parsed then
      return nil, false
    end
    list[#list + 1] = parsed
  end
  return list, true
end

local function parse_cidr_cached(csv, cache)
  if csv == "" then
    return nil, true
  end
  local cached = cache[csv]
  if cached ~= nil then
    return cached, true
  end
  local parsed, ok = parse_cidr_list(csv)
  if not ok then
    return nil, false
  end
  cache[csv] = parsed
  return parsed, true
end

local function matches_any(fam, ip, list)
  if not list then
    return false
  end
  for i = 1, #list do
    local c = list[i]
    if c[1] == fam then
      if fam == 4 then
        if math.floor(ip / c[2]) == c[3] then
          return true
        end
      else
        local full = c[2]
        local groups = c[3]
        local ok = true
        for j = 1, full do
          if ip[j] ~= groups[j] then
            ok = false
            break
          end
        end
        if ok and c[4] then
          if math.floor(ip[full + 1] / c[4]) ~= c[5] then
            ok = false
          end
        end
        if ok then
          return true
        end
      end
    end
  end
  return false
end

local function parse_conn_ip(conn)
  local ip_str = extract_ip(conn.sshpiper_remote_addr)
  if not ip_str then
    return nil, nil, "sshgw router: invalid remote address"
  end
  local fam, ip = parse_ip(ip_str)
  if not fam then
    return nil, nil, "sshgw router: unparseable remote IP"
  end
  return fam, ip, nil
end

local function ip_equal(fam1, ip1, fam2, ip2)
  if fam1 ~= fam2 then
    return false
  end
  if fam1 == 4 then
    return ip1 == ip2
  end
  for i = 1, 8 do
    if ip1[i] ~= ip2[i] then
      return false
    end
  end
  return true
end

local function is_loopback_ip(fam, ip)
  if fam == 4 then
    return ip == 2130706433
  end
  return ip[1] == 0 and ip[2] == 0 and ip[3] == 0 and ip[4] == 0 and
    ip[5] == 0 and ip[6] == 0 and ip[7] == 0 and ip[8] == 1
end

local function ensure_host_ip()
  if state.host_ip_loaded then
    return
  end
  state.host_ip_loaded = true
  if os and type(os.getenv) == "function" then
    local raw = os.getenv("HOST_IP")
    if type(raw) == "string" and raw ~= "" then
      local ip_str = extract_ip(raw)
      if ip_str then
        local fam, ip = parse_ip(ip_str)
        if fam then
          state.host_ip_fam = fam
          state.host_ip_val = ip
        end
      end
    end
  end
end

local function is_rate_limit_ignored(fam, ip, ignore_list)
  if is_loopback_ip(fam, ip) then
    return true
  end
  ensure_host_ip()
  if state.host_ip_fam and ip_equal(fam, ip, state.host_ip_fam, state.host_ip_val) then
    return true
  end
  return matches_any(fam, ip, ignore_list)
end

local function ip_bucket_key(fam, ip)
  if fam == 4 then
    return "4:" .. tostring(ip)
  end
  return string.format(
    "6:%x:%x:%x:%x:%x:%x:%x:%x",
    ip[1], ip[2], ip[3], ip[4], ip[5], ip[6], ip[7], ip[8]
  )
end

local function evict_rate_limit_buckets(now, rl)
  local max_conn = rl[1]
  local window = rl[2]
  local max_ips = rl[3]
  local kept = {}
  local kept_n = 0
  for k, v in pairs(state.rl_buckets) do
    if now >= v[1] and (now - v[1]) < window then
      kept[k] = v
      kept_n = kept_n + 1
    end
  end
  if kept_n >= max_ips then
    local blocked = {}
    local blocked_n = 0
    for k, v in pairs(kept) do
      if v[2] >= max_conn then
        blocked[k] = v
        blocked_n = blocked_n + 1
      end
    end
    kept = blocked
    kept_n = blocked_n
  end
  if kept_n >= max_ips then
    local halved = {}
    local halved_n = 0
    local keep_flag = false
    for k, v in pairs(kept) do
      if keep_flag then
        halved[k] = v
        halved_n = halved_n + 1
      end
      keep_flag = not keep_flag
    end
    kept = halved
    kept_n = halved_n
  end
  state.rl_buckets = kept
  state.rl_count = kept_n
end

local function allow_rate_limit(fam, ip, rl)
  if is_rate_limit_ignored(fam, ip, rl[4]) then
    return true
  end
  local now = os.time()
  local key = ip_bucket_key(fam, ip)
  local b = state.rl_buckets[key]
  if b then
    if now < b[1] or (now - b[1]) >= rl[2] then
      b[1] = now
      b[2] = 1
      return true
    end
    if b[2] >= rl[1] then
      return false
    end
    b[2] = b[2] + 1
    return true
  end
  if state.rl_count >= rl[3] then
    evict_rate_limit_buckets(now, rl)
  end
  state.rl_buckets[key] = { now, 1 }
  state.rl_count = state.rl_count + 1
  return true
end

local function matches_access_policies(fam, ip, plist)
  for i = 1, #plist do
    local p = plist[i]
    if p[1] then
      return false
    end
    if matches_any(fam, ip, p[3]) then
      return false
    end
    if p[2] and not matches_any(fam, ip, p[2]) then
      return false
    end
  end
  return true
end

local function parse_policy_ids_csv(csv, policies)
  if csv == "" then
    return nil, true
  end
  local out = {}
  local pos = 1
  local len = #csv
  while pos <= len do
    local comma = csv:find(",", pos, true)
    local tok
    if comma then
      tok = csv:sub(pos, comma - 1)
      pos = comma + 1
      if pos > len then
        return nil, false
      end
    else
      tok = csv:sub(pos)
      pos = len + 1
    end
    local p = policies[tok]
    if not p then
      return nil, false
    end
    out[#out + 1] = p
  end
  if #out == 0 then
    return nil, false
  end
  return out, true
end

local function parse_keyset_csv(csv)
  if csv == "" then
    return nil
  end
  local keys = {}
  local count = 0
  local pos = 1
  local len = #csv
  while pos <= len do
    local comma = csv:find(",", pos, true)
    local tok
    if comma then
      tok = csv:sub(pos, comma - 1)
      pos = comma + 1
      if pos > len then
        return nil
      end
    else
      tok = csv:sub(pos)
      pos = len + 1
    end
    local raw = decode_hex(tok)
    if not raw then
      return nil
    end
    keys[raw] = true
    count = count + 1
  end
  if count == 0 then
    return nil
  end
  return keys
end

local function assign_users_csv(csv, entry, out_users)
  if csv == "" then
    return false
  end
  local pos = 1
  local len = #csv
  while pos <= len do
    local comma = csv:find(",", pos, true)
    local uname
    if comma then
      uname = csv:sub(pos, comma - 1)
      pos = comma + 1
      if pos > len then
        return false
      end
    else
      uname = csv:sub(pos)
      pos = len + 1
    end
    if uname == "" then
      return false
    end
    out_users[uname] = entry
  end
  return true
end

local function parse_shard_body(f, is_shard0)
  local gw_allow = nil
  local gw_deny = nil
  local gw_rate = nil
  local gw_rate_sig = ""
  local shard_count = nil
  local cols = {}
  if is_shard0 then
    local gline = strip_cr(f:read("*l"))
    if not gline then
      return nil, "missing gateway header line"
    end
    local gn = split_tabs_into(gline, cols)
    if gn ~= 4 or cols[1] ~= "G" then
      return nil, "malformed gateway header line"
    end
    local aok, dok
    gw_allow, aok = parse_cidr_list(cols[2])
    gw_deny, dok = parse_cidr_list(cols[3])
    if not aok or not dok then
      return nil, "invalid gateway CIDR in shard 0"
    end
    if not cols[4]:match("^%d+$") then
      return nil, "invalid shard count in shard 0"
    end
    shard_count = tonumber(cols[4])
    if shard_count < 1 or shard_count > MAX_SHARDS then
      return nil, "shard count out of range"
    end
  end

  local keysets = {}
  local hostkeys = {}
  local policies = {}
  local cidr_cache = {}
  local users = {}
  while true do
    local line = strip_cr(f:read("*l"))
    if not line then
      break
    end
    if line ~= "" then
      local ncols = split_tabs_into(line, cols)
      local tag = cols[1]
      if tag == "L" then
        if not is_shard0 or gw_rate ~= nil or ncols ~= 5 then
          return nil, "malformed rate limit line"
        end
        if not cols[2]:match("^%d+$") or not cols[3]:match("^%d+$") or not cols[4]:match("^%d+$") then
          return nil, "invalid rate limit numbers"
        end
        local max_conn = tonumber(cols[2])
        local window = tonumber(cols[3])
        local max_ips = tonumber(cols[4])
        if max_conn < 1 or window < 1 or max_ips < 1 then
          return nil, "rate limit values out of range"
        end
        local ig, iok = parse_cidr_list(cols[5])
        if not iok then
          return nil, "invalid rate limit ignore CIDR"
        end
        gw_rate = { max_conn, window, max_ips, ig }
        gw_rate_sig = line
      elseif tag == "K" then
        if ncols ~= 3 or cols[2] == "" then
          return nil, "malformed keyset line"
        end
        local ks = parse_keyset_csv(cols[3])
        if not ks then
          return nil, "invalid wire key in keyset line"
        end
        keysets[cols[2]] = ks
      elseif tag == "H" then
        if ncols ~= 3 or cols[2] == "" or cols[3] == "" then
          return nil, "malformed hostkey line"
        end
        hostkeys[cols[2]] = cols[3]
      elseif tag == "P" then
        if ncols ~= 4 or cols[2] == "" then
          return nil, "malformed policy line"
        end
        local deny_all = (cols[3] == "NONE")
        local pa, aok = nil, true
        if not deny_all then
          pa, aok = parse_cidr_cached(cols[3], cidr_cache)
        end
        local pd, dok = parse_cidr_cached(cols[4], cidr_cache)
        if not aok or not dok then
          return nil, "invalid policy CIDR"
        end
        policies[cols[2]] = { deny_all, pa, pd }
      elseif tag == "R" then
        if (ncols ~= 8 and ncols ~= 9) or cols[3] == "" or cols[4] == "" then
          return nil, "malformed route line"
        end
        local ks = keysets[cols[5]]
        local hk = hostkeys[cols[6]]
        if not ks or not hk or hk == "" then
          return nil, "route references unknown keyset or hostkey"
        end
        local ua, aok = parse_cidr_cached(cols[7], cidr_cache)
        local ud, dok = parse_cidr_cached(cols[8], cidr_cache)
        if not aok or not dok then
          return nil, "invalid route CIDR"
        end
        local plist, pok = nil, true
        if ncols == 9 then
          if cols[9] == "" then
            return nil, "malformed route policy list"
          end
          plist, pok = parse_policy_ids_csv(cols[9], policies)
        end
        if not pok then
          return nil, "route references unknown policy"
        end
        local entry
        if ua == nil and ud == nil and plist == nil then
          entry = { cols[3], cols[4], ks, hk }
        else
          entry = { cols[3], cols[4], ks, hk, ua, ud, plist }
        end
        if not assign_users_csv(cols[2], entry, users) then
          return nil, "invalid username list in route line"
        end
      else
        return nil, "unexpected record tag"
      end
    end
  end
  return {
    gw_allow = gw_allow,
    gw_deny = gw_deny,
    gw_rate = gw_rate,
    gw_rate_sig = gw_rate_sig,
    shard_count = shard_count,
    users = users,
  }, nil
end

local function fail_load(msg)
  state.shard_count = 0
  state.shard_revs = {}
  state.shard_users = {}
  state.users = {}
  state.gw_allow = nil
  state.gw_deny = nil
  state.gw_rate = nil
  state.gw_rate_sig = ""
  state.rl_buckets = {}
  state.rl_count = 0
  state.load_err = msg
end

local function read_shard_rev(f)
  local rev = strip_cr(f:read("*l"))
  if not rev or #rev ~= 64 or not rev:match("^%x+$") then
    return nil
  end
  return rev
end

local function ensure_loaded()
  local now = os.time()
  if state.load_err == nil and now == state.checked_at then
    return
  end
  state.checked_at = now

  local f0, ferr0 = io.open(shard_path(0), "r")
  if not f0 then
    fail_load("cannot open shard 0: " .. tostring(ferr0))
    return
  end
  local rev0 = read_shard_rev(f0)
  if not rev0 then
    f0:close()
    fail_load("malformed revision header in shard 0")
    return
  end

  local pending_revs = {}
  local pending_users = {}
  local new_shard_count = state.shard_count
  local new_gw_allow = state.gw_allow
  local new_gw_deny = state.gw_deny
  local new_gw_rate = state.gw_rate
  local new_gw_rate_sig = state.gw_rate_sig
  local any_changed = (state.load_err ~= nil)

  if rev0 ~= state.shard_revs[0] or state.load_err ~= nil or state.shard_users[0] == nil then
    local parsed, perr = parse_shard_body(f0, true)
    f0:close()
    if not parsed then
      fail_load("shard 0: " .. tostring(perr))
      return
    end
    new_shard_count = parsed.shard_count
    new_gw_allow = parsed.gw_allow
    new_gw_deny = parsed.gw_deny
    new_gw_rate = parsed.gw_rate
    new_gw_rate_sig = parsed.gw_rate_sig
    pending_revs[0] = rev0
    pending_users[0] = parsed.users
    any_changed = true
  else
    f0:close()
    pending_revs[0] = rev0
    pending_users[0] = state.shard_users[0]
  end

  for idx = 1, new_shard_count - 1 do
    local fi, ferri = io.open(shard_path(idx), "r")
    if not fi then
      fail_load("cannot open shard " .. tostring(idx) .. ": " .. tostring(ferri))
      return
    end
    local revi = read_shard_rev(fi)
    if not revi then
      fi:close()
      fail_load("malformed revision header in shard " .. tostring(idx))
      return
    end
    if revi ~= state.shard_revs[idx] or state.load_err ~= nil or state.shard_users[idx] == nil then
      local parsed, perr = parse_shard_body(fi, false)
      fi:close()
      if not parsed then
        fail_load("shard " .. tostring(idx) .. ": " .. tostring(perr))
        return
      end
      pending_revs[idx] = revi
      pending_users[idx] = parsed.users
      any_changed = true
    else
      fi:close()
      pending_revs[idx] = revi
      pending_users[idx] = state.shard_users[idx]
    end
  end

  if any_changed or new_shard_count ~= state.shard_count then
    local merged
    if new_shard_count == 1 then
      merged = pending_users[0] or {}
    else
      merged = {}
      for idx = 0, new_shard_count - 1 do
        local su = pending_users[idx]
        if su then
          for uname, entry in pairs(su) do
            merged[uname] = entry
          end
        end
      end
    end
    state.shard_count = new_shard_count
    state.shard_revs = pending_revs
    state.shard_users = pending_users
    state.users = merged
    state.gw_allow = new_gw_allow
    state.gw_deny = new_gw_deny
    if new_gw_rate_sig ~= state.gw_rate_sig then
      state.rl_buckets = {}
      state.rl_count = 0
    end
    state.gw_rate = new_gw_rate
    state.gw_rate_sig = new_gw_rate_sig
    state.load_err = nil
  end
end

local function ensure_identity()
  local now = os.time()
  if state.identity_pem ~= nil and state.identity_err == nil and
     now >= state.id_checked_at and (now - state.id_checked_at) < IDENTITY_TTL then
    return true
  end
  state.id_checked_at = now
  local f, ferr = io.open(IDENTITY_PATH, "rb")
  if not f then
    state.identity_pem = nil
    state.identity_err = "cannot open identity key: " .. tostring(ferr)
    return false
  end
  local data = f:read("*a")
  f:close()
  if type(data) ~= "string" or data == "" or
     not data:find("-----BEGIN ", 1, true) or
     not data:find("PRIVATE KEY-----", 1, true) then
    state.identity_pem = nil
    state.identity_err = "invalid identity key data"
    return false
  end
  state.identity_pem = data
  state.identity_err = nil
  return true
end

function sshpiper_on_new_connection(conn)
  if not conn then
    return "sshgw router: missing connection"
  end
  ensure_loaded()
  if state.load_err ~= nil then
    return "sshgw router error: " .. state.load_err
  end
  if not state.gw_allow and not state.gw_deny and not state.gw_rate then
    return true
  end
  local fam, ip, iperr = parse_conn_ip(conn)
  if not fam then
    return iperr
  end
  if matches_any(fam, ip, state.gw_deny) then
    return "sshgw router: source IP denied by gateway policy"
  end
  if state.gw_allow and not matches_any(fam, ip, state.gw_allow) then
    return "sshgw router: source IP not allowed by gateway policy"
  end
  if state.gw_rate and not allow_rate_limit(fam, ip, state.gw_rate) then
    return "sshgw router: rate limit exceeded for source IP"
  end
  return true
end

function sshpiper_on_next_auth_methods(conn)
  return { "publickey" }
end

function sshpiper_on_publickey(conn, key)
  if not conn then
    return nil
  end
  ensure_loaded()
  if state.load_err ~= nil then
    return nil
  end
  local user = conn.sshpiper_user
  if type(user) ~= "string" or user == "" then
    return nil
  end
  if type(key) ~= "string" or key == "" then
    return nil
  end
  local u = state.users[user]
  if not u then
    return nil
  end
  local u_allow = u[5]
  local u_deny = u[6]
  local u_policies = u[7]
  if state.gw_allow or state.gw_deny or u_allow or u_deny or u_policies then
    local fam, ip = parse_conn_ip(conn)
    if not fam then
      return nil
    end
    if matches_any(fam, ip, state.gw_deny) then
      return nil
    end
    if state.gw_allow and not matches_any(fam, ip, state.gw_allow) then
      return nil
    end
    if u_policies and not matches_access_policies(fam, ip, u_policies) then
      return nil
    end
    if matches_any(fam, ip, u_deny) then
      return nil
    end
    if u_allow and not matches_any(fam, ip, u_allow) then
      return nil
    end
  end
  if not u[3][key] then
    return nil
  end
  if not ensure_identity() then
    return nil
  end
  return {
    host = u[1],
    username = u[2],
    private_key_data = state.identity_pem,
    known_hosts_data = u[4] .. "\n",
  }
end
`
