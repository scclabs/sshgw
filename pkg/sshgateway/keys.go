// Package sshgateway holds the parts of the SSH gateway that do not touch the
// cluster: key handling, CIDR ACL validation, route planning, and compact
// route-shard encoding/decoding for the native sshgw proxy engine.
package sshgateway

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

const (
	// MinRSABits is the smallest RSA key accepted in an authorized key.
	MinRSABits = 2048
	// MaxRSABits is the largest RSA key accepted in an authorized key.
	MaxRSABits = 8192
	// MaxAuthorizedKeyLineBytes bounds authorized_keys input lines to prevent parser DoS.
	MaxAuthorizedKeyLineBytes = 16384
	// MaxAuthorizedKeysPerRule bounds the distinct authorized public keys admitted by one rule.
	MaxAuthorizedKeysPerRule = 256
	// MaxPrivateKeyPEMBytes bounds PEM host keys read from cluster Secrets.
	MaxPrivateKeyPEMBytes = 65536

	keyCacheShards               = 64
	authorizedKeyCacheShardLimit = 1024 // 64 * 1024 = 65,536 total cached entries
	privateKeyCacheShardLimit    = 64   // 64 * 64 = 4,096 total cached entries
	wireKeyCacheShardLimit       = 1024 // 64 * 1024 = 65,536 total validated digests
	keyCacheInitCap              = 64
)

type cachedKeyMeta interface {
	authorizedKeyLine() string
	fingerprintSHA256() string
}

type cachedCryptoPubKey struct {
	ssh.PublicKey
	cryptoPub      ssh.CryptoPublicKey
	authorizedLine string
	fingerprint    string
}

func (k cachedCryptoPubKey) CryptoPublicKey() crypto.PublicKey {
	return k.cryptoPub.CryptoPublicKey()
}

func (k cachedCryptoPubKey) authorizedKeyLine() string { return k.authorizedLine }
func (k cachedCryptoPubKey) fingerprintSHA256() string { return k.fingerprint }

type cachedPlainPubKey struct {
	ssh.PublicKey
	authorizedLine string
	fingerprint    string
}

func (k cachedPlainPubKey) authorizedKeyLine() string { return k.authorizedLine }
func (k cachedPlainPubKey) fingerprintSHA256() string { return k.fingerprint }

func wrapPublicKey(pub ssh.PublicKey) (ssh.PublicKey, string) {
	if m, ok := pub.(cachedKeyMeta); ok {
		return pub, m.authorizedKeyLine()
	}
	line := marshalAuthorizedKeyLine(pub)
	fp := ssh.FingerprintSHA256(pub)
	if cp, ok := pub.(ssh.CryptoPublicKey); ok {
		return cachedCryptoPubKey{
			PublicKey:      pub,
			cryptoPub:      cp,
			authorizedLine: line,
			fingerprint:    fp,
		}, line
	}
	return cachedPlainPubKey{
		PublicKey:      pub,
		authorizedLine: line,
		fingerprint:    fp,
	}, line
}

type cachedPublicKey struct {
	pub            ssh.PublicKey
	canonicalLine  string
	wireKeyB64     string   // standard base64 of pub.Marshal(), sliced from canonicalLine
	singleWireKeys []string // pre-allocated immutable 1-element slice sharing wireKeyB64
	isHardwareKey  bool
}

// IsHardwareKeyType reports whether keyType is a FIDO2/U2F hardware-backed
// OpenSSH public key algorithm (sk-ssh-ed25519@openssh.com or
// sk-ecdsa-sha2-nistp256@openssh.com).
func IsHardwareKeyType(keyType string) bool {
	return keyType == ssh.KeyAlgoSKED25519 || keyType == ssh.KeyAlgoSKECDSA256
}

type keyCacheShard struct {
	mu    sync.RWMutex
	items map[[32]byte]cachedPublicKey
}

type shardedKeyCache struct {
	shardLimit int
	shards     [keyCacheShards]keyCacheShard
}

func (c *shardedKeyCache) get(digest [32]byte) (cachedPublicKey, bool) {
	s := &c.shards[digest[0]&(keyCacheShards-1)]
	s.mu.RLock()
	v, ok := s.items[digest]
	s.mu.RUnlock()
	return v, ok
}

func (c *shardedKeyCache) set(digest [32]byte, v cachedPublicKey) {
	limit := c.shardLimit
	if limit <= 0 {
		limit = authorizedKeyCacheShardLimit
	}
	s := &c.shards[digest[0]&(keyCacheShards-1)]
	s.mu.Lock()
	if s.items == nil || len(s.items) >= limit {
		// Replace the map so Go GC reclaims bucket backing storage.
		s.items = make(map[[32]byte]cachedPublicKey, keyCacheInitCap)
	}
	s.items[digest] = v
	s.mu.Unlock()
}

type digestSetShard struct {
	mu    sync.RWMutex
	items map[[32]byte]struct{}
}

type shardedDigestSet struct {
	shardLimit int
	shards     [keyCacheShards]digestSetShard
}

func (c *shardedDigestSet) has(digest [32]byte) bool {
	s := &c.shards[digest[0]&(keyCacheShards-1)]
	s.mu.RLock()
	_, ok := s.items[digest]
	s.mu.RUnlock()
	return ok
}

func (c *shardedDigestSet) add(digest [32]byte) {
	limit := c.shardLimit
	if limit <= 0 {
		limit = wireKeyCacheShardLimit
	}
	s := &c.shards[digest[0]&(keyCacheShards-1)]
	s.mu.Lock()
	if s.items == nil || len(s.items) >= limit {
		s.items = make(map[[32]byte]struct{}, keyCacheInitCap)
	}
	s.items[digest] = struct{}{}
	s.mu.Unlock()
}

var (
	// authorizedKeyCache stores validated public keys keyed by canonical
	// "<type> <b64>" SHA-256 digest (sharing one entry across comment variants).
	authorizedKeyCache = shardedKeyCache{shardLimit: authorizedKeyCacheShardLimit}
	// privateKeyCache stores public keys extracted from PEM private keys in a
	// separate bounded namespace (4,096 entries) so private PEMs never satisfy
	// public-key lookups.
	privateKeyCache = shardedKeyCache{shardLimit: privateKeyCacheShardLimit}
	// wireKeyValidCache stores SHA-256 digests of cryptographically validated
	// raw SSH wire public keys for fast data-plane shard compilation.
	wireKeyValidCache = shardedDigestSet{shardLimit: wireKeyCacheShardLimit}
)

// AuthorizedKeySet is an immutable, pre-validated set of canonical OpenSSH
// public keys parsed from an authorized_keys block (e.g. a ConfigMap/Secret).
// Passing AuthorizedKeySets on Rule avoids redundant normalization and wire-key
// extraction when multiple routes share the same external key source.
type AuthorizedKeySet struct {
	keys            []string
	wireKeysB64     []string
	keysetSig       string
	wireBytes       int
	allHardwareKeys bool
}

// Len returns the number of distinct validated public keys in the set.
func (s AuthorizedKeySet) Len() int { return len(s.keys) }

// Keys returns a copy of the canonical authorized_keys lines in the set.
func (s AuthorizedKeySet) Keys() []string { return slices.Clone(s.keys) }

// WireKeysB64 returns a copy of the base64-encoded SSH wire keys in the set.
func (s AuthorizedKeySet) WireKeysB64() []string { return slices.Clone(s.wireKeysB64) }

// GenerateEd25519 returns a new ed25519 key: the private key in OpenSSH PEM
// form and the public key as an authorized_keys line.
func GenerateEd25519() (privatePEM []byte, authorizedKey string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate ed25519 key: %w", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		return nil, "", fmt.Errorf("marshal private key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, "", fmt.Errorf("encode public key: %w", err)
	}
	return pem.EncodeToMemory(block), marshalAuthorizedKeyLine(sshPub), nil
}

// ParsePrivateKey parses and validates an OpenSSH PEM private key in a single
// pass, rejecting unsupported key types, certificates, DSA, and out-of-range RSA.
func ParsePrivateKey(privatePEM []byte) (ssh.Signer, error) {
	if len(privatePEM) == 0 {
		return nil, errors.New("parse private key: empty PEM")
	}
	if len(privatePEM) > MaxPrivateKeyPEMBytes {
		return nil, fmt.Errorf("parse private key: exceeds %d bytes", MaxPrivateKeyPEMBytes)
	}
	signer, err := ssh.ParsePrivateKey(privatePEM)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	if err := validatePublicKey(signer.PublicKey()); err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	return signer, nil
}

// PublicKeyOf returns the public key of an OpenSSH PEM private key.
func PublicKeyOf(privatePEM []byte) (ssh.PublicKey, error) {
	if len(privatePEM) == 0 {
		return nil, errors.New("parse private key: empty PEM")
	}
	if len(privatePEM) > MaxPrivateKeyPEMBytes {
		return nil, fmt.Errorf("parse private key: exceeds %d bytes", MaxPrivateKeyPEMBytes)
	}
	digest := sha256.Sum256(privatePEM)
	if cached, ok := privateKeyCache.get(digest); ok {
		return cached.pub, nil
	}
	signer, err := ParsePrivateKey(privatePEM)
	if err != nil {
		return nil, err
	}
	wrapped, canonical := wrapPublicKey(signer.PublicKey())
	wireB64 := extractWireKeyB64(canonical)
	privateKeyCache.set(digest, cachedPublicKey{
		pub:            wrapped,
		canonicalLine:  canonical,
		wireKeyB64:     wireB64,
		singleWireKeys: []string{wireB64},
	})
	return wrapped, nil
}

// ParsePublicKey validates and parses a single-line OpenSSH public key.
// Options, certificates, DSA keys, unsupported key types, weak/oversized RSA
// keys, and private keys are rejected.
func ParsePublicKey(line string) (ssh.PublicKey, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil, errors.New("parse key: empty key")
	}
	entry, err := normalizeAuthorizedKeyCached(trimmed)
	if err != nil {
		return nil, err
	}
	return entry.pub, nil
}

const errForbiddenPrivateHostKey = "parse host key: private key PEM is forbidden for backend host " +
	"verification; provide an OpenSSH public key"

func isPrivateKeyPEMLine(trimmed string) bool {
	if len(trimmed) < 16 || !strings.HasPrefix(trimmed, "-----BEGIN ") {
		return false
	}
	return strings.Contains(strings.ToUpper(trimmed), "PRIVATE KEY-----")
}

// ParseHostKeys parses one or more OpenSSH public keys stored in a
// <service>-hostkey Secret or inline hostKey field. Blank lines and '#'
// comments are skipped; every key line is validated (Ed25519, ECDSA, SK, and
// RSA 2048-8192 only; DSA, certificates, and key options are rejected). PEM
// private keys are explicitly forbidden and return an error.
func ParseHostKeys(raw []byte) ([]ssh.PublicKey, error) {
	if len(raw) == 0 {
		return nil, errors.New("parse host key: empty key data")
	}
	if len(raw) > MaxPrivateKeyPEMBytes {
		return nil, fmt.Errorf("parse host key: exceeds %d bytes", MaxPrivateKeyPEMBytes)
	}
	var (
		out  []ssh.PublicKey
		seen map[string]struct{}
	)
	lineNum := 0
	for line := range strings.SplitSeq(string(raw), "\n") {
		lineNum++
		trimmed := strings.Trim(strings.TrimSuffix(line, "\r"), " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if isPrivateKeyPEMLine(trimmed) {
			return nil, errors.New(errForbiddenPrivateHostKey)
		}
		entry, err := normalizeAuthorizedKeyCached(trimmed)
		if err != nil {
			return nil, fmt.Errorf("parse host key: line %d: %w", lineNum, err)
		}
		if len(out) == 0 {
			out = append(out, entry.pub)
			seen = make(map[string]struct{}, 4)
			seen[entry.wireKeyB64] = struct{}{}
			continue
		}
		if _, dup := seen[entry.wireKeyB64]; dup {
			continue
		}
		if len(out) >= MaxAuthorizedKeysPerRule {
			return nil, fmt.Errorf("parse host key: exceeds maximum of %d host keys", MaxAuthorizedKeysPerRule)
		}
		seen[entry.wireKeyB64] = struct{}{}
		out = append(out, entry.pub)
	}
	if len(out) == 0 {
		return nil, errors.New("parse host key: empty key data")
	}
	return out, nil
}

// ParseHostKey parses the primary OpenSSH public key stored in a
// <service>-hostkey Secret. Multi-line inputs are validated in full and PEM
// private keys are strictly rejected.
func ParseHostKey(raw []byte) (ssh.PublicKey, error) {
	keys, err := ParseHostKeys(raw)
	if err != nil {
		return nil, err
	}
	return keys[0], nil
}

func marshalAuthorizedKeyLine(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

func extractWireKeyB64(canonical string) string {
	_, b64, _ := strings.Cut(canonical, " ")
	return b64
}

// AuthorizedKeyLine formats a public key as one authorized_keys line without
// options and without the trailing newline.
func AuthorizedKeyLine(key ssh.PublicKey) string {
	if key == nil {
		return ""
	}
	if m, ok := key.(cachedKeyMeta); ok {
		return m.authorizedKeyLine()
	}
	return marshalAuthorizedKeyLine(key)
}

// FingerprintSHA256 returns the OpenSSH SHA-256 fingerprint ("SHA256:...") of
// pub, or an empty string when pub is nil.
func FingerprintSHA256(pub ssh.PublicKey) string {
	if pub == nil {
		return ""
	}
	if m, ok := pub.(cachedKeyMeta); ok {
		return m.fingerprintSHA256()
	}
	return ssh.FingerprintSHA256(pub)
}

func isAllowedPublicKeyType(typ string) bool {
	switch typ {
	case ssh.KeyAlgoED25519,
		ssh.KeyAlgoRSA,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoSKED25519,
		ssh.KeyAlgoSKECDSA256:
		return true
	default:
		return false
	}
}

func hasDisallowedControlChars(s string) bool {
	for i := range len(s) {
		b := s[i]
		if (b < 0x20 && b != '\t') || b == 0x7f {
			return true
		}
	}
	return false
}

func validatePublicKey(key ssh.PublicKey) error {
	if _, ok := key.(*ssh.Certificate); ok {
		return errors.New("certificates are not allowed")
	}
	if key.Type() == "ssh-dss" {
		return errors.New("DSA keys are not allowed")
	}
	if !isAllowedPublicKeyType(key.Type()) {
		return fmt.Errorf("unsupported key type %q", key.Type())
	}
	if ck, ok := key.(ssh.CryptoPublicKey); ok {
		if rk, ok := ck.CryptoPublicKey().(*rsa.PublicKey); ok {
			bits := rk.N.BitLen()
			if bits < MinRSABits {
				return fmt.Errorf("RSA keys must have at least %d bits", MinRSABits)
			}
			if bits > MaxRSABits {
				return fmt.Errorf("RSA keys must have at most %d bits", MaxRSABits)
			}
		}
	}
	return nil
}

// validateWireKeyCached cryptographically validates raw SSH wire public-key
// bytes (blocking certificates, DSA, unsupported types, and out-of-range RSA)
// and caches verified SHA-256 digests in a bounded pointer-free cache.
func validateWireKeyCached(raw []byte) ([32]byte, error) {
	if len(raw) == 0 {
		return [32]byte{}, errors.New("empty wire public key")
	}
	dig := sha256.Sum256(raw)
	if wireKeyValidCache.has(dig) {
		return dig, nil
	}
	pub, err := ssh.ParsePublicKey(raw)
	if err != nil {
		return [32]byte{}, fmt.Errorf("parse wire public key: %w", err)
	}
	if err := validatePublicKey(pub); err != nil {
		return [32]byte{}, err
	}
	wireKeyValidCache.add(dig)
	return dig, nil
}

func extractCanonicalKeyFields(line string) (keyType, keyB64 string, ok bool) {
	i := 0
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	start := i
	for i < len(line) && line[i] != ' ' && line[i] != '\t' {
		i++
	}
	keyType = line[start:i]
	if !isAllowedPublicKeyType(keyType) || i == len(line) {
		return "", "", false
	}
	for i < len(line) && (line[i] == ' ' || line[i] == '\t') {
		i++
	}
	b64Start := i
	for i < len(line) && line[i] != ' ' && line[i] != '\t' {
		i++
	}
	keyB64 = line[b64Start:i]
	if len(keyB64) == 0 {
		return "", "", false
	}
	return keyType, keyB64, true
}

func hashCanonicalKey(keyType, keyB64 string) [32]byte {
	n := len(keyType) + 1 + len(keyB64)
	if n <= 2048 {
		var buf [2048]byte
		pos := copy(buf[:], keyType)
		buf[pos] = ' '
		pos++
		pos += copy(buf[pos:], keyB64)
		return sha256.Sum256(buf[:pos])
	}
	h := sha256.New()
	_, _ = h.Write([]byte(keyType))
	_, _ = h.Write([]byte{' '})
	_, _ = h.Write([]byte(keyB64))
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func parseAndValidatePublicKey(line string) (ssh.PublicKey, error) {
	if len(line) > MaxAuthorizedKeyLineBytes {
		return nil, fmt.Errorf("key exceeds maximum length of %d bytes", MaxAuthorizedKeyLineBytes)
	}
	if strings.ContainsAny(line, "\r\n") {
		return nil, errors.New("a key must be a single line")
	}
	if hasDisallowedControlChars(line) {
		return nil, errors.New("key contains invalid control characters")
	}
	key, _, options, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, fmt.Errorf("parse key: %w", err)
	}
	if len(options) > 0 {
		return nil, errors.New("key options are not allowed")
	}
	if len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("unexpected data after the key")
	}
	if err := validatePublicKey(key); err != nil {
		return nil, err
	}
	return key, nil
}

func normalizeAuthorizedKeyCached(line string) (cachedPublicKey, error) {
	if len(line) > MaxAuthorizedKeyLineBytes {
		return cachedPublicKey{}, fmt.Errorf("key exceeds maximum length of %d bytes", MaxAuthorizedKeyLineBytes)
	}
	if strings.ContainsAny(line, "\r\n") {
		return cachedPublicKey{}, errors.New("a key must be a single line")
	}
	if hasDisallowedControlChars(line) {
		return cachedPublicKey{}, errors.New("key contains invalid control characters")
	}
	keyType, keyB64, hasFields := extractCanonicalKeyFields(line)
	var digest [32]byte
	if hasFields {
		digest = hashCanonicalKey(keyType, keyB64)
		if cached, ok := authorizedKeyCache.get(digest); ok {
			return cached, nil
		}
	}
	key, err := parseAndValidatePublicKey(line)
	if err != nil {
		return cachedPublicKey{}, err
	}
	wrapped, canonical := wrapPublicKey(key)
	wireB64 := extractWireKeyB64(canonical)
	entry := cachedPublicKey{
		pub:            wrapped,
		canonicalLine:  canonical,
		wireKeyB64:     wireB64,
		singleWireKeys: []string{wireB64},
		isHardwareKey:  IsHardwareKeyType(key.Type()),
	}
	if hasFields {
		authorizedKeyCache.set(digest, entry)
	} else {
		authorizedKeyCache.set(hashCanonicalKey(key.Type(), wireB64), entry)
	}
	return entry, nil
}

// NormalizeAuthorizedKey checks one public key of a route and returns it in
// canonical form. Keys with options (from=, command=, ...) and certificates are
// rejected: a route grants a plain login and nothing more. DSA keys, unsupported
// key types, and RSA keys outside [MinRSABits, MaxRSABits] are rejected as well.
func NormalizeAuthorizedKey(line string) (string, error) {
	entry, err := normalizeAuthorizedKeyCached(line)
	if err != nil {
		return "", err
	}
	return entry.canonicalLine, nil
}

func parseAuthorizedKeysBlock(raw string, maxKeys int) (AuthorizedKeySet, error) {
	if maxKeys <= 0 {
		maxKeys = MaxAuthorizedKeysPerRule
	}
	var (
		keys            []string
		wireB64         []string
		seen            map[string]struct{}
		wireBytes       int
		allHardwareKeys = true
	)
	lineNum := 0
	for line := range strings.SplitSeq(raw, "\n") {
		lineNum++
		trimmed := strings.Trim(strings.TrimSuffix(line, "\r"), " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		entry, err := normalizeAuthorizedKeyCached(trimmed)
		if err != nil {
			return AuthorizedKeySet{}, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if !entry.isHardwareKey {
			allHardwareKeys = false
		}
		norm := entry.canonicalLine
		if len(keys) == 0 {
			keys = append(keys, norm)
			wireB64 = append(wireB64, entry.wireKeyB64)
			wireBytes = len(entry.wireKeyB64)
			continue
		}
		if len(keys) == 1 && keys[0] == norm {
			continue
		}
		if seen == nil {
			seen = make(map[string]struct{}, 4)
			seen[keys[0]] = struct{}{}
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		if len(keys) >= maxKeys {
			return AuthorizedKeySet{}, fmt.Errorf("authorized keys exceed maximum of %d keys", maxKeys)
		}
		seen[norm] = struct{}{}
		keys = append(keys, norm)
		wireB64 = append(wireB64, entry.wireKeyB64)
		wireBytes += 1 + len(entry.wireKeyB64)
	}
	if len(keys) == 0 {
		return AuthorizedKeySet{}, errors.New("authorized keys block contains no keys")
	}
	return AuthorizedKeySet{
		keys:            keys,
		wireKeysB64:     wireB64,
		keysetSig:       strings.Join(wireB64, ","),
		wireBytes:       wireBytes,
		allHardwareKeys: allHardwareKeys,
	}, nil
}

// ParseAuthorizedKeySet parses and validates a multi-line authorized_keys block
// into a pre-validated AuthorizedKeySet for zero-overhead reuse across routes.
func ParseAuthorizedKeySet(raw string, maxKeys int) (AuthorizedKeySet, error) {
	return parseAuthorizedKeysBlock(raw, maxKeys)
}

func canonicalizeCIDR(entry, trimmed string) (string, error) {
	pfx, err := netip.ParsePrefix(trimmed)
	if err != nil {
		return "", fmt.Errorf("invalid CIDR %q: %w", entry, err)
	}
	if pfx.Addr().Is4In6() {
		if pfx.Bits() < 96 {
			return "", fmt.Errorf("invalid IPv4-mapped CIDR %q: prefix length must be >= 96", entry)
		}
		pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
	}
	masked := pfx.Masked()
	var buf [64]byte
	canon := masked.AppendTo(buf[:0])
	if string(canon) == trimmed {
		return trimmed, nil
	}
	return string(canon), nil
}

func dedupeNormalizedList(raw []string, parse func(entry, trimmed string) (string, error)) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	var seen map[string]struct{}
	if len(raw) > 4 {
		seen = make(map[string]struct{}, len(raw))
	}
	for _, entry := range raw {
		canonical, err := parse(entry, strings.TrimSpace(entry))
		if err != nil {
			return nil, err
		}
		if seen != nil {
			if _, dup := seen[canonical]; dup {
				continue
			}
			seen[canonical] = struct{}{}
		} else if slices.Contains(out, canonical) {
			continue
		}
		out = append(out, canonical)
	}
	return out, nil
}

func parseUnmappedIPAddr(entry, trimmed string) (netip.Addr, error) {
	addr, err := netip.ParseAddr(trimmed)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid IP or CIDR %q: %w", entry, err)
	}
	if addr.Zone() != "" {
		return netip.Addr{}, fmt.Errorf("invalid IP %q: IPv6 zone is not allowed", entry)
	}
	return addr.Unmap(), nil
}

// ParseCIDRList validates a slice of CIDR blocks with netip.ParsePrefix,
// unmaps IPv4-mapped IPv6 prefixes, and returns their canonical deduplicated
// string representation.
func ParseCIDRList(raw []string) ([]string, error) {
	return dedupeNormalizedList(raw, canonicalizeCIDR)
}

// ParseIPOrCIDRList validates a slice of IP addresses or CIDR blocks, unmaps
// IPv4-mapped IPv6 addresses and prefixes, and returns their canonical
// deduplicated string representation.
func ParseIPOrCIDRList(raw []string) ([]string, error) {
	return dedupeNormalizedList(raw, func(entry, trimmed string) (string, error) {
		if strings.Contains(trimmed, "/") {
			return canonicalizeCIDR(entry, trimmed)
		}
		addr, err := parseUnmappedIPAddr(entry, trimmed)
		if err != nil {
			return "", err
		}
		return addr.String(), nil
	})
}

// ParseIPOrCIDRToCIDRList validates a slice of IP addresses or CIDR blocks,
// unmaps IPv4-mapped IPv6 addresses and prefixes, promotes bare IPs to /32 or
// /128 prefixes, and returns their canonical deduplicated CIDR strings.
func ParseIPOrCIDRToCIDRList(raw []string) ([]string, error) {
	return dedupeNormalizedList(raw, func(entry, trimmed string) (string, error) {
		if strings.Contains(trimmed, "/") {
			return canonicalizeCIDR(entry, trimmed)
		}
		addr, err := parseUnmappedIPAddr(entry, trimmed)
		if err != nil {
			return "", err
		}
		return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
	})
}
