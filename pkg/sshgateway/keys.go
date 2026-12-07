// Package sshgateway holds the parts of the SSH gateway that do not touch the
// cluster: key handling, CIDR ACL generation, and sshpiper configuration
// planning and marshaling.
package sshgateway

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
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

	keyCacheShards     = 64
	keyCacheShardLimit = 1024 // 64 * 1024 = 65,536 total cached entries
	keyCacheInitCap    = 64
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
	pub           ssh.PublicKey
	canonicalLine string
	singleKeyB64  string // base64(canonicalLine + "\n")
}

type keyCacheShard struct {
	mu    sync.RWMutex
	items map[[32]byte]cachedPublicKey
}

type shardedKeyCache struct {
	shards [keyCacheShards]keyCacheShard
}

func (c *shardedKeyCache) get(digest [32]byte) (cachedPublicKey, bool) {
	s := &c.shards[digest[0]&(keyCacheShards-1)]
	s.mu.RLock()
	v, ok := s.items[digest]
	s.mu.RUnlock()
	return v, ok
}

func (c *shardedKeyCache) set(digest [32]byte, v cachedPublicKey) {
	s := &c.shards[digest[0]&(keyCacheShards-1)]
	s.mu.Lock()
	if s.items == nil || len(s.items) >= keyCacheShardLimit {
		// Replace the map so Go GC reclaims bucket backing storage.
		s.items = make(map[[32]byte]cachedPublicKey, keyCacheInitCap)
	}
	s.items[digest] = v
	s.mu.Unlock()
}

var (
	// authorizedKeyCache stores validated public-key lines keyed by SHA-256
	// digest (never retaining raw 16 KiB comment lines).
	authorizedKeyCache shardedKeyCache
	// privateKeyCache stores public keys extracted from PEM private keys in a
	// separate namespace so private PEMs can never satisfy public-key lookups.
	privateKeyCache shardedKeyCache
)

// AuthorizedKeySet is an immutable, pre-validated set of canonical OpenSSH
// public keys parsed from an authorized_keys block (e.g. a ConfigMap/Secret).
// Passing AuthorizedKeySets on Rule avoids redundant normalization and encoding
// when multiple routes share the same external key source.
type AuthorizedKeySet struct {
	keys    []string
	encoded string
}

// Len returns the number of distinct validated public keys in the set.
func (s AuthorizedKeySet) Len() int { return len(s.keys) }

// Keys returns a copy of the canonical authorized_keys lines in the set.
func (s AuthorizedKeySet) Keys() []string { return slices.Clone(s.keys) }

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
	signer, err := ssh.ParsePrivateKey(privatePEM)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	pub := signer.PublicKey()
	if err := validatePublicKey(pub); err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	wrapped, canonical := wrapPublicKey(pub)
	privateKeyCache.set(digest, cachedPublicKey{
		pub:           wrapped,
		canonicalLine: canonical,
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

// ParseHostKey parses a backend host key stored in a <service>-hostkey Secret.
// It accepts either a single-line OpenSSH public key or an OpenSSH PEM private
// key (from which only the public key is extracted).
func ParseHostKey(raw []byte) (ssh.PublicKey, error) {
	if len(raw) == 0 {
		return nil, errors.New("parse host key: empty key data")
	}
	if len(raw) > MaxPrivateKeyPEMBytes {
		return nil, fmt.Errorf("parse host key: exceeds %d bytes", MaxPrivateKeyPEMBytes)
	}
	if bytes.Contains(raw, []byte("-----BEGIN ")) && bytes.Contains(raw, []byte("PRIVATE KEY-----")) {
		return PublicKeyOf(raw)
	}
	return ParsePublicKey(string(raw))
}

func marshalAuthorizedKeyLine(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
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

func encodeSingleKeyBase64(canonical string) string {
	var stackBuf [1024]byte
	rawLen := len(canonical) + 1
	var buf []byte
	if rawLen <= len(stackBuf) {
		buf = stackBuf[:rawLen]
	} else {
		buf = make([]byte, rawLen)
	}
	copy(buf, canonical)
	buf[len(canonical)] = '\n'
	return base64.StdEncoding.EncodeToString(buf)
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
	digest := sha256.Sum256([]byte(line))
	if cached, ok := authorizedKeyCache.get(digest); ok {
		return cached, nil
	}
	key, err := parseAndValidatePublicKey(line)
	if err != nil {
		return cachedPublicKey{}, err
	}
	wrapped, canonical := wrapPublicKey(key)
	entry := cachedPublicKey{
		pub:           wrapped,
		canonicalLine: canonical,
		singleKeyB64:  encodeSingleKeyBase64(canonical),
	}
	authorizedKeyCache.set(digest, entry)
	if canonical != line {
		authorizedKeyCache.set(sha256.Sum256([]byte(canonical)), entry)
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

func parseAuthorizedKeysBlock(raw string, maxKeys int, preEncode bool) ([]string, string, error) {
	if maxKeys <= 0 {
		maxKeys = MaxAuthorizedKeysPerRule
	}
	var (
		keys     []string
		seen     map[string]struct{}
		firstB64 string
		rawBytes int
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
			return nil, "", fmt.Errorf("line %d: %w", lineNum, err)
		}
		norm := entry.canonicalLine
		if len(keys) == 0 {
			keys = append(keys, norm)
			firstB64 = entry.singleKeyB64
			rawBytes = len(norm) + 1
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
			return nil, "", fmt.Errorf("authorized keys exceed maximum of %d keys", maxKeys)
		}
		seen[norm] = struct{}{}
		keys = append(keys, norm)
		rawBytes += len(norm) + 1
	}
	if len(keys) == 0 {
		return nil, "", errors.New("authorized keys block contains no keys")
	}
	if !preEncode {
		return keys, "", nil
	}
	if len(keys) == 1 {
		return keys, firstB64, nil
	}
	return keys, encodeAuthorizedKeysRaw(keys, rawBytes), nil
}

// ParseAuthorizedKeysBlock parses a multi-line OpenSSH authorized_keys block
// such as a ConfigMap or Secret value. Blank lines and '#' comment lines are
// skipped; every remaining line is strictly validated via NormalizeAuthorizedKey
// (rejecting options, certificates, DSA, unsupported key types, weak/oversized
// RSA keys, and control characters). Duplicate keys are collapsed preserving
// first-seen order. An empty key set or more than maxKeys distinct keys returns
// an error. When maxKeys <= 0, MaxAuthorizedKeysPerRule is used.
func ParseAuthorizedKeysBlock(raw string, maxKeys int) ([]string, error) {
	keys, _, err := parseAuthorizedKeysBlock(raw, maxKeys, false)
	return keys, err
}

// ParseAuthorizedKeySet parses and validates a multi-line authorized_keys block
// into a pre-encoded AuthorizedKeySet for zero-overhead reuse across routes.
func ParseAuthorizedKeySet(raw string, maxKeys int) (AuthorizedKeySet, error) {
	keys, encoded, err := parseAuthorizedKeysBlock(raw, maxKeys, true)
	if err != nil {
		return AuthorizedKeySet{}, err
	}
	return AuthorizedKeySet{keys: keys, encoded: encoded}, nil
}

// KnownHostsData returns the base64-encoded known_hosts line pinning key for
// the backend at addr (host:port), the form sshpiper's known_hosts_data takes.
func KnownHostsData(addr string, key ssh.PublicKey) string {
	host := knownhosts.Normalize(addr)
	pub := AuthorizedKeyLine(key)
	rawLen := len(host) + 1 + len(pub) + 1
	var stackRaw [256]byte
	var raw []byte
	if rawLen <= len(stackRaw) {
		raw = stackRaw[:0]
	} else {
		raw = make([]byte, 0, rawLen)
	}
	raw = append(raw, host...)
	raw = append(raw, ' ')
	raw = append(raw, pub...)
	raw = append(raw, '\n')
	return base64.StdEncoding.EncodeToString(raw)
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
	return pfx.Masked().String(), nil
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
