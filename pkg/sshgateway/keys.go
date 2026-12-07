// Package sshgateway holds the parts of the SSH gateway that do not touch the
// cluster: key handling, the sshd configuration of backends, and the sshpiper
// configuration that routes connections to them.
package sshgateway

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

const (
	// MinRSABits is the smallest RSA key accepted in an authorized key.
	MinRSABits = 2048
	// MaxRSABits is the largest RSA key accepted in an authorized key.
	MaxRSABits = 16384
	// MaxAuthorizedKeyLineBytes bounds authorized_keys input lines to prevent parser DoS.
	MaxAuthorizedKeyLineBytes = 16384
	// MaxAuthorizedKeysPerRule bounds the distinct authorized public keys admitted by one rule.
	MaxAuthorizedKeysPerRule = 256
	// MaxPrivateKeyPEMBytes bounds PEM host keys read from cluster Secrets.
	MaxPrivateKeyPEMBytes = 65536
	maxKeyCacheEntries    = 16384
)

type boundedCache[K comparable, V any] struct {
	mu    sync.RWMutex
	items map[K]V
}

func (c *boundedCache[K, V]) get(k K) (V, bool) {
	c.mu.RLock()
	v, ok := c.items[k]
	c.mu.RUnlock()
	return v, ok
}

func (c *boundedCache[K, V]) set(k K, v V) {
	c.mu.Lock()
	if c.items == nil {
		c.items = make(map[K]V, 64)
	} else if len(c.items) >= maxKeyCacheEntries {
		clear(c.items)
	}
	c.items[k] = v
	c.mu.Unlock()
}

var (
	normalizedKeyCache boundedCache[string, string]
	publicKeyCache     boundedCache[[32]byte, ssh.PublicKey]
)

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
	return pem.EncodeToMemory(block), AuthorizedKeyLine(sshPub), nil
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
	if cached, ok := publicKeyCache.get(digest); ok {
		return cached, nil
	}
	signer, err := ssh.ParsePrivateKey(privatePEM)
	if err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	pub := signer.PublicKey()
	if err := validatePublicKey(pub); err != nil {
		return nil, fmt.Errorf("parse private key: %w", err)
	}
	publicKeyCache.set(digest, pub)
	return pub, nil
}

// ParsePublicKey validates and parses a single-line OpenSSH public key.
// Options, certificates, DSA keys, unsupported key types, weak/oversized RSA
// keys, and private keys are rejected.
func ParsePublicKey(line string) (ssh.PublicKey, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil, errors.New("parse key: empty key")
	}
	digest := sha256.Sum256([]byte(trimmed))
	if cached, ok := publicKeyCache.get(digest); ok {
		return cached, nil
	}
	pub, err := parseAndValidatePublicKey(trimmed)
	if err != nil {
		return nil, err
	}
	publicKeyCache.set(digest, pub)
	return pub, nil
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
	if bytes.Contains(raw, []byte("PRIVATE KEY")) {
		return PublicKeyOf(raw)
	}
	return ParsePublicKey(string(raw))
}

// AuthorizedKeyLine formats a public key as one authorized_keys line without
// options and without the trailing newline.
func AuthorizedKeyLine(key ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
}

// FingerprintSHA256 returns the OpenSSH SHA-256 fingerprint ("SHA256:...") of
// pub, or an empty string when pub is nil.
func FingerprintSHA256(pub ssh.PublicKey) string {
	if pub == nil {
		return ""
	}
	return ssh.FingerprintSHA256(pub)
}

// isAllowedPublicKeyType permits modern non-certificate OpenSSH key algorithms
// and rejects legacy DSA or unknown/custom types.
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

// NormalizeAuthorizedKey checks one public key of a route and returns it in
// canonical form. Keys with options (from=, command=, ...) and certificates are
// rejected: a route grants a plain login and nothing more. DSA keys, unsupported
// key types, and RSA keys outside [MinRSABits, MaxRSABits] are rejected as well.
func NormalizeAuthorizedKey(line string) (string, error) {
	if cached, ok := normalizedKeyCache.get(line); ok {
		return cached, nil
	}
	key, err := parseAndValidatePublicKey(line)
	if err != nil {
		return "", err
	}
	canonical := AuthorizedKeyLine(key)
	normalizedKeyCache.set(line, canonical)
	return canonical, nil
}

// ParseAuthorizedKeysBlock parses a multi-line OpenSSH authorized_keys block
// such as a ConfigMap or Secret value. Blank lines and '#' comment lines are
// skipped; every remaining line is strictly validated via NormalizeAuthorizedKey
// (rejecting options, certificates, DSA, unsupported key types, weak/oversized
// RSA keys, and control characters). Duplicate keys are collapsed preserving
// first-seen order. An empty key set or more than maxKeys distinct keys returns
// an error. When maxKeys <= 0, MaxAuthorizedKeysPerRule is used.
func ParseAuthorizedKeysBlock(raw string, maxKeys int) ([]string, error) {
	if maxKeys <= 0 {
		maxKeys = MaxAuthorizedKeysPerRule
	}
	var (
		keys []string
		seen map[string]struct{}
	)
	lineNum := 0
	for line := range strings.SplitSeq(raw, "\n") {
		lineNum++
		trimmed := strings.Trim(strings.TrimSuffix(line, "\r"), " \t")
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		norm, err := NormalizeAuthorizedKey(trimmed)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", lineNum, err)
		}
		if seen == nil {
			seen = make(map[string]struct{}, 4)
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		if len(keys) >= maxKeys {
			return nil, fmt.Errorf("authorized keys exceed maximum of %d keys", maxKeys)
		}
		seen[norm] = struct{}{}
		keys = append(keys, norm)
	}
	if len(keys) == 0 {
		return nil, errors.New("authorized keys block contains no keys")
	}
	return keys, nil
}

// KnownHostsLine returns the known_hosts entry that pins key for the sshd at
// addr (host:port), in the form the SSH client checks it against.
func KnownHostsLine(addr string, key ssh.PublicKey) string {
	return knownhosts.Normalize(addr) + " " + AuthorizedKeyLine(key)
}

// KnownHostsData is KnownHostsLine base64-encoded, the form sshpiper's
// known_hosts_data takes.
func KnownHostsData(addr string, key ssh.PublicKey) string {
	host := knownhosts.Normalize(addr)
	pub := AuthorizedKeyLine(key)
	raw := make([]byte, 0, len(host)+1+len(pub)+1)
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

// ParseCIDRList validates a slice of CIDR blocks with netip.ParsePrefix,
// unmaps IPv4-mapped IPv6 prefixes, and returns their canonical deduplicated
// string representation.
func ParseCIDRList(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		canonical, err := canonicalizeCIDR(entry, strings.TrimSpace(entry))
		if err != nil {
			return nil, err
		}
		if _, dup := seen[canonical]; !dup {
			seen[canonical] = struct{}{}
			out = append(out, canonical)
		}
	}
	return out, nil
}

// ParseIPOrCIDRList validates a slice of IP addresses or CIDR blocks, unmaps
// IPv4-mapped IPv6 addresses and prefixes, and returns their canonical
// deduplicated string representation.
func ParseIPOrCIDRList(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, entry := range raw {
		trimmed := strings.TrimSpace(entry)
		var canonical string
		if strings.Contains(trimmed, "/") {
			var err error
			canonical, err = canonicalizeCIDR(entry, trimmed)
			if err != nil {
				return nil, err
			}
		} else {
			addr, err := netip.ParseAddr(trimmed)
			if err != nil {
				return nil, fmt.Errorf("invalid IP or CIDR %q: %w", entry, err)
			}
			if addr.Zone() != "" {
				return nil, fmt.Errorf("invalid IP %q: IPv6 zone is not allowed", entry)
			}
			canonical = addr.Unmap().String()
		}
		if _, dup := seen[canonical]; !dup {
			seen[canonical] = struct{}{}
			out = append(out, canonical)
		}
	}
	return out, nil
}

// FormatAuthorizedKeysFromOption builds an OpenSSH `from="..."` option prefix
// from validated allow and deny CIDR lists, returning "" when neither is set.
// Denied CIDRs appear negated ahead of allowed CIDRs so denies always win, and
// a deny-only policy appends ",*" as required by OpenSSH pattern-list matching.
func FormatAuthorizedKeysFromOption(allowed, denied []string) (string, error) {
	cleanAllowed, err := ParseCIDRList(allowed)
	if err != nil {
		return "", err
	}
	cleanDenied, err := ParseCIDRList(denied)
	if err != nil {
		return "", err
	}
	if len(cleanAllowed) == 0 && len(cleanDenied) == 0 {
		return "", nil
	}
	var b strings.Builder
	b.Grow(16 + (len(cleanDenied)+len(cleanAllowed))*20)
	b.WriteString(`from="`)
	first := true
	for _, c := range cleanDenied {
		if !first {
			b.WriteByte(',')
		}
		b.WriteByte('!')
		b.WriteString(c)
		first = false
	}
	for _, c := range cleanAllowed {
		if !first {
			b.WriteByte(',')
		}
		b.WriteString(c)
		first = false
	}
	if len(cleanAllowed) == 0 {
		b.WriteString(",*")
	}
	b.WriteByte('"')
	return b.String(), nil
}

// FormatAuthorizedKeyWithCIDRs validates a user's plain authorized key (still
// rejecting any user-supplied key options) and prepends any platform-generated
// `from="..."` source CIDR option.
func FormatAuthorizedKeyWithCIDRs(line string, allowed, denied []string) (string, error) {
	canonical, err := NormalizeAuthorizedKey(line)
	if err != nil {
		return "", err
	}
	fromOpt, err := FormatAuthorizedKeysFromOption(allowed, denied)
	if err != nil {
		return "", err
	}
	if fromOpt == "" {
		return canonical, nil
	}
	return fromOpt + " " + canonical, nil
}
