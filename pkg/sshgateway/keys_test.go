package sshgateway

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func syntheticRSAPublicKeyLine(t *testing.T, bits int, seed int64) string {
	t.Helper()
	n := new(big.Int).SetBit(big.NewInt(seed*2+1), bits-1, 1)
	pub, err := ssh.NewPublicKey(&rsa.PublicKey{N: n, E: 65537})
	if err != nil {
		t.Fatalf("ssh.NewPublicKey(%d bits): %v", bits, err)
	}
	return AuthorizedKeyLine(pub)
}

func TestNormalizeAuthorizedKey(t *testing.T) {
	_, ed, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	weakRSALine := syntheticRSAPublicKeyLine(t, 1024, 1)
	maxRSALine := syntheticRSAPublicKeyLine(t, MaxRSABits, 2)
	overRSALine := syntheticRSAPublicKeyLine(t, MaxRSABits+1, 3)

	tests := []struct {
		name    string
		in      string
		wantErr string
	}{
		{name: "plain ed25519 key", in: ed},
		{name: "key with comment is canonicalised", in: ed + " alice@laptop"},
		{name: "rsa at max bits accepted", in: maxRSALine},
		{name: "forced command option", in: `command="id" ` + ed, wantErr: "options"},
		{name: "from option", in: `from="10.0.0.0/8" ` + ed, wantErr: "options"},
		{name: "embedded newline", in: ed + "\n" + ed, wantErr: "single line"},
		{name: "embedded carriage return", in: ed + "\r", wantErr: "single line"},
		{name: "null byte injection", in: ed + "\x00comment", wantErr: "control"},
		{name: "escape sequence injection", in: ed + " \x1b[31mred", wantErr: "control"},
		{
			name:    "oversized key line",
			in:      ed + " " + strings.Repeat("a", MaxAuthorizedKeyLineBytes),
			wantErr: "maximum length",
		},
		{name: "not a key", in: "ssh-ed25519 AAAA", wantErr: "parse key"},
		{name: "empty", in: "", wantErr: "parse key"},
		{name: "rsa below minimum", in: weakRSALine, wantErr: "at least"},
		{name: "rsa above maximum", in: overRSALine, wantErr: "at most 8192 bits"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NormalizeAuthorizedKey(tt.in)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("NormalizeAuthorizedKey() error = %v, want containing %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeAuthorizedKey() error = %v", err)
			}
			if strings.Contains(got, " alice") || strings.Contains(got, "\n") {
				t.Fatalf("NormalizeAuthorizedKey() = %q, want canonical form without comment", got)
			}
		})
	}
}

func TestMaxRSABitsEnforced(t *testing.T) {
	if MaxRSABits != 8192 {
		t.Fatalf("MaxRSABits = %d, want 8192", MaxRSABits)
	}
	// Verify defense-in-depth inside validatePublicKey directly, since x/crypto/ssh
	// v0.54+ also rejects RSA moduli > 8192 bits during ParseAuthorizedKey.
	n := new(big.Int).SetBit(big.NewInt(7), MaxRSABits, 1)
	overPub, err := ssh.NewPublicKey(&rsa.PublicKey{N: n, E: 65537})
	if err != nil {
		t.Fatalf("ssh.NewPublicKey(%d bits): %v", MaxRSABits+1, err)
	}
	if err := validatePublicKey(overPub); err == nil || !strings.Contains(err.Error(), "at most 8192 bits") {
		t.Fatalf("validatePublicKey(%d bits) error = %v, want containing %q", MaxRSABits+1, err, "at most 8192 bits")
	}
}

func TestNormalizeAuthorizedKeyRejectsCertificates(t *testing.T) {
	_, ed, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(ed))
	if err != nil {
		t.Fatal(err)
	}
	signerPriv := mustSigner(t)
	cert := &ssh.Certificate{
		Key:             pub,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{testUserAlice},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, signerPriv); err != nil {
		t.Fatal(err)
	}
	line := string(ssh.MarshalAuthorizedKey(cert))
	if _, err := NormalizeAuthorizedKey(strings.TrimSpace(line)); err == nil ||
		!strings.Contains(err.Error(), "certificates") {
		t.Fatalf("NormalizeAuthorizedKey(cert) error = %v, want certificates rejected", err)
	}
}

func mustSigner(t *testing.T) ssh.Signer {
	t.Helper()
	pemBytes, _, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.ParsePrivateKey(pemBytes)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestGenerateEd25519RoundTrip(t *testing.T) {
	privPEM, line, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := PublicKeyOf(privPEM)
	if err != nil {
		t.Fatal(err)
	}
	if got := AuthorizedKeyLine(pub); got != line {
		t.Fatalf("PublicKeyOf() = %q, want the generated public key %q", got, line)
	}
	if !strings.HasPrefix(line, "ssh-ed25519 ") {
		t.Fatalf("public key = %q, want an ssh-ed25519 line", line)
	}
	if _, ok := pub.(ssh.CryptoPublicKey); !ok {
		t.Fatalf("PublicKeyOf() returned %T, want ssh.CryptoPublicKey", pub)
	}
}

func TestFingerprintSHA256(t *testing.T) {
	if got := FingerprintSHA256(nil); got != "" {
		t.Fatalf("FingerprintSHA256(nil) = %q, want empty", got)
	}
	_, line, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParsePublicKey(line)
	if err != nil {
		t.Fatal(err)
	}
	got := FingerprintSHA256(pub)
	want := ssh.FingerprintSHA256(pub)
	if got != want || !strings.HasPrefix(got, "SHA256:") {
		t.Fatalf("FingerprintSHA256() = %q, want %q", got, want)
	}
}

func TestShardedKeyCacheOver20KUniqueKeys(t *testing.T) {
	_, basePub, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	const total = 20000
	for i := range total {
		line := fmt.Sprintf("%s user-%d@host", basePub, i)
		got, err := NormalizeAuthorizedKey(line)
		if err != nil {
			t.Fatalf("NormalizeAuthorizedKey(%d) error = %v", i, err)
		}
		if got != basePub {
			t.Fatalf("NormalizeAuthorizedKey(%d) = %q, want %q", i, got, basePub)
		}
	}
	// Re-querying should hit the 64-shard cache (cap 65,536) without error.
	for i := range 256 {
		line := fmt.Sprintf("%s user-%d@host", basePub, i*75)
		got, err := NormalizeAuthorizedKey(line)
		if err != nil || got != basePub {
			t.Fatalf("cached NormalizeAuthorizedKey(%d) = (%q, %v)", i, got, err)
		}
	}

	// Private key PEM cached via PublicKeyOf must NEVER satisfy ParsePublicKey.
	privPEM, _, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := PublicKeyOf(privPEM); err != nil {
		t.Fatalf("PublicKeyOf() error = %v", err)
	}
	if _, err := ParsePublicKey(string(privPEM)); err == nil {
		t.Fatal("ParsePublicKey accepted a cached private PEM, want error")
	}
}

func TestParseAuthorizedKeySet(t *testing.T) {
	_, k1, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	_, k2, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	_, k3, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}

	weakRSALine := syntheticRSAPublicKeyLine(t, 1024, 9)

	pub1, err := ParsePublicKey(k1)
	if err != nil {
		t.Fatal(err)
	}
	cert := &ssh.Certificate{
		Key:             pub1,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{testUserAlice},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, mustSigner(t)); err != nil {
		t.Fatal(err)
	}
	certLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))

	t.Run("parses comments blanks crlf and deduplicates", func(t *testing.T) {
		block := strings.Join([]string{
			"# team keys",
			"   # indented comment",
			"",
			"  " + k1 + " alice@laptop\r",
			"\t\r",
			k2 + " bob@desktop",
			k1 + " alice@backup\r",
		}, "\n")
		want := []string{k1, k2}
		ks, err := ParseAuthorizedKeySet(block, 2)
		if err != nil {
			t.Fatalf("ParseAuthorizedKeySet() error = %v", err)
		}
		if ks.Len() != 2 || !slices.Equal(ks.Keys(), want) {
			t.Fatalf("ParseAuthorizedKeySet() = %v (len=%d), want %v", ks.Keys(), ks.Len(), want)
		}
		wantWire := []string{extractWireKeyB64(k1), extractWireKeyB64(k2)}
		if !slices.Equal(ks.WireKeysB64(), wantWire) {
			t.Fatalf("AuthorizedKeySet.WireKeysB64() = %v, want %v", ks.WireKeysB64(), wantWire)
		}
	})

	t.Run("zero maxKeys defaults to MaxAuthorizedKeysPerRule", func(t *testing.T) {
		ks, err := ParseAuthorizedKeySet(k1+"\n", 0)
		if err != nil {
			t.Fatalf("ParseAuthorizedKeySet() error = %v", err)
		}
		if !slices.Equal(ks.Keys(), []string{k1}) {
			t.Fatalf("ParseAuthorizedKeySet() = %v, want [%s]", ks.Keys(), k1)
		}
	})

	tests := []struct {
		name    string
		raw     string
		maxKeys int
		wantErr string
	}{
		{name: "empty block", raw: "", maxKeys: 10, wantErr: "contains no keys"},
		{name: "comments and blanks only", raw: "# comment\n  \n\t\r\n", maxKeys: 10, wantErr: "contains no keys"},
		{name: "rejects options on second line", raw: k1 + "\ncommand=\"id\" " + k2, maxKeys: 10, wantErr: "line 2:"},
		{name: "rejects no-pty option", raw: "no-pty " + k1, maxKeys: 10, wantErr: "key options are not allowed"},
		{name: "rejects certificates", raw: k1 + "\n" + certLine, maxKeys: 10, wantErr: "certificates are not allowed"},
		{name: "rejects weak rsa", raw: weakRSALine, maxKeys: 10, wantErr: "at least 2048 bits"},
		{name: "rejects embedded CR", raw: k1 + "\r" + k2, maxKeys: 10, wantErr: "must be a single line"},
		{name: "rejects control char", raw: k1 + "\x00", maxKeys: 10, wantErr: "invalid control characters"},
		{name: "enforces maxKeys", raw: k1 + "\n" + k2 + "\n" + k3, maxKeys: 2, wantErr: "exceed maximum"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseAuthorizedKeySet(tt.raw, tt.maxKeys)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("ParseAuthorizedKeySet() = (%v, %v), want error containing %q", got.Keys(), err, tt.wantErr)
			}
		})
	}
}

const (
	testAllowCIDR   = "10.0.0.0/8"
	testAllowCIDR2  = "172.16.0.0/12"
	testIPv4        = "10.0.0.1"
	testIPv6        = "2001:db8::1"
	testIPv6CIDR    = "2001:db8::/32"
	testIPv6SubCIDR = "2001:db8:1::/48"
	testClientIPv4  = "10.10.1.5"
	testProbeIPv4   = "10.1.2.3"
)

func TestParseCIDRList(t *testing.T) {
	got, err := ParseCIDRList([]string{" 10.0.0.5/8 ", "192.168.1.42/24", "2001:db8::1/32"})
	if err != nil {
		t.Fatalf("ParseCIDRList() error = %v", err)
	}
	want := []string{testAllowCIDR, "192.168.1.0/24", testIPv6CIDR}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseCIDRList() = %v, want %v", got, want)
	}

	if empty, err := ParseCIDRList(nil); err != nil || empty != nil {
		t.Fatalf("ParseCIDRList(nil) = (%v, %v), want (nil, nil)", empty, err)
	}
	if _, err := ParseCIDRList([]string{testIPv4}); err == nil {
		t.Fatal("ParseCIDRList() succeeded for bare IP without mask, want error")
	}

	// IPv4-mapped IPv6 prefixes >= /96 are unmapped to canonical IPv4 CIDRs and deduplicated.
	unmapped, err := ParseCIDRList([]string{"::ffff:10.0.0.5/104", testAllowCIDR})
	if err != nil {
		t.Fatalf("ParseCIDRList(4in6) error = %v", err)
	}
	if !slices.Equal(unmapped, []string{testAllowCIDR}) {
		t.Fatalf("ParseCIDRList(4in6) = %v, want [%s]", unmapped, testAllowCIDR)
	}

	// IPv4-mapped IPv6 prefixes < /96 span beyond IPv4 and must be rejected.
	if _, err := ParseCIDRList([]string{"::ffff:0:0/64"}); err == nil {
		t.Fatal("ParseCIDRList(::ffff:0:0/64) succeeded, want error")
	}
}

func TestParseIPOrCIDRList(t *testing.T) {
	if empty, err := ParseIPOrCIDRList(nil); err != nil || empty != nil {
		t.Fatalf("ParseIPOrCIDRList(nil) = (%v, %v), want (nil, nil)", empty, err)
	}
	if empty, err := ParseIPOrCIDRList([]string{}); err != nil || empty != nil {
		t.Fatalf("ParseIPOrCIDRList(empty) = (%v, %v), want (nil, nil)", empty, err)
	}

	got, err := ParseIPOrCIDRList([]string{
		" " + testIPv4 + " ",
		"::ffff:10.0.0.1",
		"2001:0db8::0001",
		"192.168.2.9/24",
		"::ffff:10.0.0.5/104",
		testAllowCIDR,
		"2001:db8:1::9/48",
	})
	if err != nil {
		t.Fatalf("ParseIPOrCIDRList() error = %v", err)
	}
	want := []string{testIPv4, testIPv6, "192.168.2.0/24", testAllowCIDR, testIPv6SubCIDR}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseIPOrCIDRList() = %v, want %v", got, want)
	}

	invalid := []struct {
		name  string
		entry string
	}{
		{name: "empty entry", entry: ""},
		{name: "not an ip", entry: "not-an-ip"},
		{name: "invalid cidr prefix", entry: "10.0.0.1/33"},
		{name: "4in6 prefix below 96", entry: "::ffff:0:0/64"},
		{name: "ipv6 zone", entry: "fe80::1%eth0"},
	}
	for _, tt := range invalid {
		t.Run(tt.name, func(t *testing.T) {
			if res, err := ParseIPOrCIDRList([]string{tt.entry}); err == nil {
				t.Fatalf("ParseIPOrCIDRList(%q) = %v, want error", tt.entry, res)
			}
		})
	}
}

func TestParsePublicKeyAndParseHostKey(t *testing.T) {
	privPEM, pubLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}

	pub, err := ParsePublicKey(pubLine + " host@backend\n")
	if err != nil {
		t.Fatalf("ParsePublicKey(pubLine) error = %v", err)
	}
	if got := AuthorizedKeyLine(pub); got != pubLine {
		t.Fatalf("ParsePublicKey() = %q, want %q", got, pubLine)
	}

	// ParsePublicKey must reject private PEM keys, options, and empty strings.
	if _, err := ParsePublicKey(string(privPEM)); err == nil {
		t.Fatal("ParsePublicKey(privPEM) succeeded, want error")
	}
	if _, err := ParsePublicKey(`from="10.0.0.0/8" ` + pubLine); err == nil {
		t.Fatal("ParsePublicKey(with options) succeeded, want error")
	}
	if _, err := ParsePublicKey("   "); err == nil {
		t.Fatal("ParsePublicKey(empty) succeeded, want error")
	}

	// ParseHostKey strictly requires OpenSSH public key format and forbids private PEMs.
	fromPub, err := ParseHostKey([]byte(pubLine + "\n"))
	if err != nil {
		t.Fatalf("ParseHostKey(pubLine) error = %v", err)
	}
	if got := AuthorizedKeyLine(fromPub); got != pubLine {
		t.Fatalf("ParseHostKey(pubLine) = %q, want %q", got, pubLine)
	}

	fromPubComment, err := ParseHostKey([]byte(pubLine + " not a PRIVATE KEY\n"))
	if err != nil {
		t.Fatalf("ParseHostKey(pubLine with PRIVATE KEY comment) error = %v", err)
	}
	if got := AuthorizedKeyLine(fromPubComment); got != pubLine {
		t.Fatalf("ParseHostKey(pubLine with comment) = %q, want %q", got, pubLine)
	}

	const wantPEMErr = "private key PEM is forbidden for backend host verification; provide an OpenSSH public key"
	if _, err := ParseHostKey(privPEM); err == nil || !strings.Contains(err.Error(), wantPEMErr) {
		t.Fatalf("ParseHostKey(privPEM) err = %v, want containing %q", err, wantPEMErr)
	}
	if _, err := ParseHostKey([]byte(pubLine + "\n" + string(privPEM))); err == nil ||
		!strings.Contains(err.Error(), wantPEMErr) {
		t.Fatalf("ParseHostKey(pub+privPEM) err = %v, want containing %q", err, wantPEMErr)
	}

	if _, err := ParseHostKey(nil); err == nil {
		t.Fatal("ParseHostKey(nil) succeeded, want error")
	}

	// Comment containing "-----BEGIN PRIVATE KEY-----" must still parse as public key.
	fromPubBeginComment, err := ParseHostKey([]byte(pubLine + " -----BEGIN PRIVATE KEY-----\n"))
	if err != nil {
		t.Fatalf("ParseHostKey(pubLine with BEGIN comment) error = %v", err)
	}
	if got := AuthorizedKeyLine(fromPubBeginComment); got != pubLine {
		t.Fatalf("ParseHostKey(BEGIN comment) = %q, want %q", got, pubLine)
	}

	// Multi-line host keys deduplicate and preserve order across Ed25519 + RSA + ECDSA.
	rsaHost := syntheticRSAPublicKeyLine(t, 2048, 42)
	multiBlock := strings.Join([]string{
		"# primary ed25519 host key",
		"",
		pubLine,
		rsaHost + " rsa-backup",
		pubLine + " dup",
	}, "\n")
	hostKeys, err := ParseHostKeys([]byte(multiBlock))
	if err != nil {
		t.Fatalf("ParseHostKeys(multi) error = %v", err)
	}
	if len(hostKeys) != 2 || AuthorizedKeyLine(hostKeys[0]) != pubLine || AuthorizedKeyLine(hostKeys[1]) != rsaHost {
		t.Fatalf("ParseHostKeys(multi) got %d keys", len(hostKeys))
	}
}

func TestParsePrivateKeyAndValidation(t *testing.T) {
	privPEM, pubLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ParsePrivateKey(privPEM)
	if err != nil {
		t.Fatalf("ParsePrivateKey(ed25519) error = %v", err)
	}
	if got := AuthorizedKeyLine(signer.PublicKey()); got != pubLine {
		t.Fatalf("ParsePrivateKey().PublicKey() = %q, want %q", got, pubLine)
	}

	if _, err := ParsePrivateKey(nil); err == nil {
		t.Fatal("ParsePrivateKey(nil) succeeded, want error")
	}
	if _, err := ParsePrivateKey(bytes.Repeat([]byte("a"), MaxPrivateKeyPEMBytes+1)); err == nil {
		t.Fatal("ParsePrivateKey(oversized) succeeded, want error")
	}

	weakRSA, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(weakRSA),
	})
	if _, err := ParsePrivateKey(weakPEM); err == nil || !strings.Contains(err.Error(), "at least 2048 bits") {
		t.Fatalf("ParsePrivateKey(1024-bit RSA) error = %v, want weak RSA rejected", err)
	}
}

func TestKeyCacheCommentSharingBoundsAndWireValidation(t *testing.T) {
	_, pubLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	// First insert warms canonical entry; 500 comment variants must reuse that single slot.
	if _, err := NormalizeAuthorizedKey(pubLine); err != nil {
		t.Fatal(err)
	}
	countCache := func(c *shardedKeyCache) int {
		total := 0
		for i := range c.shards {
			c.shards[i].mu.RLock()
			total += len(c.shards[i].items)
			c.shards[i].mu.RUnlock()
		}
		return total
	}
	before := countCache(&authorizedKeyCache)
	for i := range 500 {
		if _, err := NormalizeAuthorizedKey(fmt.Sprintf("%s comment-variant-%d", pubLine, i)); err != nil {
			t.Fatalf("variant %d failed: %v", i, err)
		}
	}
	if after := countCache(&authorizedKeyCache); after != before {
		t.Fatalf("authorizedKeyCache grew from %d to %d for comment variants, want shared entry", before, after)
	}

	if privateKeyCache.shardLimit != privateKeyCacheShardLimit ||
		keyCacheShards*privateKeyCache.shardLimit != 4096 {
		t.Fatalf("privateKeyCache cap = %d, want 4096", keyCacheShards*privateKeyCache.shardLimit)
	}

	// validateWireKeyCached accepts valid keys and rejects certs, weak RSA, and garbage.
	pub, err := ParsePublicKey(pubLine)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateWireKeyCached(pub.Marshal()); err != nil {
		t.Fatalf("validateWireKeyCached(ed25519) error = %v", err)
	}
	// Second call hits wireKeyValidCache fast path.
	if _, err := validateWireKeyCached(pub.Marshal()); err != nil {
		t.Fatalf("validateWireKeyCached(cached) error = %v", err)
	}

	cert := &ssh.Certificate{
		Key:             pub,
		CertType:        ssh.UserCert,
		ValidPrincipals: []string{testUserAlice},
		ValidBefore:     ssh.CertTimeInfinity,
	}
	if err := cert.SignCert(rand.Reader, mustSigner(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := validateWireKeyCached(cert.Marshal()); err == nil {
		t.Fatal("validateWireKeyCached accepted SSH certificate, want error")
	}

	weakN := new(big.Int).SetBit(big.NewInt(11), 1023, 1)
	weakPub, err := ssh.NewPublicKey(&rsa.PublicKey{N: weakN, E: 65537})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := validateWireKeyCached(weakPub.Marshal()); err == nil {
		t.Fatal("validateWireKeyCached accepted 1024-bit RSA wire key, want error")
	}
	if _, err := validateWireKeyCached([]byte("corrupt-wire-key")); err == nil {
		t.Fatal("validateWireKeyCached accepted corrupt wire bytes, want error")
	}
}
