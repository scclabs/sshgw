package sshgateway

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func TestNormalizeAuthorizedKey(t *testing.T) {
	_, ed, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	weakRSA, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		in      string
		wantErr string
	}{
		{name: "plain ed25519 key", in: ed},
		{name: "key with comment is canonicalised", in: ed + " alice@laptop"},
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
		{name: "rsa below minimum", in: AuthorizedKeyLine(weakRSA), wantErr: "at least"},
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
	cert := &ssh.Certificate{Key: pub, CertType: ssh.UserCert, ValidBefore: ssh.CertTimeInfinity}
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
}

func TestKnownHostsData(t *testing.T) {
	_, line, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		addr     string
		wantHost string
	}{
		{addr: testBackend, wantHost: "app.project-a.svc"},
		{addr: "app.project-a.svc:2222", wantHost: "[app.project-a.svc]:2222"},
	}
	for _, tt := range tests {
		raw, err := base64.StdEncoding.DecodeString(KnownHostsData(tt.addr, pub))
		if err != nil {
			t.Fatal(err)
		}
		want := tt.wantHost + " " + line + "\n"
		if string(raw) != want {
			t.Fatalf("KnownHostsData(%s) = %q, want %q", tt.addr, raw, want)
		}
	}
}

const (
	testAllowCIDR  = "10.0.0.0/8"
	testAllowCIDR2 = "172.16.0.0/12"
)

func TestParseCIDRList(t *testing.T) {
	got, err := ParseCIDRList([]string{" 10.0.0.5/8 ", "192.168.1.42/24", "2001:db8::1/32"})
	if err != nil {
		t.Fatalf("ParseCIDRList() error = %v", err)
	}
	want := []string{testAllowCIDR, "192.168.1.0/24", "2001:db8::/32"}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseCIDRList() = %v, want %v", got, want)
	}

	if empty, err := ParseCIDRList(nil); err != nil || empty != nil {
		t.Fatalf("ParseCIDRList(nil) = (%v, %v), want (nil, nil)", empty, err)
	}
	if _, err := ParseCIDRList([]string{"10.0.0.1"}); err == nil {
		t.Fatal("ParseCIDRList() succeeded for bare IP without mask, want error")
	}

	// IPv4-mapped IPv6 prefixes >= /96 are unmapped to canonical IPv4 CIDRs and deduplicated.
	unmapped, err := ParseCIDRList([]string{"::ffff:10.0.0.5/104", "10.0.0.0/8"})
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

func TestFormatAuthorizedKeysFromOption(t *testing.T) {
	tests := []struct {
		name    string
		allowed []string
		denied  []string
		want    string
		wantErr bool
	}{
		{name: "empty", want: ""},
		{
			name:    "allow only",
			allowed: []string{"10.0.0.1/8", testAllowCIDR2},
			want:    `from="10.0.0.0/8,172.16.0.0/12"`,
		},
		{
			name:   "deny only appends wildcard",
			denied: []string{"10.1.0.5/16"},
			want:   `from="!10.1.0.0/16,*"`,
		},
		{
			name:    "deny before allow",
			allowed: []string{testAllowCIDR},
			denied:  []string{"10.1.0.0/16"},
			want:    `from="!10.1.0.0/16,10.0.0.0/8"`,
		},
		{name: "invalid allowed", allowed: []string{"bad-cidr"}, wantErr: true},
		{name: "invalid denied", denied: []string{"300.0.0.1/24"}, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := FormatAuthorizedKeysFromOption(tt.allowed, tt.denied)
			if tt.wantErr {
				if err == nil {
					t.Fatalf("FormatAuthorizedKeysFromOption() succeeded (%q), want error", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("FormatAuthorizedKeysFromOption() error = %v", err)
			}
			if got != tt.want {
				t.Fatalf("FormatAuthorizedKeysFromOption() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFormatAuthorizedKeyWithCIDRs(t *testing.T) {
	_, ed, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	got, err := FormatAuthorizedKeyWithCIDRs(ed+" user@host", []string{testAllowCIDR}, []string{"10.2.0.0/16"})
	if err != nil {
		t.Fatalf("FormatAuthorizedKeyWithCIDRs() error = %v", err)
	}
	want := `from="!10.2.0.0/16,10.0.0.0/8" ` + ed
	if got != want {
		t.Fatalf("FormatAuthorizedKeyWithCIDRs() = %q, want %q", got, want)
	}

	if _, err := FormatAuthorizedKeyWithCIDRs(`command="id" `+ed, []string{testAllowCIDR}, nil); err == nil {
		t.Fatal("FormatAuthorizedKeyWithCIDRs() accepted user-supplied key options, want error")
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

	// ParseHostKey accepts both a public key line and a legacy private PEM.
	fromPub, err := ParseHostKey([]byte(pubLine + "\n"))
	if err != nil {
		t.Fatalf("ParseHostKey(pubLine) error = %v", err)
	}
	if got := AuthorizedKeyLine(fromPub); got != pubLine {
		t.Fatalf("ParseHostKey(pubLine) = %q, want %q", got, pubLine)
	}

	fromPriv, err := ParseHostKey(privPEM)
	if err != nil {
		t.Fatalf("ParseHostKey(privPEM) error = %v", err)
	}
	if got := AuthorizedKeyLine(fromPriv); got != pubLine {
		t.Fatalf("ParseHostKey(privPEM) = %q, want %q", got, pubLine)
	}

	if _, err := ParseHostKey(nil); err == nil {
		t.Fatal("ParseHostKey(nil) succeeded, want error")
	}
}
