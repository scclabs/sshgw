package sshgateway

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

func mustEd25519PubWireB64(t testing.TB, seed int64) (string, []byte) {
	t.Helper()
	var s [32]byte
	for i := range s {
		s[i] = byte(seed + int64(i)*17)
	}
	priv := ed25519.NewKeyFromSeed(s[:])
	sshPub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatal(err)
	}
	wire := sshPub.Marshal()
	return base64.StdEncoding.EncodeToString(wire), wire
}

func FuzzBinaryShardArena(f *testing.F) {
	pubB64, wireKey := mustEd25519PubWireB64(f, 1)
	_, hkPubLine, err := GenerateEd25519()
	if err != nil {
		f.Fatal(err)
	}
	raw, err := MarshalBinaryShard(0, 1, 1, ShardOptions{
		GatewayAllowedCIDRs: []string{"10.0.0.0/8"},
		GatewayRateLimit:    &RateLimit{MaxConnections: 10, WindowSeconds: 10},
	}, []RouteEntry{{
		Usernames:    []string{testUserAlice},
		Backend:      testBackend,
		BackendUser:  testBackendUser,
		WireKeysB64:  []string{pubB64},
		HostKeyLine:  hkPubLine,
		AllowedCIDRs: []string{"10.1.0.0/16"},
	}})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(raw)
	f.Add(CompressShardEnvelope(raw))
	f.Add([]byte("SSHGWB01short"))

	ip := netip.MustParseAddr("10.1.2.3")
	f.Fuzz(func(t *testing.T, data []byte) {
		if unpacked, err := DecompressShardEnvelope(data); err == nil {
			_, _ = OpenBinaryShard(unpacked)
		}
		if len(data) >= binHeaderSize+binChecksumSize && len(data) <= 4<<20 {
			bs, err := OpenBinaryShard(data)
			if err != nil {
				// Also test structure checks with recomputed valid SHA-256 checksum.
				cp := slices.Clone(data)
				dataLen := len(cp) - binChecksumSize
				binary.LittleEndian.PutUint32(cp[60:64], uint32(dataLen))
				sum := sha256.Sum256(cp[:dataLen])
				copy(cp[dataLen:], sum[:])
				bs, err = OpenBinaryShard(cp)
			}
			if err == nil && bs != nil {
				ref, ok := bs.LookupUser(testUserAlice)
				_ = bs.AuthorizeKey(ref, wireKey)
				_ = bs.DummyAuthorizeKey(wireKey)
				if ok {
					_, _ = bs.CheckACL(ref, ip, 100)
					_ = bs.MatchHostKey(ref, wireKey)
					_ = bs.HostKeyAlgorithms(ref)
					_ = bs.Backend(ref)
					_ = bs.BackendUser(ref)
				}
				_ = bs.RateLimitConfig()
				_ = bs.IsRateLimitIgnored(ip)
			}
		}
	})
}

func FuzzAuthorizedKeyAndHostKey(f *testing.F) {
	_, edLine, _ := GenerateEd25519()
	f.Add(edLine)
	f.Add("command=\"id\" " + edLine)
	f.Add("-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END OPENSSH PRIVATE KEY-----")
	f.Add(edLine + "\n# comment\n" + edLine)
	f.Add("ssh-dss AAAA")

	f.Fuzz(func(t *testing.T, raw string) {
		if _, err := ParsePublicKey(raw); err == nil {
			if strings.Contains(strings.ToLower(raw), "cert-v01@openssh.com") {
				t.Fatalf("ParsePublicKey accepted certificate: %q", raw)
			}
		}
		_, _ = ParseAuthorizedKeySet(raw, 16)
		if keys, err := ParseHostKeys([]byte(raw)); err == nil {
			for _, k := range keys {
				if _, isCert := k.(*ssh.Certificate); isCert {
					t.Fatalf("ParseHostKeys accepted certificate")
				}
				if k.Type() == "ssh-dss" {
					t.Fatalf("ParseHostKeys accepted DSA key")
				}
			}
		}
		if trimmed := strings.TrimSpace(raw); strings.HasPrefix(trimmed, "-----BEGIN ") &&
			strings.Contains(strings.ToUpper(trimmed), "PRIVATE KEY-----") {
			if _, err := ParseHostKey([]byte(raw)); err == nil {
				t.Fatalf("ParseHostKey accepted private key PEM: %q", raw)
			}
		}
	})
}

func FuzzCIDRIntersection(f *testing.F) {
	f.Add("10.0.0.0/8", "10.1.0.0/16", "10.2.3.4")
	f.Add("2001:db8::/32", "2001:db8:1::/48", "2001:db8:2::1")
	f.Add("::/0", "", "10.0.0.1")
	f.Add("0.0.0.0/0", "192.0.2.0/24", "::ffff:192.0.2.5")

	pubB64, wireKey := mustEd25519PubWireB64(f, 2)
	_, hkLine, _ := GenerateEd25519()

	f.Fuzz(func(t *testing.T, allowCSV, denyCSV, ipStr string) {
		ip, err := netip.ParseAddr(ipStr)
		if err != nil {
			return
		}
		var allowIn, denyIn []string
		if allowCSV != "" {
			allowIn = strings.Split(allowCSV, ",")
		}
		if denyCSV != "" {
			denyIn = strings.Split(denyCSV, ",")
		}
		cleanAllow, errA := ParseCIDRList(allowIn)
		cleanDeny, errD := ParseCIDRList(denyIn)
		if errA != nil || errD != nil || len(cleanAllow) > 32 || len(cleanDeny) > 32 {
			return
		}

		allowSet := NewCIDRSet(parsePrefixesOrEmpty(t, cleanAllow))
		denySet := NewCIDRSet(parsePrefixesOrEmpty(t, cleanDeny))

		raw, err := MarshalBinaryShard(0, 1, 1, ShardOptions{
			GatewayAllowedCIDRs: cleanAllow,
			GatewayDeniedCIDRs:  cleanDeny,
		}, []RouteEntry{{
			Usernames:    []string{testUserAlice},
			Backend:      testBackend,
			BackendUser:  testBackendUser,
			WireKeysB64:  []string{pubB64},
			HostKeyLine:  hkLine,
			AllowedCIDRs: cleanAllow,
			DeniedCIDRs:  cleanDeny,
		}})
		if err != nil {
			t.Fatal(err)
		}
		bs, err := OpenBinaryShard(raw)
		if err != nil {
			t.Fatal(err)
		}
		ref, ok := bs.LookupUser(testUserAlice)
		if !ok || !bs.AuthorizeKey(ref, wireKey) {
			t.Fatal("failed lookup on fuzzed CIDR shard")
		}

		wantAllowed := true
		if len(cleanDeny) > 0 && denySet.Contains(ip) {
			wantAllowed = false
		}
		if len(cleanAllow) > 0 && !allowSet.Contains(ip) {
			wantAllowed = false
		}
		gotAllowed, _ := bs.CheckACL(ref, ip, 100)
		if gotAllowed != wantAllowed {
			t.Fatalf("CIDR intersection mismatch for allow=%v deny=%v ip=%v: got=%v want=%v",
				cleanAllow, cleanDeny, ip, gotAllowed, wantAllowed)
		}
	})
}

func parsePrefixesOrEmpty(t *testing.T, list []string) []netip.Prefix {
	t.Helper()
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

func makeBenchmarkEntries(b *testing.B, count int) ([]RouteEntry, [][]byte, [][]byte) {
	b.Helper()
	b64, wireKey := mustEd25519PubWireB64(b, 99)
	_, hkLine, err := GenerateEd25519()
	if err != nil {
		b.Fatal(err)
	}
	hkPub, _ := ParsePublicKey(hkLine)
	hkWire := hkPub.Marshal()

	entries := make([]RouteEntry, count)
	for i := range entries {
		entries[i] = RouteEntry{
			Usernames:    []string{fmt.Sprintf("bench-user-%06d", i)},
			Backend:      fmt.Sprintf("10.96.%d.%d:22", (i>>8)&0xff, (i&0xfe)+1),
			BackendUser:  testBackendUser,
			WireKeysB64:  []string{b64},
			HostKeyLine:  hkLine,
			AllowedCIDRs: []string{"10.0.0.0/8"},
		}
	}
	return entries, [][]byte{wireKey}, [][]byte{hkWire}
}

func benchmarkDeltaUpsert(b *testing.B, routeCount int) {
	entries, _, _ := makeBenchmarkEntries(b, routeCount)
	db := NewDeltaBuilder(32)
	for i := range entries {
		db.UpsertRoute(entries[i])
	}
	for _, s := range db.DirtyShards() {
		if _, err := db.EncodeShardBinary(s, 1); err != nil {
			b.Fatal(err)
		}
	}

	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		idx := i % routeCount
		e := entries[idx]
		e.Backend = fmt.Sprintf("10.97.%d.%d:22", (i>>8)&0xff, (i&0xfe)+1)
		entries[idx] = e
		_, _ = db.UpsertRoute(e)
	}
}

func BenchmarkDeltaBuilderUpsert_10000Routes(b *testing.B) {
	benchmarkDeltaUpsert(b, 10000)
}

func BenchmarkDeltaBuilderUpsert_100000Routes(b *testing.B) {
	benchmarkDeltaUpsert(b, 100000)
}

func BenchmarkDeltaBuilderEncodeShard_100000Routes(b *testing.B) {
	entries, _, _ := makeBenchmarkEntries(b, 100000)
	db := NewDeltaBuilder(32)
	for i := range entries {
		db.UpsertRoute(entries[i])
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		if _, err := db.EncodeShardBinary(i%32, uint64(i+2)); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBinaryShardLookup_100000Routes(b *testing.B) {
	entries, clientWires, hostWires := makeBenchmarkEntries(b, 100000)
	raw, err := MarshalBinaryShard(0, 1, 1, ShardOptions{
		GatewayAllowedCIDRs: []string{"10.0.0.0/8"},
	}, entries)
	if err != nil {
		b.Fatal(err)
	}
	bs, err := OpenBinaryShard(raw)
	if err != nil {
		b.Fatal(err)
	}
	ip := netip.MustParseAddr("10.1.2.3")
	wireKey := clientWires[0]
	hkWire := hostWires[0]

	b.ReportAllocs()
	b.ResetTimer()
	for i := range b.N {
		u := entries[i%len(entries)].Usernames[0]
		ref, ok := bs.LookupUser(u)
		if !ok || !bs.AuthorizeKey(ref, wireKey) || !bs.MatchHostKey(ref, hkWire) {
			b.Fatalf("lookup failed at %s", u)
		}
		allowed, _ := bs.CheckACL(ref, ip, 100)
		if !allowed {
			b.Fatalf("ACL rejected %s", u)
		}
	}
}
