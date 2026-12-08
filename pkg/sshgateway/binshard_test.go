package sshgateway

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"slices"
	"testing"

	"golang.org/x/crypto/ssh"
)

type binaryShardTestFixture struct {
	wire1   []byte
	wire2   []byte
	hkEd    ssh.PublicKey
	hkRSA   ssh.PublicKey
	opts    ShardOptions
	entries []RouteEntry
}

func newBinaryShardTestFixture(t *testing.T) binaryShardTestFixture {
	t.Helper()
	_, cLine1, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	_, cLine2, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	cPub1, err := ParsePublicKey(cLine1)
	if err != nil {
		t.Fatal(err)
	}
	cPub2, err := ParsePublicKey(cLine2)
	if err != nil {
		t.Fatal(err)
	}
	wire1 := cPub1.Marshal()
	wire2 := cPub2.Marshal()
	b64k1 := base64.StdEncoding.EncodeToString(wire1)
	b64k2 := base64.StdEncoding.EncodeToString(wire2)

	hkEd := hostKey(t)
	hkRSALine := syntheticRSAPublicKeyLine(t, MinRSABits, 7)
	hkRSA, err := ParsePublicKey(hkRSALine)
	if err != nil {
		t.Fatal(err)
	}

	opts := ShardOptions{
		GatewayAllowedCIDRs: []string{testAllowCIDR, testIPv6CIDR},
		GatewayDeniedCIDRs:  []string{"10.99.0.0/16"},
		GatewayRateLimit: &RateLimit{
			MaxConnections: 50,
			WindowSeconds:  60,
			MaxTrackedIPs:  4096,
			IgnoreCIDRs:    []string{"10.0.0.5"},
		},
	}

	entries := []RouteEntry{
		{
			Usernames:   []string{testUserAlice, testUserAliceRO},
			Backend:     testBackendIP,
			BackendUser: testBackendUser,
			WireKeysB64: []string{b64k1},
			HostKeyLine: AuthorizedKeyLine(hkEd),
			AllowedCIDRs: []string{
				"10.10.0.0/16",
				testIPv6SubCIDR,
			},
			DeniedCIDRs: []string{"10.10.9.9/32"},
			AccessPolicies: []AccessPolicy{
				{
					AllowListMode: true,
					AllowedCIDRs:  []string{"10.10.1.0/24", testIPv6SubCIDR},
					DeniedCIDRs:   []string{"10.10.1.250/32"},
				},
			},
			ExpiresAtUnix: 2000,
		},
		{
			Usernames:      []string{testUserBob},
			Backend:        "app.demo.svc:2222",
			BackendUser:    "deploy",
			WireKeysB64:    []string{b64k1, b64k2},
			HostKeyLine:    hkRSALine,
			AccessPolicies: []AccessPolicy{{AllowListMode: true}},
		},
	}

	return binaryShardTestFixture{
		wire1:   wire1,
		wire2:   wire2,
		hkEd:    hkEd,
		hkRSA:   hkRSA,
		opts:    opts,
		entries: entries,
	}
}

func TestBinaryShardRoundTripAndLookups(t *testing.T) {
	fx := newBinaryShardTestFixture(t)

	raw, err := MarshalBinaryShard(0, 4, 42, fx.opts, fx.entries)
	if err != nil {
		t.Fatalf("MarshalBinaryShard() error = %v", err)
	}
	if !IsBinaryShard(raw) {
		t.Fatal("IsBinaryShard(raw) = false, want true")
	}

	bs, err := OpenBinaryShard(raw)
	if err != nil {
		t.Fatalf("OpenBinaryShard() error = %v", err)
	}

	assertBinaryShardMeta(t, raw, bs)
	assertBinaryShardAlice(t, bs, fx)
	assertBinaryShardBob(t, bs, fx.wire2)
	assertBinaryShardGlobalAndEmpty(t, bs, fx.wire1)
}

func assertBinaryShardMeta(t *testing.T, raw []byte, bs *BinaryShard) {
	t.Helper()
	if bs.Generation() != 42 || bs.ShardIndex() != 0 || bs.ShardCount() != 4 || bs.RouteCount() != 2 {
		t.Fatalf("unexpected header metadata: gen=%d idx=%d cnt=%d routes=%d",
			bs.Generation(), bs.ShardIndex(), bs.ShardCount(), bs.RouteCount())
	}
	wantSum := sha256.Sum256(raw[:len(raw)-32])
	if bs.Digest() != wantSum || bs.DigestHex() != hex.EncodeToString(wantSum[:]) {
		t.Fatal("binary shard digest helper mismatch")
	}
}

func assertBinaryShardAlice(t *testing.T, bs *BinaryShard, fx binaryShardTestFixture) {
	t.Helper()
	refAlice, ok := bs.LookupUser(testUserAlice)
	if !ok {
		t.Fatal("LookupUser(alice) = false")
	}
	refAlias, ok := bs.LookupUser(testUserAliceRO)
	if !ok || refAlias != refAlice {
		t.Fatalf("LookupUser(alice-ro) = (%+v, %v), want same ref as alice", refAlias, ok)
	}
	if !bs.ResolvedClusterIP(refAlice) {
		t.Fatal("expected ResolvedClusterIP=true for 10.96.1.10:22")
	}
	if bs.Backend(refAlice) != testBackendIP || bs.BackendUser(refAlice) != testBackendUser {
		t.Fatalf("alice backend mismatch: %q / %q", bs.Backend(refAlice), bs.BackendUser(refAlice))
	}
	if bs.ExpiresAtUnix(refAlice) != 2000 {
		t.Fatalf("alice ExpiresAtUnix = %d, want 2000", bs.ExpiresAtUnix(refAlice))
	}
	if !bs.AuthorizeKey(refAlice, fx.wire1) || bs.AuthorizeKey(refAlice, fx.wire2) || bs.AuthorizeKey(refAlice, nil) {
		t.Fatal("alice AuthorizeKey failed invariant")
	}
	if !bs.MatchHostKey(refAlice, fx.hkEd.Marshal()) || bs.MatchHostKey(refAlice, fx.hkRSA.Marshal()) {
		t.Fatal("alice MatchHostKey failed invariant")
	}
	if algos := bs.HostKeyAlgorithms(refAlice); !slices.Equal(algos, []string{ssh.KeyAlgoED25519}) {
		t.Fatalf("alice HostKeyAlgorithms = %v", algos)
	}
	assertBinaryShardAliceACL(t, bs, refAlice)
}

func assertBinaryShardAliceACL(t *testing.T, bs *BinaryShard, ref BinaryRouteRef) {
	t.Helper()
	// ACL 3-layer intersection + IPv4-mapped + expiration checks.
	aclCases := []struct {
		name string
		ip   string
		now  int64
		want bool
	}{
		{"allowed v4", testClientIPv4, 1999, true},
		{"allowed v4-mapped v6", "::ffff:10.10.1.5", 1999, true},
		{"allowed v6", "2001:db8:1::1", 1999, true},
		{"expired at exact timestamp", testClientIPv4, 2000, false},
		{"denied by gateway", "10.99.0.1", 100, false},
		{"denied by access policy", "10.10.1.250", 100, false},
		{"denied by route", "10.10.9.9", 100, false},
		{"outside policy allowlist", "10.10.2.5", 100, false},
		{"outside gateway allowlist", "192.0.2.5", 100, false},
	}
	for _, tc := range aclCases {
		got, reason := bs.CheckACL(ref, netip.MustParseAddr(tc.ip), tc.now)
		if got != tc.want {
			t.Errorf("%s: CheckACL(%s, %d) = (%v, %q), want %v", tc.name, tc.ip, tc.now, got, reason, tc.want)
		}
	}
}

func assertBinaryShardBob(t *testing.T, bs *BinaryShard, wire2 []byte) {
	t.Helper()
	// Bob: hostname backend (not IP literal), RSA SHA2 algorithms, DenyAll policy.
	refBob, ok := bs.LookupUser(testUserBob)
	if !ok {
		t.Fatal("LookupUser(bob) = false")
	}
	if bs.ResolvedClusterIP(refBob) {
		t.Fatal("expected ResolvedClusterIP=false for hostname backend")
	}
	if !bs.AuthorizeKey(refBob, wire2) {
		t.Fatal("bob AuthorizeKey(wire2) = false")
	}
	if algos := bs.HostKeyAlgorithms(refBob); !slices.Equal(
		algos, []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256},
	) {
		t.Fatalf("bob RSA HostKeyAlgorithms = %v", algos)
	}
	if okBob, _ := bs.CheckACL(refBob, netip.MustParseAddr(testIPv4), 100); okBob {
		t.Fatal("bob DenyAll policy must fail closed")
	}
}

func assertBinaryShardGlobalAndEmpty(t *testing.T, bs *BinaryShard, wire1 []byte) {
	t.Helper()
	if _, found := bs.LookupUser("unknown-user"); found {
		t.Fatal("LookupUser(unknown) unexpectedly succeeded")
	}
	if bs.DummyAuthorizeKey(wire1) {
		t.Fatal("DummyAuthorizeKey must always return false")
	}

	rl := bs.RateLimitConfig()
	if rl == nil || rl.MaxConnections != 50 || rl.WindowSeconds != 60 || rl.MaxTrackedIPs != 4096 {
		t.Fatalf("RateLimitConfig = %+v", rl)
	}
	if !bs.IsRateLimitIgnored(netip.MustParseAddr("10.0.0.5")) ||
		bs.IsRateLimitIgnored(netip.MustParseAddr("10.0.0.6")) {
		t.Fatal("IsRateLimitIgnored mismatch")
	}

	// Empty shard (0 routes) opens cleanly and returns misses.
	emptyRaw, err := MarshalBinaryShard(1, 4, 1, ShardOptions{}, nil)
	if err != nil {
		t.Fatalf("MarshalBinaryShard(empty) error = %v", err)
	}
	emptyBS, err := OpenBinaryShard(emptyRaw)
	if err != nil {
		t.Fatalf("OpenBinaryShard(empty) error = %v", err)
	}
	if _, found := emptyBS.LookupUser(testUserAlice); found {
		t.Fatal("empty BinaryShard matched alice")
	}
}

func TestBinaryShardZeroAllocs(t *testing.T) {
	_, cLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	cPub, err := ParsePublicKey(cLine)
	if err != nil {
		t.Fatal(err)
	}
	wireKey := cPub.Marshal()
	hk := hostKey(t)
	hkWire := hk.Marshal()

	opts := ShardOptions{
		GatewayAllowedCIDRs: []string{testAllowCIDR},
		GatewayRateLimit: &RateLimit{
			MaxConnections: 10,
			WindowSeconds:  10,
			IgnoreCIDRs:    []string{"10.0.0.1/32"},
		},
	}
	entry := RouteEntry{
		Usernames:      []string{testUserAlice},
		Backend:        testBackend,
		BackendUser:    testBackendUser,
		WireKeysB64:    []string{base64.StdEncoding.EncodeToString(wireKey)},
		HostKeyLine:    AuthorizedKeyLine(hk),
		AllowedCIDRs:   []string{testDenyCIDR16},
		AccessPolicies: []AccessPolicy{{AllowListMode: true, AllowedCIDRs: []string{"10.1.2.0/24"}}},
		ExpiresAtUnix:  9999999999,
	}
	raw, err := MarshalBinaryShard(0, 1, 1, opts, []RouteEntry{entry})
	if err != nil {
		t.Fatal(err)
	}
	bs, err := OpenBinaryShard(raw)
	if err != nil {
		t.Fatal(err)
	}
	ref, ok := bs.LookupUser(testUserAlice)
	if !ok {
		t.Fatal("LookupUser(alice) failed")
	}
	ip := netip.MustParseAddr(testProbeIPv4)

	checkZeroAlloc := func(name string, fn func()) {
		t.Helper()
		allocs := testing.AllocsPerRun(50, fn)
		if allocs != 0 {
			t.Fatalf("%s allocated %.2f times per run, want 0", name, allocs)
		}
	}

	checkZeroAlloc("LookupUser", func() {
		_, _ = bs.LookupUser(testUserAlice)
	})
	checkZeroAlloc("AuthorizeKey", func() {
		_ = bs.AuthorizeKey(ref, wireKey)
	})
	checkZeroAlloc("DummyAuthorizeKey", func() {
		_ = bs.DummyAuthorizeKey(wireKey)
	})
	checkZeroAlloc("CheckACL", func() {
		_, _ = bs.CheckACL(ref, ip, 100)
	})
	checkZeroAlloc("MatchHostKey", func() {
		_ = bs.MatchHostKey(ref, hkWire)
	})
	checkZeroAlloc("HostKeyAlgorithms", func() {
		_ = bs.HostKeyAlgorithms(ref)
	})
	checkZeroAlloc("IsRateLimitIgnored", func() {
		_ = bs.IsRateLimitIgnored(ip)
	})
}

func TestBinaryShardEnvelopeLZ4RoundTripAndRejections(t *testing.T) {
	_, cLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	cPub, _ := ParsePublicKey(cLine)
	b64k := base64.StdEncoding.EncodeToString(cPub.Marshal())
	hkLine := AuthorizedKeyLine(hostKey(t))

	// Many repetitive routes compress strongly under SSHGWLZ4.
	entries := make([]RouteEntry, 64)
	for i := range entries {
		entries[i] = RouteEntry{
			Usernames:    []string{"user" + string(rune('a'+i/26)) + string(rune('a'+i%26))},
			Backend:      testBackend,
			BackendUser:  testBackendUser,
			WireKeysB64:  []string{b64k},
			HostKeyLine:  hkLine,
			AllowedCIDRs: []string{testAllowCIDR},
		}
	}
	raw, err := MarshalBinaryShard(0, 1, 7, ShardOptions{}, entries)
	if err != nil {
		t.Fatal(err)
	}
	env := CompressShardEnvelope(raw)
	if !IsBinaryShard(env) {
		t.Fatal("IsBinaryShard(env) = false, want true")
	}
	unpacked, err := DecompressShardEnvelope(env)
	if err != nil {
		t.Fatalf("DecompressShardEnvelope(env) error = %v", err)
	}
	if !bytes.Equal(unpacked, raw) {
		t.Fatal("DecompressShardEnvelope round-trip mismatch")
	}
	if _, err := OpenBinaryShard(unpacked); err != nil {
		t.Fatalf("OpenBinaryShard(unpacked) error = %v", err)
	}

	// Passthrough on raw SSHGWB01 works cleanly.
	passthrough, err := DecompressShardEnvelope(raw)
	if err != nil || !bytes.Equal(passthrough, raw) {
		t.Fatalf("DecompressShardEnvelope(raw) = (%d bytes, %v)", len(passthrough), err)
	}

	// Incompressible random input selects raw mode and still round-trips.
	rnd := make([]byte, 2048)
	if _, err := rand.Read(rnd); err != nil {
		t.Fatal(err)
	}
	envRnd := CompressShardEnvelope(rnd)
	decRnd, err := DecompressShardEnvelope(envRnd)
	if err != nil || !bytes.Equal(decRnd, rnd) {
		t.Fatalf("incompressible LZ4 envelope round-trip failed: err=%v", err)
	}

	// Empty input.
	decEmpty, err := DecompressShardEnvelope(CompressShardEnvelope(nil))
	if err != nil || len(decEmpty) != 0 {
		t.Fatalf("empty envelope round-trip failed: len=%d err=%v", len(decEmpty), err)
	}

	// Corrupted envelopes must fail without panics.
	bomb := make([]byte, lz4HeaderSize+4)
	copy(bomb[:8], lz4EnvelopeMagic)
	binary.LittleEndian.PutUint32(bomb[8:12], 50<<20)
	bomb[12] = lz4ModeBlock
	badEnvelopes := [][]byte{
		nil,
		[]byte("invalid"),
		bomb,
		env[:lz4HeaderSize-1],
		append(slices.Clone(env[:lz4HeaderSize]), 0xf0), // truncated literal
	}
	for i, bad := range badEnvelopes {
		if _, err := DecompressShardEnvelope(bad); err == nil {
			t.Errorf("bad envelope %d accepted, want error", i)
		}
	}
}

func TestBinaryShardRejectsTamperingAndCorruption(t *testing.T) {
	_, cLine, err := GenerateEd25519()
	if err != nil {
		t.Fatal(err)
	}
	cPub, _ := ParsePublicKey(cLine)
	raw, err := MarshalBinaryShard(0, 1, 1, ShardOptions{}, []RouteEntry{{
		Usernames:    []string{testUserAlice},
		Backend:      testBackend,
		BackendUser:  testBackendUser,
		WireKeysB64:  []string{base64.StdEncoding.EncodeToString(cPub.Marshal())},
		HostKeyLine:  AuthorizedKeyLine(hostKey(t)),
		AllowedCIDRs: []string{testAllowCIDR},
	}})
	if err != nil {
		t.Fatal(err)
	}

	resign := func(mut []byte) []byte {
		dataLen := len(mut) - binChecksumSize
		binary.LittleEndian.PutUint32(mut[60:64], uint32(dataLen))
		sum := sha256.Sum256(mut[:dataLen])
		copy(mut[dataLen:], sum[:])
		return mut
	}

	// Checksum tamper.
	badSum := slices.Clone(raw)
	badSum[len(badSum)-1] ^= 0xff
	if _, err := OpenBinaryShard(badSum); err == nil {
		t.Fatal("OpenBinaryShard accepted tampered checksum")
	}

	// Wrong magic / version / truncated.
	if _, err := OpenBinaryShard(raw[:len(raw)-1]); err == nil {
		t.Fatal("OpenBinaryShard accepted truncated buffer")
	}
	badVer := slices.Clone(raw)
	binary.LittleEndian.PutUint16(badVer[8:10], 99)
	if _, err := OpenBinaryShard(resign(badVer)); err == nil {
		t.Fatal("OpenBinaryShard accepted version 99")
	}

	// Resigned corruption with no empty hash slot.
	fullHash := slices.Clone(raw)
	hOff := int(binary.LittleEndian.Uint32(fullHash[32:36]))
	rOff := int(binary.LittleEndian.Uint32(fullHash[36:40]))
	for off := hOff; off < rOff; off += binHashSlotSize {
		binary.LittleEndian.PutUint32(fullHash[off+8:off+12], 1)
	}
	if _, err := OpenBinaryShard(resign(fullHash)); err == nil {
		t.Fatal("OpenBinaryShard accepted full hash table without sentinel")
	}
}
