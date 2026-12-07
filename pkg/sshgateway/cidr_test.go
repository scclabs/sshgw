package sshgateway

import (
	"crypto/sha256"
	"fmt"
	"net/netip"
	"testing"
)

func TestCIDRSet_EmptyAndInvalid(t *testing.T) {
	var empty CIDRSet
	if !empty.Empty() || empty.Len() != 0 {
		t.Fatalf("zero CIDRSet: Empty=%v Len=%d", empty.Empty(), empty.Len())
	}
	if empty.Contains(netip.Addr{}) || empty.Contains(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("empty CIDRSet must not match anything")
	}

	// Invalid prefixes and 4-in-6 prefixes < /96 are ignored safely.
	ignored := NewCIDRSet([]netip.Prefix{
		{},
		netip.MustParsePrefix("::ffff:0:0/80"),
	})
	if !ignored.Empty() {
		t.Fatalf("expected invalid/sub-96 4in6 prefixes ignored, got Len=%d", ignored.Len())
	}
}

func TestCIDRSet_IPv4MergingAndMaxBoundary(t *testing.T) {
	// Adjacent /1 halves merge into 1 interval covering 0.0.0.0..255.255.255.255 without uint32 wraparound.
	full := NewCIDRSet([]netip.Prefix{
		netip.MustParsePrefix("128.0.0.0/1"),
		netip.MustParsePrefix("0.0.0.0/1"),
		netip.MustParsePrefix("255.255.255.255/32"),
	})
	if full.Len() != 1 {
		t.Fatalf("full IPv4 Len = %d, want 1", full.Len())
	}
	for _, s := range []string{"0.0.0.0", "127.0.0.1", "255.255.255.255", "::ffff:203.0.113.5"} {
		if !full.Contains(netip.MustParseAddr(s)) {
			t.Fatalf("full IPv4 missing %s", s)
		}
	}
	if full.Contains(netip.MustParseAddr("2001:db8::2")) {
		t.Fatal("IPv4 /0 must not match native IPv6")
	}

	// Overlapping, adjacent, and 4-in-6 >=/96 unmapping.
	a := NewCIDRSet([]netip.Prefix{
		netip.MustParsePrefix("10.0.1.0/24"),
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("::ffff:10.0.0.128/121"),
		netip.MustParsePrefix("255.255.255.254/31"),
		netip.MustParsePrefix("255.255.255.255/32"),
	})
	b := NewCIDRSet([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/23"),
		netip.MustParsePrefix("255.255.255.254/31"),
	})
	if a.Len() != 2 || !a.Equal(b) {
		t.Fatalf("merged set Len=%d Equal=%v, want Len=2 Equal=true", a.Len(), a.Equal(b))
	}
	if !a.Contains(netip.MustParseAddr("10.0.1.255")) || !a.Contains(netip.MustParseAddr("::ffff:10.0.0.1")) {
		t.Fatal("expected merged /23 and 4in6 match")
	}
	if a.Contains(netip.MustParseAddr("10.0.2.0")) || a.Contains(netip.MustParseAddr("255.255.255.253")) {
		t.Fatal("unexpected match outside merged ranges")
	}
}

func TestCIDRSet_IPv6BoundariesAndCarry(t *testing.T) {
	// Test /1 + /1 full merge, /64 carry across lo==MaxUint64, /63, /65, /127, /128, and max u128 boundary.
	fullV6 := NewCIDRSet([]netip.Prefix{
		netip.MustParsePrefix("8000::/1"),
		netip.MustParsePrefix("::/1"),
		netip.MustParsePrefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"),
	})
	if fullV6.Len() != 1 {
		t.Fatalf("full IPv6 Len = %d, want 1", fullV6.Len())
	}
	if !fullV6.Contains(netip.MustParseAddr("::")) ||
		!fullV6.Contains(netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")) {
		t.Fatal("full IPv6 must contain :: and max address")
	}

	carry := NewCIDRSet([]netip.Prefix{
		netip.MustParsePrefix("2001:db8:0:0::/64"),
		netip.MustParsePrefix("2001:db8:0:1::/64"),
		netip.MustParsePrefix("2001:db8:0:5::/65"),
		netip.MustParsePrefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"),
	})
	wantCarry := NewCIDRSet([]netip.Prefix{
		netip.MustParsePrefix("2001:db8::/63"),
		netip.MustParsePrefix("2001:db8:0:5::/65"),
		netip.MustParsePrefix("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127"),
	})
	if carry.Len() != 3 || !carry.Equal(wantCarry) {
		t.Fatalf("carry Len=%d Equal=%v, want Len=3 Equal=true", carry.Len(), carry.Equal(wantCarry))
	}
	if !carry.Contains(netip.MustParseAddr("2001:db8:0:1::ffff")) ||
		!carry.Contains(netip.MustParseAddr("2001:db8:0:5:7fff:ffff:ffff:ffff")) ||
		!carry.Contains(netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")) {
		t.Fatal("expected IPv6 boundary matches")
	}
	if carry.Contains(netip.MustParseAddr("2001:db8:0:2::1")) ||
		carry.Contains(netip.MustParseAddr("2001:db8:0:5:8000::1")) ||
		carry.Contains(netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffd")) {
		t.Fatal("unexpected IPv6 boundary match")
	}
}

func TestCIDRSet_BinarySearchLargeSets(t *testing.T) {
	// 64 disjoint IPv4 /24s (even third octets) and 64 disjoint IPv6 /64s (even subnets) -> exercises binary search.
	pfxs := make([]netip.Prefix, 0, 128)
	for i := range 64 {
		pfxs = append(pfxs,
			netip.MustParsePrefix(fmt.Sprintf("10.20.%d.0/24", i*2+2)),
			netip.MustParsePrefix(fmt.Sprintf("2001:db8:cafe:%x::/64", i*2+2)),
		)
	}
	set := NewCIDRSet(pfxs)
	if set.Len() != 128 {
		t.Fatalf("Len = %d, want 128", set.Len())
	}
	// Before first, inside each, gap between each, after last.
	if set.Contains(netip.MustParseAddr("10.20.1.255")) || set.Contains(netip.MustParseAddr("10.20.130.0")) {
		t.Fatal("IPv4 out-of-range matched")
	}
	if set.Contains(netip.MustParseAddr("2001:db8:cafe:1::1")) ||
		set.Contains(netip.MustParseAddr("2001:db8:cafe:82::1")) {
		t.Fatal("IPv6 out-of-range matched")
	}
	for i := range 64 {
		in4 := netip.MustParseAddr(fmt.Sprintf("10.20.%d.42", i*2+2))
		gap4 := netip.MustParseAddr(fmt.Sprintf("10.20.%d.42", i*2+3))
		if !set.Contains(in4) || set.Contains(gap4) {
			t.Fatalf("IPv4 mismatch at i=%d: in=%v gap=%v", i, set.Contains(in4), set.Contains(gap4))
		}
		in6 := netip.MustParseAddr(fmt.Sprintf("2001:db8:cafe:%x::99", i*2+2))
		gap6 := netip.MustParseAddr(fmt.Sprintf("2001:db8:cafe:%x::99", i*2+3))
		if !set.Contains(in6) || set.Contains(gap6) {
			t.Fatalf("IPv6 mismatch at i=%d: in=%v gap=%v", i, set.Contains(in6), set.Contains(gap6))
		}
	}
}

func TestKeySet_InlineAndMapModes(t *testing.T) {
	var empty KeySet
	if empty.Len() != 0 || empty.ContainsWire([]byte("k0")) {
		t.Fatal("empty KeySet must have Len=0 and match nothing")
	}

	makeDigest := func(i int) ([32]byte, []byte) {
		raw := fmt.Appendf(nil, "wire-key-%d", i)
		return sha256.Sum256(raw), raw
	}

	// 5 inputs with only 3 distinct digests -> deduplicates back to inline mode (index == nil).
	d0, w0 := makeDigest(0)
	d1, w1 := makeDigest(1)
	d2, _ := makeDigest(2)
	dMissing, wMissing := makeDigest(999)
	small := NewKeySetFromDigests([][32]byte{d0, d1, d0, d2, d1})
	if small.Len() != 3 || small.index != nil {
		t.Fatalf("small KeySet: Len=%d indexNil=%v, want Len=3 inline", small.Len(), small.index == nil)
	}
	if !small.ContainsDigest(d0) || !small.ContainsWire(w1) || !small.ContainsDigest(d2) {
		t.Fatal("small KeySet missing expected key")
	}
	if small.ContainsDigest(dMissing) || small.ContainsWire(wMissing) {
		t.Fatal("small KeySet matched unknown key")
	}

	// 8 distinct keys -> switches to map index mode.
	manyDigests := make([][32]byte, 8)
	for i := range 8 {
		manyDigests[i], _ = makeDigest(i)
	}
	large := NewKeySetFromDigests(manyDigests)
	if large.Len() != 8 || large.index == nil {
		t.Fatalf("large KeySet: Len=%d indexNil=%v, want Len=8 map", large.Len(), large.index == nil)
	}
	if !large.ContainsWire(w0) || !large.ContainsDigest(manyDigests[7]) || large.ContainsDigest(dMissing) {
		t.Fatal("large KeySet membership check failed")
	}
}
