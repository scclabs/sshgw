package sshgateway

import (
	"cmp"
	"crypto/sha256"
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
)

const keySetMapThreshold = 4

type v4Range struct {
	lo, hi uint32
}

type u128 struct {
	hi, lo uint64
}

type v6Range struct {
	lo, hi u128
}

// CIDRSet is a compiled, pointer-free set of IPv4 and IPv6 CIDR intervals
// merged into minimal disjoint sorted ranges. Membership checks avoid heap
// allocations, skip the opposite address family in O(1), use an inline linear
// scan for <=4 intervals, and binary search in O(log N) for larger sets.
type CIDRSet struct {
	v4 []v4Range
	v6 []v6Range
}

// NewCIDRSet compiles prefixes into a minimal, disjoint, sorted CIDRSet.
// Invalid prefixes are ignored and IPv4-mapped IPv6 prefixes (>=/96) are unmapped.
func NewCIDRSet(prefixes []netip.Prefix) CIDRSet {
	if len(prefixes) == 0 {
		return CIDRSet{}
	}
	var v4 []v4Range
	var v6 []v6Range
	for i := range prefixes {
		p := prefixes[i]
		if !p.IsValid() {
			continue
		}
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				continue
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		p = p.Masked()
		if p.Addr().Is4() {
			v4 = append(v4, prefixToV4Range(p))
		} else {
			v6 = append(v6, prefixToV6Range(p))
		}
	}
	return CIDRSet{
		v4: mergeV4Ranges(v4),
		v6: mergeV6Ranges(v6),
	}
}

// Empty reports whether the set contains no IPv4 or IPv6 intervals.
func (s CIDRSet) Empty() bool {
	return len(s.v4) == 0 && len(s.v6) == 0
}

// Len returns the number of merged disjoint intervals across IPv4 and IPv6.
func (s CIDRSet) Len() int {
	return len(s.v4) + len(s.v6)
}

// Equal reports whether s and other represent the exact same set of addresses.
func (s CIDRSet) Equal(other CIDRSet) bool {
	return slices.Equal(s.v4, other.v4) && slices.Equal(s.v6, other.v6)
}

// Contains reports whether ip falls within any interval in s.
// IPv4-mapped IPv6 addresses are unmapped to IPv4 before lookup.
func (s CIDRSet) Contains(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	if ip.Is4In6() {
		ip = ip.Unmap()
	}
	if ip.Is4() {
		n := len(s.v4)
		if n == 0 {
			return false
		}
		b := ip.As4()
		v := binary.BigEndian.Uint32(b[:])
		if n <= 4 {
			for i := range s.v4 {
				if v >= s.v4[i].lo && v <= s.v4[i].hi {
					return true
				}
			}
			return false
		}
		lo, hi := 0, n
		for lo < hi {
			mid := int(uint(lo+hi) >> 1)
			if s.v4[mid].lo <= v {
				lo = mid + 1
			} else {
				hi = mid
			}
		}
		return lo > 0 && v <= s.v4[lo-1].hi
	}

	n := len(s.v6)
	if n == 0 {
		return false
	}
	b := ip.As16()
	v := u128{
		hi: binary.BigEndian.Uint64(b[:8]),
		lo: binary.BigEndian.Uint64(b[8:]),
	}
	if n <= 4 {
		for i := range s.v6 {
			if u128Cmp(v, s.v6[i].lo) >= 0 && u128Cmp(v, s.v6[i].hi) <= 0 {
				return true
			}
		}
		return false
	}
	lo, hi := 0, n
	for lo < hi {
		mid := int(uint(lo+hi) >> 1)
		if u128Cmp(s.v6[mid].lo, v) <= 0 {
			lo = mid + 1
		} else {
			hi = mid
		}
	}
	return lo > 0 && u128Cmp(v, s.v6[lo-1].hi) <= 0
}

func prefixToV4Range(p netip.Prefix) v4Range {
	b := p.Addr().As4()
	addr := binary.BigEndian.Uint32(b[:])
	bits := p.Bits()
	switch bits {
	case 0:
		return v4Range{lo: 0, hi: math.MaxUint32}
	case 32:
		return v4Range{lo: addr, hi: addr}
	default:
		mask := uint32(1)<<(32-bits) - 1
		lo := addr &^ mask
		return v4Range{lo: lo, hi: lo | mask}
	}
}

func prefixToV6Range(p netip.Prefix) v6Range {
	b := p.Addr().As16()
	hi := binary.BigEndian.Uint64(b[:8])
	lo := binary.BigEndian.Uint64(b[8:])
	bits := p.Bits()
	switch {
	case bits == 0:
		return v6Range{
			lo: u128{hi: 0, lo: 0},
			hi: u128{hi: math.MaxUint64, lo: math.MaxUint64},
		}
	case bits < 64:
		mask := uint64(1)<<(64-bits) - 1
		return v6Range{
			lo: u128{hi: hi &^ mask, lo: 0},
			hi: u128{hi: hi | mask, lo: math.MaxUint64},
		}
	case bits == 64:
		return v6Range{
			lo: u128{hi: hi, lo: 0},
			hi: u128{hi: hi, lo: math.MaxUint64},
		}
	case bits < 128:
		mask := uint64(1)<<(128-bits) - 1
		return v6Range{
			lo: u128{hi: hi, lo: lo &^ mask},
			hi: u128{hi: hi, lo: lo | mask},
		}
	default:
		return v6Range{
			lo: u128{hi: hi, lo: lo},
			hi: u128{hi: hi, lo: lo},
		}
	}
}

func mergeV4Ranges(in []v4Range) []v4Range {
	if len(in) <= 1 {
		return in
	}
	slices.SortFunc(in, func(a, b v4Range) int {
		if c := cmp.Compare(a.lo, b.lo); c != 0 {
			return c
		}
		return cmp.Compare(a.hi, b.hi)
	})
	out := in[:1]
	for _, r := range in[1:] {
		last := &out[len(out)-1]
		if last.hi == math.MaxUint32 || r.lo <= last.hi+1 {
			if r.hi > last.hi {
				last.hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return slices.Clip(out)
}

func mergeV6Ranges(in []v6Range) []v6Range {
	if len(in) <= 1 {
		return in
	}
	slices.SortFunc(in, func(a, b v6Range) int {
		if c := u128Cmp(a.lo, b.lo); c != 0 {
			return c
		}
		return u128Cmp(a.hi, b.hi)
	})
	out := in[:1]
	for _, r := range in[1:] {
		last := &out[len(out)-1]
		if u128IsMax(last.hi) || u128Cmp(r.lo, u128Add1(last.hi)) <= 0 {
			if u128Cmp(r.hi, last.hi) > 0 {
				last.hi = r.hi
			}
			continue
		}
		out = append(out, r)
	}
	return slices.Clip(out)
}

func u128Cmp(a, b u128) int {
	if c := cmp.Compare(a.hi, b.hi); c != 0 {
		return c
	}
	return cmp.Compare(a.lo, b.lo)
}

func u128IsMax(a u128) bool {
	return a.hi == math.MaxUint64 && a.lo == math.MaxUint64
}

func u128Add1(a u128) u128 {
	if a.lo == math.MaxUint64 {
		return u128{hi: a.hi + 1, lo: 0}
	}
	return u128{hi: a.hi, lo: a.lo + 1}
}

// KeySet holds a compiled, pointer-free set of SHA-256 digests of raw SSH
// public-key wire bytes. Small sets (<=4 keys) stay inline without a map;
// larger sets use a pointer-free map[[32]byte]struct{}.
type KeySet struct {
	inline [][32]byte
	index  map[[32]byte]struct{}
}

// NewKeySetFromDigests builds a deduplicated KeySet from wire-key SHA-256 digests.
func NewKeySetFromDigests(digests [][32]byte) KeySet {
	if len(digests) == 0 {
		return KeySet{}
	}
	if len(digests) <= keySetMapThreshold {
		dedup := make([][32]byte, 0, len(digests))
		for _, d := range digests {
			if !slices.Contains(dedup, d) {
				dedup = append(dedup, d)
			}
		}
		return KeySet{inline: slices.Clip(dedup)}
	}
	idx := make(map[[32]byte]struct{}, len(digests))
	for _, d := range digests {
		idx[d] = struct{}{}
	}
	if len(idx) <= keySetMapThreshold {
		dedup := make([][32]byte, 0, len(idx))
		for d := range idx {
			dedup = append(dedup, d)
		}
		return KeySet{inline: dedup}
	}
	return KeySet{index: idx}
}

// Len returns the number of distinct keys in the set.
func (k KeySet) Len() int {
	if k.index != nil {
		return len(k.index)
	}
	return len(k.inline)
}

// ContainsDigest reports whether digest matches an authorized key in k.
func (k KeySet) ContainsDigest(digest [32]byte) bool {
	if k.index != nil {
		_, ok := k.index[digest]
		return ok
	}
	d0 := binary.LittleEndian.Uint64(digest[0:8])
	d1 := binary.LittleEndian.Uint64(digest[8:16])
	d2 := binary.LittleEndian.Uint64(digest[16:24])
	d3 := binary.LittleEndian.Uint64(digest[24:32])
	var matched uint64
	for i := range k.inline {
		e := &k.inline[i]
		diff := (binary.LittleEndian.Uint64(e[0:8]) ^ d0) |
			(binary.LittleEndian.Uint64(e[8:16]) ^ d1) |
			(binary.LittleEndian.Uint64(e[16:24]) ^ d2) |
			(binary.LittleEndian.Uint64(e[24:32]) ^ d3)
		// isZero is 1 when diff == 0 and 0 otherwise, without branching on
		// secret-dependent data.
		isZero := ((diff | -diff) >> 63) ^ 1
		matched |= isZero
	}
	return matched == 1
}

// ContainsWire hashes raw SSH wire public-key bytes and checks membership in k.
func (k KeySet) ContainsWire(wire []byte) bool {
	return k.ContainsDigest(sha256.Sum256(wire))
}
