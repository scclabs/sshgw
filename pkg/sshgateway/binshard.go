package sshgateway

import (
	"cmp"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/bits"
	"net"
	"net/netip"
	"slices"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	binShardMagic      = "SSHGWB01"
	lz4EnvelopeMagic   = "SSHGWLZ4"
	binShardVersion    = uint16(1)
	binHeaderSize      = 64
	binChecksumSize    = 32
	binHashSlotSize    = 24
	binRouteRecordSize = 64
	binKeySetHeader    = 8
	binKeySetDescSize  = 8
	binKeyDigestSize   = 32
	binHostKeyHdrSize  = 4
	binHostKeyDescSize = 12
	binPolicyHdrSize   = 16
	binCIDRSetDescSize = 16
	binPolicyDescSize  = 12
	binIntervalSize    = 32
	binGlobalSecSize   = 32

	lz4HeaderSize       = 16
	lz4ModeRaw          = byte(0)
	lz4ModeBlock        = byte(1)
	maxBinaryShardBytes = 64 << 20
	binInvalidIdx       = ^uint32(0)

	binFlagHasRateLimit                    uint16 = 1 << 0
	binRouteFlagResolvedClusterIP          uint32 = 1 << 0
	binRouteFlagRequireHardwareKey         uint32 = 1 << 1
	binRouteFlagAllowLocalForwardLoopback  uint32 = 1 << 2
	binRouteFlagAllowRemoteForwardLoopback uint32 = 1 << 3
	binRouteFlagAllowAgentForward          uint32 = 1 << 4
	binPolicyFlagDenyAll                   uint32 = 1 << 0
)

const (
	keyTypeCodeRSA uint8 = 1 + iota
	keyTypeCodeED25519
	keyTypeCodeECDSA256
	keyTypeCodeECDSA384
	keyTypeCodeECDSA521
	keyTypeCodeSKED25519
	keyTypeCodeSKECDSA256
)

const dummyAuthorizeIterations = 4

// BinaryRouteRef is a zero-allocation handle pointing to a single route record
// inside an opened BinaryShard.
type BinaryRouteRef struct {
	index uint32
	valid bool
}

// BinaryShard provides zero-copy, zero-pointer O(1) lookups directly over an
// SSHGWBIN v1 byte slice. Because it retains only buf []byte and scalar header
// integers, Go's GC scans it in O(1) time regardless of route count.
type BinaryShard struct {
	buf            []byte
	flags          uint16
	generation     uint64
	shardIndex     uint16
	shardCount     uint16
	routeCount     uint32
	hashMask       uint32
	hashTableOff   uint32
	routeTableOff  uint32
	keySetPoolOff  uint32
	hostKeyPoolOff uint32
	policyPoolOff  uint32
	globalOff      uint32
	arenaOff       uint32
	dataLen        uint32
}

// IsBinaryShard reports whether buf carries either the uncompressed SSHGWBIN v1
// magic ("SSHGWB01") or the SSHGWLZ4 envelope magic ("SSHGWLZ4").
func IsBinaryShard(buf []byte) bool {
	if len(buf) < len(binShardMagic) {
		return false
	}
	hdr := string(buf[:len(binShardMagic)])
	return hdr == binShardMagic || hdr == lz4EnvelopeMagic
}

// Generation returns the monotonically increasing shard generation recorded in the header.
func (b *BinaryShard) Generation() uint64 { return b.generation }

// ShardIndex returns the zero-based shard index stored in the header.
func (b *BinaryShard) ShardIndex() int { return int(b.shardIndex) }

// ShardCount returns the total shard count stored in the header.
func (b *BinaryShard) ShardCount() int { return int(b.shardCount) }

// RouteCount returns the number of route records stored in the shard.
func (b *BinaryShard) RouteCount() int { return int(b.routeCount) }

// RawBytes returns the underlying immutable SSHGWBIN v1 byte slice.
func (b *BinaryShard) RawBytes() []byte { return b.buf }

// Digest returns the verified trailing SHA-256 checksum of the binary shard.
func (b *BinaryShard) Digest() [32]byte {
	var out [32]byte
	if uint64(b.dataLen)+binChecksumSize <= uint64(len(b.buf)) {
		copy(out[:], b.buf[b.dataLen:b.dataLen+binChecksumSize])
	}
	return out
}

// DigestHex returns the lowercase hexadecimal SHA-256 digest of the shard.
func (b *BinaryShard) DigestHex() string {
	sum := b.Digest()
	return hex.EncodeToString(sum[:])
}

// OpenBinaryShard verifies SHA-256 integrity, header invariants, and all table
// and arena bounds of an SSHGWBIN v1 byte slice before returning a zero-copy
// *BinaryShard handle. Arbitrary corrupted or truncated inputs fail closed
// with an error and zero panics.
func OpenBinaryShard(buf []byte) (*BinaryShard, error) {
	if len(buf) < binHeaderSize+binChecksumSize || len(buf) > maxBinaryShardBytes {
		return nil, errors.New("open binary shard: invalid buffer length")
	}
	if string(buf[:len(binShardMagic)]) != binShardMagic {
		return nil, errors.New("open binary shard: invalid magic")
	}
	ver := binary.LittleEndian.Uint16(buf[8:10])
	if ver != binShardVersion {
		return nil, fmt.Errorf("open binary shard: unsupported version %d", ver)
	}
	dataLen := binary.LittleEndian.Uint32(buf[60:64])
	if uint64(dataLen)+binChecksumSize != uint64(len(buf)) {
		return nil, errors.New("open binary shard: data length mismatch")
	}
	expectedSum := sha256.Sum256(buf[:dataLen])
	if subtle.ConstantTimeCompare(expectedSum[:], buf[dataLen:dataLen+binChecksumSize]) != 1 {
		return nil, errors.New("open binary shard: sha256 checksum mismatch")
	}

	b := &BinaryShard{
		buf:            buf,
		flags:          binary.LittleEndian.Uint16(buf[10:12]),
		generation:     binary.LittleEndian.Uint64(buf[12:20]),
		shardIndex:     binary.LittleEndian.Uint16(buf[20:22]),
		shardCount:     binary.LittleEndian.Uint16(buf[22:24]),
		routeCount:     binary.LittleEndian.Uint32(buf[24:28]),
		hashMask:       binary.LittleEndian.Uint32(buf[28:32]),
		hashTableOff:   binary.LittleEndian.Uint32(buf[32:36]),
		routeTableOff:  binary.LittleEndian.Uint32(buf[36:40]),
		keySetPoolOff:  binary.LittleEndian.Uint32(buf[40:44]),
		hostKeyPoolOff: binary.LittleEndian.Uint32(buf[44:48]),
		policyPoolOff:  binary.LittleEndian.Uint32(buf[48:52]),
		globalOff:      binary.LittleEndian.Uint32(buf[52:56]),
		arenaOff:       binary.LittleEndian.Uint32(buf[56:60]),
		dataLen:        dataLen,
	}
	if err := b.validateStructure(); err != nil {
		return nil, fmt.Errorf("open binary shard: %w", err)
	}
	return b, nil
}

func (b *BinaryShard) validateStructure() error {
	if b.shardCount == 0 || b.shardIndex >= b.shardCount {
		return errors.New("invalid shard index or count")
	}
	if b.hashTableOff != binHeaderSize {
		return errors.New("invalid hash table offset")
	}
	if b.hashTableOff > b.routeTableOff ||
		b.routeTableOff > b.keySetPoolOff ||
		b.keySetPoolOff > b.hostKeyPoolOff ||
		b.hostKeyPoolOff > b.policyPoolOff ||
		b.policyPoolOff > b.globalOff ||
		b.globalOff > b.arenaOff ||
		b.arenaOff > b.dataLen {
		return errors.New("non-monotonic section offsets")
	}

	hashBytes := uint64(b.routeTableOff - b.hashTableOff)
	if hashBytes%binHashSlotSize != 0 {
		return errors.New("unaligned hash table size")
	}
	slotCount := hashBytes / binHashSlotSize
	if slotCount == 0 {
		if b.hashMask != 0 || b.routeCount != 0 {
			return errors.New("empty hash table with non-empty routes or mask")
		}
	} else {
		if slotCount < 2 || (slotCount&(slotCount-1)) != 0 || uint64(b.hashMask)+1 != slotCount {
			return errors.New("invalid power-of-two hash mask")
		}
	}

	if uint64(b.routeTableOff)+uint64(b.routeCount)*binRouteRecordSize != uint64(b.keySetPoolOff) {
		return errors.New("route table size mismatch")
	}
	if uint64(b.globalOff)+binGlobalSecSize != uint64(b.arenaOff) {
		return errors.New("global section size mismatch")
	}

	ksCount, err := b.validateKeySetPool()
	if err != nil {
		return err
	}
	hkCount, err := b.validateHostKeyPool()
	if err != nil {
		return err
	}
	cidrCount, polCount, polRefCount, err := b.validatePolicyPool()
	if err != nil {
		return err
	}
	if err := b.validateGlobalSection(cidrCount); err != nil {
		return err
	}
	if err := b.validateHashSlots(slotCount); err != nil {
		return err
	}
	return b.validateRouteRecords(ksCount, hkCount, cidrCount, polCount, polRefCount)
}

func (b *BinaryShard) validateArenaSlice(off, length, maxLen uint32) bool {
	if length < 1 || length > maxLen || off < b.arenaOff {
		return false
	}
	end := uint64(off) + uint64(length)
	return end <= uint64(b.dataLen)
}

func (b *BinaryShard) validateKeySetPool() (uint32, error) {
	poolLen := b.hostKeyPoolOff - b.keySetPoolOff
	if poolLen < binKeySetHeader {
		return 0, errors.New("truncated keyset pool header")
	}
	base := int(b.keySetPoolOff)
	ksCount := binary.LittleEndian.Uint32(b.buf[base : base+4])
	digCount := binary.LittleEndian.Uint32(b.buf[base+4 : base+8])
	need := uint64(binKeySetHeader) + uint64(ksCount)*binKeySetDescSize + uint64(digCount)*binKeyDigestSize
	if need != uint64(poolLen) {
		return 0, errors.New("keyset pool size mismatch")
	}
	descBase := base + binKeySetHeader
	for i := range int(ksCount) {
		off := descBase + i*binKeySetDescSize
		start := binary.LittleEndian.Uint32(b.buf[off : off+4])
		cnt := binary.LittleEndian.Uint32(b.buf[off+4 : off+8])
		if cnt == 0 || cnt > MaxAuthorizedKeysPerRule || uint64(start)+uint64(cnt) > uint64(digCount) {
			return 0, errors.New("keyset descriptor out of bounds")
		}
	}
	return ksCount, nil
}

func (b *BinaryShard) validateHostKeyPool() (uint32, error) {
	poolLen := b.policyPoolOff - b.hostKeyPoolOff
	if poolLen < binHostKeyHdrSize {
		return 0, errors.New("truncated hostkey pool header")
	}
	base := int(b.hostKeyPoolOff)
	hkCount := binary.LittleEndian.Uint32(b.buf[base : base+4])
	need := uint64(binHostKeyHdrSize) + uint64(hkCount)*binHostKeyDescSize
	if need != uint64(poolLen) {
		return 0, errors.New("hostkey pool size mismatch")
	}
	for i := range int(hkCount) {
		off := base + binHostKeyHdrSize + i*binHostKeyDescSize
		if b.buf[off] < keyTypeCodeRSA || b.buf[off] > keyTypeCodeSKECDSA256 {
			return 0, errors.New("unsupported hostkey type code")
		}
		wireOff := binary.LittleEndian.Uint32(b.buf[off+4 : off+8])
		wireLen := binary.LittleEndian.Uint32(b.buf[off+8 : off+12])
		if !b.validateArenaSlice(wireOff, wireLen, MaxPrivateKeyPEMBytes) {
			return 0, errors.New("hostkey wire slice out of arena bounds")
		}
	}
	return hkCount, nil
}

func (b *BinaryShard) validatePolicyPool() (cidrCount, polCount, polRefCount uint32, err error) {
	poolLen := b.globalOff - b.policyPoolOff
	if poolLen < binPolicyHdrSize {
		return 0, 0, 0, errors.New("truncated policy pool header")
	}
	base := int(b.policyPoolOff)
	cidrCount = binary.LittleEndian.Uint32(b.buf[base : base+4])
	polCount = binary.LittleEndian.Uint32(b.buf[base+4 : base+8])
	polRefCount = binary.LittleEndian.Uint32(b.buf[base+8 : base+12])
	ivCount := binary.LittleEndian.Uint32(b.buf[base+12 : base+16])
	need := uint64(binPolicyHdrSize) +
		uint64(cidrCount)*binCIDRSetDescSize +
		uint64(polCount)*binPolicyDescSize +
		uint64(polRefCount)*4 +
		uint64(ivCount)*binIntervalSize
	if need != uint64(poolLen) {
		return 0, 0, 0, errors.New("policy pool size mismatch")
	}
	descBase := base + binPolicyHdrSize
	polBase := descBase + int(cidrCount)*binCIDRSetDescSize
	refBase := polBase + int(polCount)*binPolicyDescSize
	ivBase := refBase + int(polRefCount)*4
	for i := range int(cidrCount) {
		off := descBase + i*binCIDRSetDescSize
		v4Start := binary.LittleEndian.Uint32(b.buf[off : off+4])
		v4Count := binary.LittleEndian.Uint32(b.buf[off+4 : off+8])
		v6Start := binary.LittleEndian.Uint32(b.buf[off+8 : off+12])
		v6Count := binary.LittleEndian.Uint32(b.buf[off+12 : off+16])
		if uint64(v4Start)+uint64(v4Count) > uint64(ivCount) ||
			uint64(v6Start)+uint64(v6Count) > uint64(ivCount) {
			return 0, 0, 0, errors.New("cidr set interval slice out of bounds")
		}
		if err := validateSortedIntervals(b.buf, ivBase, v4Start, v4Count); err != nil {
			return 0, 0, 0, err
		}
		if err := validateSortedIntervals(b.buf, ivBase, v6Start, v6Count); err != nil {
			return 0, 0, 0, err
		}
	}
	for i := range int(polCount) {
		off := polBase + i*binPolicyDescSize
		allowIdx := binary.LittleEndian.Uint32(b.buf[off+4 : off+8])
		denyIdx := binary.LittleEndian.Uint32(b.buf[off+8 : off+12])
		if (allowIdx != binInvalidIdx && allowIdx >= cidrCount) ||
			(denyIdx != binInvalidIdx && denyIdx >= cidrCount) {
			return 0, 0, 0, errors.New("policy cidr index out of bounds")
		}
	}
	for i := range int(polRefCount) {
		off := refBase + i*4
		pid := binary.LittleEndian.Uint32(b.buf[off : off+4])
		if pid >= polCount {
			return 0, 0, 0, errors.New("policy ref index out of bounds")
		}
	}
	return cidrCount, polCount, polRefCount, nil
}

func validateSortedIntervals(buf []byte, ivBase int, start, count uint32) error {
	var prevHi u128
	for i := range int(count) {
		off := ivBase + (int(start)+i)*binIntervalSize
		lo := u128{
			hi: binary.LittleEndian.Uint64(buf[off : off+8]),
			lo: binary.LittleEndian.Uint64(buf[off+8 : off+16]),
		}
		hi := u128{
			hi: binary.LittleEndian.Uint64(buf[off+16 : off+24]),
			lo: binary.LittleEndian.Uint64(buf[off+24 : off+32]),
		}
		if u128Cmp(lo, hi) > 0 {
			return errors.New("inverted interval in policy pool")
		}
		if i > 0 && u128Cmp(lo, prevHi) <= 0 {
			return errors.New("unsorted or overlapping intervals in policy pool")
		}
		prevHi = hi
	}
	return nil
}

func (b *BinaryShard) validateGlobalSection(cidrCount uint32) error {
	base := int(b.globalOff)
	gwAllow := binary.LittleEndian.Uint32(b.buf[base : base+4])
	gwDeny := binary.LittleEndian.Uint32(b.buf[base+4 : base+8])
	ignoreIdx := binary.LittleEndian.Uint32(b.buf[base+20 : base+24])
	if (gwAllow != binInvalidIdx && gwAllow >= cidrCount) ||
		(gwDeny != binInvalidIdx && gwDeny >= cidrCount) ||
		(ignoreIdx != binInvalidIdx && ignoreIdx >= cidrCount) {
		return errors.New("global cidr index out of bounds")
	}
	return nil
}

func (b *BinaryShard) validateHashSlots(slotCount uint64) error {
	if slotCount == 0 {
		return nil
	}
	hasEmpty := false
	base := int(b.hashTableOff)
	for i := range int(slotCount) {
		off := base + i*binHashSlotSize
		routePlus1 := binary.LittleEndian.Uint32(b.buf[off+8 : off+12])
		if routePlus1 == 0 {
			hasEmpty = true
			continue
		}
		if routePlus1 > b.routeCount {
			return errors.New("hash slot route index out of bounds")
		}
		userOff := binary.LittleEndian.Uint32(b.buf[off+12 : off+16])
		userLen := binary.LittleEndian.Uint32(b.buf[off+16 : off+20])
		if !b.validateArenaSlice(userOff, userLen, 64) {
			return errors.New("hash slot username slice out of bounds")
		}
	}
	if !hasEmpty {
		return errors.New("hash table has no empty sentinel slot")
	}
	return nil
}

func (b *BinaryShard) validateRouteRecords(ksCount, hkCount, cidrCount, polCount, polRefCount uint32) error {
	base := int(b.routeTableOff)
	for i := range int(b.routeCount) {
		off := base + i*binRouteRecordSize
		ksIdx := binary.LittleEndian.Uint32(b.buf[off+4 : off+8])
		hkIdx := binary.LittleEndian.Uint32(b.buf[off+8 : off+12])
		if ksIdx >= ksCount || hkIdx >= hkCount {
			return errors.New("route keyset or hostkey index out of bounds")
		}
		beOff := binary.LittleEndian.Uint32(b.buf[off+12 : off+16])
		beLen := binary.LittleEndian.Uint32(b.buf[off+16 : off+20])
		buOff := binary.LittleEndian.Uint32(b.buf[off+20 : off+24])
		buLen := binary.LittleEndian.Uint32(b.buf[off+24 : off+28])
		if !b.validateArenaSlice(beOff, beLen, MaxRuleBytes) ||
			!b.validateArenaSlice(buOff, buLen, 64) {
			return errors.New("route arena string out of bounds")
		}
		allowIdx := binary.LittleEndian.Uint32(b.buf[off+28 : off+32])
		denyIdx := binary.LittleEndian.Uint32(b.buf[off+32 : off+36])
		if (allowIdx != binInvalidIdx && allowIdx >= cidrCount) ||
			(denyIdx != binInvalidIdx && denyIdx >= cidrCount) {
			return errors.New("route cidr index out of bounds")
		}
		refStart := binary.LittleEndian.Uint32(b.buf[off+36 : off+40])
		refCount := binary.LittleEndian.Uint32(b.buf[off+40 : off+44])
		if uint64(refStart)+uint64(refCount) > uint64(polRefCount) || refCount > polCount {
			return errors.New("route policy refs out of bounds")
		}
		wtOff := binary.LittleEndian.Uint32(b.buf[off+56 : off+60])
		wtLen := binary.LittleEndian.Uint32(b.buf[off+60 : off+64])
		if wtLen == 0 {
			if wtOff != 0 {
				return errors.New("route empty wakeTarget offset must be zero")
			}
		} else if !b.validateArenaSlice(wtOff, wtLen, 512) {
			return errors.New("route wakeTarget arena string out of bounds")
		}
	}
	return nil
}

func binHashUsername(username string) uint64 {
	const (
		offset64 uint64 = 14695981039346656037
		prime64  uint64 = 1099511628211
	)
	h := offset64
	for i := range len(username) {
		h ^= uint64(username[i])
		h *= prime64
	}
	h ^= h >> 30
	h *= 0xbf58476d1ce4e5b9
	h ^= h >> 27
	h *= 0x94d049bb133111eb
	h ^= h >> 31
	return h
}

// LookupUser resolves username in O(1) expected time with zero heap
// allocations against the open-addressing hash table in buf.
func (b *BinaryShard) LookupUser(username string) (BinaryRouteRef, bool) {
	if username == "" || b.routeCount == 0 || b.routeTableOff == b.hashTableOff {
		return BinaryRouteRef{}, false
	}
	h := binHashUsername(username)
	mask := uint64(b.hashMask)
	slot := h & mask
	base := int(b.hashTableOff)
	maxProbes := int(mask) + 1
	for range maxProbes {
		off := base + int(slot)*binHashSlotSize
		routePlus1 := binary.LittleEndian.Uint32(b.buf[off+8 : off+12])
		if routePlus1 == 0 {
			return BinaryRouteRef{}, false
		}
		slotHash := binary.LittleEndian.Uint64(b.buf[off : off+8])
		if slotHash == h {
			userOff := int(binary.LittleEndian.Uint32(b.buf[off+12 : off+16]))
			userLen := int(binary.LittleEndian.Uint32(b.buf[off+16 : off+20]))
			if userLen == len(username) && userOff >= int(b.arenaOff) && userOff+userLen <= int(b.dataLen) {
				if string(b.buf[userOff:userOff+userLen]) == username {
					return BinaryRouteRef{index: routePlus1 - 1, valid: true}, true
				}
			}
		}
		slot = (slot + 1) & mask
	}
	return BinaryRouteRef{}, false
}

func (b *BinaryShard) routeOffset(ref BinaryRouteRef) (int, bool) {
	if !ref.valid || ref.index >= b.routeCount {
		return 0, false
	}
	return int(b.routeTableOff) + int(ref.index)*binRouteRecordSize, true
}

// Backend returns the route's backend "host:port" (or ClusterIP:port) string.
func (b *BinaryShard) Backend(ref BinaryRouteRef) string {
	return string(b.BackendBytes(ref))
}

// BackendBytes returns a zero-copy slice of the route's backend address.
func (b *BinaryShard) BackendBytes(ref BinaryRouteRef) []byte {
	ro, ok := b.routeOffset(ref)
	if !ok {
		return nil
	}
	off := binary.LittleEndian.Uint32(b.buf[ro+12 : ro+16])
	length := binary.LittleEndian.Uint32(b.buf[ro+16 : ro+20])
	if off < b.arenaOff || uint64(off)+uint64(length) > uint64(b.dataLen) {
		return nil
	}
	return b.buf[int(off) : int(off)+int(length)]
}

// BackendUser returns the backend SSH login username for ref.
func (b *BinaryShard) BackendUser(ref BinaryRouteRef) string {
	return string(b.BackendUserBytes(ref))
}

// BackendUserBytes returns a zero-copy slice of the backend SSH username.
func (b *BinaryShard) BackendUserBytes(ref BinaryRouteRef) []byte {
	ro, ok := b.routeOffset(ref)
	if !ok {
		return nil
	}
	off := binary.LittleEndian.Uint32(b.buf[ro+20 : ro+24])
	length := binary.LittleEndian.Uint32(b.buf[ro+24 : ro+28])
	if off < b.arenaOff || uint64(off)+uint64(length) > uint64(b.dataLen) {
		return nil
	}
	return b.buf[int(off) : int(off)+int(length)]
}

// ResolvedClusterIP reports whether the route's backend carries a pre-resolved ClusterIP literal.
func (b *BinaryShard) ResolvedClusterIP(ref BinaryRouteRef) bool {
	ro, ok := b.routeOffset(ref)
	if !ok {
		return false
	}
	flags := binary.LittleEndian.Uint32(b.buf[ro : ro+4])
	return (flags & binRouteFlagResolvedClusterIP) != 0
}

// RequireHardwareKey reports whether the route requires FIDO2/U2F hardware-backed
// public keys (sk-ssh-ed25519@openssh.com or sk-ecdsa-sha2-nistp256@openssh.com).
func (b *BinaryShard) RequireHardwareKey(ref BinaryRouteRef) bool {
	ro, ok := b.routeOffset(ref)
	if !ok {
		return false
	}
	flags := binary.LittleEndian.Uint32(b.buf[ro : ro+4])
	return (flags & binRouteFlagRequireHardwareKey) != 0
}

// Forwarding returns the effective SSH forwarding policy encoded for ref.
func (b *BinaryShard) Forwarding(ref BinaryRouteRef) ForwardingPolicy {
	ro, ok := b.routeOffset(ref)
	if !ok {
		return ForwardingPolicy{}
	}
	flags := binary.LittleEndian.Uint32(b.buf[ro : ro+4])
	return ForwardingPolicy{
		LocalLoopback:  (flags & binRouteFlagAllowLocalForwardLoopback) != 0,
		RemoteLoopback: (flags & binRouteFlagAllowRemoteForwardLoopback) != 0,
		Agent:          (flags & binRouteFlagAllowAgentForward) != 0,
	}
}

// ExpiresAtUnix returns the route expiration timestamp in UNIX seconds (0 means none).
func (b *BinaryShard) ExpiresAtUnix(ref BinaryRouteRef) int64 {
	ro, ok := b.routeOffset(ref)
	if !ok {
		return 0
	}
	return int64(binary.LittleEndian.Uint64(b.buf[ro+48 : ro+56]))
}

// WakeTarget returns the optional "<namespace>/<name>" auto-wake target encoded
// for ref, or "" when auto-wake is disabled for this route.
func (b *BinaryShard) WakeTarget(ref BinaryRouteRef) string {
	return string(b.WakeTargetBytes(ref))
}

// WakeTargetBytes returns a zero-copy slice of the optional auto-wake target.
func (b *BinaryShard) WakeTargetBytes(ref BinaryRouteRef) []byte {
	ro, ok := b.routeOffset(ref)
	if !ok {
		return nil
	}
	off := binary.LittleEndian.Uint32(b.buf[ro+56 : ro+60])
	length := binary.LittleEndian.Uint32(b.buf[ro+60 : ro+64])
	if length == 0 {
		return nil
	}
	if off < b.arenaOff || uint64(off)+uint64(length) > uint64(b.dataLen) {
		return nil
	}
	return b.buf[int(off) : int(off)+int(length)]
}

// AuthorizeKey checks in constant-work per keyset whether wireKey matches an
// authorized public key of ref without heap allocations.
func (b *BinaryShard) AuthorizeKey(ref BinaryRouteRef, wireKey []byte) bool {
	want := sha256.Sum256(wireKey)
	if len(wireKey) == 0 {
		return false
	}
	ro, ok := b.routeOffset(ref)
	if !ok {
		return false
	}
	ksIdx := binary.LittleEndian.Uint32(b.buf[ro+4 : ro+8])
	ksBase := int(b.keySetPoolOff)
	ksCount := binary.LittleEndian.Uint32(b.buf[ksBase : ksBase+4])
	digCount := binary.LittleEndian.Uint32(b.buf[ksBase+4 : ksBase+8])
	if ksIdx >= ksCount {
		return false
	}
	descOff := ksBase + binKeySetHeader + int(ksIdx)*binKeySetDescSize
	start := binary.LittleEndian.Uint32(b.buf[descOff : descOff+4])
	cnt := binary.LittleEndian.Uint32(b.buf[descOff+4 : descOff+8])
	if cnt == 0 || uint64(start)+uint64(cnt) > uint64(digCount) {
		return false
	}
	digBase := ksBase + binKeySetHeader + int(ksCount)*binKeySetDescSize
	var matched int
	for i := range int(cnt) {
		off := digBase + (int(start)+i)*binKeyDigestSize
		var diff byte
		for j := range binKeyDigestSize {
			diff |= b.buf[off+j] ^ want[j]
		}
		matched |= subtle.ConstantTimeByteEq(diff, 0)
	}
	return matched == 1
}

// DummyAuthorizeKey equalizes SHA-256 and digest scan work for rejected unknown
// usernames, always returning false with zero allocations.
func (b *BinaryShard) DummyAuthorizeKey(wireKey []byte) bool {
	want := sha256.Sum256(wireKey)
	var acc int
	for round := range dummyAuthorizeIterations {
		var diff byte
		for j := range binKeyDigestSize {
			diff |= want[j] ^ byte(round+j)
		}
		acc |= subtle.ConstantTimeByteEq(diff, 0)
	}
	_ = acc
	return false
}

// MatchHostKey reports whether wireHostKey equals the pinned backend host key
// of ref in constant time with zero heap allocations.
func (b *BinaryShard) MatchHostKey(ref BinaryRouteRef, wireHostKey []byte) bool {
	if len(wireHostKey) == 0 {
		return false
	}
	ro, ok := b.routeOffset(ref)
	if !ok {
		return false
	}
	hkIdx := binary.LittleEndian.Uint32(b.buf[ro+8 : ro+12])
	hkBase := int(b.hostKeyPoolOff)
	hkCount := binary.LittleEndian.Uint32(b.buf[hkBase : hkBase+4])
	if hkIdx >= hkCount {
		return false
	}
	descOff := hkBase + binHostKeyHdrSize + int(hkIdx)*binHostKeyDescSize
	wireOff := int(binary.LittleEndian.Uint32(b.buf[descOff+4 : descOff+8]))
	wireLen := int(binary.LittleEndian.Uint32(b.buf[descOff+8 : descOff+12]))
	if wireOff < int(b.arenaOff) || wireOff+wireLen > int(b.dataLen) {
		return false
	}
	return subtle.ConstantTimeCompare(b.buf[wireOff:wireOff+wireLen], wireHostKey) == 1
}

// HostKeyAlgorithms returns the constrained SSH host key algorithms matching
// ref's pinned backend host key with zero allocations for standard key types.
func (b *BinaryShard) HostKeyAlgorithms(ref BinaryRouteRef) []string {
	ro, ok := b.routeOffset(ref)
	if !ok {
		return nil
	}
	hkIdx := binary.LittleEndian.Uint32(b.buf[ro+8 : ro+12])
	hkBase := int(b.hostKeyPoolOff)
	hkCount := binary.LittleEndian.Uint32(b.buf[hkBase : hkBase+4])
	if hkIdx >= hkCount {
		return nil
	}
	descOff := hkBase + binHostKeyHdrSize + int(hkIdx)*binHostKeyDescSize
	code := b.buf[descOff]
	return keyTypeCodeAlgorithms(code)
}

func encodeKeyTypeCode(keyType string) uint8 {
	switch keyType {
	case ssh.KeyAlgoRSA:
		return keyTypeCodeRSA
	case ssh.KeyAlgoED25519:
		return keyTypeCodeED25519
	case ssh.KeyAlgoECDSA256:
		return keyTypeCodeECDSA256
	case ssh.KeyAlgoECDSA384:
		return keyTypeCodeECDSA384
	case ssh.KeyAlgoECDSA521:
		return keyTypeCodeECDSA521
	case ssh.KeyAlgoSKED25519:
		return keyTypeCodeSKED25519
	case ssh.KeyAlgoSKECDSA256:
		return keyTypeCodeSKECDSA256
	default:
		return 0
	}
}

func keyTypeCodeAlgorithms(code uint8) []string {
	switch code {
	case keyTypeCodeRSA:
		return hostKeyAlgosRSA
	case keyTypeCodeED25519:
		return hostKeyAlgosED25519
	case keyTypeCodeECDSA256:
		return hostKeyAlgosECDSA256
	case keyTypeCodeECDSA384:
		return hostKeyAlgosECDSA384
	case keyTypeCodeECDSA521:
		return hostKeyAlgosECDSA521
	case keyTypeCodeSKED25519:
		return hostKeyAlgosSKED25519
	case keyTypeCodeSKECDSA256:
		return hostKeyAlgosSKECDSA
	default:
		return nil
	}
}

func (b *BinaryShard) policyOffsets() (
	descBase, polBase, refBase, ivBase int,
	cidrCount, polCount, polRefCount, ivCount uint32,
) {
	base := int(b.policyPoolOff)
	cidrCount = binary.LittleEndian.Uint32(b.buf[base : base+4])
	polCount = binary.LittleEndian.Uint32(b.buf[base+4 : base+8])
	polRefCount = binary.LittleEndian.Uint32(b.buf[base+8 : base+12])
	ivCount = binary.LittleEndian.Uint32(b.buf[base+12 : base+16])
	descBase = base + binPolicyHdrSize
	polBase = descBase + int(cidrCount)*binCIDRSetDescSize
	refBase = polBase + int(polCount)*binPolicyDescSize
	ivBase = refBase + int(polRefCount)*4
	return descBase, polBase, refBase, ivBase, cidrCount, polCount, polRefCount, ivCount
}

func (b *BinaryShard) cidrSetHasRanges(cidrIdx uint32) bool {
	if cidrIdx == binInvalidIdx {
		return false
	}
	descBase, _, _, _, cidrCount, _, _, _ := b.policyOffsets()
	if cidrIdx >= cidrCount {
		return false
	}
	off := descBase + int(cidrIdx)*binCIDRSetDescSize
	v4Count := binary.LittleEndian.Uint32(b.buf[off+4 : off+8])
	v6Count := binary.LittleEndian.Uint32(b.buf[off+12 : off+16])
	return v4Count > 0 || v6Count > 0
}

func (b *BinaryShard) cidrSetContains(cidrIdx uint32, ipVal u128, isV4 bool) bool {
	if cidrIdx == binInvalidIdx {
		return false
	}
	descBase, _, _, ivBase, cidrCount, _, _, ivCount := b.policyOffsets()
	if cidrIdx >= cidrCount {
		return false
	}
	descOff := descBase + int(cidrIdx)*binCIDRSetDescSize
	var start, cnt uint32
	if isV4 {
		start = binary.LittleEndian.Uint32(b.buf[descOff : descOff+4])
		cnt = binary.LittleEndian.Uint32(b.buf[descOff+4 : descOff+8])
	} else {
		start = binary.LittleEndian.Uint32(b.buf[descOff+8 : descOff+12])
		cnt = binary.LittleEndian.Uint32(b.buf[descOff+12 : descOff+16])
	}
	if cnt == 0 || uint64(start)+uint64(cnt) > uint64(ivCount) {
		return false
	}
	loIdx := 0
	hiIdx := int(cnt)
	for loIdx < hiIdx {
		mid := int(uint(loIdx+hiIdx) >> 1)
		off := ivBase + (int(start)+mid)*binIntervalSize
		ivLo := u128{
			hi: binary.LittleEndian.Uint64(b.buf[off : off+8]),
			lo: binary.LittleEndian.Uint64(b.buf[off+8 : off+16]),
		}
		ivHi := u128{
			hi: binary.LittleEndian.Uint64(b.buf[off+16 : off+24]),
			lo: binary.LittleEndian.Uint64(b.buf[off+24 : off+32]),
		}
		if u128Cmp(ipVal, ivLo) < 0 {
			hiIdx = mid
		} else if u128Cmp(ipVal, ivHi) > 0 {
			loIdx = mid + 1
		} else {
			return true
		}
	}
	return false
}

func addrToCanonicalU128(addr netip.Addr) (u128, bool, bool) {
	if !addr.IsValid() {
		return u128{}, false, false
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() {
		a4 := addr.As4()
		return u128{lo: uint64(binary.BigEndian.Uint32(a4[:]))}, true, true
	}
	if addr.Is6() {
		a16 := addr.As16()
		return u128{
			hi: binary.BigEndian.Uint64(a16[:8]),
			lo: binary.BigEndian.Uint64(a16[8:]),
		}, false, true
	}
	return u128{}, false, false
}

// CheckACL evaluates three-layer fail-closed CIDR intersection
// (Gateway [encoded on shard 0] AND SSHAccessPolicies AND Route) plus route
// expiration at nowUnix in O(log N) binary search with zero heap allocations.
// Callers evaluating multi-shard snapshots must check shard 0's gateway ACL in
// addition to the target shard's CheckACL.
func (b *BinaryShard) CheckACL(ref BinaryRouteRef, clientIP netip.Addr, nowUnix int64) (bool, string) {
	ro, ok := b.routeOffset(ref)
	if !ok {
		return false, "invalid route reference"
	}
	ipVal, isV4, ipOK := addrToCanonicalU128(clientIP)
	if !ipOK {
		return false, "invalid client IP"
	}
	if exp := b.ExpiresAtUnix(ref); exp > 0 && nowUnix >= exp {
		return false, "route expired"
	}

	// Layer 1: Gateway-wide ACL.
	gBase := int(b.globalOff)
	gwAllow := binary.LittleEndian.Uint32(b.buf[gBase : gBase+4])
	gwDeny := binary.LittleEndian.Uint32(b.buf[gBase+4 : gBase+8])
	if b.cidrSetContains(gwDeny, ipVal, isV4) {
		return false, "client IP denied by gateway"
	}
	if b.cidrSetHasRanges(gwAllow) && !b.cidrSetContains(gwAllow, ipVal, isV4) {
		return false, "client IP not allowed by gateway"
	}

	// Layer 2: Attached SSHAccessPolicies (every policy must permit).
	refStart := binary.LittleEndian.Uint32(b.buf[ro+36 : ro+40])
	refCount := binary.LittleEndian.Uint32(b.buf[ro+40 : ro+44])
	if refCount > 0 {
		_, polBase, refBase, _, _, polCount, polRefCount, _ := b.policyOffsets()
		if uint64(refStart)+uint64(refCount) <= uint64(polRefCount) {
			for i := range int(refCount) {
				pid := binary.LittleEndian.Uint32(b.buf[refBase+(int(refStart)+i)*4:])
				if pid >= polCount {
					return false, "invalid access policy reference"
				}
				pOff := polBase + int(pid)*binPolicyDescSize
				pFlags := binary.LittleEndian.Uint32(b.buf[pOff : pOff+4])
				if (pFlags & binPolicyFlagDenyAll) != 0 {
					return false, "access denied by policy"
				}
				pAllow := binary.LittleEndian.Uint32(b.buf[pOff+4 : pOff+8])
				pDeny := binary.LittleEndian.Uint32(b.buf[pOff+8 : pOff+12])
				if b.cidrSetContains(pDeny, ipVal, isV4) {
					return false, "client IP denied by access policy"
				}
				if b.cidrSetHasRanges(pAllow) && !b.cidrSetContains(pAllow, ipVal, isV4) {
					return false, "client IP not allowed by access policy"
				}
			}
		} else {
			return false, "invalid access policy reference"
		}
	}

	// Layer 3: Route-level ACL.
	rAllow := binary.LittleEndian.Uint32(b.buf[ro+28 : ro+32])
	rDeny := binary.LittleEndian.Uint32(b.buf[ro+32 : ro+36])
	if b.cidrSetContains(rDeny, ipVal, isV4) {
		return false, "client IP denied by route"
	}
	if b.cidrSetHasRanges(rAllow) && !b.cidrSetContains(rAllow, ipVal, isV4) {
		return false, "client IP not allowed by route"
	}
	return true, ""
}

// IsRateLimitIgnored reports whether clientIP matches the gateway rate-limit
// ignoreCIDRs list with zero heap allocations.
func (b *BinaryShard) IsRateLimitIgnored(clientIP netip.Addr) bool {
	if (b.flags & binFlagHasRateLimit) == 0 {
		return false
	}
	ipVal, isV4, ok := addrToCanonicalU128(clientIP)
	if !ok {
		return false
	}
	ignoreIdx := binary.LittleEndian.Uint32(b.buf[b.globalOff+20 : b.globalOff+24])
	return b.cidrSetContains(ignoreIdx, ipVal, isV4)
}

func (b *BinaryShard) extractCIDRSet(cidrIdx uint32) CIDRSet {
	if cidrIdx == binInvalidIdx {
		return CIDRSet{}
	}
	descBase, _, _, ivBase, cidrCount, _, _, ivCount := b.policyOffsets()
	if cidrIdx >= cidrCount {
		return CIDRSet{}
	}
	off := descBase + int(cidrIdx)*binCIDRSetDescSize
	v4Start := binary.LittleEndian.Uint32(b.buf[off : off+4])
	v4Count := binary.LittleEndian.Uint32(b.buf[off+4 : off+8])
	v6Start := binary.LittleEndian.Uint32(b.buf[off+8 : off+12])
	v6Count := binary.LittleEndian.Uint32(b.buf[off+12 : off+16])

	var cs CIDRSet
	if v4Count > 0 && uint64(v4Start)+uint64(v4Count) <= uint64(ivCount) {
		cs.v4 = make([]v4Range, v4Count)
		for i := range int(v4Count) {
			ioff := ivBase + (int(v4Start)+i)*binIntervalSize
			cs.v4[i] = v4Range{
				lo: uint32(binary.LittleEndian.Uint64(b.buf[ioff+8 : ioff+16])),
				hi: uint32(binary.LittleEndian.Uint64(b.buf[ioff+24 : ioff+32])),
			}
		}
	}
	if v6Count > 0 && uint64(v6Start)+uint64(v6Count) <= uint64(ivCount) {
		cs.v6 = make([]v6Range, v6Count)
		for i := range int(v6Count) {
			ioff := ivBase + (int(v6Start)+i)*binIntervalSize
			cs.v6[i] = v6Range{
				lo: u128{
					hi: binary.LittleEndian.Uint64(b.buf[ioff : ioff+8]),
					lo: binary.LittleEndian.Uint64(b.buf[ioff+8 : ioff+16]),
				},
				hi: u128{
					hi: binary.LittleEndian.Uint64(b.buf[ioff+16 : ioff+24]),
					lo: binary.LittleEndian.Uint64(b.buf[ioff+24 : ioff+32]),
				},
			}
		}
	}
	return cs
}

// RateLimitConfig materializes the shard-0 CompiledRateLimit configuration, or
// returns nil when no rate limit is configured.
func (b *BinaryShard) RateLimitConfig() *CompiledRateLimit {
	if (b.flags & binFlagHasRateLimit) == 0 {
		return nil
	}
	gBase := int(b.globalOff)
	maxConn := int(binary.LittleEndian.Uint32(b.buf[gBase+8 : gBase+12]))
	winSec := int(binary.LittleEndian.Uint32(b.buf[gBase+12 : gBase+16]))
	maxIPs := int(binary.LittleEndian.Uint32(b.buf[gBase+16 : gBase+20]))
	ignoreIdx := binary.LittleEndian.Uint32(b.buf[gBase+20 : gBase+24])
	if maxConn <= 0 || winSec <= 0 {
		return nil
	}
	if maxIPs <= 0 {
		maxIPs = DefaultRateLimitMaxTrackedIPs
	}
	return &CompiledRateLimit{
		MaxConnections: maxConn,
		WindowSeconds:  winSec,
		MaxTrackedIPs:  maxIPs,
		IgnoreCIDRs:    b.extractCIDRSet(ignoreIdx),
	}
}

// CompressShardEnvelope wraps raw shard bytes in an SSHGWLZ4 framing header,
// compressing the payload with a pure-Go LZ4 block encoder when smaller than raw.
func CompressShardEnvelope(raw []byte) []byte {
	comp := lz4CompressBlock(raw)
	useRaw := len(comp) >= len(raw)
	payload := comp
	mode := lz4ModeBlock
	if useRaw {
		payload = raw
		mode = lz4ModeRaw
	}
	out := make([]byte, lz4HeaderSize+len(payload))
	copy(out[:8], lz4EnvelopeMagic)
	binary.LittleEndian.PutUint32(out[8:12], uint32(len(raw)))
	out[12] = mode
	copy(out[lz4HeaderSize:], payload)
	return out
}

// DecompressShardEnvelope validates and unwraps an SSHGWLZ4 envelope into raw
// SSHGWBIN v1 bytes (or passes through an uncompressed SSHGWBIN v1 buffer).
func DecompressShardEnvelope(buf []byte) ([]byte, error) {
	if len(buf) >= len(binShardMagic) && string(buf[:len(binShardMagic)]) == binShardMagic {
		return buf, nil
	}
	if len(buf) < lz4HeaderSize || string(buf[:len(lz4EnvelopeMagic)]) != lz4EnvelopeMagic {
		return nil, errors.New("decompress shard envelope: invalid magic")
	}
	uncompLen := binary.LittleEndian.Uint32(buf[8:12])
	mode := buf[12]
	if uncompLen > maxBinaryShardBytes {
		return nil, errors.New("decompress shard envelope: uncompressed length exceeds limit")
	}
	payload := buf[lz4HeaderSize:]
	switch mode {
	case lz4ModeRaw:
		if uint64(uncompLen) != uint64(len(payload)) {
			return nil, errors.New("decompress shard envelope: raw payload length mismatch")
		}
		out := make([]byte, uncompLen)
		copy(out, payload)
		return out, nil
	case lz4ModeBlock:
		if uint64(uncompLen) > uint64(len(payload))*255+32 {
			return nil, errors.New("decompress shard envelope: expansion ratio exceeds LZ4 bounds")
		}
		out := make([]byte, uncompLen)
		if err := lz4DecompressBlock(out, payload); err != nil {
			return nil, fmt.Errorf("decompress shard envelope: %w", err)
		}
		return out, nil
	default:
		return nil, fmt.Errorf("decompress shard envelope: unsupported mode %d", mode)
	}
}

func lz4EmitLen(dst []byte, n int) []byte {
	for n >= 255 {
		dst = append(dst, 255)
		n -= 255
	}
	return append(dst, byte(n))
}

func lz4CompressBlock(src []byte) []byte {
	srcLen := len(src)
	if srcLen == 0 {
		return nil
	}
	dst := make([]byte, 0, srcLen+srcLen/255+16)
	const (
		minMatch   = 4
		lastLits   = 5
		mfLimit    = 12
		hashLog    = 14
		hashMask   = (1 << hashLog) - 1
		maxOffset  = 65535
		hashFactor = 2654435761
	)
	if srcLen <= mfLimit {
		dst = lz4AppendLastLiterals(dst, src)
		return dst
	}

	var table [1 << hashLog]int
	for i := range table {
		table[i] = -1
	}

	ip := 0
	anchor := 0
	limit := srcLen - mfLimit

	for ip <= limit {
		v := binary.LittleEndian.Uint32(src[ip : ip+4])
		h := (v * hashFactor) >> (32 - hashLog)
		ref := table[h&hashMask]
		table[h&hashMask] = ip

		if ref < 0 || ip-ref > maxOffset || binary.LittleEndian.Uint32(src[ref:ref+4]) != v {
			ip++
			continue
		}

		litLen := ip - anchor
		offset := ip - ref
		ip += minMatch
		matchRef := ref + minMatch
		matchLimit := srcLen - lastLits
		for ip < matchLimit && src[ip] == src[matchRef] {
			ip++
			matchRef++
		}
		matchLen := (ip - (ref + offset)) - minMatch

		tok := byte(min(litLen, 15))<<4 | byte(min(matchLen, 15))
		dst = append(dst, tok)
		if litLen >= 15 {
			dst = lz4EmitLen(dst, litLen-15)
		}
		dst = append(dst, src[anchor:anchor+litLen]...)
		dst = binary.LittleEndian.AppendUint16(dst, uint16(offset))
		if matchLen >= 15 {
			dst = lz4EmitLen(dst, matchLen-15)
		}
		anchor = ip
		if ip <= limit {
			prevV := binary.LittleEndian.Uint32(src[ip-2 : ip+2])
			table[((prevV*hashFactor)>>(32-hashLog))&hashMask] = ip - 2
		}
	}
	return lz4AppendLastLiterals(dst, src[anchor:])
}

func lz4AppendLastLiterals(dst, tail []byte) []byte {
	litLen := len(tail)
	if litLen == 0 {
		return dst
	}
	tok := byte(min(litLen, 15)) << 4
	dst = append(dst, tok)
	if litLen >= 15 {
		dst = lz4EmitLen(dst, litLen-15)
	}
	return append(dst, tail...)
}

func lz4DecompressBlock(dst, src []byte) error {
	si, di := 0, 0
	sn, dn := len(src), len(dst)
	for si < sn {
		token := src[si]
		si++
		litLen := int(token >> 4)
		if litLen == 15 {
			for {
				if si >= sn {
					return errors.New("lz4: truncated literal length")
				}
				b := src[si]
				si++
				litLen += int(b)
				if litLen > dn-di {
					return errors.New("lz4: literal overflows output")
				}
				if b != 255 {
					break
				}
			}
		}
		if litLen > sn-si || litLen > dn-di {
			return errors.New("lz4: truncated or overflowing literals")
		}
		copy(dst[di:di+litLen], src[si:si+litLen])
		si += litLen
		di += litLen
		if si == sn {
			break
		}
		if si+2 > sn {
			return errors.New("lz4: truncated match offset")
		}
		offset := int(binary.LittleEndian.Uint16(src[si : si+2]))
		si += 2
		if offset == 0 || offset > di {
			return errors.New("lz4: invalid match offset")
		}
		matchLen := int(token&0x0f) + 4
		if (token & 0x0f) == 15 {
			for {
				if si >= sn {
					return errors.New("lz4: truncated match length")
				}
				b := src[si]
				si++
				matchLen += int(b)
				if matchLen > dn-di {
					return errors.New("lz4: match overflows output")
				}
				if b != 255 {
					break
				}
			}
		}
		if matchLen > dn-di {
			return errors.New("lz4: match overflows output")
		}
		srcPos := di - offset
		if offset >= matchLen {
			copy(dst[di:di+matchLen], dst[srcPos:srcPos+matchLen])
			di += matchLen
		} else {
			for range matchLen {
				dst[di] = dst[srcPos]
				di++
				srcPos++
			}
		}
	}
	if di != dn {
		return errors.New("lz4: output length mismatch")
	}
	return nil
}

// --- SSHGWBIN v1 Encoder ---

type binKeySetDesc struct {
	start uint32
	count uint32
}

type binHostKeyDesc struct {
	code    uint8
	wireOff uint32
	wireLen uint32
}

type binCIDRSetDesc struct {
	v4Start uint32
	v4Count uint32
	v6Start uint32
	v6Count uint32
}

type binPolicyDesc struct {
	flags    uint32
	allowIdx uint32
	denyIdx  uint32
}

type binInterval struct {
	lo u128
	hi u128
}

type binRouteEnc struct {
	flags          uint32
	ksIdx          uint32
	hkIdx          uint32
	beOff          uint32
	beLen          uint32
	buOff          uint32
	buLen          uint32
	allowIdx       uint32
	denyIdx        uint32
	policyRefStart uint32
	policyRefCount uint32
	expiresAtUnix  int64
	wtOff          uint32
	wtLen          uint32
}

type binHashEntry struct {
	hash          uint64
	routeIdxPlus1 uint32
	userOff       uint32
	userLen       uint32
}

type binEncoder struct {
	arena       []byte
	arenaMap    map[string]uint32
	keySets     []binKeySetDesc
	keyDigests  [][32]byte
	keySetMap   map[string]uint32
	hostKeys    []binHostKeyDesc
	hostKeyMap  map[string]uint32
	cidrSets    []binCIDRSetDesc
	cidrSetMap  map[string]uint32
	intervals   []binInterval
	policies    []binPolicyDesc
	policyMap   map[string]uint32
	policyRefs  []uint32
	routes      []binRouteEnc
	hashEntries []binHashEntry
	seenUsers   map[string]struct{}
	wireBuf     [1536]byte
}

func newBinEncoder(routeHint int) *binEncoder {
	capHint := max(routeHint, 8)
	return &binEncoder{
		arena:       make([]byte, 0, capHint*64),
		arenaMap:    make(map[string]uint32, capHint*2),
		keySets:     make([]binKeySetDesc, 0, min(capHint, 256)),
		keyDigests:  make([][32]byte, 0, min(capHint*2, 512)),
		keySetMap:   make(map[string]uint32, min(capHint, 256)),
		hostKeys:    make([]binHostKeyDesc, 0, min(capHint, 256)),
		hostKeyMap:  make(map[string]uint32, min(capHint, 256)),
		cidrSets:    make([]binCIDRSetDesc, 0, 16),
		cidrSetMap:  make(map[string]uint32, 16),
		intervals:   make([]binInterval, 0, 32),
		policies:    make([]binPolicyDesc, 0, 16),
		policyMap:   make(map[string]uint32, 16),
		policyRefs:  make([]uint32, 0, capHint),
		routes:      make([]binRouteEnc, 0, capHint),
		hashEntries: make([]binHashEntry, 0, capHint),
		seenUsers:   make(map[string]struct{}, capHint),
	}
}

func (e *binEncoder) reset() {
	e.arena = e.arena[:0]
	clear(e.arenaMap)
	e.keySets = e.keySets[:0]
	e.keyDigests = e.keyDigests[:0]
	clear(e.keySetMap)
	e.hostKeys = e.hostKeys[:0]
	clear(e.hostKeyMap)
	e.cidrSets = e.cidrSets[:0]
	clear(e.cidrSetMap)
	e.intervals = e.intervals[:0]
	e.policies = e.policies[:0]
	clear(e.policyMap)
	e.policyRefs = e.policyRefs[:0]
	e.routes = e.routes[:0]
	e.hashEntries = e.hashEntries[:0]
	clear(e.seenUsers)
}

func (e *binEncoder) internBytes(raw []byte) (relOff, length uint32) {
	if off, ok := e.arenaMap[string(raw)]; ok {
		return off, uint32(len(raw))
	}
	off := uint32(len(e.arena))
	e.arena = append(e.arena, raw...)
	e.arenaMap[string(raw)] = off
	return off, uint32(len(raw))
}

func (e *binEncoder) internString(s string) (relOff, length uint32) {
	if off, ok := e.arenaMap[s]; ok {
		return off, uint32(len(s))
	}
	off := uint32(len(e.arena))
	e.arena = append(e.arena, s...)
	e.arenaMap[s] = off
	return off, uint32(len(s))
}

func (e *binEncoder) addKeySet(wireB64 []string) (uint32, error) {
	if len(wireB64) == 0 || len(wireB64) > MaxAuthorizedKeysPerRule {
		return 0, fmt.Errorf("invalid route wire key count %d", len(wireB64))
	}
	sig := strings.Join(wireB64, ",")
	if idx, ok := e.keySetMap[sig]; ok {
		return idx, nil
	}
	start := uint32(len(e.keyDigests))
	for _, b64 := range wireB64 {
		raw, err := decodeBase64WireKey([]byte(b64), e.wireBuf[:])
		if err != nil {
			return 0, fmt.Errorf("invalid base64 wire key: %w", err)
		}
		dig, err := validateWireKeyCached(raw)
		if err != nil {
			return 0, fmt.Errorf("invalid authorized wire key: %w", err)
		}
		e.keyDigests = append(e.keyDigests, dig)
	}
	idx := uint32(len(e.keySets))
	e.keySets = append(e.keySets, binKeySetDesc{start: start, count: uint32(len(wireB64))})
	e.keySetMap[sig] = idx
	return idx, nil
}

func (e *binEncoder) addHostKey(line string) (uint32, error) {
	if idx, ok := e.hostKeyMap[line]; ok {
		return idx, nil
	}
	pub, err := ParsePublicKey(line)
	if err != nil {
		return 0, fmt.Errorf("invalid host key: %w", err)
	}
	code := encodeKeyTypeCode(pub.Type())
	if code == 0 {
		return 0, fmt.Errorf("unsupported host key type %q", pub.Type())
	}
	wire := pub.Marshal()
	relOff, wLen := e.internBytes(wire)
	idx := uint32(len(e.hostKeys))
	e.hostKeys = append(e.hostKeys, binHostKeyDesc{code: code, wireOff: relOff, wireLen: wLen})
	e.hostKeyMap[line] = idx
	return idx, nil
}

func (e *binEncoder) addCIDRList(raw []string) (uint32, error) {
	if len(raw) == 0 {
		return binInvalidIdx, nil
	}
	clean, err := ParseCIDRList(raw)
	if err != nil {
		return 0, err
	}
	if len(clean) == 0 {
		return binInvalidIdx, nil
	}
	sig := strings.Join(clean, ",")
	if idx, ok := e.cidrSetMap[sig]; ok {
		return idx, nil
	}
	pfxs := make([]netip.Prefix, len(clean))
	for i, s := range clean {
		pfxs[i], err = netip.ParsePrefix(s)
		if err != nil {
			return 0, err
		}
	}
	cs := NewCIDRSet(pfxs)
	v4Start := uint32(len(e.intervals))
	for _, r := range cs.v4 {
		e.intervals = append(e.intervals, binInterval{
			lo: u128{lo: uint64(r.lo)},
			hi: u128{lo: uint64(r.hi)},
		})
	}
	v6Start := uint32(len(e.intervals))
	for _, r := range cs.v6 {
		e.intervals = append(e.intervals, binInterval(r))
	}
	idx := uint32(len(e.cidrSets))
	e.cidrSets = append(e.cidrSets, binCIDRSetDesc{
		v4Start: v4Start,
		v4Count: uint32(len(cs.v4)),
		v6Start: v6Start,
		v6Count: uint32(len(cs.v6)),
	})
	e.cidrSetMap[sig] = idx
	return idx, nil
}

func (e *binEncoder) addPolicy(p AccessPolicy) (uint32, bool, error) {
	cleanAllow, err := ParseCIDRList(p.AllowedCIDRs)
	if err != nil {
		return 0, false, fmt.Errorf("policy allowedCIDRs: %w", err)
	}
	cleanDeny, err := ParseCIDRList(p.DeniedCIDRs)
	if err != nil {
		return 0, false, fmt.Errorf("policy deniedCIDRs: %w", err)
	}
	if !p.AllowListMode && len(cleanAllow) == 0 && len(cleanDeny) == 0 {
		return 0, false, nil
	}
	canon := AccessPolicy{AllowListMode: p.AllowListMode, AllowedCIDRs: cleanAllow, DeniedCIDRs: cleanDeny}
	sig := accessPolicyKey(canon)
	if idx, ok := e.policyMap[sig]; ok {
		return idx, true, nil
	}
	var flags uint32
	allowIdx := binInvalidIdx
	if p.AllowListMode && len(cleanAllow) == 0 {
		flags |= binPolicyFlagDenyAll
	} else if len(cleanAllow) > 0 {
		allowIdx, err = e.addCIDRList(cleanAllow)
		if err != nil {
			return 0, false, err
		}
	}
	denyIdx, err := e.addCIDRList(cleanDeny)
	if err != nil {
		return 0, false, err
	}
	idx := uint32(len(e.policies))
	e.policies = append(e.policies, binPolicyDesc{flags: flags, allowIdx: allowIdx, denyIdx: denyIdx})
	e.policyMap[sig] = idx
	return idx, true, nil
}

// MarshalBinaryShard encodes one shard into the zero-copy SSHGWBIN v1 format.
func MarshalBinaryShard(
	shardIndex, shardCount int,
	gen uint64,
	opts ShardOptions,
	entries []RouteEntry,
) ([]byte, error) {
	enc := newBinEncoder(len(entries))
	return enc.encodeInto(nil, shardIndex, shardCount, gen, opts, entries, true)
}

func (e *binEncoder) encodeInto(
	dst []byte,
	shardIndex, shardCount int,
	gen uint64,
	opts ShardOptions,
	entries []RouteEntry,
	sortEntries bool,
) ([]byte, error) {
	if shardCount <= 0 || shardCount > int(^uint16(0)) || shardIndex < 0 || shardIndex >= shardCount {
		return nil, fmt.Errorf("invalid shard %d/%d", shardIndex, shardCount)
	}
	e.reset()

	work := entries
	if sortEntries && len(entries) > 1 {
		work = slices.Clone(entries)
		slices.SortFunc(work, func(a, b RouteEntry) int {
			return cmp.Compare(ShardKey(a), ShardKey(b))
		})
	}

	var gwAllowIdx, gwDenyIdx, rlIgnoreIdx = binInvalidIdx, binInvalidIdx, binInvalidIdx
	var headerFlags uint16
	var rlMaxConn, rlWinSec, rlMaxIPs uint32
	if shardIndex == 0 {
		var err error
		gwAllowIdx, err = e.addCIDRList(opts.GatewayAllowedCIDRs)
		if err != nil {
			return nil, fmt.Errorf("gateway allowedCIDRs: %w", err)
		}
		gwDenyIdx, err = e.addCIDRList(opts.GatewayDeniedCIDRs)
		if err != nil {
			return nil, fmt.Errorf("gateway deniedCIDRs: %w", err)
		}
		if rl := opts.GatewayRateLimit; rl != nil && rl.MaxConnections > 0 && rl.WindowSeconds > 0 {
			headerFlags |= binFlagHasRateLimit
			rlMaxConn = uint32(min(rl.MaxConnections, maxRateLimitConnections))
			rlWinSec = uint32(min(rl.WindowSeconds, maxRateLimitWindowSec))
			maxIPs := rl.MaxTrackedIPs
			if maxIPs <= 0 {
				maxIPs = DefaultRateLimitMaxTrackedIPs
			}
			rlMaxIPs = uint32(min(maxIPs, maxRateLimitTrackedIPs))
			if len(rl.IgnoreCIDRs) > 0 {
				var normIgnore []string
				normIgnore, err = ParseIPOrCIDRToCIDRList(rl.IgnoreCIDRs)
				if err != nil {
					return nil, fmt.Errorf("rate limit ignoreCIDRs: %w", err)
				}
				rlIgnoreIdx, err = e.addCIDRList(normIgnore)
				if err != nil {
					return nil, err
				}
			}
		}
	}

	for i := range work {
		if err := e.addRoute(work[i]); err != nil {
			return nil, err
		}
	}

	return e.serialize(
		dst, shardIndex, shardCount, gen, headerFlags,
		gwAllowIdx, gwDenyIdx, rlMaxConn, rlWinSec, rlMaxIPs, rlIgnoreIdx,
	)
}

func isIPBackendAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	_, err = netip.ParseAddr(host)
	return err == nil
}

func (e *binEncoder) addRoute(entry RouteEntry) error {
	if len(entry.Usernames) == 0 {
		return errors.New("route has empty usernames")
	}
	if !isValidBackendAddr(entry.Backend) {
		return fmt.Errorf("invalid backend address %q", entry.Backend)
	}
	if !IsValidUsername(entry.BackendUser) {
		return fmt.Errorf("invalid backend username %q", entry.BackendUser)
	}
	ksIdx, err := e.addKeySet(entry.WireKeysB64)
	if err != nil {
		return err
	}
	hkIdx, err := e.addHostKey(entry.HostKeyLine)
	if err != nil {
		return err
	}
	allowIdx, err := e.addCIDRList(entry.AllowedCIDRs)
	if err != nil {
		return fmt.Errorf("route allowedCIDRs: %w", err)
	}
	denyIdx, err := e.addCIDRList(entry.DeniedCIDRs)
	if err != nil {
		return fmt.Errorf("route deniedCIDRs: %w", err)
	}

	refStart := uint32(len(e.policyRefs))
	var refCount uint32
	for _, pol := range entry.AccessPolicies {
		pid, keep, err := e.addPolicy(pol)
		if err != nil {
			return err
		}
		if keep {
			e.policyRefs = append(e.policyRefs, pid)
			refCount++
		}
	}

	var rFlags uint32
	if entry.ResolvedClusterIP || isIPBackendAddr(entry.Backend) {
		rFlags |= binRouteFlagResolvedClusterIP
	}
	if entry.RequireHardwareKey {
		rFlags |= binRouteFlagRequireHardwareKey
	}
	if entry.Forwarding.LocalLoopback {
		rFlags |= binRouteFlagAllowLocalForwardLoopback
	}
	if entry.Forwarding.RemoteLoopback {
		rFlags |= binRouteFlagAllowRemoteForwardLoopback
	}
	if entry.Forwarding.Agent {
		rFlags |= binRouteFlagAllowAgentForward
	}
	beOff, beLen := e.internString(entry.Backend)
	buOff, buLen := e.internString(entry.BackendUser)
	var wtOff, wtLen uint32
	if trimmed := strings.TrimSpace(entry.WakeTarget); trimmed != "" {
		wtOff, wtLen = e.internString(trimmed)
	}

	routeIdx := uint32(len(e.routes))
	e.routes = append(e.routes, binRouteEnc{
		flags:          rFlags,
		ksIdx:          ksIdx,
		hkIdx:          hkIdx,
		beOff:          beOff,
		beLen:          beLen,
		buOff:          buOff,
		buLen:          buLen,
		allowIdx:       allowIdx,
		denyIdx:        denyIdx,
		policyRefStart: refStart,
		policyRefCount: refCount,
		expiresAtUnix:  entry.ExpiresAtUnix,
		wtOff:          wtOff,
		wtLen:          wtLen,
	})

	for _, u := range entry.Usernames {
		if !IsValidUsername(u) {
			return fmt.Errorf("invalid username %q", u)
		}
		if _, dup := e.seenUsers[u]; dup {
			return fmt.Errorf("duplicate username %q in shard", u)
		}
		e.seenUsers[u] = struct{}{}
		uOff, uLen := e.internString(u)
		e.hashEntries = append(e.hashEntries, binHashEntry{
			hash:          binHashUsername(u),
			routeIdxPlus1: routeIdx + 1,
			userOff:       uOff,
			userLen:       uLen,
		})
	}
	return nil
}

func (e *binEncoder) serialize(
	dst []byte,
	shardIndex, shardCount int,
	gen uint64,
	headerFlags uint16,
	gwAllowIdx, gwDenyIdx, rlMaxConn, rlWinSec, rlMaxIPs, rlIgnoreIdx uint32,
) ([]byte, error) {
	slotCount := 0
	var hashMask uint32
	if len(e.hashEntries) > 0 {
		target := max(8, len(e.hashEntries)*2)
		slotCount = 1 << bits.Len(uint(target-1))
		hashMask = uint32(slotCount - 1)
	}

	hashTableOff := uint32(binHeaderSize)
	routeTableOff := hashTableOff + uint32(slotCount*binHashSlotSize)
	keySetPoolOff := routeTableOff + uint32(len(e.routes)*binRouteRecordSize)
	keySetBytes := uint32(binKeySetHeader + len(e.keySets)*binKeySetDescSize + len(e.keyDigests)*binKeyDigestSize)
	hostKeyPoolOff := keySetPoolOff + keySetBytes
	hostKeyBytes := uint32(binHostKeyHdrSize + len(e.hostKeys)*binHostKeyDescSize)
	policyPoolOff := hostKeyPoolOff + hostKeyBytes
	policyBytes := uint32(
		binPolicyHdrSize +
			len(e.cidrSets)*binCIDRSetDescSize +
			len(e.policies)*binPolicyDescSize +
			len(e.policyRefs)*4 +
			len(e.intervals)*binIntervalSize,
	)
	globalOff := policyPoolOff + policyBytes
	arenaOff := globalOff + binGlobalSecSize
	dataLen := arenaOff + uint32(len(e.arena))
	totalSize := int(dataLen) + binChecksumSize

	if cap(dst) < totalSize {
		dst = make([]byte, totalSize)
	} else {
		dst = dst[:totalSize]
		clear(dst)
	}

	// 64-byte header.
	copy(dst[0:8], binShardMagic)
	binary.LittleEndian.PutUint16(dst[8:10], binShardVersion)
	binary.LittleEndian.PutUint16(dst[10:12], headerFlags)
	binary.LittleEndian.PutUint64(dst[12:20], gen)
	binary.LittleEndian.PutUint16(dst[20:22], uint16(shardIndex))
	binary.LittleEndian.PutUint16(dst[22:24], uint16(shardCount))
	binary.LittleEndian.PutUint32(dst[24:28], uint32(len(e.routes)))
	binary.LittleEndian.PutUint32(dst[28:32], hashMask)
	binary.LittleEndian.PutUint32(dst[32:36], hashTableOff)
	binary.LittleEndian.PutUint32(dst[36:40], routeTableOff)
	binary.LittleEndian.PutUint32(dst[40:44], keySetPoolOff)
	binary.LittleEndian.PutUint32(dst[44:48], hostKeyPoolOff)
	binary.LittleEndian.PutUint32(dst[48:52], policyPoolOff)
	binary.LittleEndian.PutUint32(dst[52:56], globalOff)
	binary.LittleEndian.PutUint32(dst[56:60], arenaOff)
	binary.LittleEndian.PutUint32(dst[60:64], dataLen)

	// Hash table (open addressing, linear probing).
	if slotCount > 0 {
		mask64 := uint64(hashMask)
		for _, he := range e.hashEntries {
			slot := he.hash & mask64
			for {
				sOff := int(hashTableOff) + int(slot)*binHashSlotSize
				if binary.LittleEndian.Uint32(dst[sOff+8:sOff+12]) == 0 {
					binary.LittleEndian.PutUint64(dst[sOff:sOff+8], he.hash)
					binary.LittleEndian.PutUint32(dst[sOff+8:sOff+12], he.routeIdxPlus1)
					binary.LittleEndian.PutUint32(dst[sOff+12:sOff+16], arenaOff+he.userOff)
					binary.LittleEndian.PutUint32(dst[sOff+16:sOff+20], he.userLen)
					break
				}
				slot = (slot + 1) & mask64
			}
		}
	}

	// Route records (64 bytes fixed).
	for i, r := range e.routes {
		ro := int(routeTableOff) + i*binRouteRecordSize
		binary.LittleEndian.PutUint32(dst[ro:ro+4], r.flags)
		binary.LittleEndian.PutUint32(dst[ro+4:ro+8], r.ksIdx)
		binary.LittleEndian.PutUint32(dst[ro+8:ro+12], r.hkIdx)
		binary.LittleEndian.PutUint32(dst[ro+12:ro+16], arenaOff+r.beOff)
		binary.LittleEndian.PutUint32(dst[ro+16:ro+20], r.beLen)
		binary.LittleEndian.PutUint32(dst[ro+20:ro+24], arenaOff+r.buOff)
		binary.LittleEndian.PutUint32(dst[ro+24:ro+28], r.buLen)
		binary.LittleEndian.PutUint32(dst[ro+28:ro+32], r.allowIdx)
		binary.LittleEndian.PutUint32(dst[ro+32:ro+36], r.denyIdx)
		binary.LittleEndian.PutUint32(dst[ro+36:ro+40], r.policyRefStart)
		binary.LittleEndian.PutUint32(dst[ro+40:ro+44], r.policyRefCount)
		binary.LittleEndian.PutUint64(dst[ro+48:ro+56], uint64(r.expiresAtUnix))
		if r.wtLen > 0 {
			binary.LittleEndian.PutUint32(dst[ro+56:ro+60], arenaOff+r.wtOff)
			binary.LittleEndian.PutUint32(dst[ro+60:ro+64], r.wtLen)
		}
	}

	// KeySetPool.
	ksBase := int(keySetPoolOff)
	binary.LittleEndian.PutUint32(dst[ksBase:ksBase+4], uint32(len(e.keySets)))
	binary.LittleEndian.PutUint32(dst[ksBase+4:ksBase+8], uint32(len(e.keyDigests)))
	for i, ks := range e.keySets {
		off := ksBase + binKeySetHeader + i*binKeySetDescSize
		binary.LittleEndian.PutUint32(dst[off:off+4], ks.start)
		binary.LittleEndian.PutUint32(dst[off+4:off+8], ks.count)
	}
	digBase := ksBase + binKeySetHeader + len(e.keySets)*binKeySetDescSize
	for i, dig := range e.keyDigests {
		copy(dst[digBase+i*binKeyDigestSize:], dig[:])
	}

	// HostKeyPool.
	hkBase := int(hostKeyPoolOff)
	binary.LittleEndian.PutUint32(dst[hkBase:hkBase+4], uint32(len(e.hostKeys)))
	for i, hk := range e.hostKeys {
		off := hkBase + binHostKeyHdrSize + i*binHostKeyDescSize
		dst[off] = hk.code
		binary.LittleEndian.PutUint32(dst[off+4:off+8], arenaOff+hk.wireOff)
		binary.LittleEndian.PutUint32(dst[off+8:off+12], hk.wireLen)
	}

	// PolicyPool.
	pBase := int(policyPoolOff)
	binary.LittleEndian.PutUint32(dst[pBase:pBase+4], uint32(len(e.cidrSets)))
	binary.LittleEndian.PutUint32(dst[pBase+4:pBase+8], uint32(len(e.policies)))
	binary.LittleEndian.PutUint32(dst[pBase+8:pBase+12], uint32(len(e.policyRefs)))
	binary.LittleEndian.PutUint32(dst[pBase+12:pBase+16], uint32(len(e.intervals)))
	cBase := pBase + binPolicyHdrSize
	for i, c := range e.cidrSets {
		off := cBase + i*binCIDRSetDescSize
		binary.LittleEndian.PutUint32(dst[off:off+4], c.v4Start)
		binary.LittleEndian.PutUint32(dst[off+4:off+8], c.v4Count)
		binary.LittleEndian.PutUint32(dst[off+8:off+12], c.v6Start)
		binary.LittleEndian.PutUint32(dst[off+12:off+16], c.v6Count)
	}
	polBase := cBase + len(e.cidrSets)*binCIDRSetDescSize
	for i, pol := range e.policies {
		off := polBase + i*binPolicyDescSize
		binary.LittleEndian.PutUint32(dst[off:off+4], pol.flags)
		binary.LittleEndian.PutUint32(dst[off+4:off+8], pol.allowIdx)
		binary.LittleEndian.PutUint32(dst[off+8:off+12], pol.denyIdx)
	}
	refBase := polBase + len(e.policies)*binPolicyDescSize
	for i, pid := range e.policyRefs {
		off := refBase + i*4
		binary.LittleEndian.PutUint32(dst[off:off+4], pid)
	}
	ivBase := refBase + len(e.policyRefs)*4
	for i, iv := range e.intervals {
		off := ivBase + i*binIntervalSize
		binary.LittleEndian.PutUint64(dst[off:off+8], iv.lo.hi)
		binary.LittleEndian.PutUint64(dst[off+8:off+16], iv.lo.lo)
		binary.LittleEndian.PutUint64(dst[off+16:off+24], iv.hi.hi)
		binary.LittleEndian.PutUint64(dst[off+24:off+32], iv.hi.lo)
	}

	// Global section.
	gBase := int(globalOff)
	binary.LittleEndian.PutUint32(dst[gBase:gBase+4], gwAllowIdx)
	binary.LittleEndian.PutUint32(dst[gBase+4:gBase+8], gwDenyIdx)
	binary.LittleEndian.PutUint32(dst[gBase+8:gBase+12], rlMaxConn)
	binary.LittleEndian.PutUint32(dst[gBase+12:gBase+16], rlWinSec)
	binary.LittleEndian.PutUint32(dst[gBase+16:gBase+20], rlMaxIPs)
	binary.LittleEndian.PutUint32(dst[gBase+20:gBase+24], rlIgnoreIdx)

	// Arena + trailing SHA-256.
	copy(dst[arenaOff:dataLen], e.arena)
	sum := sha256.Sum256(dst[:dataLen])
	copy(dst[dataLen:totalSize], sum[:])
	return dst, nil
}
