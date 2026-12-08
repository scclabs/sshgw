package proxy

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"fmt"
	"net/netip"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	binOffShardCount     = 22
	binOffRouteCount     = 24
	binOffHashMask       = 28
	binOffHashTableOff   = 32
	binOffRouteTableOff  = 36
	binOffKeySetPoolOff  = 40
	binOffHostKeyPoolOff = 44
	binOffPolicyPoolOff  = 48
	binOffGlobalOff      = 52
	binOffArenaOff       = 56
	binOffDataLen        = 60

	binSizeHashSlot    = 24
	binSizeRouteRec    = 64
	binSizeKeySetHdr   = 8
	binSizeKeySetDesc  = 8
	binSizeKeyDigest   = 32
	binSizeHostKeyHdr  = 4
	binSizeHostKeyDesc = 12
	binSizePolicyHdr   = 16
	binSizeCIDRSetDesc = 16
	binSizeInterval    = 32
	binU32Invalid      = ^uint32(0)

	errFmtDupUsernameAcrossShards = "duplicate username %q across route shards"
)

type binU128 struct {
	hi uint64
	lo uint64
}

func binU128Cmp(a, b binU128) int {
	if a.hi < b.hi {
		return -1
	}
	if a.hi > b.hi {
		return 1
	}
	if a.lo < b.lo {
		return -1
	}
	if a.lo > b.lo {
		return 1
	}
	return 0
}

func binAddrToU128(addr netip.Addr) (binU128, bool, bool) {
	if !addr.IsValid() {
		return binU128{}, false, false
	}
	if addr.Is4In6() {
		addr = addr.Unmap()
	}
	if addr.Is4() {
		a4 := addr.As4()
		return binU128{lo: uint64(binary.BigEndian.Uint32(a4[:]))}, true, true
	}
	if addr.Is6() {
		a16 := addr.As16()
		return binU128{
			hi: binary.BigEndian.Uint64(a16[:8]),
			lo: binary.BigEndian.Uint64(a16[8:]),
		}, false, true
	}
	return binU128{}, false, false
}

func binHashUsernameBytes(username string) uint64 {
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

func scanBinaryCrossShardAliases(shards []*sshgateway.BinaryShard) (map[string]int, int, error) {
	var cross map[string]int
	totalUsers := 0
	targetCount := len(shards)

	for shardIdx, sh := range shards {
		if sh == nil {
			continue
		}
		buf := sh.RawBytes()
		if len(buf) < 64 {
			continue
		}
		hashTableOff := int(binary.LittleEndian.Uint32(buf[binOffHashTableOff : binOffHashTableOff+4]))
		routeTableOff := int(binary.LittleEndian.Uint32(buf[binOffRouteTableOff : binOffRouteTableOff+4]))
		arenaOff := int(binary.LittleEndian.Uint32(buf[binOffArenaOff : binOffArenaOff+4]))
		dataLen := int(binary.LittleEndian.Uint32(buf[binOffDataLen : binOffDataLen+4]))
		if routeTableOff <= hashTableOff || dataLen > len(buf) {
			continue
		}
		slots := (routeTableOff - hashTableOff) / binSizeHashSlot
		for s := range slots {
			off := hashTableOff + s*binSizeHashSlot
			routePlus1 := binary.LittleEndian.Uint32(buf[off+8 : off+12])
			if routePlus1 == 0 {
				continue
			}
			totalUsers++
			userOff := int(binary.LittleEndian.Uint32(buf[off+12 : off+16]))
			userLen := int(binary.LittleEndian.Uint32(buf[off+16 : off+20]))
			if userOff < arenaOff || userOff+userLen > dataLen {
				continue
			}
			u := string(buf[userOff : userOff+userLen])
			primaryIdx := sshgateway.ShardIndexForKey(u, targetCount)
			if primaryIdx == shardIdx {
				continue
			}
			if _, dupPrimary := shards[primaryIdx].LookupUser(u); dupPrimary {
				return nil, 0, fmt.Errorf(errFmtDupUsernameAcrossShards, u)
			}
			if cross == nil {
				cross = make(map[string]int, 8)
			}
			if _, dupCross := cross[u]; dupCross {
				return nil, 0, fmt.Errorf(errFmtDupUsernameAcrossShards, u)
			}
			cross[u] = shardIdx
		}
	}
	return cross, totalUsers, nil
}

func binaryLookupRouteIndex(sh *sshgateway.BinaryShard, username string) (uint32, bool) {
	if sh == nil || username == "" {
		return 0, false
	}
	buf := sh.RawBytes()
	if len(buf) < 64 {
		return 0, false
	}
	routeCount := binary.LittleEndian.Uint32(buf[binOffRouteCount : binOffRouteCount+4])
	hashTableOff := int(binary.LittleEndian.Uint32(buf[binOffHashTableOff : binOffHashTableOff+4]))
	routeTableOff := int(binary.LittleEndian.Uint32(buf[binOffRouteTableOff : binOffRouteTableOff+4]))
	if routeCount == 0 || routeTableOff <= hashTableOff {
		return 0, false
	}
	mask := uint64(binary.LittleEndian.Uint32(buf[binOffHashMask : binOffHashMask+4]))
	arenaOff := int(binary.LittleEndian.Uint32(buf[binOffArenaOff : binOffArenaOff+4]))
	dataLen := int(binary.LittleEndian.Uint32(buf[binOffDataLen : binOffDataLen+4]))
	if dataLen > len(buf) {
		return 0, false
	}

	h := binHashUsernameBytes(username)
	slot := h & mask
	maxProbes := int(mask) + 1
	for range maxProbes {
		off := hashTableOff + int(slot)*binSizeHashSlot
		if off+binSizeHashSlot > routeTableOff {
			return 0, false
		}
		routePlus1 := binary.LittleEndian.Uint32(buf[off+8 : off+12])
		if routePlus1 == 0 {
			return 0, false
		}
		slotHash := binary.LittleEndian.Uint64(buf[off : off+8])
		if slotHash == h {
			userOff := int(binary.LittleEndian.Uint32(buf[off+12 : off+16]))
			userLen := int(binary.LittleEndian.Uint32(buf[off+16 : off+20]))
			if userLen == len(username) && userOff >= arenaOff && userOff+userLen <= dataLen {
				if string(buf[userOff:userOff+userLen]) == username {
					idx := routePlus1 - 1
					if idx >= routeCount {
						return 0, false
					}
					return idx, true
				}
			}
		}
		slot = (slot + 1) & mask
	}
	return 0, false
}

func binaryShardHostKeyWireForUser(sh *sshgateway.BinaryShard, username string) ([]byte, [32]byte, bool) {
	routeIdx, ok := binaryLookupRouteIndex(sh, username)
	if !ok {
		return nil, [32]byte{}, false
	}
	return binaryShardHostKeyWireByRouteIdx(sh.RawBytes(), routeIdx)
}

func binaryShardHostKeyWireByRouteIdx(buf []byte, routeIdx uint32) ([]byte, [32]byte, bool) {
	if len(buf) < 64 {
		return nil, [32]byte{}, false
	}
	routeTableOff := int(binary.LittleEndian.Uint32(buf[binOffRouteTableOff : binOffRouteTableOff+4]))
	keySetPoolOff := int(binary.LittleEndian.Uint32(buf[binOffKeySetPoolOff : binOffKeySetPoolOff+4]))
	hkBase := int(binary.LittleEndian.Uint32(buf[binOffHostKeyPoolOff : binOffHostKeyPoolOff+4]))
	policyBase := int(binary.LittleEndian.Uint32(buf[binOffPolicyPoolOff : binOffPolicyPoolOff+4]))
	arenaOff := int(binary.LittleEndian.Uint32(buf[binOffArenaOff : binOffArenaOff+4]))
	dataLen := int(binary.LittleEndian.Uint32(buf[binOffDataLen : binOffDataLen+4]))

	ro := routeTableOff + int(routeIdx)*binSizeRouteRec
	if ro+binSizeRouteRec > keySetPoolOff || hkBase+binSizeHostKeyHdr > policyBase || dataLen > len(buf) {
		return nil, [32]byte{}, false
	}
	hkIdx := binary.LittleEndian.Uint32(buf[ro+8 : ro+12])
	hkCount := binary.LittleEndian.Uint32(buf[hkBase : hkBase+4])
	if hkIdx >= hkCount {
		return nil, [32]byte{}, false
	}
	descOff := hkBase + binSizeHostKeyHdr + int(hkIdx)*binSizeHostKeyDesc
	if descOff+binSizeHostKeyDesc > policyBase {
		return nil, [32]byte{}, false
	}
	wireOff := int(binary.LittleEndian.Uint32(buf[descOff+4 : descOff+8]))
	wireLen := int(binary.LittleEndian.Uint32(buf[descOff+8 : descOff+12]))
	if wireLen == 0 || wireOff < arenaOff || wireOff+wireLen > dataLen {
		return nil, [32]byte{}, false
	}
	wire := buf[wireOff : wireOff+wireLen]
	return wire, sha256.Sum256(wire), true
}

func binaryShardContainsKeyDigest(sh *sshgateway.BinaryShard, username string, keyDigest [32]byte) bool {
	routeIdx, ok := binaryLookupRouteIndex(sh, username)
	if !ok {
		return false
	}
	buf := sh.RawBytes()
	routeTableOff := int(binary.LittleEndian.Uint32(buf[binOffRouteTableOff : binOffRouteTableOff+4]))
	ksBase := int(binary.LittleEndian.Uint32(buf[binOffKeySetPoolOff : binOffKeySetPoolOff+4]))
	hkBase := int(binary.LittleEndian.Uint32(buf[binOffHostKeyPoolOff : binOffHostKeyPoolOff+4]))

	ro := routeTableOff + int(routeIdx)*binSizeRouteRec
	if ro+binSizeRouteRec > ksBase || ksBase+binSizeKeySetHdr > hkBase {
		return false
	}
	ksIdx := binary.LittleEndian.Uint32(buf[ro+4 : ro+8])
	ksCount := binary.LittleEndian.Uint32(buf[ksBase : ksBase+4])
	digCount := binary.LittleEndian.Uint32(buf[ksBase+4 : ksBase+8])
	if ksIdx >= ksCount {
		return false
	}
	descOff := ksBase + binSizeKeySetHdr + int(ksIdx)*binSizeKeySetDesc
	start := binary.LittleEndian.Uint32(buf[descOff : descOff+4])
	cnt := binary.LittleEndian.Uint32(buf[descOff+4 : descOff+8])
	if uint64(start)+uint64(cnt) > uint64(digCount) {
		return false
	}
	digBase := ksBase + binSizeKeySetHdr + int(ksCount)*binSizeKeySetDesc
	matched := 0
	for i := range int(cnt) {
		off := digBase + (int(start)+i)*binSizeKeyDigest
		if off+binSizeKeyDigest > hkBase {
			return false
		}
		matched |= subtle.ConstantTimeCompare(buf[off:off+binSizeKeyDigest], keyDigest[:])
	}
	return matched == 1
}

func binaryShardCheckGatewayACL(shard0 *sshgateway.BinaryShard, clientIP netip.Addr) (bool, string) {
	if shard0 == nil {
		return true, ""
	}
	ipVal, isV4, ok := binAddrToU128(clientIP)
	if !ok {
		return false, "invalid client IP"
	}
	buf := shard0.RawBytes()
	if len(buf) < 64 {
		return false, "invalid binary shard"
	}
	gBase := int(binary.LittleEndian.Uint32(buf[binOffGlobalOff : binOffGlobalOff+4]))
	arenaOff := int(binary.LittleEndian.Uint32(buf[binOffArenaOff : binOffArenaOff+4]))
	if gBase+8 > arenaOff {
		return false, "invalid binary shard global section"
	}
	gwAllow := binary.LittleEndian.Uint32(buf[gBase : gBase+4])
	gwDeny := binary.LittleEndian.Uint32(buf[gBase+4 : gBase+8])

	if binCIDRSetContains(buf, gwDeny, ipVal, isV4) {
		return false, "client IP denied by gateway"
	}
	if binCIDRSetHasRanges(buf, gwAllow) && !binCIDRSetContains(buf, gwAllow, ipVal, isV4) {
		return false, "client IP not allowed by gateway"
	}
	return true, ""
}

func binCIDRSetHasRanges(buf []byte, cidrIdx uint32) bool {
	if cidrIdx == binU32Invalid {
		return false
	}
	pBase := int(binary.LittleEndian.Uint32(buf[binOffPolicyPoolOff : binOffPolicyPoolOff+4]))
	gBase := int(binary.LittleEndian.Uint32(buf[binOffGlobalOff : binOffGlobalOff+4]))
	if pBase+binSizePolicyHdr > gBase {
		return false
	}
	cidrCount := binary.LittleEndian.Uint32(buf[pBase : pBase+4])
	if cidrIdx >= cidrCount {
		return false
	}
	off := pBase + binSizePolicyHdr + int(cidrIdx)*binSizeCIDRSetDesc
	v4Count := binary.LittleEndian.Uint32(buf[off+4 : off+8])
	v6Count := binary.LittleEndian.Uint32(buf[off+12 : off+16])
	return v4Count > 0 || v6Count > 0
}

func binCIDRSetContains(buf []byte, cidrIdx uint32, ipVal binU128, isV4 bool) bool {
	if cidrIdx == binU32Invalid {
		return false
	}
	pBase := int(binary.LittleEndian.Uint32(buf[binOffPolicyPoolOff : binOffPolicyPoolOff+4]))
	gBase := int(binary.LittleEndian.Uint32(buf[binOffGlobalOff : binOffGlobalOff+4]))
	if pBase+binSizePolicyHdr > gBase {
		return false
	}
	cidrCount := binary.LittleEndian.Uint32(buf[pBase : pBase+4])
	if cidrIdx >= cidrCount {
		return false
	}
	polCount := binary.LittleEndian.Uint32(buf[pBase+4 : pBase+8])
	polRefCount := binary.LittleEndian.Uint32(buf[pBase+8 : pBase+12])
	ivCount := binary.LittleEndian.Uint32(buf[pBase+12 : pBase+16])

	descBase := pBase + binSizePolicyHdr
	ivBase := descBase + int(cidrCount)*binSizeCIDRSetDesc + int(polCount)*12 + int(polRefCount)*4
	descOff := descBase + int(cidrIdx)*binSizeCIDRSetDesc
	var start, cnt uint32
	if isV4 {
		start = binary.LittleEndian.Uint32(buf[descOff : descOff+4])
		cnt = binary.LittleEndian.Uint32(buf[descOff+4 : descOff+8])
	} else {
		start = binary.LittleEndian.Uint32(buf[descOff+8 : descOff+12])
		cnt = binary.LittleEndian.Uint32(buf[descOff+12 : descOff+16])
	}
	if cnt == 0 || uint64(start)+uint64(cnt) > uint64(ivCount) {
		return false
	}
	loIdx := 0
	hiIdx := int(cnt)
	for loIdx < hiIdx {
		mid := int(uint(loIdx+hiIdx) >> 1)
		off := ivBase + (int(start)+mid)*binSizeInterval
		ivLo := binU128{
			hi: binary.LittleEndian.Uint64(buf[off : off+8]),
			lo: binary.LittleEndian.Uint64(buf[off+8 : off+16]),
		}
		ivHi := binU128{
			hi: binary.LittleEndian.Uint64(buf[off+16 : off+24]),
			lo: binary.LittleEndian.Uint64(buf[off+24 : off+32]),
		}
		if binU128Cmp(ipVal, ivLo) < 0 {
			hiIdx = mid
		} else if binU128Cmp(ipVal, ivHi) > 0 {
			loIdx = mid + 1
		} else {
			return true
		}
	}
	return false
}

func binaryShardContainsTarget(sh *sshgateway.BinaryShard, backend, backendUser string, hostKeyDigest [32]byte) bool {
	if sh == nil {
		return false
	}
	buf := sh.RawBytes()
	if len(buf) < 64 {
		return false
	}
	routeCount := int(binary.LittleEndian.Uint32(buf[binOffRouteCount : binOffRouteCount+4]))
	routeTableOff := int(binary.LittleEndian.Uint32(buf[binOffRouteTableOff : binOffRouteTableOff+4]))
	keySetPoolOff := int(binary.LittleEndian.Uint32(buf[binOffKeySetPoolOff : binOffKeySetPoolOff+4]))
	arenaOff := int(binary.LittleEndian.Uint32(buf[binOffArenaOff : binOffArenaOff+4]))
	dataLen := int(binary.LittleEndian.Uint32(buf[binOffDataLen : binOffDataLen+4]))
	if routeTableOff+routeCount*binSizeRouteRec > keySetPoolOff || dataLen > len(buf) {
		return false
	}

	beBytes := []byte(backend)
	buBytes := []byte(backendUser)
	for i := range routeCount {
		ro := routeTableOff + i*binSizeRouteRec
		beOff := int(binary.LittleEndian.Uint32(buf[ro+12 : ro+16]))
		beLen := int(binary.LittleEndian.Uint32(buf[ro+16 : ro+20]))
		if beLen != len(beBytes) || beOff < arenaOff || beOff+beLen > dataLen {
			continue
		}
		if !bytes.Equal(buf[beOff:beOff+beLen], beBytes) {
			continue
		}
		buOff := int(binary.LittleEndian.Uint32(buf[ro+20 : ro+24]))
		buLen := int(binary.LittleEndian.Uint32(buf[ro+24 : ro+28]))
		if buLen != len(buBytes) || buOff < arenaOff || buOff+buLen > dataLen {
			continue
		}
		if !bytes.Equal(buf[buOff:buOff+buLen], buBytes) {
			continue
		}
		_, dig, ok := binaryShardHostKeyWireByRouteIdx(buf, uint32(i))
		if ok && dig == hostKeyDigest {
			return true
		}
	}
	return false
}
