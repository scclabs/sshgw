package sshgateway

import (
	"cmp"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

const (
	// SnapshotManifestVersion is the current schema version of SnapshotManifest.
	SnapshotManifestVersion = 1
	snapshotSigningDomain   = "SSHGWMAN1"
	maxSnapshotShards       = int(^uint16(0))
)

// ShardDigestEntry identifies one shard within a signed SnapshotManifest.
type ShardDigestEntry struct {
	Index      int    `json:"index"`
	SHA256     string `json:"sha256"`
	ByteLen    int    `json:"byteLen"`
	RouteCount int    `json:"routeCount,omitempty"`
}

// SnapshotManifest is an Ed25519-signed immutable catalog of gateway route
// shards, supporting single-partition gateways and partitioned Hyperscale sets.
type SnapshotManifest struct {
	Version        int                `json:"version"`
	Generation     uint64             `json:"generation"`
	TimestampUnix  int64              `json:"timestampUnix"`
	PartitionIndex int                `json:"partitionIndex"`
	PartitionCount int                `json:"partitionCount"`
	ShardCount     int                `json:"shardCount"`
	Shards         []ShardDigestEntry `json:"shards"`
	Signature      string             `json:"signature"`
}

// BuildShardDigestEntry builds a ShardDigestEntry directly from raw shard bytes.
func BuildShardDigestEntry(shardIndex int, raw []byte, routeCount int) ShardDigestEntry {
	sum := sha256.Sum256(raw)
	return ShardDigestEntry{
		Index:      shardIndex,
		SHA256:     hex.EncodeToString(sum[:]),
		ByteLen:    len(raw),
		RouteCount: routeCount,
	}
}

// NewSnapshotManifest validates inputs and constructs a canonical, unsigned
// SnapshotManifest ready for Sign.
func NewSnapshotManifest(
	gen uint64,
	timestampUnix int64,
	partitionIndex, partitionCount, shardCount int,
	shards []ShardDigestEntry,
) (*SnapshotManifest, error) {
	sorted := slices.Clone(shards)
	slices.SortFunc(sorted, func(a, b ShardDigestEntry) int {
		return cmp.Compare(a.Index, b.Index)
	})
	m := &SnapshotManifest{
		Version:        SnapshotManifestVersion,
		Generation:     gen,
		TimestampUnix:  timestampUnix,
		PartitionIndex: partitionIndex,
		PartitionCount: partitionCount,
		ShardCount:     shardCount,
		Shards:         sorted,
	}
	if err := m.validateFields(); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *SnapshotManifest) validateFields() error {
	if m == nil {
		return errors.New("snapshot manifest: nil manifest")
	}
	if m.Version != SnapshotManifestVersion {
		return fmt.Errorf("snapshot manifest: unsupported version %d", m.Version)
	}
	if m.PartitionCount <= 0 || m.PartitionIndex < 0 || m.PartitionIndex >= m.PartitionCount {
		return fmt.Errorf(
			"snapshot manifest: invalid partition %d/%d",
			m.PartitionIndex, m.PartitionCount,
		)
	}
	if m.ShardCount <= 0 || m.ShardCount > maxSnapshotShards {
		return fmt.Errorf("snapshot manifest: invalid shard count %d", m.ShardCount)
	}
	if m.TimestampUnix < 0 {
		return fmt.Errorf("snapshot manifest: negative timestamp %d", m.TimestampUnix)
	}
	prevIdx := -1
	for _, s := range m.Shards {
		if s.Index < 0 || s.Index >= m.ShardCount {
			return fmt.Errorf("snapshot manifest: shard index %d out of range", s.Index)
		}
		if s.Index <= prevIdx {
			return fmt.Errorf("snapshot manifest: unsorted or duplicate shard index %d", s.Index)
		}
		prevIdx = s.Index
		if s.ByteLen < 0 || s.RouteCount < 0 {
			return fmt.Errorf("snapshot manifest: negative length or count on shard %d", s.Index)
		}
		if len(s.SHA256) != 64 || !isLowerHex([]byte(s.SHA256)) {
			return fmt.Errorf("snapshot manifest: invalid sha256 on shard %d", s.Index)
		}
	}
	return nil
}

// CanonicalPayload returns the deterministic byte sequence covered by the
// Ed25519 signature.
func (m *SnapshotManifest) CanonicalPayload() ([]byte, error) {
	if err := m.validateFields(); err != nil {
		return nil, err
	}
	var b strings.Builder
	b.Grow(64 + len(m.Shards)*80)
	b.WriteString(snapshotSigningDomain)
	b.WriteByte('\n')
	b.WriteString(strconv.Itoa(m.Version))
	b.WriteByte('|')
	b.WriteString(strconv.FormatUint(m.Generation, 10))
	b.WriteByte('|')
	b.WriteString(strconv.FormatInt(m.TimestampUnix, 10))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(m.PartitionIndex))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(m.PartitionCount))
	b.WriteByte('|')
	b.WriteString(strconv.Itoa(m.ShardCount))
	b.WriteByte('\n')
	for _, s := range m.Shards {
		b.WriteString(strconv.Itoa(s.Index))
		b.WriteByte(':')
		b.WriteString(s.SHA256)
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(s.ByteLen))
		b.WriteByte(':')
		b.WriteString(strconv.Itoa(s.RouteCount))
		b.WriteByte('\n')
	}
	return []byte(b.String()), nil
}

// Sign computes the canonical manifest payload and populates Signature with an
// Ed25519 signature produced by priv.
func (m *SnapshotManifest) Sign(priv ed25519.PrivateKey) error {
	if len(priv) != ed25519.PrivateKeySize {
		return fmt.Errorf("snapshot manifest: invalid ed25519 private key length %d", len(priv))
	}
	payload, err := m.CanonicalPayload()
	if err != nil {
		return err
	}
	sig := ed25519.Sign(priv, payload)
	m.Signature = base64.StdEncoding.EncodeToString(sig)
	return nil
}

// Verify validates manifest invariants and checks Signature against pub.
func (m *SnapshotManifest) Verify(pub ed25519.PublicKey) error {
	if len(pub) != ed25519.PublicKeySize {
		return fmt.Errorf("snapshot manifest: invalid ed25519 public key length %d", len(pub))
	}
	payload, err := m.CanonicalPayload()
	if err != nil {
		return err
	}
	if m.Signature == "" {
		return errors.New("snapshot manifest: missing signature")
	}
	sig, err := base64.StdEncoding.DecodeString(m.Signature)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return errors.New("snapshot manifest: invalid signature encoding")
	}
	if !ed25519.Verify(pub, payload, sig) {
		return errors.New("snapshot manifest: signature verification failed")
	}
	return nil
}

// VerifyShardData verifies that raw shard bytes match the digest and byte
// length recorded in m for shardIndex.
func (m *SnapshotManifest) VerifyShardData(shardIndex int, raw []byte) error {
	if err := m.validateFields(); err != nil {
		return err
	}
	pos, found := slices.BinarySearchFunc(m.Shards, shardIndex, func(e ShardDigestEntry, target int) int {
		return cmp.Compare(e.Index, target)
	})
	if !found {
		return fmt.Errorf("snapshot manifest: shard %d not listed in manifest", shardIndex)
	}
	entry := m.Shards[pos]
	if len(raw) != entry.ByteLen {
		return fmt.Errorf(
			"snapshot manifest: shard %d byte length %d != manifest %d",
			shardIndex, len(raw), entry.ByteLen,
		)
	}
	wantHex := entry.SHA256
	sum := sha256.Sum256(raw)
	gotHex := hex.EncodeToString(sum[:])
	if subtle.ConstantTimeCompare([]byte(gotHex), []byte(wantHex)) != 1 {
		return fmt.Errorf("snapshot manifest: shard %d sha256 mismatch", shardIndex)
	}
	return nil
}

// EncodeSnapshotManifest encodes m as JSON.
func EncodeSnapshotManifest(m *SnapshotManifest) ([]byte, error) {
	if m == nil {
		return nil, errors.New("encode snapshot manifest: nil manifest")
	}
	return json.Marshal(m)
}

// DecodeSnapshotManifest parses a JSON-encoded SnapshotManifest without verifying
// its signature (call Verify separately with the trusted Ed25519 public key).
func DecodeSnapshotManifest(raw []byte) (*SnapshotManifest, error) {
	var m SnapshotManifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("decode snapshot manifest: %w", err)
	}
	if err := m.validateFields(); err != nil {
		return nil, err
	}
	return &m, nil
}
