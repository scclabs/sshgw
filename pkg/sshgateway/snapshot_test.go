package sshgateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"strings"
	"testing"
)

func TestSnapshotManifestSignVerifyAndTampering(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	raw0 := []byte("shard-zero-payload")
	raw2 := []byte("shard-two-payload")
	entries := []ShardDigestEntry{
		BuildShardDigestEntry(2, raw2, 12),
		BuildShardDigestEntry(0, raw0, 5),
	}

	manifest, err := NewSnapshotManifest(9, 1700000123, 1, 4, 8, entries)
	if err != nil {
		t.Fatalf("NewSnapshotManifest() error = %v", err)
	}
	if manifest.Shards[0].Index != 0 || manifest.Shards[1].Index != 2 {
		t.Fatalf("Shards not canonicalized ascending: %+v", manifest.Shards)
	}

	if err := manifest.Verify(pub); err == nil {
		t.Fatal("Verify(unsigned) succeeded, want error")
	}
	if err := manifest.Sign(priv); err != nil {
		t.Fatalf("Sign() error = %v", err)
	}
	if err := manifest.Verify(pub); err != nil {
		t.Fatalf("Verify(signed) error = %v", err)
	}
	if err := manifest.Verify(otherPub); err == nil {
		t.Fatal("Verify(wrong key) succeeded, want error")
	}

	if err := manifest.VerifyShardData(0, raw0); err != nil {
		t.Fatalf("VerifyShardData(0) error = %v", err)
	}
	if err := manifest.VerifyShardData(0, []byte("shard-zero-tamperd")); err == nil {
		t.Fatal("VerifyShardData(tampered) succeeded, want error")
	}
	if err := manifest.VerifyShardData(1, raw0); err == nil {
		t.Fatal("VerifyShardData(unlisted shard) succeeded, want error")
	}

	encoded, err := EncodeSnapshotManifest(manifest)
	if err != nil {
		t.Fatalf("EncodeSnapshotManifest() error = %v", err)
	}
	decoded, err := DecodeSnapshotManifest(encoded)
	if err != nil {
		t.Fatalf("DecodeSnapshotManifest() error = %v", err)
	}
	if err := decoded.Verify(pub); err != nil {
		t.Fatalf("decoded Verify() error = %v", err)
	}

	// Tampering any signed metadata field must invalidate verification.
	tamperCases := []struct {
		name string
		fn   func(*SnapshotManifest)
	}{
		{"generation", func(m *SnapshotManifest) { m.Generation++ }},
		{"timestamp", func(m *SnapshotManifest) { m.TimestampUnix++ }},
		{"partitionIndex", func(m *SnapshotManifest) { m.PartitionIndex = 2 }},
		{"partitionCount", func(m *SnapshotManifest) { m.PartitionCount = 8 }},
		{"shardCount", func(m *SnapshotManifest) { m.ShardCount = 16 }},
		{"shardRouteCount", func(m *SnapshotManifest) { m.Shards[0].RouteCount = 99 }},
		{"shardDigest", func(m *SnapshotManifest) {
			m.Shards[0].SHA256 = strings.Repeat("a", 64)
		}},
		{"signature", func(m *SnapshotManifest) { m.Signature = "AAAA" }},
	}
	for _, tc := range tamperCases {
		t.Run("tamper_"+tc.name, func(t *testing.T) {
			cp, err := DecodeSnapshotManifest(encoded)
			if err != nil {
				t.Fatal(err)
			}
			tc.fn(cp)
			if err := cp.Verify(pub); err == nil {
				t.Fatalf("Verify succeeded after tampering %s", tc.name)
			}
		})
	}

	// Invalid constructors must fail closed.
	if _, err := NewSnapshotManifest(1, 0, 4, 4, 8, entries); err == nil {
		t.Fatal("accepted PartitionIndex == PartitionCount")
	}
	dup := []ShardDigestEntry{entries[0], entries[0]}
	if _, err := NewSnapshotManifest(1, 0, 0, 1, 8, dup); err == nil {
		t.Fatal("accepted duplicate shard index")
	}
}
