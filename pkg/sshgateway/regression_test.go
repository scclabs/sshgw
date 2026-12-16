package sshgateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func genSKPublicKeyLine(t *testing.T) (string, string) {
	t.Helper()
	pubRaw, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	wire := ssh.Marshal(struct {
		KeyType     string
		Pub         []byte
		Application string
	}{
		KeyType:     "sk-ssh-ed25519@openssh.com",
		Pub:         pubRaw,
		Application: "ssh:",
	})
	pub, err := ssh.ParsePublicKey(wire)
	if err != nil {
		t.Fatalf("ssh.ParsePublicKey(sk): %v", err)
	}
	line := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	wireB64 := base64.StdEncoding.EncodeToString(wire)
	return line, wireB64
}

func TestCompileShardTenColumnHardwareKeyRoundTrip(t *testing.T) {
	t.Parallel()
	_, skWireB64 := genSKPublicKeyLine(t)
	hkLine := AuthorizedKeyLine(hostKey(t))

	entry := RouteEntry{
		Usernames:          []string{testUserAlice},
		Backend:            testBackend,
		BackendUser:        testBackendUser,
		WireKeysB64:        []string{skWireB64},
		HostKeyLine:        hkLine,
		AllowedCIDRs:       []string{testOfficeCIDR},
		ExpiresAtUnix:      1893456000,
		RequireHardwareKey: true,
	}
	tsv, err := MarshalShard(0, 1, ShardOptions{}, []RouteEntry{entry})
	if err != nil {
		t.Fatalf("MarshalShard: %v", err)
	}
	cs, err := CompileShard(tsv, 0)
	if err != nil {
		t.Fatalf("CompileShard 10-column hw entry: %v", err)
	}
	cr, ok := cs.PrimaryUsers[testUserAlice]
	if !ok {
		t.Fatalf("compiled route for %q missing", testUserAlice)
	}
	if !cr.RequireHardwareKey {
		t.Fatal("CompiledRoute.RequireHardwareKey = false, want true")
	}
}

func TestDeltaBuilderUpsertDetectsWakeTargetChange(t *testing.T) {
	t.Parallel()
	_, wireB64 := genSKPublicKeyLine(t)
	hkLine := AuthorizedKeyLine(hostKey(t))

	db := NewDeltaBuilder(2)
	base := RouteEntry{
		Usernames:   []string{testUserAlice},
		Backend:     testBackend,
		BackendUser: testBackendUser,
		WireKeysB64: []string{wireB64},
		HostKeyLine: hkLine,
	}
	si, changed := db.UpsertRoute(base)
	if !changed {
		t.Fatal("initial UpsertRoute changed = false, want true")
	}
	if _, err := db.EncodeShardBinary(si, 1); err != nil {
		t.Fatalf("EncodeShardBinary initial: %v", err)
	}

	withWake := base
	withWake.WakeTarget = "team-a/devbox-1"
	if _, changed = db.UpsertRoute(withWake); !changed {
		t.Fatal("UpsertRoute with updated WakeTarget reported changed = false, want true")
	}
	raw, err := db.EncodeShardBinary(si, 2)
	if err != nil {
		t.Fatalf("EncodeShardBinary updated: %v", err)
	}
	bs, err := OpenBinaryShard(raw)
	if err != nil {
		t.Fatalf("OpenBinaryShard: %v", err)
	}
	ref, ok := bs.LookupUser(testUserAlice)
	if !ok {
		t.Fatal("LookupUser(alice) = false")
	}
	if got := bs.WakeTarget(ref); got != withWake.WakeTarget {
		t.Fatalf("BinaryShard.WakeTarget = %q, want %q", got, withWake.WakeTarget)
	}
}

func TestBuilderSizeCapFallbackPreservesRequireHardwareKey(t *testing.T) {
	t.Parallel()
	softKey := clientKey(t)
	skLine, _ := genSKPublicKeyLine(t)
	hk := hostKey(t)

	b := NewBuilder(BuilderOptions{
		RequireHardwareKey: true,
	})
	b.Begin()
	b.Set(Route{
		Namespace: testNSDemo,
		Name:      "hw-route",
		Created:   time.Unix(10, 0),
		Rules: []Rule{{
			Usernames:      []string{testUserAlice},
			AuthorizedKeys: []string{skLine},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}},
	}, 1)
	b.Set(Route{
		Namespace: testNSDemo,
		Name:      "soft-route",
		Created:   time.Unix(20, 0),
		Rules: []Rule{{
			Usernames:      []string{testUserBob},
			AuthorizedKeys: []string{softKey},
			Backend:        testBackend,
			BackendUser:    testBackendUser,
			HostKey:        hk,
		}},
	}, 1)
	_ = b.Commit()

	// Force the cap-exceeded fallback branch in Builder.assemble().
	b.upperTotal = builderIncrementalBudget + 1
	plan := b.assemble()
	prob, ok := plan.Problems[testNSDemo+"/soft-route"]
	if !ok || prob.Reason != ReasonInvalidAuthorizedKeys {
		t.Fatalf("soft-route problem = %+v (ok=%v), want %q", prob, ok, ReasonInvalidAuthorizedKeys)
	}
}

func TestBinaryShardRejectsCorruptWakeTargetOffsets(t *testing.T) {
	t.Parallel()
	_, wireB64 := genSKPublicKeyLine(t)
	hkLine := AuthorizedKeyLine(hostKey(t))

	// Build an uncompressed SSHGWBIN v1 shard by opening/decompressing first if LZ4-wrapped.
	raw, err := MarshalBinaryShard(0, 1, 1, ShardOptions{}, []RouteEntry{{
		Usernames:   []string{testUserAlice},
		Backend:     testBackend,
		BackendUser: testBackendUser,
		WireKeysB64: []string{wireB64},
		HostKeyLine: hkLine,
		WakeTarget:  "demo/app",
	}})
	if err != nil {
		t.Fatalf("MarshalBinaryShard: %v", err)
	}
	bs, err := OpenBinaryShard(raw)
	if err != nil {
		t.Fatalf("OpenBinaryShard valid: %v", err)
	}

	// Clone underlying uncompressed SSHGWB01 buffer, corrupt wtOff/wtLen in route record 0,
	// recompute trailing SHA-256, and assert OpenBinaryShard rejects the out-of-bounds offset.
	tampered := append([]byte(nil), bs.buf...)
	recOff := int(bs.routeTableOff)
	binary.LittleEndian.PutUint32(tampered[recOff+56:recOff+60], uint32(len(tampered)))
	binary.LittleEndian.PutUint16(tampered[recOff+60:recOff+62], 16)
	sum := sha256.Sum256(tampered[:len(tampered)-binChecksumSize])
	copy(tampered[len(tampered)-binChecksumSize:], sum[:])

	if _, err := OpenBinaryShard(tampered); err == nil {
		t.Fatal("OpenBinaryShard accepted out-of-bounds WakeTarget offset, want error")
	}
}
