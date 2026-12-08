package proxy

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestAuditMaxSessionBytesFailsClosed(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewAuditManager(AuditConfig{
		Enabled:         true,
		Dir:             dir,
		Format:          AuditFormatTypescript,
		MaxSessionBytes: 4096,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Close() }()

	var cbErr error
	rec, err := mgr.OpenSessionWithMeta(SessionMetadata{User: testUserAlice}, func(e error) { cbErr = e })
	if err != nil {
		t.Fatal(err)
	}
	chunk := make([]byte, 1024)
	var writeErr error
	for range 16 {
		if _, writeErr = rec.Write(chunk); writeErr != nil {
			break
		}
	}
	if !errors.Is(writeErr, errAuditSessionLimit) {
		t.Fatalf("write error = %v, want %v", writeErr, errAuditSessionLimit)
	}
	if !errors.Is(cbErr, errAuditSessionLimit) {
		t.Fatalf("fail-closed callback error = %v, want %v", cbErr, errAuditSessionLimit)
	}
	// Later writes keep failing (session must be aborted, not resumed).
	if _, err := rec.Write([]byte("x")); err == nil {
		t.Fatal("write after limit succeeded")
	}
	_ = rec.Close()

	matches, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(matches) != 1 {
		t.Fatalf("recordings = %v", matches)
	}
	fi, err := os.Stat(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	if fi.Size() > 4096+256 { // Close may append a short trailer.
		t.Fatalf("recording size %d exceeds cap", fi.Size())
	}
}

func TestAuditMaxSessionBytesZeroIsUnlimited(t *testing.T) {
	mgr, err := NewAuditManager(AuditConfig{Enabled: true, Dir: t.TempDir(), Format: AuditFormatTypescript})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = mgr.Close() }()
	rec, err := mgr.OpenSessionWithMeta(SessionMetadata{User: hardeningUserBob}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	chunk := make([]byte, 64<<10)
	for range 32 {
		if _, err := rec.Write(chunk); err != nil {
			t.Fatalf("unexpected write error without cap: %v", err)
		}
	}
}
