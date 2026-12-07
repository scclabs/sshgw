package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	AuditFormatAsciicast  = "asciicast"
	AuditFormatTypescript = "typescript"

	defaultTermCols = 80
	defaultTermRows = 24
)

// AuditConfig configures session screen recording contained under Dir via os.Root.
type AuditConfig struct {
	Enabled          bool
	Dir              string
	Format           string
	UsernameAsSubdir bool
}

// AuditManager manages an os.Root containment boundary for session recordings.
type AuditManager struct {
	cfg  AuditConfig
	root *os.Root
}

// NewAuditManager opens an os.Root on cfg.Dir so symlinks or path traversal can
// never escape the configured recording directory.
func NewAuditManager(cfg AuditConfig) (*AuditManager, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if cfg.Dir == "" {
		return nil, errors.New("audit recording directory must not be empty")
	}
	format := cfg.Format
	if format == "" {
		format = AuditFormatAsciicast
	}
	if format != AuditFormatAsciicast && format != AuditFormatTypescript {
		return nil, fmt.Errorf("unsupported audit format %q", format)
	}
	cfg.Format = format

	if err := os.MkdirAll(cfg.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("create audit recording directory: %w", err)
	}
	root, err := os.OpenRoot(cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("open audit recording root: %w", err)
	}
	return &AuditManager{cfg: cfg, root: root}, nil
}

// Close releases the underlying os.Root handle.
func (m *AuditManager) Close() error {
	if m == nil || m.root == nil {
		return nil
	}
	return m.root.Close()
}

// SessionRecorder captures one SSH session's terminal output and resize events.
type SessionRecorder struct {
	mu           sync.Mutex
	format       string
	file         *os.File
	startedAt    time.Time
	headerDone   bool
	width        int
	height       int
	closed       bool
	pendingBytes []byte
}

// OpenSession creates a new recording file inside the contained os.Root.
// Any failure returns an error so callers can fail closed.
func (m *AuditManager) OpenSession(username string) (*SessionRecorder, error) {
	if m == nil || !m.cfg.Enabled {
		return nil, nil
	}
	now := time.Now().UTC()
	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	id := fmt.Sprintf("%d-%s", now.Unix(), hex.EncodeToString(suffix[:]))

	ext := ".cast"
	if m.cfg.Format == AuditFormatTypescript {
		ext = ".typescript"
	}

	var relPath string
	if m.cfg.UsernameAsSubdir {
		if !sshgateway.IsValidUsername(username) {
			return nil, fmt.Errorf("invalid username %q for audit subdirectory", username)
		}
		if err := m.root.MkdirAll(username, 0o700); err != nil {
			return nil, fmt.Errorf("create user audit subdir: %w", err)
		}
		relPath = filepath.Join(username, id+ext)
	} else {
		relPath = id + ext
	}

	f, err := m.root.OpenFile(relPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create session recording file: %w", err)
	}
	rec := &SessionRecorder{
		format:    m.cfg.Format,
		file:      f,
		startedAt: now,
		width:     defaultTermCols,
		height:    defaultTermRows,
	}
	if m.cfg.Format == AuditFormatTypescript {
		_, _ = fmt.Fprintf(f, "Script started on %s\n", now.Format(time.RFC3339))
		rec.headerDone = true
	}
	return rec, nil
}

// SetWindowSize records initial PTY dimensions or an asciicast v2 resize event.
func (r *SessionRecorder) SetWindowSize(cols, rows int) {
	if r == nil || cols <= 0 || rows <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return
	}
	r.width = cols
	r.height = rows
	if r.format != AuditFormatAsciicast {
		return
	}
	if !r.headerDone {
		r.writeAsciicastHeaderLocked()
		return
	}
	elapsed := time.Since(r.startedAt).Seconds()
	line, err := json.Marshal([]any{elapsed, "r", fmt.Sprintf("%dx%d", cols, rows)})
	if err == nil {
		_, _ = r.file.Write(append(line, '\n'))
	}
}

// Write records downstream-bound terminal output bytes.
func (r *SessionRecorder) Write(p []byte) (int, error) {
	if r == nil || len(p) == 0 {
		return len(p), nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return len(p), nil
	}
	if r.format == AuditFormatTypescript {
		_, _ = r.file.Write(p)
		return len(p), nil
	}
	if !r.headerDone {
		r.writeAsciicastHeaderLocked()
	}
	// Preserve incomplete multi-byte UTF-8 trailing sequences across chunks.
	buf := p
	if len(r.pendingBytes) > 0 {
		buf = append(r.pendingBytes, p...)
		r.pendingBytes = nil
	}
	valid, rem := splitValidUTF8Tail(buf)
	if len(rem) > 0 {
		r.pendingBytes = append([]byte(nil), rem...)
	}
	if len(valid) > 0 {
		r.writeAsciicastOutputLocked(string(valid))
	}
	return len(p), nil
}

// Close flushes any pending bytes and closes the recording file.
func (r *SessionRecorder) Close() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil
	}
	r.closed = true
	if r.format == AuditFormatAsciicast {
		if !r.headerDone {
			r.writeAsciicastHeaderLocked()
		}
		if len(r.pendingBytes) > 0 {
			r.writeAsciicastOutputLocked(string(r.pendingBytes))
			r.pendingBytes = nil
		}
	} else {
		_, _ = fmt.Fprintf(r.file, "\nScript done on %s\n", time.Now().UTC().Format(time.RFC3339))
	}
	return r.file.Close()
}

func (r *SessionRecorder) writeAsciicastHeaderLocked() {
	if r.headerDone {
		return
	}
	hdr := struct {
		Version   int   `json:"version"`
		Width     int   `json:"width"`
		Height    int   `json:"height"`
		Timestamp int64 `json:"timestamp"`
	}{
		Version:   2,
		Width:     r.width,
		Height:    r.height,
		Timestamp: r.startedAt.Unix(),
	}
	if line, err := json.Marshal(hdr); err == nil {
		_, _ = r.file.Write(append(line, '\n'))
	}
	r.headerDone = true
}

func (r *SessionRecorder) writeAsciicastOutputLocked(text string) {
	elapsed := time.Since(r.startedAt).Seconds()
	if line, err := json.Marshal([]any{elapsed, "o", text}); err == nil {
		_, _ = r.file.Write(append(line, '\n'))
	}
}

func splitValidUTF8Tail(b []byte) (valid, tail []byte) {
	n := len(b)
	// At most 3 trailing bytes can be an incomplete UTF-8 rune.
	for i := 1; i <= 3 && i <= n; i++ {
		start := n - i
		if utf8.RuneStart(b[start]) {
			if utf8.FullRune(b[start:]) {
				return b, nil
			}
			return b[:start], b[start:]
		}
	}
	return b, nil
}
