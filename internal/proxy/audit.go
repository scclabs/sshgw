package proxy

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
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
	maxTermDim      = 65535
)

// AuditConfig configures session screen recording contained under Dir via os.Root.
type AuditConfig struct {
	Enabled          bool
	Dir              string
	Format           string
	UsernameAsSubdir bool
	// MaxSessionBytes caps the on-disk size of one session recording. A
	// session whose recording would exceed it is terminated fail-closed, so a
	// single user streaming bulk output cannot fill the audit volume (and get
	// the pod evicted or every other session rejected). 0 disables the cap.
	MaxSessionBytes int64
}

// DefaultAuditMaxSessionBytes is the default per-session recording cap.
const DefaultAuditMaxSessionBytes int64 = 64 << 20

// errAuditSessionLimit is returned once a recording reaches MaxSessionBytes.
var errAuditSessionLimit = errors.New("session recording size limit reached")

// limitedRecordingFile rejects writes that would grow a recording past max.
// Rejected writes are never partially applied, keeping the recording valid.
type limitedRecordingFile struct {
	io.WriteCloser
	max     int64
	written int64
}

func (f *limitedRecordingFile) Write(p []byte) (int, error) {
	if f.written+int64(len(p)) > f.max {
		return 0, fmt.Errorf("%w (%d bytes)", errAuditSessionLimit, f.max)
	}
	n, err := f.WriteCloser.Write(p)
	f.written += int64(n)
	return n, err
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

type utf8StreamTail struct {
	buf [4]byte
	n   int
}

// SessionRecorder captures one SSH session's terminal output (stdout & stderr)
// and resize events using zero-reflection buffered encoding and monotonic timing.
type SessionRecorder struct {
	mu          sync.Mutex
	format      string
	file        io.WriteCloser
	startedAt   time.Time // monotonic clock preserved (never .UTC() stripped)
	headerDone  bool
	width       int
	height      int
	closed      bool
	writeErr    error
	onWriteErr  func(error)
	stdoutTail  utf8StreamTail
	stderrTail  utf8StreamTail
	encBuf      []byte
	utf8Scratch []byte
}

func newSessionRecorder(format string, w io.WriteCloser, startedAt time.Time, onWriteErr func(error)) (*SessionRecorder, error) {
	rec := &SessionRecorder{
		format:     format,
		file:       w,
		startedAt:  startedAt,
		width:      defaultTermCols,
		height:     defaultTermRows,
		onWriteErr: onWriteErr,
		encBuf:     make([]byte, 0, 256),
	}
	if format == AuditFormatTypescript {
		rec.encBuf = append(rec.encBuf[:0], "Script started on "...)
		rec.encBuf = startedAt.UTC().AppendFormat(rec.encBuf, time.RFC3339)
		rec.encBuf = append(rec.encBuf, '\n')
		if _, err := w.Write(rec.encBuf); err != nil {
			_ = w.Close()
			return nil, fmt.Errorf("write typescript header: %w", err)
		}
		rec.headerDone = true
	}
	return rec, nil
}

// OpenSession creates a new recording file inside the contained os.Root.
// Any failure returns an error so callers can fail closed.
func (m *AuditManager) OpenSession(username string) (*SessionRecorder, error) {
	return m.OpenSessionWithCallback(username, nil)
}

// OpenSessionWithCallback creates a new recording file inside the contained
// os.Root and invokes onWriteErr (at most once) if a mid-session write fails.
func (m *AuditManager) OpenSessionWithCallback(username string, onWriteErr func(error)) (*SessionRecorder, error) {
	if m == nil || !m.cfg.Enabled {
		return nil, nil
	}
	// Keep monotonic clock reading intact on startedAt so NTP steps cannot produce
	// negative elapsed timestamps in asciicast recordings.
	now := time.Now()
	var suffix [6]byte
	_, _ = rand.Read(suffix[:])
	id := fmt.Sprintf("%d-%s", now.UTC().Unix(), hex.EncodeToString(suffix[:]))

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
	var w io.WriteCloser = f
	if m.cfg.MaxSessionBytes > 0 {
		w = &limitedRecordingFile{WriteCloser: f, max: m.cfg.MaxSessionBytes}
	}
	return newSessionRecorder(m.cfg.Format, w, now, onWriteErr)
}

func clampTermDim(v int) int {
	if v <= 0 {
		return 0
	}
	return min(v, maxTermDim)
}

// SetWindowSize records initial PTY dimensions or an asciicast v2 resize event.
func (r *SessionRecorder) SetWindowSize(cols, rows int) {
	if r == nil {
		return
	}
	cols = clampTermDim(cols)
	rows = clampTermDim(rows)
	if cols <= 0 || rows <= 0 {
		return
	}

	var failedErr error
	var cb func(error)

	r.mu.Lock()
	if r.closed || r.writeErr != nil {
		r.mu.Unlock()
		return
	}
	r.width = cols
	r.height = rows
	if r.format != AuditFormatAsciicast {
		r.mu.Unlock()
		return
	}
	if !r.headerDone {
		cb, failedErr = r.recordWriteErrLocked(r.writeAsciicastHeaderLocked())
		r.mu.Unlock()
		if failedErr != nil && cb != nil {
			cb(failedErr)
		}
		return
	}
	elapsed := max(time.Since(r.startedAt).Seconds(), 0)
	b := r.encBuf[:0]
	b = append(b, '[')
	b = strconv.AppendFloat(b, elapsed, 'f', 6, 64)
	b = append(b, `,"r","`...)
	b = strconv.AppendInt(b, int64(cols), 10)
	b = append(b, 'x')
	b = strconv.AppendInt(b, int64(rows), 10)
	b = append(b, "\"]\n"...)
	r.encBuf = b
	_, err := r.file.Write(b)
	cb, failedErr = r.recordWriteErrLocked(err)
	r.mu.Unlock()

	if failedErr != nil && cb != nil {
		cb(failedErr)
	}
}

// Write records downstream-bound stdout bytes. On underlying write failure it
// records the error, invokes the fail-closed callback, and returns the error to
// abort session I/O.
func (r *SessionRecorder) Write(p []byte) (int, error) {
	if r == nil {
		return len(p), nil
	}
	return r.writeStream(p, &r.stdoutTail)
}

// WriteStderr records downstream-bound stderr bytes using an independent UTF-8
// tail buffer so concurrent stdout and stderr writes never splice multi-byte runes.
func (r *SessionRecorder) WriteStderr(p []byte) (int, error) {
	if r == nil {
		return len(p), nil
	}
	return r.writeStream(p, &r.stderrTail)
}

func (r *SessionRecorder) writeStream(p []byte, tail *utf8StreamTail) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return len(p), nil
	}
	if r.writeErr != nil {
		err := r.writeErr
		r.mu.Unlock()
		return 0, err
	}

	var err error
	if r.format == AuditFormatTypescript {
		_, err = r.file.Write(p)
	} else {
		err = r.writeAsciicastChunkLocked(p, tail)
	}
	cb, failedErr := r.recordWriteErrLocked(err)
	r.mu.Unlock()

	if failedErr != nil && cb != nil {
		cb(failedErr)
	}
	if err != nil {
		return 0, err
	}
	return len(p), nil
}

// WriteError returns the first underlying write error encountered, if any.
func (r *SessionRecorder) WriteError() error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	err := r.writeErr
	r.mu.Unlock()
	return err
}

// Close flushes any pending UTF-8 tail bytes and closes the recording file.
func (r *SessionRecorder) Close() error {
	if r == nil {
		return nil
	}
	var flushErr error
	var failedErr error
	var cb func(error)

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	r.closed = true
	if r.writeErr == nil {
		if r.format == AuditFormatAsciicast {
			if !r.headerDone {
				flushErr = r.writeAsciicastHeaderLocked()
			}
			if flushErr == nil && r.stdoutTail.n > 0 {
				flushErr = r.writeAsciicastOutputLocked(r.stdoutTail.buf[:r.stdoutTail.n])
				r.stdoutTail.n = 0
			}
			if flushErr == nil && r.stderrTail.n > 0 {
				flushErr = r.writeAsciicastOutputLocked(r.stderrTail.buf[:r.stderrTail.n])
				r.stderrTail.n = 0
			}
		} else {
			b := r.encBuf[:0]
			b = append(b, "\nScript done on "...)
			b = time.Now().UTC().AppendFormat(b, time.RFC3339)
			b = append(b, '\n')
			r.encBuf = b
			_, flushErr = r.file.Write(b)
		}
		cb, failedErr = r.recordWriteErrLocked(flushErr)
	}
	closeErr := r.file.Close()
	r.mu.Unlock()

	if failedErr != nil && cb != nil {
		cb(failedErr)
	}
	if flushErr != nil {
		return flushErr
	}
	return closeErr
}

func (r *SessionRecorder) recordWriteErrLocked(err error) (func(error), error) {
	if err == nil || r.writeErr != nil {
		return nil, nil
	}
	r.writeErr = err
	return r.onWriteErr, err
}

func (r *SessionRecorder) writeAsciicastHeaderLocked() error {
	if r.headerDone {
		return nil
	}
	b := r.encBuf[:0]
	b = append(b, `{"version":2,"width":`...)
	b = strconv.AppendInt(b, int64(r.width), 10)
	b = append(b, `,"height":`...)
	b = strconv.AppendInt(b, int64(r.height), 10)
	b = append(b, `,"timestamp":`...)
	b = strconv.AppendInt(b, r.startedAt.UTC().Unix(), 10)
	b = append(b, "}\n"...)
	r.encBuf = b
	if _, err := r.file.Write(b); err != nil {
		return err
	}
	r.headerDone = true
	return nil
}

func (r *SessionRecorder) writeAsciicastChunkLocked(p []byte, tail *utf8StreamTail) error {
	if !r.headerDone {
		if err := r.writeAsciicastHeaderLocked(); err != nil {
			return err
		}
	}
	buf := p
	if tail.n > 0 {
		r.utf8Scratch = append(r.utf8Scratch[:0], tail.buf[:tail.n]...)
		r.utf8Scratch = append(r.utf8Scratch, p...)
		tail.n = 0
		buf = r.utf8Scratch
	}
	valid, rem := splitValidUTF8Tail(buf)
	if len(rem) > 0 {
		tail.n = copy(tail.buf[:], rem)
	}
	if len(valid) > 0 {
		return r.writeAsciicastOutputLocked(valid)
	}
	return nil
}

func (r *SessionRecorder) writeAsciicastOutputLocked(valid []byte) error {
	elapsed := max(time.Since(r.startedAt).Seconds(), 0)
	b := r.encBuf[:0]
	b = append(b, '[')
	b = strconv.AppendFloat(b, elapsed, 'f', 6, 64)
	b = append(b, `,"o",`...)
	b = appendJSONStringBytes(b, valid)
	b = append(b, "]\n"...)
	r.encBuf = b
	_, err := r.file.Write(b)
	return err
}

const lowerHexDigits = "0123456789abcdef"

// appendJSONStringBytes encodes src as a valid RFC 8259 JSON string directly
// into dst without reflection or intermediate string allocations.
func appendJSONStringBytes(dst, src []byte) []byte {
	dst = append(dst, '"')
	start := 0
	for i := 0; i < len(src); {
		b := src[i]
		if b < utf8.RuneSelf {
			if b >= 0x20 && b != '"' && b != '\\' {
				i++
				continue
			}
			if start < i {
				dst = append(dst, src[start:i]...)
			}
			switch b {
			case '"':
				dst = append(dst, `\"`...)
			case '\\':
				dst = append(dst, `\\`...)
			case '\b':
				dst = append(dst, `\b`...)
			case '\f':
				dst = append(dst, `\f`...)
			case '\n':
				dst = append(dst, `\n`...)
			case '\r':
				dst = append(dst, `\r`...)
			case '\t':
				dst = append(dst, `\t`...)
			default:
				dst = append(dst, `\u00`...)
				dst = append(dst, lowerHexDigits[b>>4], lowerHexDigits[b&0x0F])
			}
			i++
			start = i
			continue
		}
		rn, size := utf8.DecodeRune(src[i:])
		if rn == utf8.RuneError && size == 1 {
			if start < i {
				dst = append(dst, src[start:i]...)
			}
			dst = append(dst, `\ufffd`...)
			i++
			start = i
			continue
		}
		i += size
	}
	if start < len(src) {
		dst = append(dst, src[start:]...)
	}
	return append(dst, '"')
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
