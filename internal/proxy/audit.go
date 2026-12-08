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
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/scclabs/sshgw/pkg/sshgateway"
)

const (
	AuditFormatAsciicast  = "asciicast"
	AuditFormatTypescript = "typescript"

	defaultTermCols          = 80
	defaultTermRows          = 24
	maxTermDim               = 65535
	maxAuditGatewaySubdirLen = 63
	maxAuditEventBytes       = 4096
	maxAuditMetaFieldBytes   = 256
)

// AuditConfig configures session screen recording contained under Dir via os.Root.
type AuditConfig struct {
	Enabled          bool
	Dir              string
	Format           string
	GatewaySubdir    string
	UsernameAsSubdir bool
	// MaxSessionBytes caps the on-disk size of one session recording. A
	// session whose recording would exceed it is terminated fail-closed, so a
	// single user streaming bulk output cannot fill the audit volume (and get
	// the pod evicted or every other session rejected). 0 disables the cap.
	MaxSessionBytes int64
	// MaxOpenFiles caps the global number of concurrently open audit recording
	// file descriptors managed by this AuditManager. Values <= 0 default to
	// DefaultAuditMaxOpenFiles.
	MaxOpenFiles int
}

// SessionMetadata identifies the client and upstream target recorded into
// session audit headers.
type SessionMetadata struct {
	User           string
	ClientIP       string
	Backend        string
	BackendUser    string
	KeyFingerprint string
	KeyType        string
}

// ValidateAuditGatewaySubdir verifies that subdir is empty or a single strict
// DNS-1123 label ([a-z0-9]([-a-z0-9]*[a-z0-9])?) suitable for a confined
// gateway subdirectory inside AuditManager's os.Root.
func ValidateAuditGatewaySubdir(subdir string) error {
	if subdir == "" {
		return nil
	}
	if len(subdir) > maxAuditGatewaySubdirLen {
		return fmt.Errorf("audit gateway subdir %q exceeds %d characters", subdir, maxAuditGatewaySubdirLen)
	}
	for i := range len(subdir) {
		c := subdir[i]
		isAlnum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if i == 0 || i == len(subdir)-1 {
			if !isAlnum {
				return fmt.Errorf("invalid audit gateway subdir %q", subdir)
			}
			continue
		}
		if !isAlnum && c != '-' {
			return fmt.Errorf("invalid audit gateway subdir %q", subdir)
		}
	}
	return nil
}

// DefaultAuditMaxSessionBytes is the default per-session recording cap.
const DefaultAuditMaxSessionBytes int64 = 64 << 20

// DefaultAuditMaxOpenFiles is the default global cap on concurrently open
// audit recording file descriptors.
const DefaultAuditMaxOpenFiles = 4096

// errAuditSessionLimit is returned once a recording reaches MaxSessionBytes.
var errAuditSessionLimit = errors.New("session recording size limit reached")

// auditSlotFile decrements the manager's atomic open-FD counter on Close.
type auditSlotFile struct {
	io.WriteCloser
	openFiles *atomic.Int64
	closed    atomic.Bool
}

func (f *auditSlotFile) Close() error {
	err := f.WriteCloser.Close()
	if f.closed.CompareAndSwap(false, true) && f.openFiles != nil {
		f.openFiles.Add(-1)
	}
	return err
}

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
	cfg          AuditConfig
	root         *os.Root
	maxOpenFiles int64
	openFiles    atomic.Int64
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
	if cfg.MaxOpenFiles < 0 {
		return nil, errors.New("audit max open files must not be negative")
	}
	maxOpen := int64(cfg.MaxOpenFiles)
	if maxOpen <= 0 {
		maxOpen = DefaultAuditMaxOpenFiles
	}
	if err := ValidateAuditGatewaySubdir(cfg.GatewaySubdir); err != nil {
		return nil, err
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
	if cfg.GatewaySubdir != "" {
		if err := root.MkdirAll(cfg.GatewaySubdir, 0o700); err != nil {
			_ = root.Close()
			return nil, fmt.Errorf("create gateway audit subdir: %w", err)
		}
		gwRoot, openErr := root.OpenRoot(cfg.GatewaySubdir)
		if openErr != nil {
			_ = root.Close()
			return nil, fmt.Errorf("open gateway audit subdir: %w", openErr)
		}
		_ = gwRoot.Close()
	}
	return &AuditManager{cfg: cfg, root: root, maxOpenFiles: maxOpen}, nil
}

// OpenFiles reports the current number of open audit recording file descriptors.
func (m *AuditManager) OpenFiles() int64 {
	if m == nil {
		return 0
	}
	return m.openFiles.Load()
}

func (m *AuditManager) tryAcquireOpenFile() bool {
	for {
		cur := m.openFiles.Load()
		if cur >= m.maxOpenFiles {
			return false
		}
		if m.openFiles.CompareAndSwap(cur, cur+1) {
			return true
		}
	}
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
	meta        SessionMetadata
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

func newSessionRecorderWithMeta(
	format string,
	w io.WriteCloser,
	startedAt time.Time,
	meta SessionMetadata,
	onWriteErr func(error),
) (*SessionRecorder, error) {
	rec := &SessionRecorder{
		format:     format,
		file:       w,
		startedAt:  startedAt,
		meta:       meta,
		width:      defaultTermCols,
		height:     defaultTermRows,
		onWriteErr: onWriteErr,
		encBuf:     make([]byte, 0, 256),
	}
	if format == AuditFormatTypescript {
		b := rec.encBuf[:0]
		b = append(b, "Script started on "...)
		b = startedAt.UTC().AppendFormat(b, time.RFC3339)
		b = append(b, '\n')
		b = append(b, "[sshgw session user="...)
		b = appendSanitizedAuditText(b, meta.User, maxAuditMetaFieldBytes)
		b = append(b, " client_ip="...)
		b = appendSanitizedAuditText(b, meta.ClientIP, maxAuditMetaFieldBytes)
		b = append(b, " backend="...)
		b = appendSanitizedAuditText(b, meta.Backend, maxAuditMetaFieldBytes)
		b = append(b, " backend_user="...)
		b = appendSanitizedAuditText(b, meta.BackendUser, maxAuditMetaFieldBytes)
		if meta.KeyFingerprint != "" {
			b = append(b, " key_fp="...)
			b = appendSanitizedAuditText(b, meta.KeyFingerprint, maxAuditMetaFieldBytes)
		}
		if meta.KeyType != "" {
			b = append(b, " key_type="...)
			b = appendSanitizedAuditText(b, meta.KeyType, maxAuditMetaFieldBytes)
		}
		b = append(b, "]\n"...)
		rec.encBuf = b
		if _, err := w.Write(rec.encBuf); err != nil {
			_ = w.Close()
			return nil, fmt.Errorf("write typescript header: %w", err)
		}
		rec.headerDone = true
	}
	return rec, nil
}

// OpenSessionWithMeta creates a new recording file inside the contained os.Root
// with connection/routing metadata recorded in the header, nesting under
// <GatewaySubdir>/[<username>/]<id>.<ext> when configured.
func (m *AuditManager) OpenSessionWithMeta(meta SessionMetadata, onWriteErr func(error)) (*SessionRecorder, error) {
	if m == nil || !m.cfg.Enabled {
		return nil, nil
	}
	if err := ValidateAuditGatewaySubdir(m.cfg.GatewaySubdir); err != nil {
		return nil, err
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

	relDir := m.cfg.GatewaySubdir
	if m.cfg.UsernameAsSubdir {
		if !sshgateway.IsValidUsername(meta.User) {
			return nil, fmt.Errorf("invalid username %q for audit subdirectory", meta.User)
		}
		if relDir != "" {
			relDir = filepath.Join(relDir, meta.User)
		} else {
			relDir = meta.User
		}
	}
	var relPath string
	if relDir != "" {
		if err := m.root.MkdirAll(relDir, 0o700); err != nil {
			return nil, fmt.Errorf("create audit subdir: %w", err)
		}
		relPath = filepath.Join(relDir, id+ext)
	} else {
		relPath = id + ext
	}

	if !m.tryAcquireOpenFile() {
		return nil, fmt.Errorf("audit open file limit reached (%d)", m.maxOpenFiles)
	}
	f, err := m.root.OpenFile(relPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		m.openFiles.Add(-1)
		return nil, fmt.Errorf("create session recording file: %w", err)
	}
	var w io.WriteCloser = &auditSlotFile{WriteCloser: f, openFiles: &m.openFiles}
	if m.cfg.MaxSessionBytes > 0 {
		w = &limitedRecordingFile{WriteCloser: w, max: m.cfg.MaxSessionBytes}
	}
	return newSessionRecorderWithMeta(m.cfg.Format, w, now, meta, onWriteErr)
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

// RecordEvent writes a structured audit marker/line for a non-interactive or
// lifecycle channel request (such as exec, subsystem, shell, or env name),
// bounded to 4096 bytes and failing closed via onWriteErr on write errors.
func (r *SessionRecorder) RecordEvent(kind, detail string) error {
	if r == nil {
		return nil
	}

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil
	}
	if r.writeErr != nil {
		err := r.writeErr
		r.mu.Unlock()
		return err
	}

	var err error
	if r.format == AuditFormatTypescript {
		b := r.encBuf[:0]
		b = append(b, "[sshgw "...)
		b = appendSanitizedAuditText(b, kind, 64)
		if detail != "" {
			b = append(b, ": "...)
			budget := maxAuditEventBytes - len(b) - len("]\n")
			b = appendSanitizedAuditText(b, detail, max(budget, 0))
		}
		b = append(b, "]\n"...)
		r.encBuf = b
		_, err = r.file.Write(b)
	} else {
		if !r.headerDone {
			err = r.writeAsciicastHeaderLocked()
		}
		if err == nil {
			elapsed := max(time.Since(r.startedAt).Seconds(), 0)
			b := r.encBuf[:0]
			b = append(b, '[')
			b = strconv.AppendFloat(b, elapsed, 'f', 6, 64)
			b = append(b, `,"m",`...)
			budget := maxAuditEventBytes - len(b) - len("]\n")
			b = appendJSONAuditEventString(b, kind, detail, max(budget, 2))
			b = append(b, "]\n"...)
			r.encBuf = b
			_, err = r.file.Write(b)
		}
	}
	cb, failedErr := r.recordWriteErrLocked(err)
	r.mu.Unlock()

	if failedErr != nil && cb != nil {
		cb(failedErr)
	}
	return err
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
	b = append(b, `,"env":{"SSHGW_USER":`...)
	b = appendJSONStringBytes(b, []byte(r.meta.User))
	b = append(b, `,"SSHGW_CLIENT_IP":`...)
	b = appendJSONStringBytes(b, []byte(r.meta.ClientIP))
	b = append(b, `,"SSHGW_BACKEND":`...)
	b = appendJSONStringBytes(b, []byte(r.meta.Backend))
	b = append(b, `,"SSHGW_BACKEND_USER":`...)
	b = appendJSONStringBytes(b, []byte(r.meta.BackendUser))
	if r.meta.KeyFingerprint != "" {
		b = append(b, `,"SSHGW_KEY_FINGERPRINT":`...)
		b = appendJSONStringBytes(b, []byte(r.meta.KeyFingerprint))
	}
	if r.meta.KeyType != "" {
		b = append(b, `,"SSHGW_KEY_TYPE":`...)
		b = appendJSONStringBytes(b, []byte(r.meta.KeyType))
	}
	b = append(b, "}}\n"...)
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

func appendSanitizedAuditText(dst []byte, s string, maxOutBytes int) []byte {
	if maxOutBytes <= 0 || s == "" {
		return dst
	}
	startLen := len(dst)
	safeTruncLen := startLen
	truncated := false

	for i := 0; i < len(s); {
		var token [6]byte
		var tokLen int
		b := s[i]
		if b < utf8.RuneSelf {
			switch {
			case b == '\\':
				token[0], token[1] = '\\', '\\'
				tokLen = 2
			case b == '\n':
				token[0], token[1] = '\\', 'n'
				tokLen = 2
			case b == '\r':
				token[0], token[1] = '\\', 'r'
				tokLen = 2
			case b == '\t':
				token[0], token[1] = '\\', 't'
				tokLen = 2
			case b < 0x20 || b == 0x7f:
				token[0], token[1] = '\\', 'x'
				token[2], token[3] = lowerHexDigits[b>>4], lowerHexDigits[b&0x0F]
				tokLen = 4
			default:
				token[0] = b
				tokLen = 1
			}
			i++
		} else {
			rn, size := utf8.DecodeRuneInString(s[i:])
			if rn == utf8.RuneError && size == 1 {
				token[0] = '?'
				tokLen = 1
			} else if rn >= 0x80 && rn <= 0x9f {
				token[0], token[1], token[2], token[3] = '\\', 'x', lowerHexDigits[rn>>4], lowerHexDigits[rn&0x0F]
				tokLen = 4
			} else {
				if len(dst)-startLen+size > maxOutBytes {
					truncated = true
					break
				}
				dst = append(dst, s[i:i+size]...)
				if len(dst)-startLen <= maxOutBytes-3 {
					safeTruncLen = len(dst)
				}
				i += size
				continue
			}
			i += size
		}

		if len(dst)-startLen+tokLen > maxOutBytes {
			truncated = true
			break
		}
		dst = append(dst, token[:tokLen]...)
		if len(dst)-startLen <= maxOutBytes-3 {
			safeTruncLen = len(dst)
		}
	}

	if truncated {
		dst = dst[:safeTruncLen]
		if maxOutBytes >= 3 {
			dst = append(dst, "..."...)
		}
	}
	return dst
}

func appendJSONAuditEventString(dst []byte, kind, detail string, maxJSONBytes int) []byte {
	msg := kind
	if detail != "" {
		msg = kind + ": " + detail
	}
	if maxJSONBytes < 2 {
		return append(dst, `""`...)
	}
	startLen := len(dst)
	dst = append(dst, '"')
	maxContent := maxJSONBytes - 2
	safeTruncLen := len(dst)
	truncated := false

	for i := 0; i < len(msg); {
		var esc [6]byte
		var escLen int
		b := msg[i]
		if b < utf8.RuneSelf {
			switch {
			case b >= 0x20 && b != '"' && b != '\\':
				esc[0] = b
				escLen = 1
			case b == '"':
				esc[0], esc[1] = '\\', '"'
				escLen = 2
			case b == '\\':
				esc[0], esc[1] = '\\', '\\'
				escLen = 2
			case b == '\b':
				esc[0], esc[1] = '\\', 'b'
				escLen = 2
			case b == '\f':
				esc[0], esc[1] = '\\', 'f'
				escLen = 2
			case b == '\n':
				esc[0], esc[1] = '\\', 'n'
				escLen = 2
			case b == '\r':
				esc[0], esc[1] = '\\', 'r'
				escLen = 2
			case b == '\t':
				esc[0], esc[1] = '\\', 't'
				escLen = 2
			default:
				esc[0], esc[1], esc[2], esc[3] = '\\', 'u', '0', '0'
				esc[4], esc[5] = lowerHexDigits[b>>4], lowerHexDigits[b&0x0F]
				escLen = 6
			}
			i++
		} else {
			rn, size := utf8.DecodeRuneInString(msg[i:])
			if rn == utf8.RuneError && size == 1 {
				copy(esc[:], `\ufffd`)
				escLen = 6
				i++
			} else {
				if (len(dst)-(startLen+1))+size > maxContent {
					truncated = true
					break
				}
				dst = append(dst, msg[i:i+size]...)
				if len(dst)-(startLen+1) <= maxContent-3 {
					safeTruncLen = len(dst)
				}
				i += size
				continue
			}
		}

		if (len(dst)-(startLen+1))+escLen > maxContent {
			truncated = true
			break
		}
		dst = append(dst, esc[:escLen]...)
		if len(dst)-(startLen+1) <= maxContent-3 {
			safeTruncLen = len(dst)
		}
	}

	if truncated {
		dst = dst[:safeTruncLen]
		if maxContent >= 3 {
			dst = append(dst, "..."...)
		}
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
