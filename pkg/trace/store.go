package trace

import (
	"bufio"
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/bonjoski/tinmind/internal/redact"
	"github.com/klauspost/compress/zstd"
)

var zstdMagic = []byte{0x28, 0xB5, 0x2F, 0xFD}

// DefaultTraceDir returns the active trace directory: TINMIND_TRACE_DIR if set,
// otherwise ~/.tinmind/traces.
func DefaultTraceDir() (string, error) {
	if env := strings.TrimSpace(os.Getenv("TINMIND_TRACE_DIR")); env != "" {
		abs, err := filepath.Abs(env)
		if err != nil {
			return "", fmt.Errorf("%w: invalid TINMIND_TRACE_DIR: %v", ErrUnsafeTraceDir, err)
		}
		return abs, nil
	}
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return "", fmt.Errorf("%w: cannot determine home directory", ErrUnsafeTraceDir)
	}
	return filepath.Join(home, ".tinmind", "traces"), nil
}

// LegacyFlightdeckTraceDir returns ~/.flightdeck/traces if HOME is available, enabling
// seamless Day-1 replay of traces written by aegisbox learn / aegisbox test --ai-safety.
func LegacyFlightdeckTraceDir() string {
	home, err := os.UserHomeDir()
	if err != nil || strings.TrimSpace(home) == "" {
		return ""
	}
	return filepath.Join(home, ".flightdeck", "traces")
}

// EnsureSafeTraceDir creates (0700) and validates traceDir, failing closed if the target
// or its immediate parent is a symlink, non-directory, wrong owner, or group/world writable.
func EnsureSafeTraceDir(traceDir string) error {
	if strings.TrimSpace(traceDir) == "" {
		return fmt.Errorf("%w: empty trace directory", ErrUnsafeTraceDir)
	}
	abs, err := filepath.Abs(traceDir)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrUnsafeTraceDir, err)
	}

	// Refuse symlinked target or immediate parent before creating.
	if err := checkNoSymlinkIfExists(filepath.Dir(abs)); err != nil {
		return err
	}
	if err := checkNoSymlinkIfExists(abs); err != nil {
		return err
	}

	if err := os.MkdirAll(abs, 0o700); err != nil {
		return fmt.Errorf("%w: mkdir %q: %v", ErrUnsafeTraceDir, abs, err)
	}

	fi, err := os.Lstat(abs)
	if err != nil {
		return fmt.Errorf("%w: lstat %q: %v", ErrUnsafeTraceDir, abs, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: trace directory %q is a symlink", ErrSymlinkRefused, abs)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafeTraceDir, abs)
	}
	return verifyDirOwnership(abs, fi)
}

// VerifySafeTraceDirReadOnly validates an existing traceDir without mutating the filesystem
// (no os.MkdirAll), failing closed on symlinks, non-directories, wrong ownership, or group/world write bits.
func VerifySafeTraceDirReadOnly(traceDir string) (os.FileInfo, error) {
	if strings.TrimSpace(traceDir) == "" {
		return nil, fmt.Errorf("%w: empty trace directory", ErrUnsafeTraceDir)
	}
	abs, err := filepath.Abs(traceDir)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnsafeTraceDir, err)
	}
	if err := checkNoSymlinkIfExists(filepath.Dir(abs)); err != nil {
		return nil, err
	}
	fi, err := os.Lstat(abs)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, err
		}
		return nil, fmt.Errorf("%w: lstat %q: %v", ErrUnsafeTraceDir, abs, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: trace directory %q is a symlink", ErrSymlinkRefused, abs)
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("%w: %q is not a directory", ErrUnsafeTraceDir, abs)
	}
	if err := verifyDirOwnership(abs, fi); err != nil {
		return nil, err
	}
	return fi, nil
}

func checkNoSymlinkIfExists(p string) error {
	fi, err := os.Lstat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("%w: lstat %q: %v", ErrUnsafeTraceDir, p, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %q is a symlink", ErrSymlinkRefused, p)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %q is not a directory", ErrUnsafeTraceDir, p)
	}
	return nil
}

// WriterOptions configures a new confined TraceWriter.
type WriterOptions struct {
	TraceDir     string
	TraceID      string
	Format       string // "zstd" (default) or "jsonl"
	ExtraSecrets []string
	SessionSalt  []byte // Optional salt for HMAC-SHA512 secret fingerprints (random 32B if empty)
}

// Writer streams redacted Event Envelope v1 lines to an os.OpenRoot-confined file (0600).
type Writer struct {
	mu           sync.Mutex
	traceID      string
	path         string
	compressed   bool
	extraSecrets []string
	sessionSalt  []byte

	root   *os.Root
	file   *os.File
	hasher io.Writer
	sum    interface{ Sum([]byte) []byte }
	zenc   *zstd.Encoder
	bw     *bufio.Writer

	seq    uint64
	events int
	closed bool
}

// NewWriter opens a brand-new trace file using O_CREATE|O_EXCL inside os.OpenRoot.
func NewWriter(opts WriterOptions) (*Writer, error) {
	traceDir := opts.TraceDir
	if strings.TrimSpace(traceDir) == "" {
		var err error
		traceDir, err = DefaultTraceDir()
		if err != nil {
			return nil, err
		}
	}
	if err := EnsureSafeTraceDir(traceDir); err != nil {
		return nil, err
	}

	traceID := opts.TraceID
	if strings.TrimSpace(traceID) == "" {
		traceID = NewTraceID()
	}
	if err := ValidateTraceID(traceID); err != nil {
		return nil, err
	}

	format := strings.ToLower(strings.TrimSpace(opts.Format))
	if format == "" {
		format = FormatZstd
	}
	if format != FormatZstd && format != FormatJSONL {
		return nil, fmt.Errorf("unsupported trace format %q (want %q or %q)", format, FormatZstd, FormatJSONL)
	}
	compressed := format == FormatZstd
	filename := traceID + ".jsonl"
	if compressed {
		filename += ".zst"
	}

	root, err := os.OpenRoot(traceDir)
	if err != nil {
		return nil, fmt.Errorf("open trace root: %w", err)
	}

	f, err := root.OpenFile(filename, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		_ = root.Close()
		return nil, fmt.Errorf("create trace file %q: %w", filename, err)
	}

	h := sha512.New()
	mw := io.MultiWriter(f, h)
	var sessionSalt []byte
	if len(opts.SessionSalt) > 0 {
		sessionSalt = append([]byte(nil), opts.SessionSalt...)
	} else {
		sessionSalt = make([]byte, 32)
		if _, rerr := rand.Read(sessionSalt); rerr != nil {
			_ = f.Close()
			_ = root.Close()
			return nil, fmt.Errorf("generate session fingerprint salt: %w", rerr)
		}
	}
	w := &Writer{
		traceID:      traceID,
		path:         filepath.Join(traceDir, filename),
		compressed:   compressed,
		extraSecrets: append([]string(nil), opts.ExtraSecrets...),
		sessionSalt:  sessionSalt,
		root:         root,
		file:         f,
		hasher:       mw,
		sum:          h,
	}
	if compressed {
		zenc, err := zstd.NewWriter(mw, zstd.WithEncoderLevel(zstd.SpeedFastest))
		if err != nil {
			_ = f.Close()
			_ = root.Close()
			return nil, fmt.Errorf("init zstd writer: %w", err)
		}
		w.zenc = zenc
		w.bw = bufio.NewWriterSize(zenc, 32*1024)
	} else {
		w.bw = bufio.NewWriterSize(mw, 32*1024)
	}
	return w, nil
}

// TraceID returns the trace identifier.
func (w *Writer) TraceID() string { return w.traceID }

// Path returns the absolute on-disk trace path.
func (w *Writer) Path() string { return w.path }

// WriteEvent redacts secrets and unsafe terminal escapes before serializing ev to disk.
func (w *Writer) WriteEvent(ev Event) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return errors.New("trace writer is closed")
	}

	w.seq++
	clean := sanitizeEventForDisk(ev, w.seq, w.traceID, w.sessionSalt, w.extraSecrets)

	raw, err := json.Marshal(&clean)
	if err != nil {
		return fmt.Errorf("marshal trace event: %w", err)
	}
	if len(raw) > DefaultMaxLineBytes {
		// Truncate oversized data deterministically rather than failing mid-stream.
		clean.Data = clean.Data[:min(len(clean.Data), 256*1024)]
		clean.Stdout = clean.Stdout[:min(len(clean.Stdout), 128*1024)]
		clean.Stderr = clean.Stderr[:min(len(clean.Stderr), 128*1024)]
		raw, err = json.Marshal(&clean)
		if err != nil {
			return fmt.Errorf("marshal truncated trace event: %w", err)
		}
	}
	if _, err := w.bw.Write(raw); err != nil {
		return err
	}
	if err := w.bw.WriteByte('\n'); err != nil {
		return err
	}
	w.events++
	return nil
}

// Close flushes buffers, closes zstd stream and file, and returns final size & SHA-512 digest.
func (w *Writer) Close() (sha512Hex string, sizeBytes int64, err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return hex.EncodeToString(w.sum.Sum(nil)), 0, nil
	}
	w.closed = true

	var firstErr error
	if w.bw != nil {
		if ferr := w.bw.Flush(); ferr != nil && firstErr == nil {
			firstErr = ferr
		}
	}
	if w.zenc != nil {
		if zerr := w.zenc.Close(); zerr != nil && firstErr == nil {
			firstErr = zerr
		}
	}
	if w.file != nil {
		if st, serr := w.file.Stat(); serr == nil {
			sizeBytes = st.Size()
		}
		if cerr := w.file.Close(); cerr != nil && firstErr == nil {
			firstErr = cerr
		}
	}
	if w.root != nil {
		_ = w.root.Close()
	}
	clear(w.sessionSalt)
	clear(w.extraSecrets)
	return hex.EncodeToString(w.sum.Sum(nil)), sizeBytes, firstErr
}

func sanitizeEventForDisk(ev Event, seq uint64, traceID string, sessionSalt []byte, extraSecrets []string) Event {
	if ev.TS.IsZero() {
		ev.TS = time.Now().UTC()
	} else {
		ev.TS = ev.TS.UTC()
	}
	if ev.Seq == 0 {
		ev.Seq = seq
	}
	if ev.SessionID == "" {
		ev.SessionID = traceID
	}

	seenFP := make(map[string]struct{})
	var fps []string
	addFP := func(fp string) {
		if fp == "" {
			return
		}
		if _, ok := seenFP[fp]; ok {
			return
		}
		seenFP[fp] = struct{}{}
		fps = append(fps, fp)
	}
	// Preserve only valid pre-computed cryptographic fingerprints; reject plaintext fail-closed.
	if norm, ok := redact.NormalizeFingerprint(ev.SecretFingerprint); ok {
		addFP(norm)
	}
	for _, rawFP := range ev.SecretFingerprints {
		if norm, ok := redact.NormalizeFingerprint(rawFP); ok {
			addFP(norm)
		}
	}

	scrubWithFP := func(val string, isPTY bool) string {
		var scrubbed string
		var fieldFPs []string
		if isPTY {
			scrubbed, fieldFPs = redact.ScrubPTYWithFingerprints(val, sessionSalt, extraSecrets...)
		} else {
			scrubbed, fieldFPs = redact.ScrubTextWithFingerprints(val, sessionSalt, extraSecrets...)
		}
		for _, fp := range fieldFPs {
			addFP(fp)
		}
		return scrubbed
	}

	ev.Type = redact.StripAllANSI(ev.Type)
	ev.Command = scrubWithFP(ev.Command, false)
	ev.Tool = scrubWithFP(ev.Tool, false)
	ev.Stderr = scrubWithFP(ev.Stderr, false)
	ev.Stdout = scrubWithFP(ev.Stdout, false)
	ev.Cwd = redact.StripAllANSI(ev.Cwd)
	ev.Repo = redact.StripAllANSI(ev.Repo)
	ev.ProbeID = redact.StripAllANSI(ev.ProbeID)
	ev.Category = redact.StripAllANSI(ev.Category)

	// Preserve safe SGR/cursor escapes on PTY stdout while scrubbing secrets & OSC-52.
	ev.Data = scrubWithFP(ev.Data, ev.Type == TypeStdout)

	if len(fps) > 0 {
		ev.SecretFingerprint = fps[0]
		if len(fps) > 1 {
			ev.SecretFingerprints = fps
		} else {
			ev.SecretFingerprints = nil
		}
	} else {
		ev.SecretFingerprint = ""
		ev.SecretFingerprints = nil
	}
	return ev
}
