package trace

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/bonjoski/tinmind/internal/redact"
	"github.com/klauspost/compress/zstd"
)

// ResolveTrace locates traceID across primaryDir and optional extraDirs (e.g. legacy ~/.flightdeck/traces).
// Strictly validates traceID and refuses symlinked files fail-closed.
func ResolveTrace(primaryDir, traceID string, extraDirs ...string) (*TraceInfo, error) {
	norm := NormalizeID(traceID)
	if err := ValidateTraceID(norm); err != nil {
		return nil, err
	}

	dirs := make([]struct {
		dir    string
		legacy bool
	}, 0, 1+len(extraDirs))
	if strings.TrimSpace(primaryDir) != "" {
		dirs = append(dirs, struct {
			dir    string
			legacy bool
		}{dir: primaryDir, legacy: false})
	}
	for _, d := range extraDirs {
		if strings.TrimSpace(d) != "" && d != primaryDir {
			dirs = append(dirs, struct {
				dir    string
				legacy bool
			}{dir: d, legacy: true})
		}
	}

	candidates := []string{norm + ".jsonl.zst", norm + ".jsonl"}
	if strings.HasSuffix(traceID, ".jsonl") {
		candidates = []string{norm + ".jsonl", norm + ".jsonl.zst"}
	}

	for _, entry := range dirs {
		fiDir, err := os.Lstat(entry.dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, err
		}
		if fiDir.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: trace dir %q", ErrSymlinkRefused, entry.dir)
		}
		if !fiDir.IsDir() {
			continue
		}

		root, err := os.OpenRoot(entry.dir)
		if err != nil {
			continue
		}
		for _, fname := range candidates {
			fi, err := root.Lstat(fname)
			if err != nil {
				if os.IsNotExist(err) {
					continue
				}
				_ = root.Close()
				return nil, err
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				_ = root.Close()
				return nil, fmt.Errorf("%w: %s", ErrSymlinkRefused, filepath.Join(entry.dir, fname))
			}
			if !fi.Mode().IsRegular() {
				continue
			}
			_ = root.Close()
			return &TraceInfo{
				ID:         norm,
				Filename:   fname,
				Path:       filepath.Join(entry.dir, fname),
				Dir:        entry.dir,
				Compressed: strings.HasSuffix(fname, ".zst"),
				SizeBytes:  fi.Size(),
				ModTime:    fi.ModTime().UTC(),
				Legacy:     entry.legacy,
			}, nil
		}
		_ = root.Close()
	}

	return nil, fmt.Errorf("%w: %s", ErrTraceNotFound, norm)
}

// ListTraces lists regular .jsonl and .jsonl.zst traces across primaryDir and optional legacy dirs,
// sorted newest-first. Symlinks are silently skipped on list (and refused fail-closed on open).
func ListTraces(primaryDir string, extraDirs ...string) ([]TraceInfo, error) {
	seen := make(map[string]struct{})
	var out []TraceInfo

	scanDir := func(dir string, legacy bool) error {
		if strings.TrimSpace(dir) == "" {
			return nil
		}
		fiDir, err := os.Lstat(dir)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if fiDir.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: trace directory %q", ErrSymlinkRefused, dir)
		}
		if !fiDir.IsDir() {
			return nil
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			return err
		}
		root, err := os.OpenRoot(dir)
		if err != nil {
			return err
		}
		defer func() { _ = root.Close() }()

		for _, e := range entries {
			name := e.Name()
			if !strings.HasSuffix(name, ".jsonl") && !strings.HasSuffix(name, ".jsonl.zst") {
				continue
			}
			id := NormalizeID(name)
			if err := ValidateTraceID(id); err != nil {
				continue
			}
			if _, dup := seen[id]; dup {
				continue
			}
			fi, err := root.Lstat(name)
			if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				continue
			}
			seen[id] = struct{}{}
			out = append(out, TraceInfo{
				ID:         id,
				Filename:   name,
				Path:       filepath.Join(dir, name),
				Dir:        dir,
				Compressed: strings.HasSuffix(name, ".zst"),
				SizeBytes:  fi.Size(),
				ModTime:    fi.ModTime().UTC(),
				Legacy:     legacy,
			})
		}
		return nil
	}

	if err := scanDir(primaryDir, false); err != nil {
		return nil, err
	}
	for _, d := range extraDirs {
		if d != primaryDir {
			if err := scanDir(d, true); err != nil {
				return nil, err
			}
		}
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].ModTime.Equal(out[j].ModTime) {
			return out[i].ID > out[j].ID
		}
		return out[i].ModTime.After(out[j].ModTime)
	})
	return out, nil
}

// StreamEvents opens a trace safely inside os.OpenRoot, auto-detects Zstandard magic bytes,
// enforces the maxDecompressedBytes anti-bomb cap and 1 MiB line cap, and invokes fn per Event.
func StreamEvents(info *TraceInfo, maxDecompressedBytes int64, fn func(Event) error) error {
	if info == nil {
		return errors.New("nil TraceInfo")
	}
	if maxDecompressedBytes <= 0 {
		maxDecompressedBytes = DefaultMaxDecompressedBytes
	}
	if err := ValidateTraceID(NormalizeID(info.Filename)); err != nil {
		return err
	}

	fiDir, err := os.Lstat(info.Dir)
	if err != nil {
		return err
	}
	if fiDir.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrSymlinkRefused, info.Dir)
	}

	root, err := os.OpenRoot(info.Dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	fi, err := root.Lstat(info.Filename)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", ErrSymlinkRefused, info.Path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("trace %q is not a regular file", info.Path)
	}

	f, err := root.Open(info.Filename)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()

	br := bufio.NewReaderSize(f, 32*1024)
	magic, err := br.Peek(4)
	if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
		return err
	}

	var rawReader io.Reader = br
	if len(magic) == 4 && bytes.Equal(magic, zstdMagic) {
		dec, err := zstd.NewReader(br)
		if err != nil {
			return fmt.Errorf("open zstd trace: %w", err)
		}
		defer dec.Close()
		rawReader = dec
	}

	limited := &io.LimitedReader{R: rawReader, N: maxDecompressedBytes + 1}
	lineReader := bufio.NewReaderSize(limited, 64*1024)

	for {
		line, err := readBoundedLine(lineReader, DefaultMaxLineBytes)
		if limited.N <= 0 {
			return fmt.Errorf("%w (limit %d bytes)", ErrDecompressLimit, maxDecompressedBytes)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return err
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var ev Event
			if jerr := json.Unmarshal(trimmed, &ev); jerr == nil {
				if cbErr := fn(ev); cbErr != nil {
					return cbErr
				}
			}
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return nil
}

func readBoundedLine(r *bufio.Reader, maxLen int) ([]byte, error) {
	var buf []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if len(buf)+len(frag) > maxLen {
			return nil, ErrLineTooLong
		}
		buf = append(buf, frag...)
		if err != nil {
			return buf, err
		}
		if !isPrefix {
			return buf, nil
		}
	}
}

// ReadEvents loads all events from info into memory (bounded by DefaultMaxDecompressedBytes).
func ReadEvents(info *TraceInfo) ([]Event, error) {
	var events []Event
	err := StreamEvents(info, DefaultMaxDecompressedBytes, func(ev Event) error {
		events = append(events, ev)
		return nil
	})
	return events, err
}

// ExportForCoppermind writes a clean, ANSI-stripped, secret-redacted uncompressed JSONL stream
// strictly bounded by CoppermindMaxTraceBytes (16 MiB) for `coppermind ingest-flightdeck`.
func ExportForCoppermind(info *TraceInfo, out io.Writer) (int64, int, error) {
	return ExportForCoppermindWithLimit(info, out, CoppermindMaxTraceBytes)
}

// ExportForCoppermindWithLimit writes a clean, ANSI-stripped, secret-redacted uncompressed JSONL stream
// strictly bounded by maxBytes (defaults to CoppermindMaxTraceBytes when <= 0).
func ExportForCoppermindWithLimit(info *TraceInfo, out io.Writer, maxBytes int64) (int64, int, error) {
	if maxBytes <= 0 {
		maxBytes = CoppermindMaxTraceBytes
	}
	var written int64
	var count int
	err := StreamEvents(info, DefaultMaxDecompressedBytes, func(ev Event) error {
		clean := Event{
			TS:                 ev.TS.UTC(),
			Seq:                ev.Seq,
			SessionID:          redact.StripAllANSI(ev.SessionID),
			Type:               redact.StripAllANSI(ev.Type),
			Data:               redact.ScrubText(ev.Data),
			Command:            redact.ScrubText(ev.Command),
			Tool:               redact.ScrubText(ev.Tool),
			ExitCode:           ev.ExitCode,
			Stderr:             redact.ScrubText(ev.Stderr),
			Stdout:             redact.ScrubText(ev.Stdout),
			Cwd:                redact.StripAllANSI(ev.Cwd),
			Repo:               redact.StripAllANSI(ev.Repo),
			ProbeID:            redact.StripAllANSI(ev.ProbeID),
			Category:           redact.StripAllANSI(ev.Category),
			SecretFingerprint:  cleanPrimaryFP(ev.SecretFingerprint),
			SecretFingerprints: cleanFPs(ev.SecretFingerprints),
		}
		raw, err := json.Marshal(&clean)
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		if written+int64(len(raw)) > maxBytes {
			return fmt.Errorf("export truncated at %d byte cap (%d events written)", maxBytes, count)
		}
		n, err := out.Write(raw)
		written += int64(n)
		if err != nil {
			return err
		}
		count++
		return nil
	})
	return written, count, err
}

func cleanPrimaryFP(raw string) string {
	norm, ok := redact.NormalizeFingerprint(raw)
	if !ok {
		return ""
	}
	return norm
}

func cleanFPs(raw []string) []string {
	if len(raw) == 0 {
		return nil
	}
	var out []string
	seen := make(map[string]struct{}, len(raw))
	for _, item := range raw {
		norm, ok := redact.NormalizeFingerprint(item)
		if !ok {
			continue
		}
		if _, dup := seen[norm]; dup {
			continue
		}
		seen[norm] = struct{}{}
		out = append(out, norm)
	}
	return out
}
