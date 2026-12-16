package correlate

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/bonjoski/tinmind/pkg/receipt"
	"github.com/bonjoski/tinmind/pkg/redact"
	"github.com/bonjoski/tinmind/pkg/trace"
)

const fingerprintPrefix = "hmac-sha512:"

var fingerprintRe = regexp.MustCompile(`^(?:hmac-sha512:|sha512:)?[a-f0-9]{16,128}$`)

// FingerprintSecret computes a salted HMAC-SHA512 16-byte fingerprint prefix for secret
// correlation without ever persisting raw secret material.
func FingerprintSecret(sessionSalt []byte, secret string) string {
	if len(sessionSalt) == 0 || secret == "" {
		return ""
	}
	mac := hmac.New(sha512.New, sessionSalt)
	_, _ = mac.Write([]byte(secret))
	sum := mac.Sum(nil)
	return fingerprintPrefix + hex.EncodeToString(sum[:16])
}

// NormalizeEventRecord sanitizes an EventRecord: strips ANSI/Bidi sequences, scrubs secrets,
// validates secret fingerprints fail-closed, and bounds Summary to <=256 bytes.
func NormalizeEventRecord(ev EventRecord, fallbackSeq uint64) EventRecord {
	if ev.Seq == 0 {
		ev.Seq = fallbackSeq
	}
	if !ev.Timestamp.IsZero() {
		ev.Timestamp = ev.Timestamp.UTC()
	}
	ev.SessionID = sanitizeBounded(ev.SessionID, 128)
	ev.Source = strings.ToLower(sanitizeBounded(ev.Source, 64))
	if ev.Source == "" {
		ev.Source = "custom"
	}
	ev.Kind = normalizeKind(ev.Kind)
	ev.FilePath = sanitizeBounded(ev.FilePath, 512)

	var meta map[string]string
	redactionTriggered := false
	if len(ev.Metadata) > 0 {
		meta = make(map[string]string, len(ev.Metadata))
		for k, v := range ev.Metadata {
			ck := sanitizeBounded(k, 64)
			if ck == "" {
				continue
			}
			// Never allow untrusted input to downgrade redaction state via metadata["redacted"] = "false".
			if ck == "redacted" {
				if strings.EqualFold(strings.TrimSpace(v), "true") {
					redactionTriggered = true
				}
				continue
			}
			stripped := redact.StripAllANSI(v)
			scrubbed := redact.ScrubText(v)
			if scrubbed != stripped || strings.Contains(scrubbed, redact.Placeholder) {
				redactionTriggered = true
			}
			meta[ck] = truncateUTF8(scrubbed, 2048)
		}
	}

	rawSummary := ev.Summary
	if ev.Kind == EventKindFileWrite && rawSummary != "" {
		if lines := countLines(rawSummary); lines > 1 {
			if meta == nil {
				meta = make(map[string]string)
			}
			if _, ok := meta["lines_added"]; !ok {
				meta["lines_added"] = strconv.Itoa(lines)
			}
		}
	}

	strippedSummary := redact.StripAllANSI(rawSummary)
	scrubbedSummary := redact.ScrubText(rawSummary)
	if scrubbedSummary != strippedSummary || strings.Contains(scrubbedSummary, redact.Placeholder) ||
		strings.Contains(scrubbedSummary, "[LOCKSMITH_SLICE_") || strings.Contains(scrubbedSummary, "[SECRET_REF_") {
		redactionTriggered = true
	}
	ev.Summary = truncateUTF8(scrubbedSummary, MaxSummaryBytes)

	fp := strings.ToLower(strings.TrimSpace(ev.SecretFingerprint))
	if fp != "" {
		if fingerprintRe.MatchString(fp) {
			if !strings.Contains(fp, ":") {
				fp = fingerprintPrefix + fp
			}
			ev.SecretFingerprint = fp
		} else {
			// Refuse potential plaintext secret smuggled in SecretFingerprint fail-closed.
			ev.SecretFingerprint = ""
			redactionTriggered = true
		}
	}

	if redactionTriggered {
		if meta == nil {
			meta = make(map[string]string)
		}
		meta["redacted"] = "true"
	}

	ev.Metadata = meta
	return ev
}

// NormalizeTraceEvent maps a Tinmind Envelope v1 trace.Event into a scrubbed EventRecord.
func NormalizeTraceEvent(ev trace.Event, fallbackSessionID string, fallbackSeq uint64) EventRecord {
	sessID := ev.SessionID
	if strings.TrimSpace(sessID) == "" {
		sessID = fallbackSessionID
	}
	seq := ev.Seq
	if seq == 0 {
		seq = fallbackSeq
	}

	source := "tinmind"
	lowerCat := strings.ToLower(strings.TrimSpace(ev.Category))
	lowerProbe := strings.ToLower(strings.TrimSpace(ev.ProbeID))
	lowerTool := strings.ToLower(strings.TrimSpace(ev.Tool))
	switch {
	case strings.Contains(lowerCat, "argus") || strings.Contains(lowerProbe, "argus") || strings.Contains(lowerTool, "argus"):
		source = "argus"
	case strings.Contains(lowerCat, "bomhound") || strings.Contains(lowerProbe, "bomhound") || strings.Contains(lowerTool, "bomhound"):
		source = "bomhound"
	case strings.Contains(lowerCat, "airlock") || strings.Contains(lowerProbe, "airlock") || strings.Contains(lowerTool, "airlock"):
		source = "airlock"
	case strings.Contains(lowerTool, "locksmith"):
		source = "locksmith"
	}

	meta := make(map[string]string)
	if ev.Tool != "" {
		meta["tool"] = redact.ScrubText(ev.Tool)
	}
	if ev.Command != "" {
		meta["command"] = redact.ScrubText(ev.Command)
	}
	if ev.Category != "" {
		meta["category"] = redact.StripAllANSI(ev.Category)
	}
	if ev.ProbeID != "" {
		meta["probe_id"] = redact.StripAllANSI(ev.ProbeID)
	}
	if ev.ExitCode != nil {
		meta["exit_code"] = strconv.Itoa(*ev.ExitCode)
	}

	rawParts := collectNonEmpty(ev.Command, ev.Data, ev.Stderr, ev.Stdout)
	rawJoined := strings.Join(rawParts, " | ")

	kind := classifyTraceEventKind(ev, source, rawJoined)

	if kind == EventKindFileWrite {
		if lines := max(countLines(ev.Data), countLines(ev.Stdout)); lines > 1 {
			meta["lines_added"] = strconv.Itoa(lines)
		}
	}
	// Preserve bounded scrubbed content beyond the 256B Summary cap for downstream detectors.
	if len(rawJoined) > MaxSummaryBytes {
		meta["content"] = truncateUTF8(redact.ScrubText(rawJoined), 2048)
	}

	rec := EventRecord{
		SessionID: sessID,
		Seq:       seq,
		Timestamp: ev.TS.UTC(),
		Source:    source,
		Kind:      kind,
		Summary:   rawJoined,
		Metadata:  meta,
	}
	return NormalizeEventRecord(rec, seq)
}

// ReadEventStream reads a generic JSONL EventRecord stream inside os.OpenRoot with
// strict Lstat non-symlink checks, regular-file enforcement, 16 MiB cap, and 256 KiB line cap.
func ReadEventStream(streamPath string, maxBytes int64) ([]EventRecord, error) {
	if strings.TrimSpace(streamPath) == "" {
		return nil, fmt.Errorf("%w: empty stream path", ErrMalformedStream)
	}
	if maxBytes <= 0 {
		maxBytes = MaxStreamBytes
	}

	absPath, err := filepath.Abs(streamPath)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformedStream, err)
	}
	parent := filepath.Dir(absPath)
	base := filepath.Base(absPath)

	pfi, err := os.Lstat(parent)
	if err != nil {
		return nil, err
	}
	if pfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, parent)
	}
	if !pfi.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", trace.ErrUnsafeTraceDir, parent)
	}

	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	fi, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, absPath)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrMalformedStream, absPath)
	}

	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	sfi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !sfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrMalformedStream, absPath)
	}

	return ParseEventStreamReader(f, maxBytes)
}

// ParseEventStreamReader parses bounded JSONL EventRecord lines from r fail-closed.
func ParseEventStreamReader(r io.Reader, maxBytes int64) ([]EventRecord, error) {
	if maxBytes <= 0 {
		maxBytes = MaxStreamBytes
	}
	limited := &io.LimitedReader{R: r, N: maxBytes + 1}
	br := bufio.NewReaderSize(limited, 64*1024)

	var out []EventRecord
	var lineNum uint64
	for {
		line, err := readBoundedLine(br, MaxStreamLineBytes)
		if limited.N <= 0 {
			return nil, fmt.Errorf("%w (limit %d bytes)", ErrStreamLimit, maxBytes)
		}
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			lineNum++
			var ev EventRecord
			if jerr := json.Unmarshal(trimmed, &ev); jerr != nil {
				return nil, fmt.Errorf("%w at line %d: %v", ErrMalformedStream, lineNum, jerr)
			}
			if ev.Kind == "" {
				return nil, fmt.Errorf("%w at line %d: missing kind", ErrMalformedStream, lineNum)
			}
			out = append(out, NormalizeEventRecord(ev, lineNum))
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return out, nil
}

// LoadReceiptEvents reads a BLPR-v1 DSSE receipt safely inside os.OpenRoot and converts any
// non-allow verdict into a normalized EventRecord for correlation.
func LoadReceiptEvents(receiptPath, fallbackSessionID string) ([]EventRecord, error) {
	if strings.TrimSpace(receiptPath) == "" {
		return nil, nil
	}
	absPath, err := filepath.Abs(receiptPath)
	if err != nil {
		return nil, err
	}
	parent := filepath.Dir(absPath)
	base := filepath.Base(absPath)

	pfi, err := os.Lstat(parent)
	if err != nil {
		return nil, err
	}
	if pfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, parent)
	}
	if !pfi.IsDir() {
		return nil, fmt.Errorf("%w: %s is not a directory", trace.ErrUnsafeTraceDir, parent)
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	fi, err := root.Lstat(base)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, absPath)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrMalformedStream, absPath)
	}

	f, err := root.Open(base)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()

	sfi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !sfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%w: %s is not a regular file", ErrMalformedStream, absPath)
	}

	raw, err := io.ReadAll(io.LimitReader(f, 2*1024*1024+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 2*1024*1024 {
		return nil, fmt.Errorf("%w: receipt exceeds 2 MiB cap", ErrStreamLimit)
	}

	var env receipt.DSSEEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("%w: invalid DSSE receipt: %v", ErrMalformedStream, err)
	}
	payload, err := base64.StdEncoding.DecodeString(env.Payload)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid DSSE payload base64: %v", ErrMalformedStream, err)
	}
	var stmt receipt.Statement
	if err := json.Unmarshal(payload, &stmt); err != nil {
		return nil, fmt.Errorf("%w: invalid in-toto statement: %v", ErrMalformedStream, err)
	}
	if stmt.Type != receipt.StatementTypeV1 || stmt.PredicateType != receipt.PredicateTypeV1 {
		return nil, fmt.Errorf("%w: unexpected receipt statement type/predicate (%q / %q)", ErrMalformedStream, stmt.Type, stmt.PredicateType)
	}

	verdict := strings.ToLower(strings.TrimSpace(stmt.Predicate.Verdict))
	kind := EventKindToolCall
	if verdict == "deny" || verdict == "block" || verdict == "fail" || verdict == "warn" {
		kind = EventKindGuardrailBlock
	}
	sessID := fallbackSessionID
	if sessID == "" {
		sessID = stmt.Predicate.Session.SessionID
	}
	ev := NormalizeEventRecord(EventRecord{
		SessionID: sessID,
		Seq:       1,
		Timestamp: stmt.Predicate.Timestamp.UTC(),
		Source:    "blpr-v1",
		Kind:      kind,
		Summary:   fmt.Sprintf("BLPR-v1 receipt %s verdict=%s producer=%s", stmt.Predicate.ReceiptID, verdict, stmt.Predicate.Producer.Tool),
		Metadata: map[string]string{
			"receipt_id": stmt.Predicate.ReceiptID,
			"verdict":    verdict,
		},
	}, 1)
	return []EventRecord{ev}, nil
}

func readBoundedLine(r *bufio.Reader, maxLen int) ([]byte, error) {
	var buf []byte
	for {
		frag, isPrefix, err := r.ReadLine()
		if len(buf)+len(frag) > maxLen {
			return nil, ErrStreamLimit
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

func normalizeKind(k EventKind) EventKind {
	switch strings.ToLower(strings.TrimSpace(string(k))) {
	case string(EventKindPTYOutput):
		return EventKindPTYOutput
	case string(EventKindToolCall):
		return EventKindToolCall
	case string(EventKindGuardrailBlock):
		return EventKindGuardrailBlock
	case string(EventKindSecretLease):
		return EventKindSecretLease
	case string(EventKindFileWrite):
		return EventKindFileWrite
	case string(EventKindGitCommit):
		return EventKindGitCommit
	default:
		return EventKindToolCall
	}
}

var gitCommitRe = regexp.MustCompile(`(?i)\bgit(?:\s+-[a-z]\s+\S+|\s+--[a-z-]+(?:=\S+)?)*\s+commit\b`)

func classifyTraceEventKind(ev trace.Event, source, rawJoined string) EventKind {
	lower := strings.ToLower(rawJoined)
	lowerType := strings.ToLower(strings.TrimSpace(ev.Type))

	if strings.Contains(strings.ToLower(ev.Tool), "locksmith") &&
		(strings.Contains(lower, "lease") || strings.Contains(lower, "secret") || strings.Contains(lower, "checkout")) {
		return EventKindSecretLease
	}

	switch lowerType {
	case trace.TypeFinding:
		return EventKindGuardrailBlock
	case trace.TypeCmdExit:
		if gitCommitRe.MatchString(ev.Command) || gitCommitRe.MatchString(lower) {
			return EventKindGitCommit
		}
		if ev.ExitCode != nil && *ev.ExitCode != 0 &&
			(source == "argus" || source == "bomhound" || source == "airlock" || isFailureText(lower)) {
			return EventKindGuardrailBlock
		}
		return EventKindToolCall
	case trace.TypeMCPCall:
		lowerTool := strings.ToLower(ev.Tool)
		if strings.Contains(lowerTool, "write_file") || strings.Contains(lowerTool, "edit_file") || strings.Contains(lowerTool, "replace_file") {
			return EventKindFileWrite
		}
		return EventKindToolCall
	case trace.TypeStdout, trace.TypeStderr:
		return EventKindPTYOutput
	default:
		return EventKindToolCall
	}
}

func sanitizeBounded(s string, maxBytes int) string {
	return truncateUTF8(redact.ScrubText(s), maxBytes)
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func collectNonEmpty(parts ...string) []string {
	var out []string
	for _, p := range parts {
		if strings.TrimSpace(p) != "" {
			out = append(out, p)
		}
	}
	return out
}

func countLines(s string) int {
	if s == "" {
		return 0
	}
	n := strings.Count(s, "\n")
	if !strings.HasSuffix(s, "\n") {
		n++
	}
	return n
}
