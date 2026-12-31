package correlate

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/base64"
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

	"github.com/bonjoski/tinmind/internal/receipt"
	"github.com/bonjoski/tinmind/internal/redact"
	"github.com/bonjoski/tinmind/pkg/trace"
)

// FingerprintSecret computes a salted HMAC-SHA512 16-byte fingerprint prefix for secret
// correlation without ever persisting raw secret material.
func FingerprintSecret(sessionSalt []byte, secret string) string {
	return redact.FingerprintSecret(sessionSalt, secret)
}

// NormalizeEventRecord sanitizes an EventRecord: strips ANSI/Bidi sequences, scrubs secrets,
// validates secret fingerprints fail-closed, and bounds Summary to <=256 bytes.
func NormalizeEventRecord(ev EventRecord, fallbackSeq uint64) EventRecord {
	return NormalizeEventRecordWithSalt(ev, fallbackSeq, nil)
}

// NormalizeEventRecordWithSalt sanitizes an EventRecord like NormalizeEventRecord and, when
// sessionSalt is non-empty, computes salted HMAC-SHA512 fingerprints for any newly scrubbed
// secrets before discarding raw secret material.
func NormalizeEventRecordWithSalt(ev EventRecord, fallbackSeq uint64, sessionSalt []byte) EventRecord {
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

	meta, redactionTriggered := normalizeMetadata(ev.Metadata, sessionSalt, addFP)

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

	scrubbedSummary, sumRedacted := scrubWithMarkers(rawSummary, sessionSalt, addFP)
	if sumRedacted {
		redactionTriggered = true
	}
	ev.Summary = truncateUTF8(scrubbedSummary, MaxSummaryBytes)

	if normalizeEventFingerprints(ev.SecretFingerprint, ev.SecretFingerprints, addFP) {
		redactionTriggered = true
	}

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

	if redactionTriggered {
		if meta == nil {
			meta = make(map[string]string)
		}
		meta["redacted"] = "true"
	}

	ev.Metadata = meta
	return ev
}

func normalizeMetadata(raw map[string]string, sessionSalt []byte, addFP func(string)) (map[string]string, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	meta := make(map[string]string, len(raw))
	redactionTriggered := false
	for k, v := range raw {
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
		scrubbed, fieldFPs := redact.ScrubTextWithFingerprints(v, sessionSalt)
		if scrubbed != stripped || strings.Contains(scrubbed, redact.Placeholder) {
			redactionTriggered = true
		}
		for _, fp := range fieldFPs {
			addFP(fp)
		}
		meta[ck] = truncateUTF8(scrubbed, 2048)
	}
	return meta, redactionTriggered
}

func scrubWithMarkers(raw string, sessionSalt []byte, addFP func(string)) (string, bool) {
	stripped := redact.StripAllANSI(raw)
	scrubbed, fps := redact.ScrubTextWithFingerprints(raw, sessionSalt)
	redacted := scrubbed != stripped ||
		strings.Contains(scrubbed, redact.Placeholder) ||
		strings.Contains(scrubbed, "[LOCKSMITH_SLICE_") ||
		strings.Contains(scrubbed, "[SECRET_REF_")
	for _, fp := range fps {
		addFP(fp)
	}
	return scrubbed, redacted
}

func normalizeEventFingerprints(primary string, extra []string, addFP func(string)) bool {
	redacted := false
	if strings.TrimSpace(primary) != "" {
		if norm, ok := redact.NormalizeFingerprint(primary); ok {
			addFP(norm)
		} else {
			// Refuse potential plaintext secret smuggled in SecretFingerprint fail-closed.
			redacted = true
		}
	}
	for _, rawFP := range extra {
		if strings.TrimSpace(rawFP) == "" {
			continue
		}
		if norm, ok := redact.NormalizeFingerprint(rawFP); ok {
			addFP(norm)
		} else {
			redacted = true
		}
	}
	return redacted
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
		SessionID:          sessID,
		Seq:                seq,
		Timestamp:          ev.TS.UTC(),
		Source:             source,
		Kind:               kind,
		Summary:            rawJoined,
		SecretFingerprint:  ev.SecretFingerprint,
		SecretFingerprints: ev.SecretFingerprints,
		Metadata:           meta,
	}
	return NormalizeEventRecord(rec, seq)
}

// ReadEventStream reads a generic JSONL EventRecord stream inside os.OpenRoot with
// O_NOFOLLOW + O_NONBLOCK, strict Lstat non-symlink checks, regular-file and safe-mode
// enforcement, 16 MiB cap, and 256 KiB line cap.
func ReadEventStream(streamPath string, maxBytes int64) ([]EventRecord, error) {
	return ReadEventStreamWithSalt(streamPath, maxBytes, nil)
}

// ReadEventStreamWithSalt reads a generic JSONL EventRecord stream like ReadEventStream,
// using caller-supplied sessionSalt (or an ephemeral 32B salt if empty) so multiple streams
// in the same debrief share consistent salted HMAC-SHA512 secret fingerprints.
func ReadEventStreamWithSalt(streamPath string, maxBytes int64, sessionSalt []byte) ([]EventRecord, error) {
	if strings.TrimSpace(streamPath) == "" {
		return nil, fmt.Errorf("%w: empty stream path", ErrMalformedStream)
	}
	if maxBytes <= 0 || maxBytes > MaxStreamBytes {
		maxBytes = MaxStreamBytes
	}

	root, f, _, err := openConfinedRegularFile(streamPath, maxBytes)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
		_ = root.Close()
	}()

	return parseEventStreamReaderWithSalt(f, maxBytes, sessionSalt)
}

// ParseEventStreamReader parses bounded JSONL EventRecord lines from r fail-closed.
func ParseEventStreamReader(r io.Reader, maxBytes int64) ([]EventRecord, error) {
	return parseEventStreamReaderWithSalt(r, maxBytes, nil)
}

func parseEventStreamReaderWithSalt(r io.Reader, maxBytes int64, sessionSalt []byte) ([]EventRecord, error) {
	if maxBytes <= 0 || maxBytes > MaxStreamBytes {
		maxBytes = MaxStreamBytes
	}
	streamSalt := sessionSalt
	if len(streamSalt) == 0 {
		ephemeral := make([]byte, 32)
		if _, err := rand.Read(ephemeral); err != nil {
			return nil, fmt.Errorf("generate stream fingerprint salt: %w", err)
		}
		defer clear(ephemeral)
		streamSalt = ephemeral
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
			out = append(out, NormalizeEventRecordWithSalt(ev, lineNum, streamSalt))
		}
		if errors.Is(err, io.EOF) {
			break
		}
	}
	return out, nil
}

// LoadReceiptEvents reads a BLPR-v1 DSSE receipt safely inside os.OpenRoot with O_NOFOLLOW
// and converts any non-allow verdict into a normalized EventRecord for correlation.
func LoadReceiptEvents(receiptPath, fallbackSessionID string) ([]EventRecord, error) {
	if strings.TrimSpace(receiptPath) == "" {
		return nil, nil
	}
	const maxReceiptBytes int64 = 2 * 1024 * 1024
	root, f, _, err := openConfinedRegularFile(receiptPath, maxReceiptBytes)
	if err != nil {
		return nil, err
	}
	defer func() {
		_ = f.Close()
		_ = root.Close()
	}()

	raw, err := io.ReadAll(io.LimitReader(f, maxReceiptBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxReceiptBytes {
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

func openConfinedRegularFile(targetPath string, maxBytes int64) (*os.Root, *os.File, os.FileInfo, error) {
	absPath, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("%w: %v", ErrMalformedStream, err)
	}
	parent := filepath.Dir(absPath)
	base := filepath.Base(absPath)

	pfi, err := os.Lstat(parent)
	if err != nil {
		return nil, nil, nil, err
	}
	if pfi.Mode()&os.ModeSymlink != 0 {
		return nil, nil, nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, parent)
	}
	if !pfi.IsDir() {
		return nil, nil, nil, fmt.Errorf("%w: %s is not a directory", trace.ErrUnsafeTraceDir, parent)
	}

	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, nil, nil, err
	}

	fi, err := root.Lstat(base)
	if err != nil {
		_ = root.Close()
		return nil, nil, nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		_ = root.Close()
		return nil, nil, nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, absPath)
	}
	if !fi.Mode().IsRegular() {
		_ = root.Close()
		return nil, nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrMalformedStream, absPath)
	}

	f, err := openRootFileNoFollow(root, base)
	if err != nil {
		_ = root.Close()
		return nil, nil, nil, err
	}

	sfi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, nil, err
	}
	if !sfi.Mode().IsRegular() {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, nil, fmt.Errorf("%w: %s is not a regular file", ErrMalformedStream, absPath)
	}
	if err := verifySafeStreamFileMode(sfi, absPath); err != nil {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, nil, err
	}
	if maxBytes > 0 && sfi.Size() > maxBytes {
		_ = f.Close()
		_ = root.Close()
		return nil, nil, nil, fmt.Errorf("%w (file size %d exceeds limit %d bytes)", ErrStreamLimit, sfi.Size(), maxBytes)
	}
	return root, f, sfi, nil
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
