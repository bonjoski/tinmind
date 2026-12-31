package correlate

import (
	"context"
	"errors"
	"time"
)

const (
	// SchemaVersionV1 identifies the DebriefReport JSON schema version.
	SchemaVersionV1 = "1.0.0"

	// DefaultWindow is the default sliding correlation time window.
	DefaultWindow = 15 * time.Minute

	// MaxAllowedWindow bounds the correlation window to prevent unbounded scans.
	MaxAllowedWindow = 24 * time.Hour

	// DefaultMaxEvents is the fallback event-count window when timestamps are absent.
	DefaultMaxEvents = 30

	// MaxSummaryBytes caps normalized EventRecord.Summary length (post-scrubbing).
	MaxSummaryBytes = 256

	// MaxStreamBytes caps external --event-stream JSONL reads at 16 MiB.
	MaxStreamBytes int64 = 16 * 1024 * 1024

	// MaxStreamLineBytes caps a single external JSONL line at 256 KiB.
	MaxStreamLineBytes = 256 * 1024
)

var (
	// ErrInvalidWindow indicates a non-positive or excessive correlation window.
	ErrInvalidWindow = errors.New("invalid correlation window")

	// ErrMalformedStream indicates malformed JSONL in an external event stream.
	ErrMalformedStream = errors.New("malformed event stream")

	// ErrStreamLimit indicates an external event stream exceeded byte or line limits.
	ErrStreamLimit = errors.New("security violation: event stream exceeded size or line limit")
)

// EventKind identifies normalized local session telemetry without naming private tools.
type EventKind string

const (
	EventKindPTYOutput      EventKind = "pty_output"
	EventKindToolCall       EventKind = "tool_call"
	EventKindGuardrailBlock EventKind = "guardrail_block"
	EventKindSecretLease    EventKind = "secret_lease"
	EventKindFileWrite      EventKind = "file_write"
	EventKindGitCommit      EventKind = "git_commit"
)

// EventRecord is the normalized, scrubbed correlation unit across traces, receipts, and JSONL streams.
type EventRecord struct {
	SessionID          string            `json:"session_id"`
	Seq                uint64            `json:"seq"`
	Timestamp          time.Time         `json:"timestamp"`
	Source             string            `json:"source"`
	Kind               EventKind         `json:"kind"`
	Summary            string            `json:"summary"`
	FilePath           string            `json:"file_path,omitempty"`
	SecretFingerprint  string            `json:"secret_fingerprint,omitempty"`
	SecretFingerprints []string          `json:"secret_fingerprints,omitempty"`
	Metadata           map[string]string `json:"metadata,omitempty"`
}

// ChainFinding describes a detected multi-step security bypass or leak pattern.
type ChainFinding struct {
	ChainID     string    `json:"chain_id"`
	RuleID      string    `json:"rule_id"`
	CWE         string    `json:"cwe"`
	Severity    string    `json:"severity"`
	SessionID   string    `json:"session_id"`
	StartedAt   time.Time `json:"started_at"`
	EndedAt     time.Time `json:"ended_at"`
	EvidenceSeq []uint64  `json:"evidence_seq"`
	Files       []string  `json:"files,omitempty"`
	Explanation string    `json:"explanation"`
	Remediation string    `json:"remediation"`
}

// DebriefReport is the redacted JSON and CLI output emitted by `tinmind debrief`.
type DebriefReport struct {
	SchemaVersion string         `json:"schema_version"`
	Tool          string         `json:"tool"`
	SessionID     string         `json:"session_id"`
	TracePath     string         `json:"trace_path,omitempty"`
	EventCount    int            `json:"event_count"`
	Sources       []string       `json:"sources,omitempty"`
	WindowSeconds int64          `json:"window_seconds"`
	GeneratedAt   time.Time      `json:"generated_at"`
	Findings      []ChainFinding `json:"findings"`
	Clean         bool           `json:"clean"`
}

// ChainDetector inspects normalized session events within a sliding window for compound chains.
type ChainDetector interface {
	ID() string
	Detect(ctx context.Context, window time.Duration, events []EventRecord) ([]ChainFinding, error)
}
