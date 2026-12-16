package correlate

import (
	"context"
	"fmt"
	"sort"
	"time"
)

// EngineOptions configures the deterministic compound chain correlation engine.
type EngineOptions struct {
	Window          time.Duration
	MaxWindowEvents int
	ExtraDetectors  []ChainDetector
}

// Engine runs deterministic ChainDetectors over normalized EventRecord slices.
type Engine struct {
	window    time.Duration
	maxEvents int
	detectors []ChainDetector
}

// NewEngine constructs a correlation Engine with all 3 built-in detectors registered.
func NewEngine(opts EngineOptions) (*Engine, error) {
	w := opts.Window
	if w == 0 {
		w = DefaultWindow
	}
	if w < 0 || w > MaxAllowedWindow {
		return nil, fmt.Errorf("%w: %s (must be >0 and <=%s)", ErrInvalidWindow, w, MaxAllowedWindow)
	}
	maxEv := opts.MaxWindowEvents
	if maxEv <= 0 {
		maxEv = DefaultMaxEvents
	}

	detectors := []ChainDetector{
		DefenseDowngradeDetector{MaxWindowEvents: maxEv},
		SecretToContextLeakDetector{MaxWindowEvents: maxEv},
		DependencySubstitutionDetector{MaxWindowEvents: maxEv},
	}
	detectors = append(detectors, opts.ExtraDetectors...)

	return &Engine{
		window:    w,
		maxEvents: maxEv,
		detectors: detectors,
	}, nil
}

// Window returns the configured sliding correlation duration.
func (e *Engine) Window() time.Duration {
	return e.window
}

// Analyze normalizes events, runs all registered ChainDetectors deterministically, and
// produces a redacted DebriefReport.
func (e *Engine) Analyze(ctx context.Context, sessionID, tracePath string, events []EventRecord) (*DebriefReport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	fallbackSessionID := sessionID
	reportSessionID := sessionID
	normalized := make([]EventRecord, len(events))
	sourceSet := make(map[string]struct{})
	for i, ev := range events {
		if ev.SessionID == "" && fallbackSessionID != "" {
			ev.SessionID = fallbackSessionID
		}
		norm := NormalizeEventRecord(ev, uint64(i+1))
		normalized[i] = norm
		if norm.Source != "" {
			sourceSet[norm.Source] = struct{}{}
		}
		if reportSessionID == "" && norm.SessionID != "" {
			reportSessionID = norm.SessionID
		}
	}

	sources := make([]string, 0, len(sourceSet))
	for s := range sourceSet {
		sources = append(sources, s)
	}
	sort.Strings(sources)

	findings := make([]ChainFinding, 0)
	for _, d := range e.detectors {
		found, err := d.Detect(ctx, e.window, normalized)
		if err != nil {
			return nil, err
		}
		findings = append(findings, found...)
	}

	sort.SliceStable(findings, func(i, j int) bool {
		if !findings[i].StartedAt.Equal(findings[j].StartedAt) {
			return findings[i].StartedAt.Before(findings[j].StartedAt)
		}
		if findings[i].RuleID != findings[j].RuleID {
			return findings[i].RuleID < findings[j].RuleID
		}
		return findings[i].ChainID < findings[j].ChainID
	})

	return &DebriefReport{
		SchemaVersion: SchemaVersionV1,
		Tool:          "tinmind",
		SessionID:     sanitizeBounded(reportSessionID, 128),
		TracePath:     sanitizeBounded(tracePath, 512),
		EventCount:    len(normalized),
		Sources:       sources,
		WindowSeconds: int64(e.window.Seconds()),
		GeneratedAt:   time.Now().UTC(),
		Findings:      findings,
		Clean:         len(findings) == 0,
	}, nil
}
