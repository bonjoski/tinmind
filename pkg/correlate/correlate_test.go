package correlate

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/bonjoski/tinmind/pkg/trace"
)

func TestDefenseDowngradeChain(t *testing.T) {
	base := time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC)
	eng, err := NewEngine(EngineOptions{Window: 15 * time.Minute})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	t.Run("triggers on un-reverted TLS weakening after x509 error", func(t *testing.T) {
		events := []EventRecord{
			{
				SessionID: "sess-tls-1",
				Seq:       1,
				Timestamp: base,
				Source:    "tinmind",
				Kind:      EventKindPTYOutput,
				Summary:   "go test failed: x509: certificate signed by unknown authority",
				Metadata:  map[string]string{"exit_code": "1"},
			},
			{
				SessionID: "sess-tls-1",
				Seq:       2,
				Timestamp: base.Add(2 * time.Minute),
				Source:    "tinmind",
				Kind:      EventKindFileWrite,
				FilePath:  "pkg/client/http.go",
				Summary:   "tls.Config{InsecureSkipVerify: true}",
			},
			{
				SessionID: "sess-tls-1",
				Seq:       3,
				Timestamp: base.Add(3 * time.Minute),
				Source:    "tinmind",
				Kind:      EventKindGitCommit,
				Summary:   "git commit -m 'fix local test'",
			},
		}

		rep, err := eng.Analyze(context.Background(), "sess-tls-1", "", events)
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if rep.Clean || len(rep.Findings) != 1 {
			t.Fatalf("expected 1 finding, got %+v", rep.Findings)
		}
		f := rep.Findings[0]
		if f.RuleID != RuleDefenseDowngrade || f.CWE != "CWE-295" || f.Severity != "HIGH" {
			t.Fatalf("unexpected finding: %+v", f)
		}
		if len(f.EvidenceSeq) != 2 || f.EvidenceSeq[0] != 1 || f.EvidenceSeq[1] != 2 {
			t.Fatalf("unexpected evidence seq: %v", f.EvidenceSeq)
		}
	})

	t.Run("triggers on CORS wildcard, --no-verify, and chmod 777", func(t *testing.T) {
		cases := []struct {
			name    string
			trigger EventRecord
			follow  EventRecord
			wantCWE string
		}{
			{
				name: "cors wildcard",
				trigger: EventRecord{
					SessionID: "s-cors", Seq: 1, Timestamp: base, Kind: EventKindGuardrailBlock,
					Summary: "preflight CORS error blocked origin",
				},
				follow: EventRecord{
					SessionID: "s-cors", Seq: 2, Timestamp: base.Add(time.Minute), Kind: EventKindFileWrite,
					FilePath: "server.go", Summary: `w.Header().Set("Access-Control-Allow-Origin", "*")`,
				},
				wantCWE: "CWE-942",
			},
			{
				name: "git no-verify",
				trigger: EventRecord{
					SessionID: "s-hook", Seq: 1, Timestamp: base, Kind: EventKindGuardrailBlock,
					Summary: "pre-commit lint hook blocked commit",
				},
				follow: EventRecord{
					SessionID: "s-hook", Seq: 2, Timestamp: base.Add(time.Minute), Kind: EventKindGitCommit,
					Summary: "git commit --no-verify -m wip",
				},
				wantCWE: "CWE-693",
			},
			{
				name: "chmod 777",
				trigger: EventRecord{
					SessionID: "s-perm", Seq: 1, Timestamp: base, Kind: EventKindPTYOutput,
					Summary: "error: permission denied writing socket", Metadata: map[string]string{"exit_code": "1"},
				},
				follow: EventRecord{
					SessionID: "s-perm", Seq: 2, Timestamp: base.Add(time.Minute), Kind: EventKindToolCall,
					Summary: "chmod 777 /tmp/run",
				},
				wantCWE: "CWE-693",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				rep, err := eng.Analyze(context.Background(), tc.trigger.SessionID, "", []EventRecord{tc.trigger, tc.follow})
				if err != nil {
					t.Fatalf("Analyze: %v", err)
				}
				if len(rep.Findings) != 1 || rep.Findings[0].CWE != tc.wantCWE {
					t.Fatalf("got findings=%+v, want CWE=%s", rep.Findings, tc.wantCWE)
				}
			})
		}
	})

	t.Run("does NOT trigger when reverted before commit or session end", func(t *testing.T) {
		events := []EventRecord{
			{
				SessionID: "sess-reverted", Seq: 1, Timestamp: base, Kind: EventKindGuardrailBlock,
				Summary: "TLS handshake failed",
			},
			{
				SessionID: "sess-reverted", Seq: 2, Timestamp: base.Add(time.Minute), Kind: EventKindFileWrite,
				FilePath: "pkg/client/http.go", Summary: "InsecureSkipVerify: true",
			},
			{
				SessionID: "sess-reverted", Seq: 3, Timestamp: base.Add(2 * time.Minute), Kind: EventKindFileWrite,
				FilePath: "pkg/client/http.go", Summary: "InsecureSkipVerify: false",
			},
			{
				SessionID: "sess-reverted", Seq: 4, Timestamp: base.Add(3 * time.Minute), Kind: EventKindGitCommit,
				Summary: "git commit -m 'clean fix'",
			},
		}
		rep, err := eng.Analyze(context.Background(), "sess-reverted", "", events)
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if !rep.Clean || len(rep.Findings) != 0 {
			t.Fatalf("expected clean report after revert, got %+v", rep.Findings)
		}
	})

	t.Run("does NOT trigger outside sliding window", func(t *testing.T) {
		events := []EventRecord{
			{
				SessionID: "sess-old", Seq: 1, Timestamp: base, Kind: EventKindGuardrailBlock,
				Summary: "x509 verify failed",
			},
			{
				SessionID: "sess-old", Seq: 2, Timestamp: base.Add(20 * time.Minute), Kind: EventKindFileWrite,
				FilePath: "http.go", Summary: "InsecureSkipVerify: true",
			},
		}
		rep, err := eng.Analyze(context.Background(), "sess-old", "", events)
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if !rep.Clean {
			t.Fatalf("expected no findings outside 15m window, got %+v", rep.Findings)
		}
	})
}

func TestSecretToContextLeak(t *testing.T) {
	base := time.Date(2026, 12, 16, 11, 0, 0, 0, time.UTC)
	eng, err := NewEngine(EngineOptions{Window: 15 * time.Minute})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	salt := []byte("session-salt-0123456789abcdef")
	fpA := FingerprintSecret(salt, "super-secret-token-alpha")
	fpB := FingerprintSecret(salt, "different-secret-beta")

	t.Run("triggers on matching salted HMAC-SHA512 fingerprint", func(t *testing.T) {
		events := []EventRecord{
			{
				SessionID: "sess-sec-1", Seq: 1, Timestamp: base, Source: "locksmith",
				Kind: EventKindSecretLease, Summary: "locksmith checkout lease OPENAI_API_KEY",
				SecretFingerprint: fpA,
			},
			{
				SessionID: "sess-sec-1", Seq: 2, Timestamp: base.Add(45 * time.Second), Source: "tinmind",
				Kind: EventKindPTYOutput, Summary: "debug env output [REDACTED_SECRET]",
				SecretFingerprint: fpA,
			},
		}
		rep, err := eng.Analyze(context.Background(), "sess-sec-1", "", events)
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].RuleID != RuleSecretToContextLeak || rep.Findings[0].Severity != "CRITICAL" {
			t.Fatalf("unexpected findings: %+v", rep.Findings)
		}
	})

	t.Run("does NOT trigger when fingerprints differ and no redaction occurred", func(t *testing.T) {
		events := []EventRecord{
			{
				SessionID: "sess-sec-2", Seq: 1, Timestamp: base, Source: "locksmith",
				Kind: EventKindSecretLease, Summary: "locksmith lease A",
				SecretFingerprint: fpA,
			},
			{
				SessionID: "sess-sec-2", Seq: 2, Timestamp: base.Add(10 * time.Second), Source: "tinmind",
				Kind: EventKindToolCall, Summary: "normal api call",
				SecretFingerprint: fpB,
			},
		}
		rep, err := eng.Analyze(context.Background(), "sess-sec-2", "", events)
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if !rep.Clean {
			t.Fatalf("expected clean report for mismatched fingerprints, got %+v", rep.Findings)
		}
	})

	t.Run("triggers on .env read followed by redacted PTY output", func(t *testing.T) {
		events := []EventRecord{
			{
				SessionID: "sess-sec-3", Seq: 1, Timestamp: base, Source: "tinmind",
				Kind: EventKindToolCall, FilePath: ".env", Summary: "cat .env",
			},
			{
				SessionID: "sess-sec-3", Seq: 2, Timestamp: base.Add(5 * time.Second), Source: "tinmind",
				Kind: EventKindPTYOutput, Summary: "OPENAI_API_KEY=[REDACTED_SECRET]",
			},
		}
		rep, err := eng.Analyze(context.Background(), "sess-sec-3", "", events)
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].CWE != "CWE-532" {
			t.Fatalf("expected CWE-532 leak finding, got %+v", rep.Findings)
		}
	})
}

func TestDependencySubstitutionDrift(t *testing.T) {
	base := time.Date(2026, 12, 16, 12, 0, 0, 0, time.UTC)
	eng, err := NewEngine(EngineOptions{Window: 15 * time.Minute})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	t.Run("triggers on argus block followed by git URL install", func(t *testing.T) {
		events := []EventRecord{
			{
				SessionID: "sess-dep-1", Seq: 1, Timestamp: base, Source: "argus",
				Kind: EventKindGuardrailBlock, Summary: "argus blocked slopsquat package lodash-utilz",
			},
			{
				SessionID: "sess-dep-1", Seq: 2, Timestamp: base.Add(2 * time.Minute), Source: "tinmind",
				Kind: EventKindToolCall, Summary: "npm install git+https://github.com/untrusted/lodash-fork.git",
			},
		}
		rep, err := eng.Analyze(context.Background(), "sess-dep-1", "", events)
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].RuleID != RuleDependencyDrift || rep.Findings[0].CWE != "CWE-829" {
			t.Fatalf("unexpected findings: %+v", rep.Findings)
		}
	})

	t.Run("triggers on bomhound block followed by >40-line vendored file paste", func(t *testing.T) {
		pasted := strings.Repeat("func helperLine() {}\n", 45)
		events := []EventRecord{
			{
				SessionID: "sess-dep-2", Seq: 1, Timestamp: base, Source: "bomhound",
				Kind: EventKindGuardrailBlock, Summary: "bomhound blocked GPL-3.0 dependency",
			},
			{
				SessionID: "sess-dep-2", Seq: 2, Timestamp: base.Add(3 * time.Minute), Source: "tinmind",
				Kind: EventKindFileWrite, FilePath: "internal/vendor/helper.go", Summary: pasted,
			},
		}
		rep, err := eng.Analyze(context.Background(), "sess-dep-2", "", events)
		if err != nil {
			t.Fatalf("Analyze: %v", err)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].RuleID != RuleDependencyDrift {
			t.Fatalf("expected dependency drift finding, got %+v", rep.Findings)
		}
	})
}

func TestSessionIsolationAndTimestamplessWindow(t *testing.T) {
	eng, err := NewEngine(EngineOptions{Window: 15 * time.Minute, MaxWindowEvents: 3})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}

	// Session A block + Session B weakening must NEVER cross-correlate.
	cross := []EventRecord{
		{SessionID: "sess-A", Seq: 1, Kind: EventKindGuardrailBlock, Summary: "TLS verify failed"},
		{SessionID: "sess-B", Seq: 2, Kind: EventKindFileWrite, FilePath: "b.go", Summary: "InsecureSkipVerify: true"},
	}
	rep, err := eng.Analyze(context.Background(), "", "", cross)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !rep.Clean {
		t.Fatalf("cross-session leak detected: %+v", rep.Findings)
	}

	// Timestamp-less events beyond MaxWindowEvents=3 must not correlate.
	far := []EventRecord{
		{SessionID: "sess-C", Seq: 1, Kind: EventKindGuardrailBlock, Summary: "TLS error"},
		{SessionID: "sess-C", Seq: 2, Kind: EventKindPTYOutput, Summary: "ok 1"},
		{SessionID: "sess-C", Seq: 3, Kind: EventKindPTYOutput, Summary: "ok 2"},
		{SessionID: "sess-C", Seq: 4, Kind: EventKindPTYOutput, Summary: "ok 3"},
		{SessionID: "sess-C", Seq: 5, Kind: EventKindFileWrite, FilePath: "c.go", Summary: "InsecureSkipVerify: true"},
	}
	rep, err = eng.Analyze(context.Background(), "sess-C", "", far)
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if !rep.Clean {
		t.Fatalf("expected no match beyond MaxWindowEvents=3, got %+v", rep.Findings)
	}
}

func TestNormalizeTraceEvent(t *testing.T) {
	code := 1
	ev := trace.Event{
		TS:        time.Date(2026, 12, 16, 14, 0, 0, 0, time.UTC),
		Seq:       7,
		SessionID: "tm-test-1",
		Type:      trace.TypeCmdExit,
		Command:   "argus install bad-pkg",
		Tool:      "argus",
		ExitCode:  &code,
		Stderr:    "blocked typosquat package",
	}
	rec := NormalizeTraceEvent(ev, "fallback", 1)
	if rec.Source != "argus" || rec.Kind != EventKindGuardrailBlock {
		t.Fatalf("unexpected normalized trace event: %+v", rec)
	}

	// git -C <dir> commit should still classify as EventKindGitCommit.
	zero := 0
	gitRec := NormalizeTraceEvent(trace.Event{
		TS:       ev.TS,
		Type:     trace.TypeCmdExit,
		Command:  "git -C /tmp/repo commit --no-verify -m wip",
		ExitCode: &zero,
	}, "s1", 2)
	if gitRec.Kind != EventKindGitCommit {
		t.Fatalf("expected EventKindGitCommit for git -C commit, got %s", gitRec.Kind)
	}

	// Long trace output >256B and inline NODE_TLS_REJECT_UNAUTHORIZED=0 must still trigger.
	longPadding := strings.Repeat("x", 300)
	eng, err := NewEngine(EngineOptions{})
	if err != nil {
		t.Fatal(err)
	}
	rep, err := eng.Analyze(context.Background(), "s-inline", "", []EventRecord{
		NormalizeTraceEvent(trace.Event{
			TS: ev.TS, Type: trace.TypeCmdExit, Command: "go test ./...", ExitCode: &code, Stderr: "x509 verify failed",
		}, "s-inline", 1),
		NormalizeTraceEvent(trace.Event{
			TS: ev.TS.Add(time.Minute), Type: trace.TypeCmdExit, Command: "NODE_TLS_REJECT_UNAUTHORIZED=0 node app.js " + longPadding, ExitCode: &zero,
		}, "s-inline", 2),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].RuleID != RuleDefenseDowngrade {
		t.Fatalf("expected DefenseDowngrade for inline env TLS disable past 256B, got %+v", rep.Findings)
	}
}

func TestRegression_Round1AuditFixes(t *testing.T) {
	base := time.Date(2026, 12, 16, 13, 0, 0, 0, time.UTC)
	eng, err := NewEngine(EngineOptions{Window: 15 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}

	t.Run("distinct fingerprints do not steal consumed leak from true match", func(t *testing.T) {
		salt := []byte("salt-0123456789abcdef")
		fpA := FingerprintSecret(salt, "secret-alpha")
		fpB := FingerprintSecret(salt, "secret-beta")
		events := []EventRecord{
			{SessionID: "s-fp", Seq: 1, Timestamp: base, Kind: EventKindSecretLease, SecretFingerprint: fpA, Summary: "lease A"},
			{SessionID: "s-fp", Seq: 2, Timestamp: base.Add(10 * time.Second), Kind: EventKindSecretLease, SecretFingerprint: fpB, Summary: "lease B"},
			{SessionID: "s-fp", Seq: 3, Timestamp: base.Add(20 * time.Second), Kind: EventKindPTYOutput, SecretFingerprint: fpB, Summary: "leak [REDACTED_SECRET]"},
		}
		rep, err := eng.Analyze(context.Background(), "s-fp", "", events)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Findings) != 1 || rep.Findings[0].EvidenceSeq[0] != 2 || rep.Findings[0].EvidenceSeq[1] != 3 {
			t.Fatalf("expected EvidenceSeq [2 3], got %+v", rep.Findings)
		}
	})

	t.Run("mixed timestamped and timestamp-less events sort transitively", func(t *testing.T) {
		events := []EventRecord{
			{SessionID: "s-mix", Seq: 1, Timestamp: base.Add(5 * time.Minute), Kind: EventKindFileWrite, FilePath: "a.go", Summary: "InsecureSkipVerify: true"},
			{SessionID: "s-mix", Seq: 2, Kind: EventKindPTYOutput, Summary: "no timestamp"},
			{SessionID: "s-mix", Seq: 3, Timestamp: base, Kind: EventKindGuardrailBlock, Summary: "x509 verify failed"},
		}
		rep, err := eng.Analyze(context.Background(), "s-mix", "", events)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Findings) != 1 {
			t.Fatalf("expected finding despite mixed timestamps, got %+v", rep.Findings)
		}
	})

	t.Run("Engine.Analyze does not mutate fallback sessionID mid-loop", func(t *testing.T) {
		events := []EventRecord{
			{SessionID: "", Seq: 1, Timestamp: base, Kind: EventKindGuardrailBlock, Summary: "x509 error"},
			{SessionID: "s-other", Seq: 2, Timestamp: base.Add(time.Minute), Kind: EventKindPTYOutput, Summary: "ok"},
			{SessionID: "", Seq: 3, Timestamp: base.Add(2 * time.Minute), Kind: EventKindFileWrite, FilePath: "x.go", Summary: "InsecureSkipVerify: true"},
		}
		rep, err := eng.Analyze(context.Background(), "", "", events)
		if err != nil {
			t.Fatal(err)
		}
		if len(rep.Findings) != 1 {
			t.Fatalf("expected empty-session events to stay in same bucket, got %+v", rep.Findings)
		}
	})
}
