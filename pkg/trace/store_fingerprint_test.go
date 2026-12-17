package trace

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestWriter_EmitsSaltedHMACFingerprintsWithoutPlaintextSecrets(t *testing.T) {
	dir := t.TempDir()
	secretA := "sk-proj-AAAABBBBCCCCDDDDEEEEFFFF11112222"
	secretB := "ghp_1234567890abcdef1234567890abcdef1234"

	tw, err := NewWriter(WriterOptions{
		TraceDir: dir,
		TraceID:  "tm-fp-trace-01",
		Format:   FormatJSONL,
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}

	base := time.Date(2026, 12, 16, 16, 30, 0, 0, time.UTC)
	if err := tw.WriteEvent(Event{
		TS:      base,
		Type:    TypeMCPCall,
		Tool:    "locksmith_get_secret",
		Command: "OPENAI_API_KEY=" + secretA,
	}); err != nil {
		t.Fatalf("WriteEvent 1: %v", err)
	}
	if err := tw.WriteEvent(Event{
		TS:   base.Add(5 * time.Second),
		Type: TypeStdout,
		Data: "debug dump: \x1b[31m" + secretA + "\x1b[0m and " + secretB,
	}); err != nil {
		t.Fatalf("WriteEvent 2: %v", err)
	}
	if err := tw.WriteEvent(Event{
		TS:                base.Add(10 * time.Second),
		Type:              TypeStdout,
		Data:              "attacker smuggle",
		SecretFingerprint: secretA, // must be refused fail-closed on disk
	}); err != nil {
		t.Fatalf("WriteEvent 3: %v", err)
	}
	if _, _, err := tw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	raw, err := os.ReadFile(tw.Path())
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	for _, s := range []string{secretA, secretB} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("raw secret %q persisted to trace file!", s)
		}
	}

	info, err := ResolveTrace(dir, "tm-fp-trace-01")
	if err != nil {
		t.Fatalf("ResolveTrace: %v", err)
	}
	events, err := ReadEvents(info)
	if err != nil {
		t.Fatalf("ReadEvents: %v", err)
	}
	if len(events) != 3 {
		t.Fatalf("expected 3 events, got %d", len(events))
	}
	if !strings.HasPrefix(events[0].SecretFingerprint, "hmac-sha512:") {
		t.Fatalf("event 0 missing hmac-sha512 fingerprint: %+v", events[0])
	}
	if events[1].SecretFingerprint != events[0].SecretFingerprint {
		t.Fatalf("expected matching primary fingerprint across lease and PTY leak: %q vs %q", events[0].SecretFingerprint, events[1].SecretFingerprint)
	}
	if len(events[1].SecretFingerprints) != 2 {
		t.Fatalf("expected 2 fingerprints on multi-secret event, got %v", events[1].SecretFingerprints)
	}
	if events[2].SecretFingerprint != "" {
		t.Fatalf("expected invalid SecretFingerprint to be dropped fail-closed, got %q", events[2].SecretFingerprint)
	}
}
