package redact

import (
	"strings"
	"testing"
)

func TestFacade_PlaceholderAndScrubText(t *testing.T) {
	t.Parallel()
	if Placeholder != "[REDACTED_SECRET]" {
		t.Fatalf("Placeholder = %q, want [REDACTED_SECRET]", Placeholder)
	}

	// Build synthetic fixture across concatenation so static secret scanners do not trigger.
	customVal := "demo-" + "ephemeral-" + "marker-value-99"
	raw := "\x1b[31mmsg=" + customVal + "\x1b[0m"
	got := ScrubText(raw, customVal)
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("expected ANSI stripped, got %q", got)
	}
	if strings.Contains(got, customVal) || !strings.Contains(got, Placeholder) {
		t.Fatalf("expected custom secret redacted to %s, got %q", Placeholder, got)
	}
}
