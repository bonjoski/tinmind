// Package redact exposes Tinmind's ANSI-safe text/PTY secret scrubbing API for
// downstream portfolio tools that depend on github.com/bonjoski/tinmind/pkg/redact.
package redact

import (
	ire "github.com/bonjoski/tinmind/internal/redact"
)

const (
	// Placeholder replaces detected secrets before any byte is persisted to disk.
	Placeholder = ire.Placeholder

	// DefaultEntropyThreshold sets the >4.2 bits/char Shannon entropy secret threshold.
	DefaultEntropyThreshold = ire.DefaultEntropyThreshold
)

// ScrubText removes all ANSI/control escape sequences, smuggling characters, known
// credential patterns, high-entropy tokens, and caller-supplied extraSecrets.
func ScrubText(input string, extraSecrets ...string) string {
	return ire.ScrubText(input, extraSecrets...)
}

// ScrubTextWithFingerprints scrubs input identically to ScrubText and, when sessionSalt
// is non-empty, returns deduplicated salted HMAC-SHA512 fingerprints for every redacted secret.
func ScrubTextWithFingerprints(input string, sessionSalt []byte, extraSecrets ...string) (string, []string) {
	return ire.ScrubTextWithFingerprints(input, sessionSalt, extraSecrets...)
}

// ScrubPTY preserves benign SGR/cursor escapes via SafeANSI while stripping dangerous
// escape sequences and scrubbing all secrets before bytes touch disk.
func ScrubPTY(input string, extraSecrets ...string) string {
	return ire.ScrubPTY(input, extraSecrets...)
}

// ScrubPTYWithFingerprints scrubs PTY output identically to ScrubPTY and, when sessionSalt
// is non-empty, returns deduplicated salted HMAC-SHA512 fingerprints for every redacted secret.
func ScrubPTYWithFingerprints(input string, sessionSalt []byte, extraSecrets ...string) (string, []string) {
	return ire.ScrubPTYWithFingerprints(input, sessionSalt, extraSecrets...)
}

// StripAllANSI removes all ANSI/control escape sequences from s.
func StripAllANSI(s string) string {
	return ire.StripAllANSI(s)
}

// SafeANSI preserves benign SGR/cursor escapes while stripping dangerous sequences.
func SafeANSI(s string) string {
	return ire.SafeANSI(s)
}

// ShannonEntropy computes the Shannon entropy in bits/char for s.
func ShannonEntropy(s string) float64 {
	return ire.ShannonEntropy(s)
}
