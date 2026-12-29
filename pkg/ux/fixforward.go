package ux

import (
	"io"

	kitux "github.com/bonjoski/kit/ux"
)

// Exit codes aligned with UB-CLI-v2 / UB-MCP-v1 conventions.
const (
	ExitOK          = 0
	ExitGeneralErr  = 1
	ExitUsageErr    = 2
	ExitPolicyDeny  = 10
	ExitNotFound    = 11
	ExitSecurityErr = 126
)

// FixForwardError enforces the UB-CLI-v2 "Teach, Don't Scold" error contract via github.com/bonjoski/kit/ux.
type FixForwardError struct {
	Tool           string   `json:"tool"`
	Code           string   `json:"code"`
	Summary        string   `json:"summary"`
	RemediationCmd string   `json:"remediation_cmd"`
	WhyOneLiner    string   `json:"why"`
	DeepWhy        string   `json:"deep_why,omitempty"`
	References     []string `json:"references,omitempty"`
	ExitCode       int      `json:"exit_code"`
}

func (e *FixForwardError) Error() string {
	if e == nil {
		return ""
	}
	return SanitizeSingleLine(e.Summary)
}

// Render delegates ANSI/control/bidi-safe rendering to github.com/bonjoski/kit/ux,
// defaulting empty Tool to "tinmind".
func (e *FixForwardError) Render(w io.Writer, asJSON bool, showWhy bool) error {
	if e == nil {
		return nil
	}
	tool := e.Tool
	if SanitizeSingleLine(tool) == "" {
		tool = "tinmind"
	}
	ke := kitux.FixForwardError{
		Tool:           tool,
		Code:           e.Code,
		Summary:        e.Summary,
		RemediationCmd: e.RemediationCmd,
		WhyOneLiner:    e.WhyOneLiner,
		DeepWhy:        e.DeepWhy,
		References:     e.References,
		ExitCode:       e.ExitCode,
	}
	return ke.Render(w, asJSON, showWhy)
}

// ValidateRemediationToken restricts tokens interpolated into RemediationCmd.
func ValidateRemediationToken(token string) bool {
	return kitux.ValidateRemediationToken(token)
}

// SanitizeSingleLine strips terminal escape sequences and flattens newlines/tabs into spaces.
func SanitizeSingleLine(s string) string {
	return kitux.SanitizeSingleLine(s)
}

// SanitizeTerminalText strips ESC, CSI, OSC, DCS/SOS/PM/APC, C0/C1 controls, DEL, and Unicode bidi overrides.
func SanitizeTerminalText(s string) string {
	return kitux.SanitizeTerminalText(s)
}
