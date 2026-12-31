// Package epvp implements PPMS v1 policy manifest emission, schema-driven
// fail-closed EPVP 1.0 policy validation, and BONJOSKI_POLICY_TINMIND
// startup enforcement for Tinmind via github.com/bonjoski/kit/epvp.
package epvp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"sync"

	kitepvp "github.com/bonjoski/kit/epvp"
)

const (
	// ProtocolVersion is the supported EPVP wire protocol version.
	ProtocolVersion = kitepvp.ProtocolVersion
	// ToolName is the canonical Tinmind tool identifier.
	ToolName = "tinmind"
	// PolicyEnvVar is the ambient environment variable carrying the effective policy JSON.
	PolicyEnvVar = "BONJOSKI_POLICY_TINMIND"
	// MaxEnvPolicyBytes caps BONJOSKI_POLICY_TINMIND at 64 KiB.
	MaxEnvPolicyBytes = kitepvp.MaxEnvPolicyBytes
	// MaxRequestBytes caps incoming EPVP stdin envelopes at 64 KiB.
	MaxRequestBytes = kitepvp.MaxRequestBytes
	// MaxArrayItems caps array lengths to prevent resource exhaustion.
	MaxArrayItems = kitepvp.MaxArrayItems
	// MaxStringLen caps individual string values to prevent resource exhaustion.
	MaxStringLen = kitepvp.MaxStringLen
)

// ErrPolicyInvalid is returned when BONJOSKI_POLICY_TINMIND fails fail-closed validation.
var ErrPolicyInvalid = errors.New("epvp: invalid BONJOSKI_POLICY_TINMIND policy")

//go:embed policy.manifest.json
var embeddedManifest []byte

// Request is the EPVP 1.0 validation request envelope.
type Request = kitepvp.Request

// ValidationError describes a single fail-closed policy violation without echoing raw policy values.
type ValidationError = kitepvp.ValidationError

// Response is the EPVP 1.0 validation response envelope.
type Response = kitepvp.Response

// Policy represents the effective runtime policy for Tinmind.
type Policy struct {
	FailClosedRedaction bool     `json:"fail_closed_redaction"`
	MaxTraceBytes       int64    `json:"max_trace_bytes"`
	StripANSIEscape     bool     `json:"strip_ansi_escape"`
	RetentionDays       int      `json:"retention_days"`
	BlockedEnvKeys      []string `json:"blocked_env_keys"`
	AllowExternalExport bool     `json:"allow_external_export"`
}

// DefaultPolicy returns Tinmind's fail-closed PPMS v1 baseline policy.
func DefaultPolicy() Policy {
	return Policy{
		FailClosedRedaction: true,
		MaxTraceBytes:       16777216,
		StripANSIEscape:     true,
		RetentionDays:       30,
		BlockedEnvKeys:      []string{"*_TOKEN", "*_KEY", "*_SECRET"},
		AllowExternalExport: false,
	}
}

var (
	validatorOnce sync.Once
	validatorInst *kitepvp.Validator
)

func validator() *kitepvp.Validator {
	validatorOnce.Do(func() {
		v, err := kitepvp.NewValidator(ToolName, embeddedManifest)
		if err != nil {
			panic("epvp: corrupt embedded policy.manifest.json: " + err.Error())
		}
		validatorInst = v
	})
	return validatorInst
}

// ManifestBytes returns a copy of Tinmind's embedded canonical PPMS v1 manifest.
func ManifestBytes() []byte {
	return validator().ManifestBytes()
}

// LoadFromEnv reads and strictly validates BONJOSKI_POLICY_TINMIND if set.
// When unset, it returns (DefaultPolicy(), false, nil) to preserve zero-config UX.
// When set, malformed, oversized (>64 KiB), or schema-invalid payloads fail closed.
func LoadFromEnv() (Policy, bool, error) {
	raw, ok := os.LookupEnv(PolicyEnvVar)
	return LoadFromEnvValue(raw, ok)
}

// LoadFromEnvValue validates a candidate policy environment value.
func LoadFromEnvValue(raw string, isSet bool) (Policy, bool, error) {
	if !isSet {
		return DefaultPolicy(), false, nil
	}
	pol := DefaultPolicy()
	if _, err := validator().LoadEnvValueInto(raw, true, &pol); err != nil {
		var pe *kitepvp.PolicyError
		if errors.As(err, &pe) && pe.Code == "UNKNOWN_FIELD" {
			return Policy{}, true, fmt.Errorf("%w: field policy (UNKNOWN_FIELD): %s", ErrPolicyInvalid, pe.Message)
		}
		return Policy{}, true, fmt.Errorf("%w: %w", ErrPolicyInvalid, err)
	}
	return pol, true, nil
}

// ValidateReader reads an EPVP 1.0 JSON request from r and validates the Tinmind policy block.
func ValidateReader(r io.Reader) Response {
	resp := Response{ProtocolVersion: ProtocolVersion, Tool: ToolName}
	if r == nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "validation input stream is nil"}}
		return resp
	}
	raw, err := io.ReadAll(io.LimitReader(r, MaxRequestBytes+1))
	if err != nil {
		resp.Errors = []ValidationError{{Field: "$", Code: "READ_ERROR", Message: "failed to read validation request"}}
		return resp
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		resp.Errors = []ValidationError{{Field: "$", Code: "EMPTY_INPUT", Message: "empty validation payload"}}
		return resp
	}
	if len(raw) > MaxRequestBytes {
		resp.Errors = []ValidationError{{Field: "$", Code: "PAYLOAD_TOO_LARGE", Message: fmt.Sprintf("validation payload exceeds %d byte cap", MaxRequestBytes)}}
		return resp
	}
	return ValidateBytes(raw)
}

// ValidateBytes validates a raw JSON EPVP 1.0 request payload.
func ValidateBytes(raw []byte) Response {
	resp := validator().ValidateBytes(raw)
	redactUnknownFieldErrors(resp.Errors)
	if len(resp.Errors) > 0 {
		return resp
	}
	var req Request
	if err := json.Unmarshal(raw, &req); err != nil {
		resp.Errors = append(resp.Errors, ValidationError{Field: "$", Code: "MALFORMED_JSON", Message: "failed to decode validated EPVP request"})
		resp.Valid = false
		return resp
	}
	resp.Warnings = append(resp.Warnings, checkTinmindWarnings(req.Policy)...)
	return resp
}

// ValidatePolicyBlock strictly validates a raw policy JSON object against the embedded PPMS v1 schema.
func ValidatePolicyBlock(rawPolicy []byte) ([]ValidationError, []string) {
	errs, warnings := validator().ValidatePolicyBlock(rawPolicy)
	redactUnknownFieldErrors(errs)
	if len(errs) > 0 {
		return errs, warnings
	}
	warnings = append(warnings, checkTinmindWarnings(rawPolicy)...)
	return errs, warnings
}

func redactUnknownFieldErrors(errs []ValidationError) {
	for i := range errs {
		if errs[i].Code == "UNKNOWN_FIELD" {
			errs[i].Field = "policy"
		}
	}
}

func checkTinmindWarnings(rawPolicy []byte) []string {
	var obj map[string]any
	if err := json.Unmarshal(rawPolicy, &obj); err != nil {
		return nil
	}
	var warnings []string
	if v, ok := obj["fail_closed_redaction"].(bool); ok && !v {
		warnings = append(warnings, "fail_closed_redaction=false weakens pre-disk secret scrubbing")
	}
	if v, ok := obj["strip_ansi_escape"].(bool); ok && !v {
		warnings = append(warnings, "strip_ansi_escape=false permits raw terminal escape replay")
	}
	if v, ok := obj["allow_external_export"].(bool); ok && v {
		warnings = append(warnings, "allow_external_export=true permits exporting trace files outside stdout pipes")
	}
	return warnings
}
