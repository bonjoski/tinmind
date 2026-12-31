package cli

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/tinmind/internal/epvp"
	"github.com/bonjoski/tinmind/internal/ux"
)

func TestCLI_PolicyManifestAndValidate(t *testing.T) {
	t.Run("manifest emits valid PPMS v1 JSON", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"policy", "manifest", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("expected exit 0, got %d (stderr=%s)", code, stderr.String())
		}
		var doc map[string]any
		if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
			t.Fatalf("invalid manifest JSON: %v", err)
		}
		if doc["tool"] != "tinmind" || doc["manifest_version"] != "1.0" || doc["epvp_version"] != "1.0" {
			t.Fatalf("unexpected manifest header: %+v", doc)
		}
	})

	t.Run("validate accepts valid stdin payload", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"tinmind","policy":{"fail_closed_redaction":true,"strip_ansi_escape":true,"retention_days":14}}`)
		code := run([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("expected exit 0, got %d (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || !resp.Valid {
			t.Fatalf("expected valid EPVP response, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate fails closed on invalid policy", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		in := strings.NewReader(`{"protocol_version":"1.0","tool":"tinmind","policy":{"fail_closed_redaction":true,"strip_ansi_escape":true,"retention_days":999}}`)
		code := run([]string{"policy", "validate", "--stdin"}, in, &stdout, &stderr)
		if code != ux.ExitGeneralErr {
			t.Fatalf("expected exit 1, got %d", code)
		}
		var resp epvp.Response
		if err := json.Unmarshal(stdout.Bytes(), &resp); err != nil || resp.Valid || len(resp.Errors) == 0 {
			t.Fatalf("expected invalid EPVP response with errors, got err=%v resp=%+v", err, resp)
		}
	})

	t.Run("validate rejects missing --stdin or positional argv smuggling", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"policy", "validate", `{"policy":{}}`}, strings.NewReader(""), &stdout, &stderr)
		if code != ux.ExitUsageErr {
			t.Fatalf("expected exit 2 (usage), got %d", code)
		}
	})
}

func TestCLI_StartupPolicyFailClosedAndEnforcement(t *testing.T) {
	t.Run("malformed BONJOSKI_POLICY_TINMIND fails closed at startup", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_TINMIND", `{"fail_closed_redaction":true,"strip_ansi_escape":true,"evil":1}`)
		var stdout, stderr bytes.Buffer
		code := run([]string{"list", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected ExitPolicyDeny (%d), got %d (stderr=%q)", ux.ExitPolicyDeny, code, stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil || ff.Code != "TINMIND_POLICY_INVALID" {
			t.Fatalf("expected TINMIND_POLICY_INVALID FixForwardError, got err=%v body=%q", err, stderr.String())
		}
	})

	t.Run("oversized BONJOSKI_POLICY_TINMIND fails closed at startup", func(t *testing.T) {
		t.Setenv("BONJOSKI_POLICY_TINMIND", strings.Repeat("a", epvp.MaxEnvPolicyBytes+16))
		var stdout, stderr bytes.Buffer
		code := run([]string{"version", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected ExitPolicyDeny (%d), got %d (stderr=%q)", ux.ExitPolicyDeny, code, stderr.String())
		}
	})

	t.Run("policy blocks --unsafe-raw-tty and external export and strips blocked_env_keys", func(t *testing.T) {
		dir := t.TempDir()
		t.Setenv("TEST_POLICY_SECRET", "super-secret-value-12345")
		t.Setenv("BONJOSKI_POLICY_TINMIND", `{"fail_closed_redaction":true,"strip_ansi_escape":true,"allow_external_export":false,"blocked_env_keys":["TEST_POLICY_*"]}`)

		// Record child env: blocked_env_keys strips TEST_POLICY_SECRET from child env.
		var stdout, stderr bytes.Buffer
		code := run([]string{"record", "--trace-dir", dir, "--session-id", "tm-pol-01", "--", "/bin/sh", "-c", "printf 'val=%s\\n' \"$TEST_POLICY_SECRET\""}, nil, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("record exit=%d stderr=%q", code, stderr.String())
		}
		if strings.Contains(stdout.String(), "super-secret-value-12345") {
			t.Fatalf("blocked_env_keys leaked into child process output: %q", stdout.String())
		}

		// Replay with --unsafe-raw-tty fails closed when strip_ansi_escape=true.
		stdout.Reset()
		stderr.Reset()
		code = run([]string{"replay", "tm-pol-01", "--trace-dir", dir, "--unsafe-raw-tty", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected ExitPolicyDeny for --unsafe-raw-tty, got %d (stderr=%q)", code, stderr.String())
		}

		// Export to external file fails closed when allow_external_export=false.
		stdout.Reset()
		stderr.Reset()
		extOut := filepath.Join(t.TempDir(), "out.jsonl")
		code = run([]string{"export", "tm-pol-01", "--trace-dir", dir, "-o", extOut, "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected ExitPolicyDeny for external export, got %d (stderr=%q)", code, stderr.String())
		}

		// Export to stdout ('-o -') remains permitted.
		stdout.Reset()
		stderr.Reset()
		code = run([]string{"export", "tm-pol-01", "--trace-dir", dir, "-o", "-"}, nil, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("expected stdout export to succeed, got %d (stderr=%q)", code, stderr.String())
		}

		// Debrief to external file fails closed before trace lookup when allow_external_export=false.
		stdout.Reset()
		stderr.Reset()
		code = run([]string{"debrief", "--last-session", "--trace-dir", dir, "-o", extOut, "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny {
			t.Fatalf("expected ExitPolicyDeny for debrief -o, got %d (stderr=%q)", code, stderr.String())
		}

		// Malicious traceArg must never be interpolated into RemediationCmd.
		stdout.Reset()
		stderr.Reset()
		code = run([]string{"replay", "foo; echo pwned", "--unsafe-raw-tty", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitPolicyDeny || strings.Contains(stderr.String(), "echo pwned") {
			t.Fatalf("expected sanitized RemediationCmd and ExitPolicyDeny, got code=%d stderr=%q", code, stderr.String())
		}
	})
}
