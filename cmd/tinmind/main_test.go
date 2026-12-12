package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/bonjoski/tinmind/pkg/ux"
	"github.com/bonjoski/tinmind/pkg/version"
)

func TestCLI_RecordInspectReplayExportPruneDoctor(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer

	// 1. Missing '--' delimiter fails closed with UB-CLI-v2 FixForwardError.
	code := run([]string{"record", "--trace-dir", dir, "echo", "hi"}, nil, &stdout, &stderr)
	if code != ux.ExitUsageErr || !strings.Contains(stderr.String(), "Fix:") {
		t.Fatalf("expected ExitUsageErr + FixForwardError, got code=%d stderr=%q", code, stderr.String())
	}

	// 2. Record with strict '--' delimiter.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"record", "--trace-dir", dir, "--session-id", "tm-cli-01", "--", "/bin/sh", "-c", "echo cli-works"}, nil, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("record exit=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "cli-works") {
		t.Fatalf("expected child stdout, got %q", stdout.String())
	}

	// 3. List JSON.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"list", "--trace-dir", dir, "--json"}, nil, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "tm-cli-01") {
		t.Fatalf("list exit=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// 4. Inspect JSON.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"inspect", "tm-cli-01", "--trace-dir", dir, "--json"}, nil, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("inspect exit=%d err=%q", code, stderr.String())
	}
	var inspected map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &inspected); err != nil {
		t.Fatalf("inspect json: %v", err)
	}

	// 5. Replay.
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"replay", "tm-cli-01", "--trace-dir", dir}, nil, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "cli-works") {
		t.Fatalf("replay exit=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// 6. Export for Coppermind (and reject symlinked -o target!).
	expFile := filepath.Join(t.TempDir(), "out.jsonl")
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"export", "tm-cli-01", "--trace-dir", dir, "--for-coppermind", "-o", expFile}, nil, &stdout, &stderr)
	if code != 0 {
		t.Fatalf("export exit=%d err=%q", code, stderr.String())
	}
	raw, err := os.ReadFile(expFile)
	if err != nil || !strings.Contains(string(raw), "cli-works") {
		t.Fatalf("exported file invalid: err=%v body=%q", err, string(raw))
	}

	symOut := filepath.Join(t.TempDir(), "sym.jsonl")
	_ = os.Symlink(expFile, symOut)
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"export", "tm-cli-01", "--trace-dir", dir, "-o", symOut}, nil, &stdout, &stderr)
	if code != ux.ExitSecurityErr {
		t.Fatalf("expected ExitSecurityErr on symlinked -o export target, got %d (%q)", code, stderr.String())
	}

	// 7. Doctor & Prune & Version.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--trace-dir", dir, "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("doctor exit=%d err=%q", code, stderr.String())
	}
	var doc map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("doctor json: %v (%s)", err, stdout.String())
	}
	if _, ok := doc["checks"].([]any); !ok {
		t.Fatalf("expected structured checks[] in doctor json, got %v", doc)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"prune", "--trace-dir", dir, "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("prune exit=%d err=%q", code, stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"version"}, nil, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "tinmind v"+version.Version) {
		t.Fatalf("version exit=%d out=%q", code, stdout.String())
	}
}

func TestCLI_HelpStdoutUnknownFlagsAndEnvJSON(t *testing.T) {
	// Every subcommand --help must print to STDOUT and exit 0 with empty STDERR.
	subcommands := []string{"record", "replay", "list", "inspect", "export", "prune", "doctor", "version"}
	for _, sub := range subcommands {
		var stdout, stderr bytes.Buffer
		code := run([]string{sub, "--help"}, nil, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("%s --help exit=%d stderr=%q", sub, code, stderr.String())
		}
		if stderr.Len() != 0 {
			t.Fatalf("%s --help wrote to stderr: %q", sub, stderr.String())
		}
		if !strings.Contains(stdout.String(), "Usage: tinmind "+sub) {
			t.Fatalf("%s --help missing usage header on stdout: %q", sub, stdout.String())
		}
	}

	// Root unknown flag vs unknown command.
	t.Run("root unknown flag honors TINMIND_OUTPUT=json", func(t *testing.T) {
		t.Setenv("TINMIND_OUTPUT", "json")
		var stdout, stderr bytes.Buffer
		code := run([]string{"--bogus-flag"}, nil, &stdout, &stderr)
		if code != ux.ExitUsageErr || stdout.Len() != 0 {
			t.Fatalf("expected ExitUsageErr with empty stdout, got code=%d out=%q err=%q", code, stdout.String(), stderr.String())
		}
		var ff ux.FixForwardError
		if err := json.Unmarshal(stderr.Bytes(), &ff); err != nil {
			t.Fatalf("expected JSON FixForwardError, got err=%v body=%q", err, stderr.String())
		}
		if ff.Code != "TINMIND_UNKNOWN_FLAG" {
			t.Fatalf("code = %q, want TINMIND_UNKNOWN_FLAG", ff.Code)
		}
	})

	t.Run("last-wins --json=false overrides TINMIND_OUTPUT=json", func(t *testing.T) {
		t.Setenv("TINMIND_OUTPUT", "json")
		var stdout, stderr bytes.Buffer
		code := run([]string{"--bogus-flag", "--json=false"}, nil, &stdout, &stderr)
		if code != ux.ExitUsageErr || strings.HasPrefix(strings.TrimSpace(stderr.String()), "{") {
			t.Fatalf("expected plain text error with --json=false, got code=%d err=%q", code, stderr.String())
		}
	})

	t.Run("version --json includes provenance", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		code := run([]string{"version", "--json"}, nil, &stdout, &stderr)
		if code != ux.ExitOK {
			t.Fatalf("version --json exit=%d err=%q", code, stderr.String())
		}
		var out map[string]string
		if err := json.Unmarshal(stdout.Bytes(), &out); err != nil {
			t.Fatalf("version json: %v", err)
		}
		for _, k := range []string{"tool", "version", "commit", "go_version", "os_arch"} {
			if strings.TrimSpace(out[k]) == "" {
				t.Fatalf("version --json missing %q: %v", k, out)
			}
		}
	})

	t.Run("stray positional args fail closed", func(t *testing.T) {
		cases := [][]string{
			{"list", "stray"},
			{"prune", "stray"},
			{"doctor", "stray"},
			{"version", "stray"},
			{"record", "stray", "--", "/bin/echo", "hi"},
			{"inspect", "id1", "id2"},
			{"replay", "id1", "id2"},
			{"export", "id1", "id2"},
		}
		for _, args := range cases {
			var stdout, stderr bytes.Buffer
			if code := run(args, nil, &stdout, &stderr); code != ux.ExitUsageErr {
				t.Fatalf("args %v exit=%d, want ExitUsageErr (err=%q)", args, code, stderr.String())
			}
		}
	})
}

func TestCLI_ExportStdoutDashAndDoctorReadOnly(t *testing.T) {
	dir := t.TempDir()
	var stdout, stderr bytes.Buffer

	if code := run([]string{"record", "--trace-dir", dir, "--session-id", "tm-dash-01", "--", "/bin/sh", "-c", "echo dash-stream"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("record exit=%d err=%q", code, stderr.String())
	}

	// -o - must stream JSONL to stdout without creating a literal "-" file.
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"export", "tm-dash-01", "--trace-dir", dir, "-o", "-"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("export -o - exit=%d err=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "dash-stream") {
		t.Fatalf("expected streamed trace on stdout, got %q", stdout.String())
	}

	// Doctor on non-existent trace dir must stay read-only and report uninitialized (fail under --strict).
	uninitDir := filepath.Join(t.TempDir(), "not-created-yet")
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--trace-dir", uninitDir, "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("doctor uninit exit=%d err=%q", code, stderr.String())
	}
	if _, err := os.Lstat(uninitDir); !os.IsNotExist(err) {
		t.Fatalf("doctor must not create missing trace dir, lstat err=%v", err)
	}
	var doc map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("doctor uninit json: %v", err)
	}
	if doc["status"] != "uninitialized" {
		t.Fatalf("status = %v, want uninitialized", doc["status"])
	}

	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--trace-dir", uninitDir, "--strict", "--json"}, nil, &stdout, &stderr); code == 0 {
		t.Fatalf("expected non-zero exit for doctor --strict on uninitialized dir")
	}

	// Symlinked legacy ~/.flightdeck/traces must fail closed (ExitSecurityErr = 126) even when ~/.tinmind/traces does not exist yet.
	fakeHome := t.TempDir()
	t.Setenv("HOME", fakeHome)
	t.Setenv("TINMIND_TRACE_DIR", "")
	if err := os.MkdirAll(filepath.Join(fakeHome, ".flightdeck"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir, filepath.Join(fakeHome, ".flightdeck", "traces")); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--json"}, nil, &stdout, &stderr); code != ux.ExitSecurityErr {
		t.Fatalf("expected ExitSecurityErr on symlinked legacy traces dir, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}

	// Legacy traces present must degrade status and fail non-zero under --strict.
	legHome := t.TempDir()
	t.Setenv("HOME", legHome)
	primaryTraces := filepath.Join(legHome, ".tinmind", "traces")
	legacyTraces := filepath.Join(legHome, ".flightdeck", "traces")
	if err := os.MkdirAll(primaryTraces, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(legacyTraces, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(legacyTraces, "tm-legacy-01.jsonl"), []byte(`{"type":"stdout","data":"hi"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--strict", "--json"}, nil, &stdout, &stderr); code == 0 {
		t.Fatalf("expected non-zero exit for doctor --strict when legacy traces warn is active (out=%q)", stdout.String())
	}
}
