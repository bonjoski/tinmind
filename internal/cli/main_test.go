package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bonjoski/tinmind/internal/correlate"
	"github.com/bonjoski/tinmind/internal/ux"
	"github.com/bonjoski/tinmind/pkg/trace"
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
	subcommands := []string{"record", "replay", "list", "inspect", "export", "verify", "debrief", "prune", "doctor", "policy", "completion", "version"}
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

func TestCLI_Wave6DoctorFixPruneDryRunVerifyAndCompletion(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("TINMIND_TRACE_DIR", "")
	t.Setenv("FABRIAL_SESSION_ID", "")

	// Worktree dir for .fabrial/receipts
	wt := t.TempDir()
	origWD, _ := os.Getwd()
	if err := os.Chdir(wt); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// 1. record --receipt -q writes bare trace_id on stderr and creates receipt + mldsa87 pubkey
	var stdout, stderr bytes.Buffer
	if code := run([]string{"record", "--receipt", "-q", "--", "/bin/sh", "-c", "echo verify-ok"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("record --receipt -q exit=%d err=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "verify-ok") {
		t.Errorf("record -q suppressed child PTY stdout: %q", stdout.String())
	}
	traceID := strings.TrimSpace(stderr.String())
	if !strings.HasPrefix(traceID, "tm-") || strings.Contains(traceID, "\n") {
		t.Fatalf("record -q expected bare single-line trace_id on stderr, got %q", stderr.String())
	}

	// 2. verify latest --json exits 0 on valid signed trace
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify", "latest", "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("verify latest failed: exit=%d err=%q", code, stderr.String())
	}
	var ver map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &ver); err != nil || ver["verified"] != true {
		t.Fatalf("verify output unexpected: %v (%s)", err, stdout.String())
	}

	// 3. Headless replay --step fails closed with exit 2
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"replay", "latest", "--step", "--json"}, strings.NewReader("\n"), &stdout, &stderr); code != ux.ExitUsageErr {
		t.Fatalf("headless replay --step exit=%d, want %d (stderr=%q)", code, ux.ExitUsageErr, stderr.String())
	}
	if !strings.Contains(stderr.String(), "TINMIND_NON_TTY_STEP") {
		t.Errorf("missing TINMIND_NON_TTY_STEP error code: %q", stderr.String())
	}

	// 4. prune --dry-run reports candidate ID without deleting files
	traceDir := filepath.Join(home, ".tinmind", "traces")
	traceFile := filepath.Join(traceDir, traceID+".jsonl.zst")
	if err := os.Chtimes(traceFile, time.Now().Add(-48*time.Hour), time.Now().Add(-48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"prune", "--max-days", "1", "--dry-run", "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("prune --dry-run failed: exit=%d err=%q", code, stderr.String())
	}
	var pruneRep map[string]any
	if err := json.Unmarshal(stdout.Bytes(), &pruneRep); err != nil || pruneRep["dry_run"] != true {
		t.Fatalf("unexpected prune --dry-run output: %s", stdout.String())
	}
	if _, err := os.Lstat(traceFile); err != nil {
		t.Fatalf("prune --dry-run deleted trace file: %v", err)
	}

	// 5. Tampering trace file forces verify latest to exit 3 (TINMIND_TAMPER_DETECTED)
	if err := os.WriteFile(traceFile, []byte("tampered-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"verify", "latest", "--json"}, nil, &stdout, &stderr); code != exitVerifyTamper {
		t.Fatalf("tampered verify exit=%d, want %d (out=%q err=%q)", code, exitVerifyTamper, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "TINMIND_TAMPER_DETECTED") {
		t.Errorf("tampered verify missing TINMIND_TAMPER_DETECTED: %q", stderr.String())
	}

	// 6. doctor --strict right after record passes even with persistent .prune.lock;
	// doctor --fix --dry-run preserves loose perms; doctor --fix repairs dir/file perms while keeping regular .prune.lock
	_ = os.WriteFile(filepath.Join(traceDir, ".prune.lock"), []byte(""), 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--strict", "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("doctor --strict after record failed with persistent .prune.lock: exit=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	_ = os.Chmod(traceDir, 0o750)
	_ = os.Chmod(traceFile, 0o644)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--fix", "--dry-run", "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("doctor --fix --dry-run exit=%d err=%q", code, stderr.String())
	}
	if fi, _ := os.Lstat(traceDir); fi.Mode().Perm() != 0o750 {
		t.Fatalf("doctor --fix --dry-run mutated dir mode to %04o", fi.Mode().Perm())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--fix", "--strict", "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("doctor --fix --strict exit=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}
	if fi, _ := os.Lstat(traceDir); fi.Mode().Perm() != 0o700 {
		t.Errorf("expected repaired dir mode 0700, got %04o", fi.Mode().Perm())
	}
	if fi, _ := os.Lstat(traceFile); fi.Mode().Perm() != 0o600 {
		t.Errorf("expected repaired file mode 0600, got %04o", fi.Mode().Perm())
	}
	if _, err := os.Lstat(filepath.Join(traceDir, ".prune.lock")); err != nil {
		t.Errorf("expected regular .prune.lock preserved by doctor --fix, got err=%v", err)
	}

	// 7. Symlinked .prune.lock fails closed (ExitSecurityErr)
	_ = os.Remove(filepath.Join(traceDir, ".prune.lock"))
	if err := os.Symlink(traceFile, filepath.Join(traceDir, ".prune.lock")); err != nil {
		t.Fatalf("symlink .prune.lock: %v", err)
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"doctor", "--fix", "--json"}, nil, &stdout, &stderr); code != ux.ExitSecurityErr {
		t.Fatalf("expected ExitSecurityErr on symlinked .prune.lock, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}

	// 8. latest selector isolates primary traces unless --include-legacy is passed
	isoHome := t.TempDir()
	t.Setenv("HOME", isoHome)
	_ = os.MkdirAll(filepath.Join(isoHome, ".tinmind", "traces"), 0o700)
	_ = os.MkdirAll(filepath.Join(isoHome, ".flightdeck", "traces"), 0o700)
	_ = os.WriteFile(filepath.Join(isoHome, ".flightdeck", "traces", "tm-leg-only.jsonl"), []byte(`{"type":"stdout","data":"legacy-payload"}`+"\n"), 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"inspect", "latest", "--json"}, nil, &stdout, &stderr); code != ux.ExitNotFound {
		t.Fatalf("expected latest without --include-legacy to fail ExitNotFound, got %d (out=%q err=%q)", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"inspect", "latest", "--include-legacy", "--json"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("expected latest --include-legacy to succeed, got %d (err=%q)", code, stderr.String())
	}

	// 9. completion bash/zsh/fish + reject extra positional args
	for _, sh := range []string{"bash", "zsh", "fish"} {
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"completion", sh}, nil, &stdout, &stderr); code != 0 || !strings.Contains(stdout.String(), "tinmind") || stderr.Len() != 0 {
			t.Errorf("completion %s failed: exit=%d stderr=%q", sh, code, stderr.String())
		}
	}
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"completion", "zsh", "extra"}, nil, &stdout, &stderr); code != ux.ExitUsageErr {
		t.Errorf("completion extra arg expected ExitUsageErr (%d), got %d", ux.ExitUsageErr, code)
	}

	// 10. Symlinked/corrupt workstation mldsa87.key must fail closed, and unpinned receipt.pub is ignored
	keyDir := filepath.Join(t.TempDir(), "tinmind-home")
	_ = os.MkdirAll(keyDir, 0o700)
	_ = os.WriteFile(filepath.Join(keyDir, "mldsa87.key"), []byte("corrupt-short-key"), 0o600)
	if _, err := loadOrCreateWorkstationMLDSA87Key(keyDir); err == nil {
		t.Errorf("expected corrupt mldsa87.key to fail closed without overwriting")
	}
	if got, _ := os.ReadFile(filepath.Join(keyDir, "mldsa87.key")); string(got) != "corrupt-short-key" {
		t.Errorf("corrupt mldsa87.key was overwritten!")
	}
	_ = os.Remove(filepath.Join(keyDir, "mldsa87.key"))
	victimKey := filepath.Join(t.TempDir(), "victim")
	_ = os.WriteFile(victimKey, []byte("keep"), 0o600)
	_ = os.Symlink(victimKey, filepath.Join(keyDir, "mldsa87.key"))
	if _, err := loadOrCreateWorkstationMLDSA87Key(keyDir); !errors.Is(err, trace.ErrSymlinkRefused) {
		t.Errorf("expected symlinked mldsa87.key to fail ErrSymlinkRefused, got %v", err)
	}

	// Unpinned <receipt>.pub beside receipt must NOT be trusted when workstation mldsa87.pub is absent
	unpinnedHome := t.TempDir()
	t.Setenv("HOME", unpinnedHome)
	_ = os.MkdirAll(filepath.Join(unpinnedHome, ".tinmind", "traces"), 0o700)
	if code := run([]string{"record", "--json", "--", "/bin/sh", "-c", "echo unpinned"}, nil, &stdout, &stderr); code != 0 {
		t.Fatalf("record for unpinned test failed: %d", code)
	}
	stdout.Reset()
	stderr.Reset()
	rcptFake := filepath.Join(unpinnedHome, ".tinmind", "traces", "fake.receipt.dsse.json")
	_ = os.WriteFile(rcptFake, []byte(`{"payloadType":"application/vnd.in-toto+json","payload":"e30=","signatures":[{"keyid":"k","sig":"AA=="}]}`), 0o600)
	_ = os.WriteFile(rcptFake+".pub", []byte("untrusted-pub"), 0o600)
	if code := run([]string{"verify", "latest", "--receipt", rcptFake, "--json"}, nil, &stdout, &stderr); code != ux.ExitGeneralErr || !strings.Contains(stderr.String(), "TINMIND_PUBKEY_NOT_FOUND") {
		t.Errorf("expected unpinned <receipt>.pub to be ignored (TINMIND_PUBKEY_NOT_FOUND), got code=%d stderr=%q", code, stderr.String())
	}

	// Non-TTY /dev/null with replay --step fails closed with TINMIND_NON_TTY_STEP
	if devNull, err := os.Open(os.DevNull); err == nil {
		defer devNull.Close()
		stdout.Reset()
		stderr.Reset()
		if code := run([]string{"replay", "latest", "--step", "--json"}, devNull, &stdout, &stderr); code != ux.ExitUsageErr || !strings.Contains(stderr.String(), "TINMIND_NON_TTY_STEP") {
			t.Errorf("expected /dev/null --step ExitUsageErr TINMIND_NON_TTY_STEP, got %d stderr=%q", code, stderr.String())
		}
	}
}

func TestCLI_DebriefCorrelateAndErrors(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 16, 16, 0, 0, 0, time.UTC)

	// Write a trace recording a TLS failure in Tinmind trace + a file write in --event-stream.
	tw, err := trace.NewWriter(trace.WriterOptions{
		TraceDir: dir,
		TraceID:  "tm-debrief-01",
		Format:   trace.FormatJSONL,
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	exitOne := 1
	_ = tw.WriteEvent(trace.Event{
		TS:       base,
		Type:     trace.TypeCmdExit,
		Command:  "go test ./...",
		ExitCode: &exitOne,
		Stderr:   "x509: certificate signed by unknown authority",
	})
	if _, _, err := tw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	streamPath := filepath.Join(t.TempDir(), "airlock.jsonl")
	streamLine := `{"session_id":"tm-debrief-01","seq":2,"timestamp":"2026-12-16T16:02:00Z","source":"airlock","kind":"file_write","file_path":"client.go","summary":"InsecureSkipVerify: true"}` + "\n"
	if err := os.WriteFile(streamPath, []byte(streamLine), 0o600); err != nil {
		t.Fatal(err)
	}

	outFile := filepath.Join(t.TempDir(), "debrief.json")
	var stdout, stderr bytes.Buffer
	code := run([]string{
		"debrief",
		"--session", "tm-debrief-01",
		"--trace-dir", dir,
		"--event-stream", streamPath,
		"--window", "15m",
		"-o", outFile,
		"--json",
	}, nil, &stdout, &stderr)
	if code != ux.ExitOK {
		t.Fatalf("debrief exit=%d stderr=%q", code, stderr.String())
	}

	var rep correlate.DebriefReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal DebriefReport: %v (%s)", err, stdout.String())
	}
	if rep.Clean || len(rep.Findings) != 1 || rep.Findings[0].RuleID != correlate.RuleDefenseDowngrade {
		t.Fatalf("expected TM-CHAIN-DOWNGRADE finding, got %+v", rep)
	}
	fi, err := os.Stat(outFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected mode 0600 debrief report file, err=%v mode=%v", err, fi)
	}

	// --last-session human output with --why
	stdout.Reset()
	stderr.Reset()
	code = run([]string{"debrief", "--last-session", "--trace-dir", dir, "--event-stream", streamPath, "--why"}, nil, &stdout, &stderr)
	if code != ux.ExitOK || !strings.Contains(stdout.String(), "TM-CHAIN-DOWNGRADE") || !strings.Contains(stdout.String(), "chain_id=") {
		t.Fatalf("expected human debrief output with --why, code=%d out=%q err=%q", code, stdout.String(), stderr.String())
	}

	// Conflicting flags fail closed with ExitUsageErr
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"debrief", "--last-session", "--session", "tm-debrief-01", "--json"}, nil, &stdout, &stderr); code != ux.ExitUsageErr {
		t.Fatalf("expected ExitUsageErr on conflicting flags, got %d", code)
	}

	// Malformed --event-stream fails closed with ExitPolicyDeny (10)
	badStream := filepath.Join(t.TempDir(), "bad.jsonl")
	_ = os.WriteFile(badStream, []byte("{bad\n"), 0o600)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"debrief", "--event-stream", badStream, "--json"}, nil, &stdout, &stderr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected ExitPolicyDeny (10) on malformed stream, got %d (err=%q)", code, stderr.String())
	}

	// Symlinked --event-stream fails closed with ExitSecurityErr (126)
	symStream := filepath.Join(t.TempDir(), "sym.jsonl")
	_ = os.Symlink(streamPath, symStream)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"debrief", "--event-stream", symStream, "--json"}, nil, &stdout, &stderr); code != ux.ExitSecurityErr {
		t.Fatalf("expected ExitSecurityErr (126) on symlink stream, got %d (err=%q)", code, stderr.String())
	}
}

func TestCLI_DebriefSaltedHMACAndConfinement(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 12, 16, 17, 0, 0, 0, time.UTC)
	leakedSecret := "sk-proj-AAAABBBBCCCCDDDDEEEEFFFF11112222"

	tw, err := trace.NewWriter(trace.WriterOptions{
		TraceDir: dir,
		TraceID:  "tm-hmac-cli-01",
		Format:   trace.FormatJSONL,
	})
	if err != nil {
		t.Fatalf("NewWriter: %v", err)
	}
	_ = tw.WriteEvent(trace.Event{
		TS:      base,
		Type:    trace.TypeMCPCall,
		Tool:    "locksmith_get_secret",
		Command: "OPENAI_API_KEY=" + leakedSecret,
	})
	_ = tw.WriteEvent(trace.Event{
		TS:   base.Add(10 * time.Second),
		Type: trace.TypeStdout,
		Data: "agent env dump: " + leakedSecret,
	})
	if _, _, err := tw.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	rawTrace, err := os.ReadFile(tw.Path())
	if err != nil || strings.Contains(string(rawTrace), leakedSecret) {
		t.Fatalf("raw secret leaked to trace disk or read failed: err=%v", err)
	}

	// Pre-create loose 0644 file at outFile to verify atomic rewrite restores strict 0600 mode.
	outDir := t.TempDir()
	outFile := filepath.Join(outDir, "debrief.json")
	if err := os.WriteFile(outFile, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{
		"debrief",
		"--session", "tm-hmac-cli-01",
		"--trace-dir", dir,
		"-o", outFile,
		"--json",
	}, nil, &stdout, &stderr)
	if code != ux.ExitOK {
		t.Fatalf("debrief exit=%d stderr=%q", code, stderr.String())
	}
	if strings.Contains(stdout.String(), leakedSecret) {
		t.Fatalf("raw secret leaked into CLI stdout!")
	}
	outBytes, err := os.ReadFile(outFile)
	if err != nil || strings.Contains(string(outBytes), leakedSecret) {
		t.Fatalf("raw secret leaked into -o report file or read failed: err=%v", err)
	}
	fi, err := os.Stat(outFile)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected atomic output mode 0600, err=%v mode=%v", err, fi)
	}

	var rep correlate.DebriefReport
	if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
		t.Fatalf("unmarshal DebriefReport: %v", err)
	}
	if len(rep.Findings) != 1 || rep.Findings[0].RuleID != correlate.RuleSecretToContextLeak ||
		!strings.Contains(rep.Findings[0].Explanation, "salted_hmac_sha512_fingerprint_match") {
		t.Fatalf("expected salted HMAC-SHA512 leak finding, got %+v", rep.Findings)
	}

	// Symlinked -o output target must fail closed with ExitSecurityErr (126).
	symOut := filepath.Join(outDir, "sym-out.json")
	_ = os.Symlink(outFile, symOut)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"debrief", "--session", "tm-hmac-cli-01", "--trace-dir", dir, "-o", symOut, "--json"}, nil, &stdout, &stderr); code != ux.ExitSecurityErr {
		t.Fatalf("expected ExitSecurityErr on symlinked -o target, got %d (err=%q)", code, stderr.String())
	}

	// Existing directory as -o target must fail closed with ExitPolicyDeny (10).
	subDir := filepath.Join(outDir, "dir-out")
	_ = os.Mkdir(subDir, 0o700)
	stdout.Reset()
	stderr.Reset()
	if code := run([]string{"debrief", "--session", "tm-hmac-cli-01", "--trace-dir", dir, "-o", subDir, "--json"}, nil, &stdout, &stderr); code != ux.ExitPolicyDeny {
		t.Fatalf("expected ExitPolicyDeny on directory -o target, got %d (err=%q)", code, stderr.String())
	}
}

func TestCLI_DebriefParallelN8Race(t *testing.T) {
	traceDir := t.TempDir()
	outDir := t.TempDir()
	base := time.Date(2026, 12, 16, 17, 10, 0, 0, time.UTC)

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sess := fmt.Sprintf("tm-cli-n8-%d", id)
			secret := fmt.Sprintf("sk-proj-ParallelCLI%dSecretValueAABBCCDD%02d", id, id)

			tw, err := trace.NewWriter(trace.WriterOptions{
				TraceDir: traceDir,
				TraceID:  sess,
				Format:   trace.FormatZstd,
			})
			if err != nil {
				t.Errorf("worker %d NewWriter: %v", id, err)
				return
			}
			_ = tw.WriteEvent(trace.Event{
				TS:      base,
				Type:    trace.TypeMCPCall,
				Tool:    "locksmith_checkout_lease",
				Command: "API_SECRET=" + secret,
			})
			_ = tw.WriteEvent(trace.Event{
				TS:   base.Add(15 * time.Second),
				Type: trace.TypeStdout,
				Data: "dump " + secret,
			})
			if _, _, err := tw.Close(); err != nil {
				t.Errorf("worker %d Close: %v", id, err)
				return
			}

			outPath := filepath.Join(outDir, fmt.Sprintf("report-%d.json", id))
			var stdout, stderr bytes.Buffer
			code := run([]string{
				"debrief",
				"--session", sess,
				"--trace-dir", traceDir,
				"-o", outPath,
				"--json",
			}, nil, &stdout, &stderr)
			if code != ux.ExitOK {
				t.Errorf("worker %d debrief exit=%d stderr=%q", id, code, stderr.String())
				return
			}
			if strings.Contains(stdout.String(), secret) {
				t.Errorf("worker %d raw secret in stdout", id)
				return
			}
			fi, err := os.Stat(outPath)
			if err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("worker %d output perm=%v err=%v", id, fi, err)
				return
			}
			var rep correlate.DebriefReport
			if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
				t.Errorf("worker %d json unmarshal: %v", id, err)
				return
			}
			if len(rep.Findings) != 1 || rep.Findings[0].SessionID != sess || rep.Findings[0].RuleID != correlate.RuleSecretToContextLeak {
				t.Errorf("worker %d unexpected findings: %+v", id, rep)
			}
		}(i)
	}
	wg.Wait()
}
