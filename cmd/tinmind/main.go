package main

import (
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/bonjoski/tinmind/pkg/epvp"
	"github.com/bonjoski/tinmind/pkg/ptyrec"
	"github.com/bonjoski/tinmind/pkg/receipt"
	"github.com/bonjoski/tinmind/pkg/redact"
	"github.com/bonjoski/tinmind/pkg/replay"
	"github.com/bonjoski/tinmind/pkg/trace"
	"github.com/bonjoski/tinmind/pkg/ux"
	"github.com/bonjoski/tinmind/pkg/version"
	"golang.org/x/term"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printHelp(stdout)
		return ux.ExitOK
	}

	sub := args[0]
	rest := args[1:]

	var activePolicy epvp.Policy
	var policyActive bool
	if sub != "policy" && sub != "-h" && sub != "--help" && sub != "help" {
		var pErr error
		activePolicy, policyActive, pErr = epvp.LoadFromEnv()
		if pErr != nil {
			asJSON := resolveJSONFlag(args, defaultJSONOutput())
			showWhy := resolveBoolFlag(args, "why")
			return renderFixForward(stderr, &ux.FixForwardError{
				Tool:           "tinmind",
				Code:           "TINMIND_POLICY_INVALID",
				Summary:        pErr.Error(),
				RemediationCmd: "tinmind policy validate --stdin",
				WhyOneLiner:    "BONJOSKI_POLICY_TINMIND failed fail-closed PPMS v1 schema validation at startup.",
				ExitCode:       ux.ExitPolicyDeny,
			}, asJSON, showWhy)
		}
	}

	switch sub {
	case "-h", "--help", "help":
		printHelp(stdout)
		return ux.ExitOK
	case "-v", "--version", "version":
		return cmdVersion(rest, stdout, stderr)
	case "record", "rec":
		return cmdRecord(rest, stdin, stdout, stderr, activePolicy, policyActive)
	case "replay", "play":
		return cmdReplay(rest, stdin, stdout, stderr, activePolicy, policyActive)
	case "list", "ls":
		return cmdList(rest, stdout, stderr)
	case "inspect", "show":
		return cmdInspect(rest, stdout, stderr)
	case "export":
		return cmdExport(rest, stdout, stderr, activePolicy, policyActive)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "debrief":
		return cmdDebrief(rest, stdout, stderr, activePolicy, policyActive)
	case "prune":
		return cmdPrune(rest, stdout, stderr, activePolicy, policyActive)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	case "policy":
		return cmdPolicy(rest, stdin, stdout, stderr)
	case "completion":
		return cmdCompletion(rest, stdout, stderr)
	default:
		asJSON := resolveJSONFlag(args, defaultJSONOutput())
		showWhy := resolveBoolFlag(args, "why")
		if strings.HasPrefix(sub, "-") {
			ff := &ux.FixForwardError{
				Tool:           "tinmind",
				Code:           "TINMIND_UNKNOWN_FLAG",
				Summary:        fmt.Sprintf("unknown flag %q", sub),
				RemediationCmd: "tinmind --help",
				WhyOneLiner:    "Place subcommand flags after the command name (e.g. `tinmind doctor --json`).",
				ExitCode:       ux.ExitUsageErr,
			}
			_ = ff.Render(stderr, asJSON, showWhy)
			return ff.ExitCode
		}
		ff := &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_UNKNOWN_COMMAND",
			Summary:        fmt.Sprintf("unknown command %q", sub),
			RemediationCmd: "tinmind --help",
			WhyOneLiner:    "Supported commands: record, replay, list, inspect, export, verify, debrief, prune, doctor, policy, completion, version.",
			ExitCode:       ux.ExitUsageErr,
		}
		_ = ff.Render(stderr, asJSON, showWhy)
		return ff.ExitCode
	}
}

func printHelp(w io.Writer) {
	_, _ = fmt.Fprintf(w, `tinmind v%s — Sovereign local PTY flight recorder & deterministic replay

Core Workflow:
  tinmind record [flags] -- <command> [args...]   Record a session with pre-disk secret redaction
  tinmind replay <trace-id|latest> [flags]        Replay a primary trace (--include-legacy for ~/.flightdeck)
  tinmind list [--limit N] [--json]               List local traces
  tinmind inspect <trace-id|latest> [flags]       Summarize events, exit codes, and security findings
  tinmind export <trace-id|latest> [-o <path|->]  Export clean <=16 MiB JSONL for coppermind (-o - for stdout)
  tinmind verify <trace-id|latest> [--json]       Verify BLPR-v1 DSSE ML-DSA-87 signature & SHA-512 digest
  tinmind debrief [--last-session|--session <id>] Correlate compound security chains across traces & JSONL streams

Maintenance & Diagnostics:
  tinmind prune [--dry-run] [--max-mb 500]        Enforce FIFO disk quota and retention window
  tinmind doctor [--fix] [--dry-run] [--strict]   Verify trace directory safety, permissions, and quota
  tinmind policy <manifest|validate --stdin>      Emit PPMS v1 manifest or validate EPVP 1.0 policy
  tinmind completion <bash|zsh|fish>              Generate shell autocompletion script
  tinmind version [--json]                        Print version and build provenance

Environment:
  TINMIND_TRACE_DIR    Override primary trace directory (default ~/.tinmind/traces)
  TINMIND_OUTPUT=json  Default all commands and errors to structured JSON output

Run `+"`tinmind <command> --help`"+` for subcommand flags.
`, version.Version)
}

func cmdVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", defaultJSONOutput(), "output version provenance as JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseTinmindFlags(fs, args, stdout, stderr, "Usage: tinmind version [--json]", "TINMIND_VERSION_FLAGS", "tinmind version --json"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_VERSION_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "tinmind version [--json]", *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]string{
			"tool":       "tinmind",
			"version":    version.Version,
			"commit":     buildCommit(),
			"go_version": runtime.Version(),
			"os_arch":    runtime.GOOS + "/" + runtime.GOARCH,
		})
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "tinmind v%s\n", version.Version)
	return ux.ExitOK
}

func cmdRecord(args []string, stdin io.Reader, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	// Strict '--' delimiter separation prevents child command flags from colliding with tinmind flags.
	flagArgs, childArgs := splitDashDash(args)

	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	sessionID := fs.String("session-id", "", "custom trace/session ID")
	format := fs.String("format", trace.FormatZstd, "trace format: zstd or jsonl")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	recordStdin := fs.Bool("record-stdin", false, "also record stdin keystrokes (default false)")
	emitReceipt := fs.Bool("receipt", false, "emit a BLPR-v1 DSSE receipt into .fabrial/receipts/")
	asJSON := fs.Bool("json", defaultJSONOutput(), "emit summary as JSON on stderr")
	quiet := fs.Bool("quiet", false, "suppress status banner and print bare trace_id")
	fs.BoolVar(quiet, "q", false, "suppress status banner and print bare trace_id (alias)")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseTinmindFlags(fs, flagArgs, stdout, stderr, "Usage: tinmind record [flags] -- <command> [args...]", "TINMIND_RECORD_FLAGS", "tinmind record -- go test ./..."); !ok {
		return code
	}
	if len(childArgs) == 0 {
		// Reject unseparated positional args fail-closed so flags cannot be smuggled.
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_MISSING_COMMAND_DELIMITER",
			Summary:        "missing command after '--' delimiter",
			RemediationCmd: "tinmind record -- go test ./...",
			WhyOneLiner:    "tinmind requires '--' before the target command to prevent flag-injection ambiguity.",
			DeepWhy:        "Without a strict '--' delimiter, child command flags (such as --format or --trace-dir) could be misinterpreted as recorder flags during autonomous agent invocations.",
			ExitCode:       ux.ExitUsageErr,
		}, *asJSON, *showWhy)
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_RECORD_ARGS", fmt.Sprintf("unexpected argument %q before '--'", fs.Arg(0)), "tinmind record [flags] -- <command> [args...]", *asJSON, *showWhy)
	}

	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	var blockedEnv []string
	if policyActive {
		blockedEnv = activePolicy.BlockedEnvKeys
	}
	res, err := ptyrec.Record(context.Background(), childArgs, ptyrec.Options{
		TraceDir:       dir,
		TraceID:        *sessionID,
		Format:         *format,
		BlockedEnvKeys: blockedEnv,
		Stdin:          stdin,
		Stdout:         stdout,
		RecordStdin:    *recordStdin,
	})
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	// Best-effort non-blocking FIFO prune after recording completes.
	retention := trace.DefaultRetention
	if policyActive && activePolicy.RetentionDays > 0 {
		if polRet := time.Duration(activePolicy.RetentionDays) * 24 * time.Hour; polRet < retention {
			retention = polRet
		}
	}
	_, _ = trace.Prune(dir, trace.DefaultQuotaBytes, retention)

	var receiptPath string
	if *emitReceipt || strings.TrimSpace(os.Getenv("FABRIAL_SESSION_ID")) != "" {
		signingKey, kErr := loadOrCreateWorkstationMLDSA87Key(filepath.Dir(dir))
		if kErr != nil {
			return renderTraceErr(stderr, kErr, *asJSON, *showWhy)
		}
		rp, env, rErr := receipt.Emit(res.Summary, receipt.EmitOptions{SigningKey: signingKey})
		if rErr != nil {
			return renderTraceErr(stderr, rErr, *asJSON, *showWhy)
		}
		receiptPath = rp
		if sErr := saveTraceReceiptSidecar(dir, res.Summary.TraceID, env); sErr != nil {
			return renderTraceErr(stderr, sErr, *asJSON, *showWhy)
		}
	}

	if *asJSON {
		payload := map[string]any{
			"summary":      res.Summary,
			"exit_code":    res.ExitCode,
			"receipt_path": receiptPath,
		}
		_ = json.NewEncoder(stderr).Encode(payload)
	} else if *quiet {
		_, _ = fmt.Fprintln(stderr, res.Summary.TraceID)
	} else {
		_, _ = fmt.Fprintf(stderr, "● tinmind: recorded %s (%d events, exit %d)\n  Replay: tinmind replay %s\n",
			res.Summary.TraceID, res.Summary.EventCount, res.ExitCode, res.Summary.TraceID)
		if res.Summary.DroppedChunks > 0 {
			_, _ = fmt.Fprintf(stderr, "  Note:   %d chunk(s) dropped under ring backpressure (child PTY stayed unblocked)\n", res.Summary.DroppedChunks)
		}
	}
	return res.ExitCode
}

func cmdReplay(args []string, stdin io.Reader, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	speed := fs.Float64("speed", 0, "playback speed multiplier (0 = instant, 1.0 = real-time, 2.0 = 2x)")
	step := fs.Bool("step", false, "pause for Enter after each event")
	safeANSI := fs.Bool("safe-ansi", true, "strip OSC-52/DCS/C1/Bidi attacks while keeping colors")
	unsafeRaw := fs.Bool("unsafe-raw-tty", false, "disable Safe-ANSI filter (unsafe for untrusted traces)")
	filter := fs.String("filter", "", "only show events of this type (stdout, finding, cmd_exit, ...)")
	failuresOnly := fs.Bool("failures-only", false, "only display failed commands and findings")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	includeLegacy := fs.Bool("include-legacy", false, "include legacy ~/.flightdeck/traces when resolving 'latest'")
	asJSON := fs.Bool("json", defaultJSONOutput(), "emit error/stats as JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	traceArg, flagArgs := extractFirstPositional(args)
	if code, ok := parseTinmindFlags(fs, flagArgs, stdout, stderr, "Usage: tinmind replay <trace-id|latest> [flags]", "TINMIND_REPLAY_FLAGS", "tinmind replay <trace-id>"); !ok {
		return code
	}
	if traceArg != "" && fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_REPLAY_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), "tinmind replay <trace-id> [flags]", *asJSON, *showWhy)
	}
	if traceArg == "" {
		if fs.NArg() > 1 {
			return renderUsageErr(stderr, "TINMIND_REPLAY_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "tinmind replay <trace-id> [flags]", *asJSON, *showWhy)
		}
		if fs.NArg() == 1 {
			traceArg = fs.Arg(0)
		}
	}
	if traceArg == "" {
		return renderUsageErr(stderr, "TINMIND_MISSING_TRACE_ID", "trace ID is required", "tinmind list", *asJSON, *showWhy)
	}
	if *step && !isInteractiveTTY(stdin) {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_NON_TTY_STEP",
			Summary:        "replay --step requires an interactive terminal (TTY)",
			RemediationCmd: fmt.Sprintf("tinmind replay %s --speed 0", safeTraceRemediation(traceArg)),
			WhyOneLiner:    "Stepped playback waits for interactive Enter keystrokes and fails closed in non-TTY / CI pipes.",
			ExitCode:       ux.ExitUsageErr,
		}, *asJSON, *showWhy)
	}

	useRaw := *unsafeRaw || !*safeANSI
	if policyActive && activePolicy.StripANSIEscape && useRaw {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_POLICY_DENY",
			Summary:        "raw terminal replay (--unsafe-raw-tty / --safe-ansi=false) is denied by BONJOSKI_POLICY_TINMIND",
			RemediationCmd: fmt.Sprintf("tinmind replay %s", safeTraceRemediation(traceArg)),
			WhyOneLiner:    "Policy requires strip_ansi_escape=true to neutralize OSC-52, DCS, and Bidi terminal attacks.",
			ExitCode:       ux.ExitPolicyDeny,
		}, *asJSON, *showWhy)
	}

	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	info, err := resolveTraceOrLatest(dir, traceArg, *includeLegacy, fallbackDirs(*traceDir)...)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	stats, err := replay.Replay(context.Background(), info, stdout, replay.Options{
		Speed:        *speed,
		Step:         *step,
		StepReader:   stdin,
		UnsafeRawTTY: useRaw,
		FilterType:   *filter,
		FailuresOnly: *failuresOnly,
	})
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stderr).Encode(stats)
	}
	return ux.ExitOK
}

func cmdList(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	limit := fs.Int("limit", 25, "maximum traces to list")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseTinmindFlags(fs, args, stdout, stderr, "Usage: tinmind list [--limit N] [--trace-dir <dir>] [--json]", "TINMIND_LIST_FLAGS", "tinmind list"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_LIST_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "tinmind list [--limit N] [--json]", *asJSON, *showWhy)
	}
	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	traces, err := trace.ListTraces(dir, fallbackDirs(*traceDir)...)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	if *limit > 0 && len(traces) > *limit {
		traces = traces[:*limit]
	}

	if *asJSON {
		if traces == nil {
			traces = []trace.TraceInfo{}
		}
		_ = json.NewEncoder(stdout).Encode(traces)
		return ux.ExitOK
	}
	if len(traces) == 0 {
		_, _ = fmt.Fprintf(stdout, "No traces recorded yet. Run `tinmind record -- <command>` to capture a session.\n")
		return ux.ExitOK
	}
	for _, t := range traces {
		tag := "zst"
		if !t.Compressed {
			tag = "jsonl"
		}
		if t.Legacy {
			tag += ",legacy"
		}
		_, _ = fmt.Fprintf(stdout, "%-24s  %8d B  %-12s  %s\n",
			t.ID, t.SizeBytes, tag, t.ModTime.Format(time.RFC3339))
	}
	return ux.ExitOK
}

func cmdInspect(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("inspect", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	failuresOnly := fs.Bool("failures-only", false, "include only failures and findings")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	includeLegacy := fs.Bool("include-legacy", false, "include legacy ~/.flightdeck/traces when resolving 'latest'")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	traceArg, flagArgs := extractFirstPositional(args)
	if code, ok := parseTinmindFlags(fs, flagArgs, stdout, stderr, "Usage: tinmind inspect <trace-id|latest> [--failures-only] [--trace-dir <dir>] [--include-legacy] [--json]", "TINMIND_INSPECT_FLAGS", "tinmind inspect <trace-id>"); !ok {
		return code
	}
	if traceArg != "" && fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_INSPECT_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), "tinmind inspect <trace-id> [--failures-only] [--json]", *asJSON, *showWhy)
	}
	if traceArg == "" {
		if fs.NArg() > 1 {
			return renderUsageErr(stderr, "TINMIND_INSPECT_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "tinmind inspect <trace-id> [--failures-only] [--json]", *asJSON, *showWhy)
		}
		if fs.NArg() == 1 {
			traceArg = fs.Arg(0)
		}
	}
	if traceArg == "" {
		return renderUsageErr(stderr, "TINMIND_MISSING_TRACE_ID", "trace ID is required", "tinmind list", *asJSON, *showWhy)
	}

	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	info, err := resolveTraceOrLatest(dir, traceArg, *includeLegacy, fallbackDirs(*traceDir)...)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	summary := trace.Summary{
		TraceID:   info.ID,
		Path:      info.Path,
		SizeBytes: info.SizeBytes,
	}
	var highlights []trace.Event

	err = trace.StreamEvents(info, trace.DefaultMaxDecompressedBytes, func(ev trace.Event) error {
		summary.EventCount++
		if !ev.TS.IsZero() {
			if summary.StartTime.IsZero() || ev.TS.Before(summary.StartTime) {
				summary.StartTime = ev.TS
			}
			if ev.TS.After(summary.EndTime) {
				summary.EndTime = ev.TS
			}
		}
		if ev.Command != "" && summary.Command == "" {
			summary.Command = redact.StripAllANSI(ev.Command)
		}
		if ev.DroppedChunks > summary.DroppedChunks {
			summary.DroppedChunks = ev.DroppedChunks
		}
		if ev.ExitCode != nil {
			code := *ev.ExitCode
			summary.ExitCode = &code
			if code != 0 && ev.Type == trace.TypeCmdExit {
				summary.FailureCount++
				highlights = append(highlights, ev)
			}
		}
		if ev.Type == trace.TypeFinding {
			summary.FindingCount++
			highlights = append(highlights, ev)
		} else if !*failuresOnly && (ev.Type == trace.TypeCmdExit || ev.Type == trace.TypeMCPCall) {
			highlights = append(highlights, ev)
		}
		return nil
	})
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	if !summary.StartTime.IsZero() && !summary.EndTime.IsZero() {
		summary.Duration = summary.EndTime.Sub(summary.StartTime)
	}

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"summary":    summary,
			"highlights": highlights,
		})
		return ux.ExitOK
	}

	exitStr := "n/a"
	if summary.ExitCode != nil {
		exitStr = fmt.Sprintf("%d", *summary.ExitCode)
	}
	_, _ = fmt.Fprintf(stdout, "Trace %s | events=%d failures=%d findings=%d exit=%s duration=%s\n",
		summary.TraceID, summary.EventCount, summary.FailureCount, summary.FindingCount, exitStr, summary.Duration.Round(time.Millisecond))
	if summary.Command != "" {
		_, _ = fmt.Fprintf(stdout, "  Cmd: %s\n", ux.SanitizeSingleLine(summary.Command))
	}
	for _, h := range highlights {
		msg := ux.SanitizeSingleLine(h.Data)
		if msg == "" {
			msg = ux.SanitizeSingleLine(h.Command)
		}
		if len(msg) > 120 {
			msg = msg[:117] + "..."
		}
		_, _ = fmt.Fprintf(stdout, "  [%s] %s\n", ux.SanitizeSingleLine(h.Type), msg)
	}
	return ux.ExitOK
}

func cmdExport(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	forCoppermind := fs.Bool("for-coppermind", true, "export <=16 MiB ANSI-stripped JSONL for coppermind")
	outPath := fs.String("o", "", "output file path (default or '-' writes to stdout)")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	includeLegacy := fs.Bool("include-legacy", false, "include legacy ~/.flightdeck/traces when resolving 'latest'")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output metadata as JSON (when writing to -o <file>)")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	traceArg, flagArgs := extractFirstPositional(args)
	if code, ok := parseTinmindFlags(fs, flagArgs, stdout, stderr, "Usage: tinmind export <trace-id|latest> [--for-coppermind] [-o <path|->] [--include-legacy] [--json]", "TINMIND_EXPORT_FLAGS", "tinmind export <trace-id> --for-coppermind"); !ok {
		return code
	}
	if traceArg != "" && fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_EXPORT_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), "tinmind export <trace-id> [-o <path|->]", *asJSON, *showWhy)
	}
	if traceArg == "" {
		if fs.NArg() > 1 {
			return renderUsageErr(stderr, "TINMIND_EXPORT_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "tinmind export <trace-id> [-o <path|->]", *asJSON, *showWhy)
		}
		if fs.NArg() == 1 {
			traceArg = fs.Arg(0)
		}
	}
	if traceArg == "" {
		return renderUsageErr(stderr, "TINMIND_MISSING_TRACE_ID", "trace ID is required", "tinmind list", *asJSON, *showWhy)
	}
	_ = *forCoppermind

	trimmedOut := strings.TrimSpace(*outPath)
	if policyActive && !activePolicy.AllowExternalExport && trimmedOut != "" && trimmedOut != "-" {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_POLICY_DENY",
			Summary:        "external file export (-o <path>) is denied by BONJOSKI_POLICY_TINMIND (allow_external_export=false)",
			RemediationCmd: fmt.Sprintf("tinmind export %s -o -", safeTraceRemediation(traceArg)),
			WhyOneLiner:    "Policy restricts trace export to stdout pipes unless allow_external_export=true.",
			ExitCode:       ux.ExitPolicyDeny,
		}, *asJSON, *showWhy)
	}

	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	info, err := resolveTraceOrLatest(dir, traceArg, *includeLegacy, fallbackDirs(*traceDir)...)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	maxBytes := trace.CoppermindMaxTraceBytes
	if policyActive && activePolicy.MaxTraceBytes > 0 && activePolicy.MaxTraceBytes < maxBytes {
		maxBytes = activePolicy.MaxTraceBytes
	}

	if trimmedOut == "" || trimmedOut == "-" {
		_, _, err := trace.ExportForCoppermindWithLimit(info, stdout, maxBytes)
		if err != nil {
			return renderTraceErr(stderr, err, *asJSON, *showWhy)
		}
		return ux.ExitOK
	}

	absOut, err := filepath.Abs(trimmedOut)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	parent := filepath.Dir(absOut)
	base := filepath.Base(absOut)
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	outRoot, err := os.OpenRoot(parent)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	defer func() { _ = outRoot.Close() }()
	if fi, serr := outRoot.Lstat(base); serr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return renderTraceErr(stderr, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, absOut), *asJSON, *showWhy)
		}
		if !fi.Mode().IsRegular() {
			return renderTraceErr(stderr, fmt.Errorf("%s is not a regular file", absOut), *asJSON, *showWhy)
		}
	}
	tmpName := fmt.Sprintf("%s.tmp.%d.%d.%d", base, os.Getpid(), time.Now().UnixNano(), atomicTmpSeq.Add(1))
	tmpFile, err := outRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	written, count, expErr := trace.ExportForCoppermindWithLimit(info, tmpFile, maxBytes)
	chErr := tmpFile.Chmod(0o600)
	cErr := tmpFile.Close()
	if expErr != nil || chErr != nil || cErr != nil {
		_ = outRoot.Remove(tmpName)
		if expErr != nil {
			return renderTraceErr(stderr, expErr, *asJSON, *showWhy)
		}
		if chErr != nil {
			return renderTraceErr(stderr, chErr, *asJSON, *showWhy)
		}
		return renderTraceErr(stderr, cErr, *asJSON, *showWhy)
	}
	if err := outRoot.Rename(tmpName, base); err != nil {
		_ = outRoot.Remove(tmpName)
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"trace_id":      info.ID,
			"output_path":   *outPath,
			"events":        count,
			"bytes_written": written,
		})
	} else {
		_, _ = fmt.Fprintf(stdout, "Exported %s (%d events, %d bytes) -> %s\n", info.ID, count, written, *outPath)
	}
	return ux.ExitOK
}

func cmdPrune(args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs := flag.NewFlagSet("prune", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	maxMB := fs.Int64("max-mb", 500, "maximum total trace storage in MiB")
	maxDays := fs.Int("max-days", 7, "maximum trace age in days")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	dryRun := fs.Bool("dry-run", false, "preview eligible deletions without removing traces")
	fs.BoolVar(dryRun, "n", false, "preview eligible deletions (alias for --dry-run)")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseTinmindFlags(fs, args, stdout, stderr, "Usage: tinmind prune [--max-mb 500] [--max-days 7] [--dry-run|-n] [--trace-dir <dir>] [--json]", "TINMIND_PRUNE_FLAGS", "tinmind prune --max-mb 500 --max-days 7 --dry-run"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_PRUNE_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "tinmind prune [--max-mb 500] [--max-days 7] [--dry-run]", *asJSON, *showWhy)
	}
	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	days := *maxDays
	if policyActive && activePolicy.RetentionDays > 0 && (days <= 0 || days > activePolicy.RetentionDays) {
		days = activePolicy.RetentionDays
	}
	var res *trace.PruneResult
	if *dryRun {
		res, err = trace.PruneDryRun(dir, *maxMB*1024*1024, time.Duration(days)*24*time.Hour)
	} else {
		res, err = trace.Prune(dir, *maxMB*1024*1024, time.Duration(days)*24*time.Hour)
	}
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(res)
		return ux.ExitOK
	}
	if *dryRun {
		_, _ = fmt.Fprintf(stdout, "[dry-run] Would prune %d trace(s) (%d bytes reclaimable); %d kept (%d bytes remaining)\n",
			res.RemovedFiles, res.FreedBytes, res.KeptFiles, res.RemainingB)
	} else {
		_, _ = fmt.Fprintf(stdout, "Pruned %d trace(s) (%d bytes freed); %d kept (%d bytes remaining)\n",
			res.RemovedFiles, res.FreedBytes, res.KeptFiles, res.RemainingB)
	}
	return ux.ExitOK
}

type doctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

func cmdDoctor(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	traceDir := fs.String("trace-dir", "", "override trace directory")
	strict := fs.Bool("strict", false, "fail non-zero on any warn or fail check")
	fixFlag := fs.Bool("fix", false, "safely tighten permissions (0700 dir / 0600 files) and clean stale unheld .prune.lock (refuses symlinks)")
	dryRun := fs.Bool("dry-run", false, "preview --fix actions without mutating the filesystem")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseTinmindFlags(fs, args, stdout, stderr, "Usage: tinmind doctor [--trace-dir <dir>] [--fix] [--dry-run] [--strict] [--json]", "TINMIND_DOCTOR_FLAGS", "tinmind doctor"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_DOCTOR_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "tinmind doctor [--fix] [--dry-run] [--strict] [--json]", *asJSON, *showWhy)
	}
	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	checks := make([]doctorCheck, 0, 5)
	fixesApplied := make([]string, 0)
	plannedFixes := make([]string, 0)
	overallStatus := "ok"
	exitCode := ux.ExitOK

	dirFI, statErr := trace.VerifySafeTraceDirReadOnly(dir)
	var traces []trace.TraceInfo
	if os.IsNotExist(statErr) {
		overallStatus = "uninitialized"
		checks = append(checks, doctorCheck{
			Name:        "trace-dir-safety",
			Status:      "skipped",
			Detail:      fmt.Sprintf("%s does not exist yet (will be created 0700 on first record)", ux.SanitizeSingleLine(dir)),
			Remediation: "tinmind record -- <command>",
		})
		if *strict {
			exitCode = ux.ExitGeneralErr
		}
		if fallbacks := fallbackDirs(*traceDir); len(fallbacks) > 0 {
			traces, err = trace.ListTraces(dir, fallbacks...)
			if err != nil {
				return renderTraceErr(stderr, err, *asJSON, *showWhy)
			}
		}
	} else if statErr != nil {
		return renderTraceErr(stderr, statErr, *asJSON, *showWhy)
	} else {
		perm := dirFI.Mode().Perm()
		if runtime.GOOS != "windows" && perm&0o077 != 0 {
			if *fixFlag && !*dryRun {
				if cErr := chmodDirNoFollow(dir, 0o700); cErr == nil {
					fixesApplied = append(fixesApplied, fmt.Sprintf("chmod 0700 %s", dir))
					if refreshed, rErr := os.Lstat(dir); rErr == nil {
						dirFI = refreshed
						perm = dirFI.Mode().Perm()
					}
				}
			} else if *fixFlag && *dryRun {
				plannedFixes = append(plannedFixes, fmt.Sprintf("chmod 0700 %s", dir))
			}
		}
		if runtime.GOOS != "windows" && perm&0o077 != 0 {
			checks = append(checks, doctorCheck{
				Name:        "trace-dir-safety",
				Status:      "warn",
				Detail:      fmt.Sprintf("%s has mode %04o (recommend 0700)", ux.SanitizeSingleLine(dir), perm),
				Remediation: fmt.Sprintf("tinmind doctor --fix --trace-dir %q", ux.SanitizeSingleLine(dir)),
			})
			overallStatus = "degraded"
			if *strict {
				exitCode = ux.ExitGeneralErr
			}
		} else {
			checks = append(checks, doctorCheck{
				Name:   "trace-dir-safety",
				Status: "pass",
				Detail: fmt.Sprintf("%s verified non-symlink mode %04o", ux.SanitizeSingleLine(dir), perm),
			})
		}
		traces, err = trace.ListTraces(dir, fallbackDirs(*traceDir)...)
		if err != nil {
			return renderTraceErr(stderr, err, *asJSON, *showWhy)
		}
	}

	var primaryRoot *os.Root
	if dirFI != nil {
		var rErr error
		primaryRoot, rErr = os.OpenRoot(dir)
		if rErr != nil {
			return renderTraceErr(stderr, fmt.Errorf("%w: open root %q: %v", trace.ErrUnsafeTraceDir, dir, rErr), *asJSON, *showWhy)
		}
		defer func() { _ = primaryRoot.Close() }()
	}

	var totalBytes int64
	legacyCount := 0
	looseFiles := 0
	for _, t := range traces {
		totalBytes += t.SizeBytes
		if t.Legacy {
			legacyCount++
			continue
		}
		if primaryRoot != nil {
			base := filepath.Base(t.Path)
			fi, lerr := primaryRoot.Lstat(base)
			if lerr != nil {
				if os.IsNotExist(lerr) {
					continue
				}
				return renderTraceErr(stderr, fmt.Errorf("%w: lstat %q: %v", trace.ErrUnsafeTraceDir, t.Path, lerr), *asJSON, *showWhy)
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return renderTraceErr(stderr, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, t.Path), *asJSON, *showWhy)
			}
			if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
				if *fixFlag && !*dryRun {
					full := filepath.Join(dir, base)
					if chmodFileInRoot(primaryRoot, base, 0o600) == nil {
						fixesApplied = append(fixesApplied, fmt.Sprintf("chmod 0600 %s", full))
						continue
					}
				} else if *fixFlag && *dryRun {
					plannedFixes = append(plannedFixes, fmt.Sprintf("chmod 0600 %s", filepath.Join(dir, base)))
				}
				looseFiles++
			}
		}
	}

	if looseFiles > 0 {
		checks = append(checks, doctorCheck{
			Name:        "trace-file-perms",
			Status:      "warn",
			Detail:      fmt.Sprintf("%d trace file(s) have group/other permissions wider than 0600", looseFiles),
			Remediation: fmt.Sprintf("tinmind doctor --fix --trace-dir %q", ux.SanitizeSingleLine(dir)),
		})
		if overallStatus == "ok" {
			overallStatus = "degraded"
		}
		if *strict {
			exitCode = ux.ExitGeneralErr
		}
	} else {
		checks = append(checks, doctorCheck{
			Name:   "trace-file-perms",
			Status: "pass",
			Detail: "all primary trace files are 0600 or stricter",
		})
	}

	// Prune-lock hygiene check (fail closed on symlink or non-regular lockfile; do not unlink persistent flock inode)
	if primaryRoot != nil {
		if lfi, lerr := primaryRoot.Lstat(".prune.lock"); lerr == nil {
			if lfi.Mode()&os.ModeSymlink != 0 {
				return renderTraceErr(stderr, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, filepath.Join(dir, ".prune.lock")), *asJSON, *showWhy)
			}
			if !lfi.Mode().IsRegular() {
				return renderTraceErr(stderr, fmt.Errorf("%w: %s is not a regular file", trace.ErrUnsafeTraceDir, filepath.Join(dir, ".prune.lock")), *asJSON, *showWhy)
			}
			checks = append(checks, doctorCheck{
				Name:   "prune-lock-hygiene",
				Status: "pass",
				Detail: "prune lock healthy/clean",
			})
		} else if os.IsNotExist(lerr) {
			checks = append(checks, doctorCheck{
				Name:   "prune-lock-hygiene",
				Status: "pass",
				Detail: "no .prune.lock present",
			})
		} else {
			return renderTraceErr(stderr, fmt.Errorf("%w: lstat .prune.lock: %v", trace.ErrUnsafeTraceDir, lerr), *asJSON, *showWhy)
		}
	}

	if len(fallbackDirs(*traceDir)) == 0 {
		checks = append(checks, doctorCheck{
			Name:   "legacy-flightdeck-traces",
			Status: "skipped",
			Detail: "legacy discovery bypassed via --trace-dir or TINMIND_TRACE_DIR",
		})
	} else if legacyCount > 0 {
		checks = append(checks, doctorCheck{
			Name:        "legacy-flightdeck-traces",
			Status:      "warn",
			Detail:      fmt.Sprintf("%d legacy trace(s) discovered in ~/.flightdeck/traces", legacyCount),
			Remediation: "tinmind list",
		})
		if overallStatus == "ok" {
			overallStatus = "degraded"
		}
		if *strict {
			exitCode = ux.ExitGeneralErr
		}
	} else {
		checks = append(checks, doctorCheck{
			Name:   "legacy-flightdeck-traces",
			Status: "pass",
			Detail: "no legacy ~/.flightdeck/traces pending",
		})
	}

	quotaPct := float64(totalBytes) / float64(trace.DefaultQuotaBytes) * 100
	if quotaPct >= 90.0 {
		checks = append(checks, doctorCheck{
			Name:        "quota-usage",
			Status:      "warn",
			Detail:      fmt.Sprintf("%d B / %d B (%.1f%% of 500 MiB quota)", totalBytes, trace.DefaultQuotaBytes, quotaPct),
			Remediation: "tinmind prune --max-mb 500 --max-days 7",
		})
		if overallStatus == "ok" {
			overallStatus = "degraded"
		}
		if *strict {
			exitCode = ux.ExitGeneralErr
		}
	} else {
		checks = append(checks, doctorCheck{
			Name:   "quota-usage",
			Status: "pass",
			Detail: fmt.Sprintf("%d B / %d B (%.1f%% of 500 MiB quota)", totalBytes, trace.DefaultQuotaBytes, quotaPct),
		})
	}

	status := map[string]any{
		"tool":            "tinmind",
		"version":         version.Version,
		"status":          overallStatus,
		"dry_run":         *dryRun,
		"trace_dir":       dir,
		"trace_count":     len(traces),
		"legacy_traces":   legacyCount,
		"total_bytes":     totalBytes,
		"quota_bytes":     trace.DefaultQuotaBytes,
		"safe_ansi_mode":  "default-on",
		"network_sockets": 0,
		"fixes_applied":   fixesApplied,
		"planned_fixes":   plannedFixes,
		"checks":          checks,
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(status)
		return exitCode
	}
	icon := "✓"
	if overallStatus != "ok" {
		icon = "⚠"
	}
	_, _ = fmt.Fprintf(stdout, "%s tinmind v%s %s | dir=%s | traces=%d (legacy=%d) | size=%d B / 500 MiB\n",
		icon, version.Version, overallStatus, ux.SanitizeSingleLine(dir), len(traces), legacyCount, totalBytes)
	for _, f := range fixesApplied {
		_, _ = fmt.Fprintf(stdout, "  [FIXED] %s\n", ux.SanitizeSingleLine(f))
	}
	for _, f := range plannedFixes {
		_, _ = fmt.Fprintf(stdout, "  [DRY-RUN] would %s\n", ux.SanitizeSingleLine(f))
	}
	for _, c := range checks {
		_, _ = fmt.Fprintf(stdout, "  [%s] %s: %s\n", strings.ToUpper(c.Status), c.Name, ux.SanitizeSingleLine(c.Detail))
	}
	return exitCode
}

const exitVerifyTamper = 3

func cmdVerify(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	receiptFlag := fs.String("receipt", "", "path to BLPR-v1 DSSE receipt (.dsse.json)")
	pubKeyFlag := fs.String("pubkey", "", "path to raw/hex/base64 ML-DSA-87 public key")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	includeLegacy := fs.Bool("include-legacy", false, "include legacy ~/.flightdeck/traces when resolving 'latest'")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	traceArg, flagArgs := extractFirstPositional(args)
	if code, ok := parseTinmindFlags(fs, flagArgs, stdout, stderr, "Usage: tinmind verify <trace-id|latest> [--receipt <dsse.json>] [--pubkey <mldsa87.pub>] [--trace-dir <dir>] [--include-legacy] [--json]", "TINMIND_VERIFY_FLAGS", "tinmind verify latest --json"); !ok {
		return code
	}
	if traceArg != "" && fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_VERIFY_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), "tinmind verify <trace-id|latest> [--json]", *asJSON, *showWhy)
	}
	if traceArg == "" {
		if fs.NArg() > 1 {
			return renderUsageErr(stderr, "TINMIND_VERIFY_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "tinmind verify <trace-id|latest> [--json]", *asJSON, *showWhy)
		}
		if fs.NArg() == 1 {
			traceArg = fs.Arg(0)
		}
	}
	if traceArg == "" {
		return renderUsageErr(stderr, "TINMIND_MISSING_TRACE_ID", "trace ID or 'latest' is required", "tinmind verify latest", *asJSON, *showWhy)
	}

	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	info, err := resolveTraceOrLatest(dir, traceArg, *includeLegacy, fallbackDirs(*traceDir)...)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	rcptPath := strings.TrimSpace(*receiptFlag)
	if rcptPath == "" {
		candidate := filepath.Join(dir, info.ID+".receipt.dsse.json")
		if _, sErr := os.Lstat(candidate); sErr == nil {
			rcptPath = candidate
		}
	}
	if rcptPath == "" {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_RECEIPT_NOT_FOUND",
			Summary:        fmt.Sprintf("no BLPR-v1 DSSE receipt found for trace %s", info.ID),
			RemediationCmd: fmt.Sprintf("tinmind verify %s --receipt <file.dsse.json> --pubkey <mldsa87.pub>", info.ID),
			WhyOneLiner:    "Verify validates ML-DSA-87 DSSE signatures and SHA-512 trace digests against an emitted BLPR-v1 receipt.",
			ExitCode:       ux.ExitGeneralErr,
		}, *asJSON, *showWhy)
	}

	rcptFI, lErr := os.Lstat(rcptPath)
	if lErr != nil {
		return renderTraceErr(stderr, lErr, *asJSON, *showWhy)
	}
	if rcptFI.Mode()&os.ModeSymlink != 0 {
		return renderTraceErr(stderr, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, rcptPath), *asJSON, *showWhy)
	}
	rcptBytes, err := readRegularLimited(rcptPath, 2*1024*1024)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	var env receipt.DSSEEnvelope
	if err := json.Unmarshal(rcptBytes, &env); err != nil {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        fmt.Sprintf("corrupt DSSE receipt %s: %v", rcptPath, err),
			RemediationCmd: "tinmind record --receipt -- <command>",
			WhyOneLiner:    "Tampered or malformed DSSE receipts are rejected fail-closed with exit 3.",
			ExitCode:       exitVerifyTamper,
		}, *asJSON, *showWhy)
	}

	pubPath := strings.TrimSpace(*pubKeyFlag)
	if pubPath == "" {
		cand := filepath.Join(filepath.Dir(dir), "mldsa87.pub")
		if _, sErr := os.Lstat(cand); sErr == nil {
			pubPath = cand
		}
	}
	if pubPath == "" {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_PUBKEY_NOT_FOUND",
			Summary:        "ML-DSA-87 verification public key not found",
			RemediationCmd: fmt.Sprintf("tinmind verify %s --receipt %q --pubkey <mldsa87.pub>", info.ID, rcptPath),
			WhyOneLiner:    "Pass --pubkey <file> or record with --receipt to populate ~/.tinmind/mldsa87.pub.",
			ExitCode:       ux.ExitGeneralErr,
		}, *asJSON, *showWhy)
	}
	pub, pErr := loadMLDSA87PublicKey(pubPath)
	if pErr != nil {
		if errors.Is(pErr, trace.ErrSymlinkRefused) {
			return renderTraceErr(stderr, pErr, *asJSON, *showWhy)
		}
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_INVALID_PUBKEY",
			Summary:        fmt.Sprintf("invalid ML-DSA-87 public key %s: %v", pubPath, pErr),
			RemediationCmd: "tinmind verify --pubkey <mldsa87.pub> <trace-id>",
			WhyOneLiner:    "Verify requires a valid FIPS 204 ML-DSA-87 public key (raw, hex, or base64).",
			ExitCode:       exitVerifyTamper,
		}, *asJSON, *showWhy)
	}

	stmt, verifiedKeyID, vErr := receipt.VerifyWithKeyID(&env, pub)
	if vErr != nil {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        fmt.Sprintf("BLPR-v1 DSSE ML-DSA-87 signature verification failed: %v", vErr),
			RemediationCmd: "tinmind inspect " + info.ID,
			WhyOneLiner:    "The DSSE receipt signature did not verify under the pinned ML-DSA-87 public key.",
			ExitCode:       exitVerifyTamper,
		}, *asJSON, *showWhy)
	}

	if len(stmt.Subject) == 0 {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        "BLPR-v1 statement contains zero subjects",
			RemediationCmd: "tinmind inspect " + info.ID,
			WhyOneLiner:    "Verified receipts must bind a SHA-512 trace file digest subject.",
			ExitCode:       exitVerifyTamper,
		}, *asJSON, *showWhy)
	}
	expectedSHA := strings.ToLower(strings.TrimSpace(stmt.Subject[0].Digest["sha512"]))
	actualSHA, sErr := hashTraceSHA512(info)
	if sErr != nil {
		return renderTraceErr(stderr, sErr, *asJSON, *showWhy)
	}
	if len(expectedSHA) != 128 || subtle.ConstantTimeCompare([]byte(actualSHA), []byte(expectedSHA)) != 1 {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        fmt.Sprintf("SHA-512 trace digest mismatch for %s (trace altered after receipt signing)", info.ID),
			RemediationCmd: "tinmind inspect " + info.ID,
			WhyOneLiner:    "Trace file contents no longer match the SHA-512 digest sealed in the BLPR-v1 receipt.",
			ExitCode:       exitVerifyTamper,
		}, *asJSON, *showWhy)
	}

	var claimsMap map[string]any
	if err := json.Unmarshal(stmt.Predicate.Claims, &claimsMap); err != nil {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        fmt.Sprintf("receipt claims missing or malformed: %v", err),
			RemediationCmd: "tinmind inspect " + info.ID,
			WhyOneLiner:    "BLPR-v1 receipts must carry valid JSON claims binding trace_id.",
			ExitCode:       exitVerifyTamper,
		}, *asJSON, *showWhy)
	}
	cid, _ := claimsMap["trace_id"].(string)
	if strings.TrimSpace(cid) == "" || cid != info.ID {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_TAMPER_DETECTED",
			Summary:        fmt.Sprintf("receipt bound to trace %q, expected %q", cid, info.ID),
			RemediationCmd: "tinmind list",
			WhyOneLiner:    "Receipt claim trace_id must match the target trace.",
			ExitCode:       exitVerifyTamper,
		}, *asJSON, *showWhy)
	}

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"verified":     true,
			"trace_id":     info.ID,
			"sha512":       actualSHA,
			"receipt_id":   stmt.Predicate.ReceiptID,
			"receipt_path": rcptPath,
			"predicate":    stmt.PredicateType,
			"signer_keyid": verifiedKeyID,
		})
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "✓ Verified trace %s (ML-DSA-87 DSSE + SHA-512=%s...%s, receipt=%s)\n",
		info.ID, actualSHA[:12], actualSHA[len(actualSHA)-12:], stmt.Predicate.ReceiptID)
	return ux.ExitOK
}

func cmdCompletion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("completion", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", defaultJSONOutput(), "output error as JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	shellArg, flagArgs := extractFirstPositional(args)
	if code, ok := parseTinmindFlags(fs, flagArgs, stdout, stderr, "Usage: tinmind completion <bash|zsh|fish>", "TINMIND_COMPLETION_FLAGS", "tinmind completion zsh"); !ok {
		return code
	}
	if shellArg != "" && fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_COMPLETION_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), "tinmind completion <bash|zsh|fish>", *asJSON, *showWhy)
	}
	if shellArg == "" {
		if fs.NArg() > 1 {
			return renderUsageErr(stderr, "TINMIND_COMPLETION_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "tinmind completion <bash|zsh|fish>", *asJSON, *showWhy)
		}
		if fs.NArg() == 1 {
			shellArg = fs.Arg(0)
		}
	}
	if strings.TrimSpace(shellArg) == "" {
		return renderUsageErr(stderr, "TINMIND_MISSING_SHELL", "shell argument required (bash, zsh, or fish)", "tinmind completion zsh", *asJSON, *showWhy)
	}
	cmds := "record replay list inspect export verify debrief prune doctor policy completion version"
	switch strings.ToLower(strings.TrimSpace(shellArg)) {
	case "bash":
		_, _ = fmt.Fprintf(stdout, "# bash completion for tinmind\n_tinmind_completions() {\n  local cur=\"${COMP_WORDS[COMP_CWORD]}\"\n  if [[ ${COMP_CWORD} -eq 1 ]]; then\n    COMPREPLY=( $(compgen -W \"%s --help --version\" -- \"${cur}\") )\n    return 0\n  fi\n}\ncomplete -F _tinmind_completions tinmind\n", cmds)
	case "zsh":
		_, _ = fmt.Fprintf(stdout, "#compdef tinmind\n_tinmind() {\n  local -a cmds\n  cmds=(record replay list inspect export verify debrief prune doctor policy completion version)\n  if (( CURRENT == 2 )); then\n    _describe 'command' cmds\n  fi\n}\ncompdef _tinmind tinmind\n")
	case "fish":
		_, _ = fmt.Fprintln(stdout, "# fish completion for tinmind\ncomplete -c tinmind -f")
		for _, c := range strings.Fields(cmds) {
			_, _ = fmt.Fprintf(stdout, "complete -c tinmind -n '__fish_use_subcommand' -a '%s'\n", c)
		}
	default:
		return renderUsageErr(stderr, "TINMIND_INVALID_SHELL", fmt.Sprintf("unsupported shell %q (expected bash, zsh, or fish)", shellArg), "tinmind completion zsh", *asJSON, *showWhy)
	}
	return ux.ExitOK
}

func resolveTraceOrLatest(primaryDir, traceArg string, includeLegacy bool, fallback ...string) (*trace.TraceInfo, error) {
	if strings.EqualFold(strings.TrimSpace(traceArg), "latest") {
		var extras []string
		if includeLegacy {
			extras = fallback
		}
		traces, err := trace.ListTraces(primaryDir, extras...)
		if err != nil {
			return nil, err
		}
		if len(traces) == 0 {
			return nil, fmt.Errorf("%w: latest", trace.ErrTraceNotFound)
		}
		copyInfo := traces[0]
		return &copyInfo, nil
	}
	return trace.ResolveTrace(primaryDir, traceArg, fallback...)
}

func isInteractiveTTY(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	return term.IsTerminal(int(f.Fd()))
}

var atomicTmpSeq atomic.Uint64

func writeAtomicRootFile(root *os.Root, targetName string, data []byte) error {
	tmpName := fmt.Sprintf("%s.tmp.%d.%d.%d", targetName, os.Getpid(), time.Now().UnixNano(), atomicTmpSeq.Add(1))
	f, err := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(data)
	chErr := f.Chmod(0o600)
	cErr := f.Close()
	if wErr != nil {
		_ = root.Remove(tmpName)
		return wErr
	}
	if chErr != nil {
		_ = root.Remove(tmpName)
		return chErr
	}
	if cErr != nil {
		_ = root.Remove(tmpName)
		return cErr
	}
	if err := root.Rename(tmpName, targetName); err != nil {
		_ = root.Remove(tmpName)
		return err
	}
	return nil
}

func loadOrCreateWorkstationMLDSA87Key(baseDir string) (*mldsa.PrivateKey, error) {
	if fi, lErr := os.Lstat(baseDir); lErr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, baseDir)
		}
		if !fi.IsDir() {
			return nil, fmt.Errorf("%w: %s is not a directory", trace.ErrUnsafeTraceDir, baseDir)
		}
	} else if !os.IsNotExist(lErr) {
		return nil, lErr
	}
	if err := os.MkdirAll(baseDir, 0o700); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(baseDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	var priv *mldsa.PrivateKey
	lockErr := withExclusiveLock(root, "mldsa87.key.lock", func() error {
		fi, lErr := root.Lstat("mldsa87.key")
		if lErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
				return fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, filepath.Join(baseDir, "mldsa87.key"))
			}
			f, oErr := root.Open("mldsa87.key")
			if oErr != nil {
				return oErr
			}
			seed, rErr := io.ReadAll(io.LimitReader(f, mldsa.PrivateKeySize+1))
			_ = f.Close()
			if rErr != nil {
				return fmt.Errorf("read workstation ML-DSA-87 key: %w", rErr)
			}
			if len(seed) != mldsa.PrivateKeySize {
				return fmt.Errorf("corrupt workstation ML-DSA-87 key %s: invalid length %d (want %d)", filepath.Join(baseDir, "mldsa87.key"), len(seed), mldsa.PrivateKeySize)
			}
			k, kErr := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
			if kErr != nil {
				return fmt.Errorf("invalid workstation ML-DSA-87 key %s: %w", filepath.Join(baseDir, "mldsa87.key"), kErr)
			}
			priv = k
			return nil
		}
		if !os.IsNotExist(lErr) {
			return lErr
		}

		var seed [mldsa.PrivateKeySize]byte
		if _, err := rand.Read(seed[:]); err != nil {
			return err
		}
		k, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed[:])
		if err != nil {
			return err
		}
		if err := writeAtomicRootFile(root, "mldsa87.key", k.Bytes()); err != nil {
			return err
		}
		if err := writeAtomicRootFile(root, "mldsa87.pub", k.PublicKey().Bytes()); err != nil {
			return err
		}
		priv = k
		return nil
	})
	if lockErr != nil {
		return nil, lockErr
	}
	return priv, nil
}

func saveTraceReceiptSidecar(traceDir, traceID string, env *receipt.DSSEEnvelope) error {
	if env == nil || strings.TrimSpace(traceID) == "" {
		return nil
	}
	if err := trace.EnsureSafeTraceDir(traceDir); err != nil {
		return err
	}
	root, err := os.OpenRoot(traceDir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	fname := traceID + ".receipt.dsse.json"
	if fi, lErr := root.Lstat(fname); lErr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, filepath.Join(traceDir, fname))
	}
	data, err := json.MarshalIndent(env, "", "  ")
	if err != nil {
		return err
	}
	f, err := root.OpenFile(fname, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, wErr := f.Write(append(data, '\n'))
	cErr := f.Close()
	if wErr != nil {
		return wErr
	}
	return cErr
}

func readRegularLimited(path string, maxBytes int64) ([]byte, error) {
	parent := filepath.Dir(path)
	pfi, err := os.Lstat(parent)
	if err != nil {
		return nil, err
	}
	if pfi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, parent)
	}
	if !pfi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory", parent)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, path)
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	f, err := root.Open(filepath.Base(path))
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	sfi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !sfi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte cap", path, maxBytes)
	}
	return data, nil
}

func loadMLDSA87PublicKey(path string) (*mldsa.PublicKey, error) {
	raw, err := readRegularLimited(path, 32*1024)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(raw))
	if pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), raw); err == nil {
		return pub, nil
	}
	if dec, hErr := hex.DecodeString(trimmed); hErr == nil {
		if pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), dec); err == nil {
			return pub, nil
		}
	}
	if dec, bErr := base64.StdEncoding.DecodeString(trimmed); bErr == nil {
		if pub, err := mldsa.NewPublicKey(mldsa.MLDSA87(), dec); err == nil {
			return pub, nil
		}
	}
	return nil, errors.New("unsupported or corrupt ML-DSA-87 public key encoding")
}

func hashTraceSHA512(info *trace.TraceInfo) (string, error) {
	fiDir, err := os.Lstat(info.Dir)
	if err != nil {
		return "", err
	}
	if fiDir.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, info.Dir)
	}
	root, err := os.OpenRoot(info.Dir)
	if err != nil {
		return "", err
	}
	defer func() { _ = root.Close() }()
	fi, err := root.Lstat(info.Filename)
	if err != nil {
		return "", err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, info.Path)
	}
	if !fi.Mode().IsRegular() {
		return "", fmt.Errorf("trace %q is not a regular file", info.Path)
	}
	f, err := root.Open(info.Filename)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	h := sha512.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func resolvePrimaryDir(override string) (string, error) {
	if strings.TrimSpace(override) != "" {
		return filepath.Abs(override)
	}
	return trace.DefaultTraceDir()
}

func fallbackDirs(override string) []string {
	if strings.TrimSpace(override) != "" || strings.TrimSpace(os.Getenv("TINMIND_TRACE_DIR")) != "" {
		return nil
	}
	if legacy := trace.LegacyFlightdeckTraceDir(); legacy != "" {
		return []string{legacy}
	}
	return nil
}

func splitDashDash(args []string) (flags []string, child []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

// extractFirstPositional allows both `tinmind replay <id> --speed 2` and `tinmind replay --speed 2 <id>`.
func extractFirstPositional(args []string) (string, []string) {
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		return args[0], args[1:]
	}
	return "", args
}

func defaultJSONOutput() bool {
	return strings.EqualFold(strings.TrimSpace(os.Getenv("TINMIND_OUTPUT")), "json")
}

func resolveJSONFlag(args []string, fallback bool) bool {
	return resolveBoolFlagDefault(args, "json", fallback)
}

func resolveBoolFlag(args []string, name string) bool {
	return resolveBoolFlagDefault(args, name, false)
}

func resolveBoolFlagDefault(args []string, name string, fallback bool) bool {
	val := fallback
	longFlag := "--" + name
	shortFlag := "-" + name
	for _, a := range args {
		if a == "--" {
			break
		}
		switch {
		case a == longFlag || a == shortFlag:
			val = true
		case strings.HasPrefix(a, longFlag+"="):
			if parsed, err := strconv.ParseBool(strings.TrimPrefix(a, longFlag+"=")); err == nil {
				val = parsed
			}
		case strings.HasPrefix(a, shortFlag+"="):
			if parsed, err := strconv.ParseBool(strings.TrimPrefix(a, shortFlag+"=")); err == nil {
				val = parsed
			}
		}
	}
	return val
}

func parseTinmindFlags(fs *flag.FlagSet, args []string, stdout, stderr io.Writer, usageHeader, errCode, remediationCmd string) (int, bool) {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printSubcommandHelp(stdout, usageHeader, fs)
			return ux.ExitOK, false
		}
		asJSON := resolveJSONFlag(args, defaultJSONOutput())
		showWhy := resolveBoolFlag(args, "why")
		return renderUsageErr(stderr, errCode, err.Error(), remediationCmd, asJSON, showWhy), false
	}
	return ux.ExitOK, true
}

func printSubcommandHelp(w io.Writer, usageHeader string, fs *flag.FlagSet) {
	_, _ = fmt.Fprintf(w, "%s\n\nFlags:\n", usageHeader)
	fs.VisitAll(func(f *flag.Flag) {
		prefix := "--"
		if len(f.Name) == 1 {
			prefix = "-"
		}
		def := ""
		if f.DefValue != "" && f.DefValue != "false" {
			def = fmt.Sprintf(" (default %s)", f.DefValue)
		}
		_, _ = fmt.Fprintf(w, "  %s%-18s %s%s\n", prefix, f.Name, f.Usage, def)
	})
}

func buildCommit() string {
	if bi, ok := debug.ReadBuildInfo(); ok {
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" && strings.TrimSpace(s.Value) != "" {
				if len(s.Value) > 12 {
					return s.Value[:12]
				}
				return s.Value
			}
		}
	}
	return "dev"
}

func renderUsageErr(w io.Writer, code, msg, fix string, asJSON, showWhy bool) int {
	return renderFixForward(w, &ux.FixForwardError{
		Tool:           "tinmind",
		Code:           code,
		Summary:        msg,
		RemediationCmd: fix,
		WhyOneLiner:    "Run `tinmind --help` to see all supported commands and flags.",
		ExitCode:       ux.ExitUsageErr,
	}, asJSON, showWhy)
}

func renderTraceErr(w io.Writer, err error, asJSON, showWhy bool) int {
	ff := &ux.FixForwardError{
		Tool:           "tinmind",
		Code:           "TINMIND_ERROR",
		Summary:        err.Error(),
		RemediationCmd: "tinmind doctor",
		WhyOneLiner:    "Verify trace IDs and trace directory permissions.",
		ExitCode:       ux.ExitGeneralErr,
	}
	switch {
	case errors.Is(err, trace.ErrSymlinkRefused):
		ff.Code = "TINMIND_SYMLINK_REFUSED"
		ff.RemediationCmd = "rm <symlink> && tinmind doctor"
		ff.WhyOneLiner = "Symlinked trace files or directories are refused fail-closed to prevent host file disclosure."
		ff.DeepWhy = "Tinmind confines all trace I/O with os.OpenRoot and Lstat symlink checks so a hostile agent or untrusted trace cannot trick replay/export into reading ~/.ssh or overwriting arbitrary files."
		ff.ExitCode = ux.ExitSecurityErr
	case errors.Is(err, trace.ErrUnsafeTraceDir):
		ff.Code = "TINMIND_UNSAFE_TRACE_DIR"
		ff.RemediationCmd = "chmod 0700 ~/.tinmind/traces && tinmind doctor"
		ff.WhyOneLiner = "Trace directories must be regular, user-owned directories without group/world write bits."
		ff.ExitCode = ux.ExitSecurityErr
	case errors.Is(err, trace.ErrInvalidTraceID):
		ff.Code = "TINMIND_INVALID_TRACE_ID"
		ff.RemediationCmd = "tinmind list"
		ff.WhyOneLiner = "Trace IDs must be alphanumeric (plus . _ -) with no path separators or '..'."
		ff.ExitCode = ux.ExitPolicyDeny
	case errors.Is(err, trace.ErrTraceNotFound):
		ff.Code = "TINMIND_TRACE_NOT_FOUND"
		ff.RemediationCmd = "tinmind list"
		ff.WhyOneLiner = "Check available trace IDs in ~/.tinmind/traces (and legacy ~/.flightdeck/traces)."
		ff.ExitCode = ux.ExitNotFound
	case errors.Is(err, trace.ErrDecompressLimit), errors.Is(err, trace.ErrLineTooLong):
		ff.Code = "TINMIND_BOMB_LIMIT_EXCEEDED"
		ff.RemediationCmd = "tinmind inspect <trace-id>"
		ff.WhyOneLiner = "Trace exceeded safe streaming bounds (64 MiB decompressed / 1 MiB line cap)."
		ff.DeepWhy = "Decompression and line caps prevent malicious zstd bombs from exhausting workstation memory during replay or export."
		ff.ExitCode = ux.ExitPolicyDeny
	}
	return renderFixForward(w, ff, asJSON, showWhy)
}

func safeTraceRemediation(traceArg string) string {
	if ux.ValidateRemediationToken(traceArg) {
		return traceArg
	}
	return "<trace-id>"
}

func renderFixForward(w io.Writer, ff *ux.FixForwardError, asJSON, showWhy bool) int {
	_ = ff.Render(w, asJSON, showWhy)
	return ff.ExitCode
}
