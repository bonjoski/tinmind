package main

import (
	"context"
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
	"time"

	"github.com/bonjoski/tinmind/pkg/ptyrec"
	"github.com/bonjoski/tinmind/pkg/receipt"
	"github.com/bonjoski/tinmind/pkg/redact"
	"github.com/bonjoski/tinmind/pkg/replay"
	"github.com/bonjoski/tinmind/pkg/trace"
	"github.com/bonjoski/tinmind/pkg/ux"
	"github.com/bonjoski/tinmind/pkg/version"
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
	switch sub {
	case "-h", "--help", "help":
		printHelp(stdout)
		return ux.ExitOK
	case "-v", "--version", "version":
		return cmdVersion(rest, stdout, stderr)
	case "record", "rec":
		return cmdRecord(rest, stdin, stdout, stderr)
	case "replay", "play":
		return cmdReplay(rest, stdin, stdout, stderr)
	case "list", "ls":
		return cmdList(rest, stdout, stderr)
	case "inspect", "show":
		return cmdInspect(rest, stdout, stderr)
	case "export":
		return cmdExport(rest, stdout, stderr)
	case "prune":
		return cmdPrune(rest, stdout, stderr)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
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
			WhyOneLiner:    "Supported commands: record, replay, list, inspect, export, prune, doctor, version.",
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
  tinmind replay <trace-id> [flags]               Replay a recorded or Aegisbox trace (--safe-ansi default)
  tinmind list [--limit N] [--json]               List local traces (including legacy ~/.flightdeck/traces)
  tinmind inspect <trace-id> [--failures-only]    Summarize events, exit codes, and security findings
  tinmind export <trace-id> [-o <path|->]         Export clean <=16 MiB JSONL for coppermind

Maintenance & Diagnostics:
  tinmind prune [--max-mb 500] [--max-days 7]     Enforce FIFO disk quota and retention window
  tinmind doctor [--strict] [--json]              Verify trace directory safety, permissions, and quota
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

func cmdRecord(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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

	res, err := ptyrec.Record(context.Background(), childArgs, ptyrec.Options{
		TraceDir:    dir,
		TraceID:     *sessionID,
		Format:      *format,
		Stdin:       stdin,
		Stdout:      stdout,
		RecordStdin: *recordStdin,
	})
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	// Best-effort non-blocking FIFO prune after recording completes.
	_, _ = trace.Prune(dir, trace.DefaultQuotaBytes, trace.DefaultRetention)

	var receiptPath string
	if *emitReceipt || strings.TrimSpace(os.Getenv("FABRIAL_SESSION_ID")) != "" {
		if rp, _, rerr := receipt.Emit(res.Summary, receipt.EmitOptions{}); rerr == nil {
			receiptPath = rp
		}
	}

	if *asJSON {
		payload := map[string]any{
			"summary":      res.Summary,
			"exit_code":    res.ExitCode,
			"receipt_path": receiptPath,
		}
		_ = json.NewEncoder(stderr).Encode(payload)
	} else {
		_, _ = fmt.Fprintf(stderr, "● tinmind: recorded %s (%d events, exit %d)\n  Replay: tinmind replay %s\n",
			res.Summary.TraceID, res.Summary.EventCount, res.ExitCode, res.Summary.TraceID)
		if res.Summary.DroppedChunks > 0 {
			_, _ = fmt.Fprintf(stderr, "  Note:   %d chunk(s) dropped under ring backpressure (child PTY stayed unblocked)\n", res.Summary.DroppedChunks)
		}
	}
	return res.ExitCode
}

func cmdReplay(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	speed := fs.Float64("speed", 0, "playback speed multiplier (0 = instant, 1.0 = real-time, 2.0 = 2x)")
	step := fs.Bool("step", false, "pause for Enter after each event")
	safeANSI := fs.Bool("safe-ansi", true, "strip OSC-52/DCS/C1/Bidi attacks while keeping colors")
	unsafeRaw := fs.Bool("unsafe-raw-tty", false, "disable Safe-ANSI filter (unsafe for untrusted traces)")
	filter := fs.String("filter", "", "only show events of this type (stdout, finding, cmd_exit, ...)")
	failuresOnly := fs.Bool("failures-only", false, "only display failed commands and findings")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "emit error/stats as JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	traceArg, flagArgs := extractFirstPositional(args)
	if code, ok := parseTinmindFlags(fs, flagArgs, stdout, stderr, "Usage: tinmind replay <trace-id> [flags]", "TINMIND_REPLAY_FLAGS", "tinmind replay <trace-id>"); !ok {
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

	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	info, err := trace.ResolveTrace(dir, traceArg, fallbackDirs(*traceDir)...)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	useRaw := *unsafeRaw || !*safeANSI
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
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	traceArg, flagArgs := extractFirstPositional(args)
	if code, ok := parseTinmindFlags(fs, flagArgs, stdout, stderr, "Usage: tinmind inspect <trace-id> [--failures-only] [--trace-dir <dir>] [--json]", "TINMIND_INSPECT_FLAGS", "tinmind inspect <trace-id>"); !ok {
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
	info, err := trace.ResolveTrace(dir, traceArg, fallbackDirs(*traceDir)...)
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

func cmdExport(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	forCoppermind := fs.Bool("for-coppermind", true, "export <=16 MiB ANSI-stripped JSONL for coppermind")
	outPath := fs.String("o", "", "output file path (default or '-' writes to stdout)")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output metadata as JSON (when writing to -o <file>)")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	traceArg, flagArgs := extractFirstPositional(args)
	if code, ok := parseTinmindFlags(fs, flagArgs, stdout, stderr, "Usage: tinmind export <trace-id> [--for-coppermind] [-o <path|->] [--json]", "TINMIND_EXPORT_FLAGS", "tinmind export <trace-id> --for-coppermind"); !ok {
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

	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	info, err := trace.ResolveTrace(dir, traceArg, fallbackDirs(*traceDir)...)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	var dst io.Writer = stdout
	var outFile *os.File
	var outRoot *os.Root
	trimmedOut := strings.TrimSpace(*outPath)
	if trimmedOut != "" && trimmedOut != "-" {
		absOut, err := filepath.Abs(trimmedOut)
		if err != nil {
			return renderTraceErr(stderr, err, *asJSON, *showWhy)
		}
		parent := filepath.Dir(absOut)
		base := filepath.Base(absOut)
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return renderTraceErr(stderr, err, *asJSON, *showWhy)
		}
		outRoot, err = os.OpenRoot(parent)
		if err != nil {
			return renderTraceErr(stderr, err, *asJSON, *showWhy)
		}
		defer func() { _ = outRoot.Close() }()
		if fi, serr := outRoot.Lstat(base); serr == nil && fi.Mode()&os.ModeSymlink != 0 {
			return renderTraceErr(stderr, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, absOut), *asJSON, *showWhy)
		}
		outFile, err = outRoot.OpenFile(base, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
		if err != nil {
			return renderTraceErr(stderr, err, *asJSON, *showWhy)
		}
		defer func() { _ = outFile.Close() }()
		dst = outFile
	}

	written, count, err := trace.ExportForCoppermind(info, dst)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	if outFile != nil {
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
	}
	return ux.ExitOK
}

func cmdPrune(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("prune", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	maxMB := fs.Int64("max-mb", 500, "maximum total trace storage in MiB")
	maxDays := fs.Int("max-days", 7, "maximum trace age in days")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseTinmindFlags(fs, args, stdout, stderr, "Usage: tinmind prune [--max-mb 500] [--max-days 7] [--trace-dir <dir>] [--json]", "TINMIND_PRUNE_FLAGS", "tinmind prune --max-mb 500 --max-days 7"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_PRUNE_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "tinmind prune [--max-mb 500] [--max-days 7]", *asJSON, *showWhy)
	}
	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	res, err := trace.Prune(dir, *maxMB*1024*1024, time.Duration(*maxDays)*24*time.Hour)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(res)
		return ux.ExitOK
	}
	_, _ = fmt.Fprintf(stdout, "Pruned %d trace(s) (%d bytes freed); %d kept (%d bytes remaining)\n",
		res.RemovedFiles, res.FreedBytes, res.KeptFiles, res.RemainingB)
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
	asJSON := fs.Bool("json", defaultJSONOutput(), "output JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseTinmindFlags(fs, args, stdout, stderr, "Usage: tinmind doctor [--trace-dir <dir>] [--strict] [--json]", "TINMIND_DOCTOR_FLAGS", "tinmind doctor"); !ok {
		return code
	}
	if fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_DOCTOR_ARGS", fmt.Sprintf("unexpected argument %q", fs.Arg(0)), "tinmind doctor [--strict] [--json]", *asJSON, *showWhy)
	}
	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	checks := make([]doctorCheck, 0, 4)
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
			checks = append(checks, doctorCheck{
				Name:        "trace-dir-safety",
				Status:      "warn",
				Detail:      fmt.Sprintf("%s has mode %04o (recommend 0700)", ux.SanitizeSingleLine(dir), perm),
				Remediation: fmt.Sprintf("chmod 0700 %q", ux.SanitizeSingleLine(dir)),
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
			fi, lerr := primaryRoot.Lstat(filepath.Base(t.Path))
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
				looseFiles++
			}
		}
	}

	if looseFiles > 0 {
		checks = append(checks, doctorCheck{
			Name:        "trace-file-perms",
			Status:      "warn",
			Detail:      fmt.Sprintf("%d trace file(s) have group/other permissions wider than 0600", looseFiles),
			Remediation: fmt.Sprintf("chmod 0600 %q/*", ux.SanitizeSingleLine(dir)),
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
		"trace_dir":       dir,
		"trace_count":     len(traces),
		"legacy_traces":   legacyCount,
		"total_bytes":     totalBytes,
		"quota_bytes":     trace.DefaultQuotaBytes,
		"safe_ansi_mode":  "default-on",
		"network_sockets": 0,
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
	for _, c := range checks {
		_, _ = fmt.Fprintf(stdout, "  [%s] %s: %s\n", strings.ToUpper(c.Status), c.Name, ux.SanitizeSingleLine(c.Detail))
	}
	return exitCode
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

func renderFixForward(w io.Writer, ff *ux.FixForwardError, asJSON, showWhy bool) int {
	_ = ff.Render(w, asJSON, showWhy)
	return ff.ExitCode
}
