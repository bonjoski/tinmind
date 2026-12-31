package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/tinmind/internal/epvp"
	"github.com/bonjoski/tinmind/internal/ptyrec"
	"github.com/bonjoski/tinmind/internal/receipt"
	"github.com/bonjoski/tinmind/internal/redact"
	"github.com/bonjoski/tinmind/internal/replay"
	"github.com/bonjoski/tinmind/internal/ux"
	"github.com/bonjoski/tinmind/pkg/trace"
)

func cmdRecord(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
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
	res, err := ptyrec.Record(context.WithoutCancel(ctx), childArgs, ptyrec.Options{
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

	pruneAfterRecord(context.WithoutCancel(ctx), dir, activePolicy, policyActive)

	var receiptPath string
	if *emitReceipt || strings.TrimSpace(os.Getenv("FABRIAL_SESSION_ID")) != "" {
		rp, rErr := emitAndSaveReceipt(dir, res.Summary)
		if rErr != nil {
			return renderTraceErr(stderr, rErr, *asJSON, *showWhy)
		}
		receiptPath = rp
	}

	renderRecordOutput(stderr, res, receiptPath, *asJSON, *quiet)
	return res.ExitCode
}

func pruneAfterRecord(ctx context.Context, dir string, activePolicy epvp.Policy, policyActive bool) {
	retention := trace.DefaultRetention
	if policyActive && activePolicy.RetentionDays > 0 {
		if polRet := time.Duration(activePolicy.RetentionDays) * 24 * time.Hour; polRet < retention {
			retention = polRet
		}
	}
	_, _ = trace.PruneContext(ctx, dir, trace.DefaultQuotaBytes, retention)
}

func emitAndSaveReceipt(dir string, summary trace.Summary) (string, error) {
	signingKey, err := loadOrCreateWorkstationMLDSA87Key(filepath.Dir(dir))
	if err != nil {
		return "", err
	}
	rp, env, err := receipt.Emit(summary, receipt.EmitOptions{SigningKey: signingKey})
	if err != nil {
		return "", err
	}
	if err := saveTraceReceiptSidecar(dir, summary.TraceID, env); err != nil {
		return "", err
	}
	return rp, nil
}

func renderRecordOutput(stderr io.Writer, res *ptyrec.Result, receiptPath string, asJSON, quiet bool) {
	if asJSON {
		_ = json.NewEncoder(stderr).Encode(map[string]any{
			"summary":      res.Summary,
			"exit_code":    res.ExitCode,
			"receipt_path": receiptPath,
		})
		return
	}
	if quiet {
		_, _ = fmt.Fprintln(stderr, res.Summary.TraceID)
		return
	}
	_, _ = fmt.Fprintf(stderr, "● tinmind: recorded %s (%d events, exit %d)\n  Replay: tinmind replay %s\n",
		res.Summary.TraceID, res.Summary.EventCount, res.ExitCode, res.Summary.TraceID)
	if res.Summary.DroppedChunks > 0 {
		_, _ = fmt.Fprintf(stderr, "  Note:   %d chunk(s) dropped under ring backpressure (child PTY stayed unblocked)\n", res.Summary.DroppedChunks)
	}
}

func cmdReplay(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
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
	traceArg, errCode, ok := resolveSingleTraceArg(fs, traceArg, stderr, "TINMIND_REPLAY_ARGS", "tinmind replay <trace-id> [flags]", *asJSON, *showWhy)
	if !ok {
		return errCode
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

	stats, err := replay.Replay(ctx, info, stdout, replay.Options{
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
	traceArg, errCode, ok := resolveSingleTraceArg(fs, traceArg, stderr, "TINMIND_INSPECT_ARGS", "tinmind inspect <trace-id> [--failures-only] [--json]", *asJSON, *showWhy)
	if !ok {
		return errCode
	}

	dir, err := resolvePrimaryDir(*traceDir)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	info, err := resolveTraceOrLatest(dir, traceArg, *includeLegacy, fallbackDirs(*traceDir)...)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	summary, highlights, err := collectInspectSummary(info, *failuresOnly)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	if *asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"summary":    summary,
			"highlights": highlights,
		})
		return ux.ExitOK
	}

	renderInspectHuman(stdout, summary, highlights)
	return ux.ExitOK
}

func collectInspectSummary(info *trace.TraceInfo, failuresOnly bool) (trace.Summary, []trace.Event, error) {
	summary := trace.Summary{
		TraceID:   info.ID,
		Path:      info.Path,
		SizeBytes: info.SizeBytes,
	}
	var highlights []trace.Event
	err := trace.StreamEvents(info, trace.DefaultMaxDecompressedBytes, func(ev trace.Event) error {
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
		} else if !failuresOnly && (ev.Type == trace.TypeCmdExit || ev.Type == trace.TypeMCPCall) {
			highlights = append(highlights, ev)
		}
		return nil
	})
	if err != nil {
		return summary, nil, err
	}
	if !summary.StartTime.IsZero() && !summary.EndTime.IsZero() {
		summary.Duration = summary.EndTime.Sub(summary.StartTime)
	}
	return summary, highlights, nil
}

func renderInspectHuman(stdout io.Writer, summary trace.Summary, highlights []trace.Event) {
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
	traceArg, errCode, ok := resolveSingleTraceArg(fs, traceArg, stderr, "TINMIND_EXPORT_ARGS", "tinmind export <trace-id> [-o <path|->]", *asJSON, *showWhy)
	if !ok {
		return errCode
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
		if _, _, expErr := trace.ExportForCoppermindWithLimit(info, stdout, maxBytes); expErr != nil {
			return renderTraceErr(stderr, expErr, *asJSON, *showWhy)
		}
		return ux.ExitOK
	}

	written, count, err := exportTraceToFile(info, trimmedOut, maxBytes)
	if err != nil {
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

func exportTraceToFile(info *trace.TraceInfo, trimmedOut string, maxBytes int64) (int64, int, error) {
	absOut, err := filepath.Abs(trimmedOut)
	if err != nil {
		return 0, 0, err
	}
	parent := filepath.Dir(absOut)
	base := filepath.Base(absOut)
	if mkErr := trace.EnsureSafeTraceDir(parent); mkErr != nil {
		return 0, 0, mkErr
	}
	outRoot, err := os.OpenRoot(parent)
	if err != nil {
		return 0, 0, err
	}
	defer func() { _ = outRoot.Close() }()

	if fi, serr := outRoot.Lstat(base); serr == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return 0, 0, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, absOut)
		}
		if !fi.Mode().IsRegular() {
			return 0, 0, fmt.Errorf("%s is not a regular file", absOut)
		}
	}
	tmpName := fmt.Sprintf("%s.tmp.%d.%d.%d", base, os.Getpid(), time.Now().UnixNano(), atomicTmpSeq.Add(1))
	tmpFile, err := outRoot.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, 0, err
	}
	written, count, expErr := trace.ExportForCoppermindWithLimit(info, tmpFile, maxBytes)
	chErr := tmpFile.Chmod(0o600)
	cErr := tmpFile.Close()
	if expErr != nil || chErr != nil || cErr != nil {
		_ = outRoot.Remove(tmpName)
		if expErr != nil {
			return 0, 0, expErr
		}
		if chErr != nil {
			return 0, 0, chErr
		}
		return 0, 0, cErr
	}
	if err := outRoot.Rename(tmpName, base); err != nil {
		_ = outRoot.Remove(tmpName)
		return 0, 0, err
	}
	return written, count, nil
}

func cmdPrune(ctx context.Context, args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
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
		res, err = trace.PruneDryRunContext(ctx, dir, *maxMB*1024*1024, time.Duration(days)*24*time.Hour)
	} else {
		res, err = trace.PruneContext(ctx, dir, *maxMB*1024*1024, time.Duration(days)*24*time.Hour)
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

func resolveSingleTraceArg(fs *flag.FlagSet, traceArg string, stderr io.Writer, errCode, usage string, asJSON, showWhy bool) (string, int, bool) {
	if traceArg != "" && fs.NArg() > 0 {
		return "", renderUsageErr(stderr, errCode, fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), usage, asJSON, showWhy), false
	}
	if traceArg == "" {
		if fs.NArg() > 1 {
			return "", renderUsageErr(stderr, errCode, fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), usage, asJSON, showWhy), false
		}
		if fs.NArg() == 1 {
			traceArg = fs.Arg(0)
		}
	}
	if traceArg == "" {
		return "", renderUsageErr(stderr, "TINMIND_MISSING_TRACE_ID", "trace ID is required", "tinmind list", asJSON, showWhy), false
	}
	return traceArg, ux.ExitOK, true
}
