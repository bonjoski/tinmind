package cli

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bonjoski/tinmind/internal/correlate"
	"github.com/bonjoski/tinmind/internal/epvp"
	"github.com/bonjoski/tinmind/internal/ux"
	"github.com/bonjoski/tinmind/pkg/trace"
)

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return errors.New("event-stream path cannot be empty")
	}
	*s = append(*s, trimmed)
	return nil
}

func cmdDebrief(ctx context.Context, args []string, stdout, stderr io.Writer, activePolicy epvp.Policy, policyActive bool) int {
	fs := flag.NewFlagSet("debrief", flag.ContinueOnError)
	fs.SetOutput(io.Discard)

	lastSession := fs.Bool("last-session", false, "correlate the latest recorded session trace")
	sessionFlag := fs.String("session", "", "trace/session ID to correlate")
	var eventStreams stringSliceFlag
	fs.Var(&eventStreams, "event-stream", "path to local JSONL event stream (repeatable)")
	windowStr := fs.String("window", correlate.DefaultWindow.String(), "sliding correlation window duration (e.g. 15m)")
	maxEvents := fs.Int("max-events", correlate.DefaultMaxEvents, "fallback event-count window when timestamps are absent")
	traceDir := fs.String("trace-dir", "", "override trace directory")
	includeLegacy := fs.Bool("include-legacy", false, "include legacy ~/.flightdeck/traces when resolving latest session")
	outPath := fs.String("o", "", "write redacted JSON DebriefReport (mode 0600) to file path")
	asJSON := fs.Bool("json", defaultJSONOutput(), "output DebriefReport as JSON")
	showWhy := fs.Bool("why", false, "show deep explanation and chain metadata")

	posArg, flagArgs := extractFirstPositional(args)
	const usage = "Usage: tinmind debrief [--last-session | --session <id>] [--event-stream <path>] [--window 15m] [-o <path>] [--json] [--why]"
	if code, ok := parseTinmindFlags(fs, flagArgs, stdout, stderr, usage, "TINMIND_DEBRIEF_FLAGS", "tinmind debrief --last-session"); !ok {
		return code
	}

	traceSelector, code, ok := resolveDebriefSelector(fs, posArg, *lastSession, *sessionFlag, len(eventStreams), stderr, *asJSON, *showWhy)
	if !ok {
		return code
	}

	window, err := time.ParseDuration(strings.TrimSpace(*windowStr))
	if err != nil || window <= 0 || window > correlate.MaxAllowedWindow {
		return renderUsageErr(stderr, "TINMIND_INVALID_WINDOW", fmt.Sprintf("invalid --window %q (must be >0s and <=24h)", *windowStr), "tinmind debrief --last-session --window 15m", *asJSON, *showWhy)
	}
	if *maxEvents <= 0 {
		return renderUsageErr(stderr, "TINMIND_INVALID_MAX_EVENTS", fmt.Sprintf("invalid --max-events %d (must be >= 1)", *maxEvents), "tinmind debrief --last-session --max-events 30", *asJSON, *showWhy)
	}

	trimmedOut := strings.TrimSpace(*outPath)
	if policyActive && !activePolicy.AllowExternalExport && trimmedOut != "" && trimmedOut != "-" {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_POLICY_DENY",
			Summary:        "external debrief report write (-o <path>) is denied by BONJOSKI_POLICY_TINMIND (allow_external_export=false)",
			RemediationCmd: "tinmind debrief --last-session --json",
			WhyOneLiner:    "Policy restricts external file outputs unless allow_external_export=true.",
			ExitCode:       ux.ExitPolicyDeny,
		}, *asJSON, *showWhy)
	}

	engine, err := correlate.NewEngine(correlate.EngineOptions{
		Window:          window,
		MaxWindowEvents: *maxEvents,
	})
	if err != nil {
		return renderDebriefErr(stderr, err, *asJSON, *showWhy)
	}

	allEvents, resolvedSessionID, resolvedTracePath, code := collectDebriefEvents(traceSelector, *traceDir, *includeLegacy, eventStreams, stderr, *asJSON, *showWhy)
	if code != ux.ExitOK {
		return code
	}

	report, err := engine.Analyze(ctx, resolvedSessionID, resolvedTracePath, allEvents)
	if err != nil {
		return renderDebriefErr(stderr, err, *asJSON, *showWhy)
	}

	if trimmedOut != "" && trimmedOut != "-" {
		if err := writeDebriefReportAtomic(trimmedOut, report); err != nil {
			return renderDebriefErr(stderr, err, *asJSON, *showWhy)
		}
	}

	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetEscapeHTML(false)
		if err := enc.Encode(report); err != nil {
			return renderDebriefErr(stderr, err, *asJSON, *showWhy)
		}
		return ux.ExitOK
	}

	renderDebriefHuman(stdout, report, trimmedOut, *showWhy)
	return ux.ExitOK
}

func resolveDebriefSelector(fs *flag.FlagSet, posArg string, lastSession bool, sessionFlag string, streamCount int, stderr io.Writer, asJSON, showWhy bool) (string, int, bool) {
	if posArg != "" && fs.NArg() > 0 {
		return "", renderUsageErr(stderr, "TINMIND_DEBRIEF_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(0)), "tinmind debrief --last-session", asJSON, showWhy), false
	}
	if posArg == "" && fs.NArg() > 0 {
		if fs.NArg() > 1 {
			return "", renderUsageErr(stderr, "TINMIND_DEBRIEF_ARGS", fmt.Sprintf("unexpected extra argument %q", fs.Arg(1)), "tinmind debrief --last-session", asJSON, showWhy), false
		}
		posArg = fs.Arg(0)
	}

	targetSession := strings.TrimSpace(sessionFlag)
	if lastSession && (targetSession != "" || posArg != "") {
		return "", renderUsageErr(stderr, "TINMIND_DEBRIEF_CONFLICT", "cannot combine --last-session with --session or positional trace ID", "tinmind debrief --last-session", asJSON, showWhy), false
	}
	if targetSession != "" && posArg != "" {
		return "", renderUsageErr(stderr, "TINMIND_DEBRIEF_CONFLICT", "cannot combine --session with positional trace ID", "tinmind debrief --session "+targetSession, asJSON, showWhy), false
	}

	traceSelector := targetSession
	if traceSelector == "" {
		traceSelector = posArg
	}
	if lastSession {
		traceSelector = "latest"
	}

	if traceSelector == "" && streamCount == 0 {
		return "", renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_MISSING_SESSION",
			Summary:        "either --last-session, --session <id>, or --event-stream <path> is required",
			RemediationCmd: "tinmind debrief --last-session",
			WhyOneLiner:    "Debrief needs a recorded trace or local JSONL event stream to analyze for compound bypass chains.",
			ExitCode:       ux.ExitUsageErr,
		}, asJSON, showWhy), false
	}
	return traceSelector, ux.ExitOK, true
}

func collectDebriefEvents(traceSelector, traceDir string, includeLegacy bool, eventStreams []string, stderr io.Writer, asJSON, showWhy bool) ([]correlate.EventRecord, string, string, int) {
	var allEvents []correlate.EventRecord
	var resolvedSessionID string
	var resolvedTracePath string

	if traceSelector != "" {
		dir, err := resolvePrimaryDir(traceDir)
		if err != nil {
			return nil, "", "", renderTraceErr(stderr, err, asJSON, showWhy)
		}
		info, err := resolveTraceOrLatest(dir, traceSelector, includeLegacy, fallbackDirs(traceDir)...)
		if err != nil {
			return nil, "", "", renderTraceErr(stderr, err, asJSON, showWhy)
		}
		resolvedSessionID = info.ID
		resolvedTracePath = info.Path

		var seqFallback uint64
		err = trace.StreamEvents(info, trace.DefaultMaxDecompressedBytes, func(ev trace.Event) error {
			seqFallback++
			allEvents = append(allEvents, correlate.NormalizeTraceEvent(ev, info.ID, seqFallback))
			return nil
		})
		if err != nil {
			return nil, "", "", renderTraceErr(stderr, err, asJSON, showWhy)
		}

		// Load optional BLPR-v1 receipt sidecar if present (fail closed on symlinks).
		sidecarPath := filepath.Join(info.Dir, info.ID+".receipt.dsse.json")
		if fi, sErr := os.Lstat(sidecarPath); sErr == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return nil, "", "", renderTraceErr(stderr, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, sidecarPath), asJSON, showWhy)
			}
			rcptEvents, rErr := correlate.LoadReceiptEvents(sidecarPath, info.ID)
			if rErr != nil {
				return nil, "", "", renderDebriefErr(stderr, rErr, asJSON, showWhy)
			}
			allEvents = append(allEvents, rcptEvents...)
		} else if !os.IsNotExist(sErr) {
			return nil, "", "", renderTraceErr(stderr, sErr, asJSON, showWhy)
		}
	}

	if len(eventStreams) > 0 {
		streamSalt := make([]byte, 32)
		if _, rErr := rand.Read(streamSalt); rErr != nil {
			return nil, "", "", renderDebriefErr(stderr, rErr, asJSON, showWhy)
		}
		defer clear(streamSalt)
		for _, streamPath := range eventStreams {
			streamEvents, err := correlate.ReadEventStreamWithSalt(streamPath, correlate.MaxStreamBytes, streamSalt)
			if err != nil {
				return nil, "", "", renderDebriefErr(stderr, err, asJSON, showWhy)
			}
			allEvents = append(allEvents, streamEvents...)
		}
	}
	return allEvents, resolvedSessionID, resolvedTracePath, ux.ExitOK
}

func writeDebriefReportAtomic(outPath string, report *correlate.DebriefReport) error {
	absOut, err := filepath.Abs(outPath)
	if err != nil {
		return err
	}
	parent := filepath.Dir(absOut)
	base := filepath.Base(absOut)
	if base == "" || base == "." || base == ".." {
		return fmt.Errorf("%w: invalid output filename %q", correlate.ErrMalformedStream, outPath)
	}

	if err := trace.EnsureSafeTraceDir(parent); err != nil {
		return err
	}

	root, err := os.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()

	if fi, err := root.Lstat(base); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, absOut)
		}
		if !fi.Mode().IsRegular() {
			return fmt.Errorf("%w: %s is not a regular file", correlate.ErrMalformedStream, absOut)
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return writeAtomicRootFile(root, base, data)
}

func renderDebriefHuman(w io.Writer, report *correlate.DebriefReport, outFile string, showWhy bool) {
	sess := ux.SanitizeSingleLine(report.SessionID)
	if sess == "" {
		sess = "event-stream"
	}
	if report.Clean {
		_, _ = fmt.Fprintf(w, "✓ tinmind debrief %s | events=%d | window=%ds | findings=0 (clean)\n",
			sess, report.EventCount, report.WindowSeconds)
	} else {
		_, _ = fmt.Fprintf(w, "⚠ tinmind debrief %s | events=%d | window=%ds | findings=%d\n",
			sess, report.EventCount, report.WindowSeconds, len(report.Findings))
		for _, f := range report.Findings {
			filesStr := ""
			if len(f.Files) > 0 {
				filesStr = " files=" + ux.SanitizeSingleLine(strings.Join(f.Files, ","))
			}
			_, _ = fmt.Fprintf(w, "  [%s] %s (%s) seq=%v%s\n",
				ux.SanitizeSingleLine(f.Severity),
				ux.SanitizeSingleLine(f.RuleID),
				ux.SanitizeSingleLine(f.CWE),
				f.EvidenceSeq,
				filesStr,
			)
			_, _ = fmt.Fprintf(w, "    Why: %s\n", ux.SanitizeSingleLine(f.Explanation))
			_, _ = fmt.Fprintf(w, "    Fix: %s\n", ux.SanitizeSingleLine(f.Remediation))
			if showWhy {
				_, _ = fmt.Fprintf(w, "    Ref: chain_id=%s window=%s..%s\n",
					ux.SanitizeSingleLine(f.ChainID),
					f.StartedAt.Format(time.RFC3339),
					f.EndedAt.Format(time.RFC3339),
				)
			}
		}
	}
	if outFile != "" && outFile != "-" {
		_, _ = fmt.Fprintf(w, "  Report: %s (mode 0600)\n", ux.SanitizeSingleLine(outFile))
	}
}

func renderDebriefErr(w io.Writer, err error, asJSON, showWhy bool) int {
	switch {
	case errors.Is(err, correlate.ErrMalformedStream):
		return renderFixForward(w, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_MALFORMED_EVENT_STREAM",
			Summary:        err.Error(),
			RemediationCmd: "tinmind debrief --last-session",
			WhyOneLiner:    "External --event-stream files must be regular, non-symlink JSONL files conforming to the EventRecord schema.",
			ExitCode:       ux.ExitPolicyDeny,
		}, asJSON, showWhy)
	case errors.Is(err, correlate.ErrStreamLimit):
		return renderFixForward(w, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_STREAM_LIMIT_EXCEEDED",
			Summary:        err.Error(),
			RemediationCmd: "tinmind debrief --last-session",
			WhyOneLiner:    "Event streams are capped at 16 MiB total and 256 KiB per line to prevent OOM DoS.",
			ExitCode:       ux.ExitPolicyDeny,
		}, asJSON, showWhy)
	case errors.Is(err, correlate.ErrInvalidWindow):
		return renderUsageErr(w, "TINMIND_INVALID_WINDOW", err.Error(), "tinmind debrief --last-session --window 15m", asJSON, showWhy)
	case os.IsNotExist(err):
		return renderFixForward(w, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_STREAM_NOT_FOUND",
			Summary:        err.Error(),
			RemediationCmd: "tinmind list",
			WhyOneLiner:    "Ensure the specified --event-stream file exists and is readable.",
			ExitCode:       ux.ExitNotFound,
		}, asJSON, showWhy)
	default:
		return renderTraceErr(w, err, asJSON, showWhy)
	}
}
