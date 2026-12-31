package cli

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

	"github.com/bonjoski/tinmind/internal/epvp"
	"github.com/bonjoski/tinmind/internal/ux"
	"github.com/bonjoski/tinmind/pkg/trace"
	"github.com/bonjoski/tinmind/pkg/version"
)

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	return Run(context.Background(), args, stdin, stdout, stderr)
}

// Run dispatches tinmind CLI subcommands and returns the process exit code.
func Run(ctx context.Context, args []string, stdin io.Reader, stdout, stderr io.Writer) int {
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
		return cmdRecord(ctx, rest, stdin, stdout, stderr, activePolicy, policyActive)
	case "replay", "play":
		return cmdReplay(ctx, rest, stdin, stdout, stderr, activePolicy, policyActive)
	case "list", "ls":
		return cmdList(rest, stdout, stderr)
	case "inspect", "show":
		return cmdInspect(rest, stdout, stderr)
	case "export":
		return cmdExport(rest, stdout, stderr, activePolicy, policyActive)
	case "verify":
		return cmdVerify(rest, stdout, stderr)
	case "debrief":
		return cmdDebrief(ctx, rest, stdout, stderr, activePolicy, policyActive)
	case "prune":
		return cmdPrune(ctx, rest, stdout, stderr, activePolicy, policyActive)
	case "doctor":
		return cmdDoctor(rest, stdout, stderr)
	case "policy":
		return cmdPolicy(rest, stdin, stdout, stderr)
	case "completion":
		return cmdCompletion(rest, stdout, stderr)
	default:
		return unknownSubcommandErr(sub, args, stderr)
	}
}

func unknownSubcommandErr(sub string, args []string, stderr io.Writer) int {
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
