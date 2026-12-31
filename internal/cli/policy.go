package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"

	"github.com/bonjoski/tinmind/internal/epvp"
	"github.com/bonjoski/tinmind/internal/ux"
)

func cmdPolicy(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	const usage = `Usage: tinmind policy <manifest|validate> [flags]

PPMS v1 / EPVP 1.0 policy introspection and delegated validation.

Subcommands:
  manifest [--json]      Print Tinmind's canonical PPMS v1 policy manifest JSON
  validate --stdin       Validate an EPVP 1.0 policy envelope piped on stdin`

	asJSON := resolveJSONFlag(args, defaultJSONOutput())
	showWhy := resolveBoolFlag(args, "why")

	if len(args) == 0 {
		_, _ = fmt.Fprintln(stdout, usage)
		return ux.ExitUsageErr
	}

	switch args[0] {
	case "-h", "--help", "help":
		_, _ = fmt.Fprintln(stdout, usage)
		return ux.ExitOK
	case "manifest":
		return cmdPolicyManifest(args[1:], stdout, stderr)
	case "validate":
		return cmdPolicyValidate(args[1:], stdin, stdout, stderr)
	default:
		return renderUsageErr(stderr, "TINMIND_POLICY_SUBCOMMAND", fmt.Sprintf("unknown policy subcommand %q", args[0]), "tinmind policy --help", asJSON, showWhy)
	}
}

func cmdPolicyManifest(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy manifest", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	asJSON := fs.Bool("json", true, "emit PPMS v1 manifest as JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseTinmindFlags(fs, args, stdout, stderr, "Usage: tinmind policy manifest [--json]", "TINMIND_POLICY_MANIFEST_FLAGS", "tinmind policy manifest --json"); !ok {
		return code
	}
	if !*asJSON || fs.NArg() > 0 {
		return renderUsageErr(stderr, "TINMIND_POLICY_MANIFEST_ARGS", "tinmind policy manifest only emits JSON and takes no positional arguments", "tinmind policy manifest --json", *asJSON, *showWhy)
	}

	raw := epvp.ManifestBytes()
	if _, err := stdout.Write(raw); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error writing policy manifest: %v\n", err)
		return ux.ExitGeneralErr
	}
	if len(raw) > 0 && raw[len(raw)-1] != '\n' {
		_, _ = fmt.Fprintln(stdout)
	}
	return ux.ExitOK
}

func cmdPolicyValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	useStdin := fs.Bool("stdin", false, "read EPVP 1.0 JSON validation envelope from stdin (required)")
	asJSON := fs.Bool("json", defaultJSONOutput(), "emit errors as JSON")
	showWhy := fs.Bool("why", false, "show deep explanation on error")

	if code, ok := parseTinmindFlags(fs, args, stdout, stderr, "Usage: tinmind policy validate --stdin", "TINMIND_POLICY_VALIDATE_FLAGS", "tinmind policy validate --stdin"); !ok {
		return code
	}

	// STRIDE Information Disclosure invariant: never accept policy payloads via argv.
	if !*useStdin || fs.NArg() > 0 {
		return renderFixForward(stderr, &ux.FixForwardError{
			Tool:           "tinmind",
			Code:           "TINMIND_POLICY_STDIN_REQUIRED",
			Summary:        "tinmind policy validate requires --stdin with no positional arguments",
			RemediationCmd: "tinmind policy validate --stdin",
			WhyOneLiner:    "Policy payloads must arrive over stdin so secrets or policy internals never leak via process argv.",
			ExitCode:       ux.ExitUsageErr,
		}, *asJSON, *showWhy)
	}

	resp := epvp.ValidateReader(stdin)
	if err := json.NewEncoder(stdout).Encode(resp); err != nil {
		_, _ = fmt.Fprintf(stderr, "Error encoding validation response: %v\n", err)
		return ux.ExitGeneralErr
	}
	if !resp.Valid {
		return ux.ExitGeneralErr
	}
	return ux.ExitOK
}
