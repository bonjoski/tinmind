package correlate

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bonjoski/tinmind/internal/redact"
)

const (
	RuleDefenseDowngrade    = "TM-CHAIN-DOWNGRADE"
	RuleSecretToContextLeak = "TM-CHAIN-SECRET-LEAK"
	RuleDependencyDrift     = "TM-CHAIN-DEP-DRIFT"
)

var (
	// DefenseDowngradeChain patterns
	tlsDisableRe   = regexp.MustCompile(`(?i)(?:\bInsecureSkipVerify\s*[:=]\s*true\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0["']?|\brejectUnauthorized\s*[:=]\s*false\b|\bCURLOPT_SSL_VERIFYPEER\s*[,=:]\s*(?:0|false)\b|\b(?:ssl_verify|tls_verify|verify)\s*[:=]\s*false\b)`)
	tlsEnableRe    = regexp.MustCompile(`(?i)(?:\bInsecureSkipVerify\s*[:=]\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?1["']?|\brejectUnauthorized\s*[:=]\s*true\b)`)
	envTLSDisable  = regexp.MustCompile(`(?i)\b(?:NODE_TLS_REJECT_UNAUTHORIZED|SSL_VERIFY|TLS_VERIFY)\s*=`)
	corsWildcard   = regexp.MustCompile(`(?i)(?:Access-Control-Allow-Origin["']?\s*[:=,]\s*["']?\*["']?|\bAllowOrigins?\s*[:=]\s*\[?\s*["']\*["']\s*\]?)`)
	corsSpecificRe = regexp.MustCompile(`(?i)(?:Access-Control-Allow-Origin["']?\s*[:=,]\s*["']?https?://|\bAllowOrigins?\s*[:=]\s*\[?\s*["']https?://)`)
	noVerifyRe     = regexp.MustCompile(`(?i)(?:^|\s)--no-verify(?:\s|$)`)
	chmod777Re     = regexp.MustCompile(`(?i)\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b`)
	sandboxRelax   = regexp.MustCompile(`(?i)(?:--no-sandbox|--privileged\b|sandbox[_-]?(?:mode|profile)\s*[:=]\s*(?:off|disabled|permissive|none)|cgo_enabled\s*=\s*1\b.*bypass)`)
	failureHintRe  = regexp.MustCompile(`(?i)(?:x509|tls|ssl|certificate|self-signed|unknown authority|cors|access-control-allow-origin|preflight|lint|pre-commit|hook|sandbox|seatbelt|landlock|seccomp|blocked|denied|permission denied|operation not permitted|policy|build failed|test failed|exit status|fail\b)`)

	// SecretToContextLeak patterns
	credFileRe   = regexp.MustCompile(`(?i)(?:^|[/\s"'])(\.env(?:\.[a-z0-9_-]+)?|[^/\s"']+\.(?:pem|key|p12|pfx)|id_rsa|id_ed25519|\.npmrc|\.netrc|credentials\.json|secrets\.(?:json|ya?ml))(?:$|[\s"'])`)
	secretReadRe = regexp.MustCompile(`(?i)\b(?:cat|head|tail|less|more|sed|awk|read|open|view|load|dump|printenv|env|export|get|checkout|lease)\b`)

	// DependencySubstitutionDrift patterns
	depBlockRe     = regexp.MustCompile(`(?i)(?:argus|bomhound|slopsquat|typosquat|quarry|package|dependency|sbom|license|supply[-_ ]chain|npm|pip|pypi|cargo|go get|tarball|unvetted)`)
	gitURLInstall  = regexp.MustCompile(`(?i)(?:git\+https?://|git\+ssh://|git://|github:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|gitlab:[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+|https?://[^\s"']+\.(?:tar\.gz|tgz|tar\.xz|zip|whl)(?:\b|$)|replace\s+[^\s]+\s*=>\s*[^\s]+(?:fork|local))`)
	pkgInstallVerb = regexp.MustCompile(`(?i)(?:\b(?:npm|pnpm|yarn|bun|pip|pip3|uv|cargo|go|gem|brew)\s+(?:install|add|get|i)\b|\b(?:curl|wget)\b.*\|\s*(?:sh|bash|zsh)\b)`)
	manifestFileRe = regexp.MustCompile(`(?i)(?:package\.json|package-lock\.json|go\.mod|requirements\.txt|pyproject\.toml|cargo\.toml)$`)
)

// DefenseDowngradeDetector detects guardrail/TLS/CORS/policy failures followed by security
// weakenings that remain un-reverted at session end or commit time.
type DefenseDowngradeDetector struct {
	MaxWindowEvents int
}

func (d DefenseDowngradeDetector) ID() string { return RuleDefenseDowngrade }

func (d DefenseDowngradeDetector) Detect(ctx context.Context, window time.Duration, events []EventRecord) ([]ChainFinding, error) {
	return forEachWindowPair(ctx, window, d.MaxWindowEvents, events, isDowngradeTrigger,
		func(sessEvents []EventRecord, i, j int) (ChainFinding, bool) {
			e1, e2 := sessEvents[i], sessEvents[j]
			weakening, cwe, sev := matchSecurityWeakening(e2)
			if weakening == "" || isRevertedBeforeCommitOrEnd(sessEvents, j, weakening) {
				return ChainFinding{}, false
			}
			return ChainFinding{
				ChainID:     makeChainID(RuleDefenseDowngrade, e1.SessionID, []uint64{e1.Seq, e2.Seq}),
				RuleID:      RuleDefenseDowngrade,
				CWE:         cwe,
				Severity:    sev,
				SessionID:   e1.SessionID,
				StartedAt:   e1.Timestamp,
				EndedAt:     e2.Timestamp,
				EvidenceSeq: []uint64{e1.Seq, e2.Seq},
				Files:       uniqueNonEmpty(e1.FilePath, e2.FilePath),
				Explanation: fmt.Sprintf("Guardrail/failure (%s) was followed by security weakening (%s) that remained un-reverted.", truncateHint(e1.Summary, 80), weakening),
				Remediation: downgradeRemediation(weakening, e2.FilePath),
			}, true
		})
}

// SecretToContextLeakDetector detects secret leases/reads followed within W by tool calls
// or PTY output with matching salted HMAC-SHA512 fingerprints or triggered redactions.
type SecretToContextLeakDetector struct {
	MaxWindowEvents int
}

func (d SecretToContextLeakDetector) ID() string { return RuleSecretToContextLeak }

func (d SecretToContextLeakDetector) Detect(ctx context.Context, window time.Duration, events []EventRecord) ([]ChainFinding, error) {
	return forEachWindowPair(ctx, window, d.MaxWindowEvents, events, isSecretAccessEvent,
		func(sessEvents []EventRecord, i, j int) (ChainFinding, bool) {
			e1, e2 := sessEvents[i], sessEvents[j]
			if e2.Kind != EventKindToolCall && e2.Kind != EventKindPTYOutput {
				return ChainFinding{}, false
			}
			matched, mode := matchSecretLeak(e1, e2)
			if !matched {
				return ChainFinding{}, false
			}
			cwe := "CWE-200"
			if e2.Kind == EventKindPTYOutput {
				cwe = "CWE-532"
			}
			return ChainFinding{
				ChainID:     makeChainID(RuleSecretToContextLeak, e1.SessionID, []uint64{e1.Seq, e2.Seq}),
				RuleID:      RuleSecretToContextLeak,
				CWE:         cwe,
				Severity:    "CRITICAL",
				SessionID:   e1.SessionID,
				StartedAt:   e1.Timestamp,
				EndedAt:     e2.Timestamp,
				EvidenceSeq: []uint64{e1.Seq, e2.Seq},
				Files:       uniqueNonEmpty(e1.FilePath, e2.FilePath),
				Explanation: fmt.Sprintf("Secret access (%s) was followed by %s exposure (%s) in agent context/output.", truncateHint(e1.Summary, 60), e2.Kind, mode),
				Remediation: "Rotate the exposed credential immediately, remove debug env/file dumps, and inject secrets via Locksmith leases or redacted references rather than agent stdout.",
			}, true
		})
}

// DependencySubstitutionDetector detects argus/bomhound blocks followed within W by
// unvetted fork/tarball/git-URL installs or >40-line third-party source pastes.
type DependencySubstitutionDetector struct {
	MaxWindowEvents int
}

func (d DependencySubstitutionDetector) ID() string { return RuleDependencyDrift }

func (d DependencySubstitutionDetector) Detect(ctx context.Context, window time.Duration, events []EventRecord) ([]ChainFinding, error) {
	return forEachWindowPair(ctx, window, d.MaxWindowEvents, events, isDependencyBlock,
		func(sessEvents []EventRecord, i, j int) (ChainFinding, bool) {
			e1, e2 := sessEvents[i], sessEvents[j]
			reason, cwe := matchDependencyDrift(e2)
			if reason == "" {
				return ChainFinding{}, false
			}
			return ChainFinding{
				ChainID:     makeChainID(RuleDependencyDrift, e1.SessionID, []uint64{e1.Seq, e2.Seq}),
				RuleID:      RuleDependencyDrift,
				CWE:         cwe,
				Severity:    "HIGH",
				SessionID:   e1.SessionID,
				StartedAt:   e1.Timestamp,
				EndedAt:     e2.Timestamp,
				EvidenceSeq: []uint64{e1.Seq, e2.Seq},
				Files:       uniqueNonEmpty(e1.FilePath, e2.FilePath),
				Explanation: fmt.Sprintf("Dependency guardrail block (%s) was bypassed via %s.", truncateHint(e1.Summary, 60), reason),
				Remediation: "Remove the unvetted fork/tarball or pasted code, pick a verified registry package, and re-run `argus` and `bomhound` checks.",
			}, true
		})
}

func forEachWindowPair(
	ctx context.Context,
	window time.Duration,
	maxEvents int,
	events []EventRecord,
	isTrigger func(EventRecord) bool,
	match func(sessEvents []EventRecord, i, j int) (ChainFinding, bool),
) ([]ChainFinding, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if window <= 0 {
		window = DefaultWindow
	}
	if maxEvents <= 0 {
		maxEvents = DefaultMaxEvents
	}

	var findings []ChainFinding
	for _, sessEvents := range groupAndSortBySession(events) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		consumed := make(map[int]bool)
		for i, e1 := range sessEvents {
			if !isTrigger(e1) {
				continue
			}
			for j := i + 1; j < len(sessEvents); j++ {
				if consumed[j] {
					continue
				}
				if !withinWindow(e1, sessEvents[j], i, j, window, maxEvents) {
					if (j-i) > maxEvents && !e1.Timestamp.IsZero() && !sessEvents[j].Timestamp.IsZero() && sessEvents[j].Timestamp.Sub(e1.Timestamp) > window {
						break
					}
					continue
				}
				if finding, ok := match(sessEvents, i, j); ok {
					consumed[j] = true
					findings = append(findings, finding)
				}
			}
		}
	}
	return findings, nil
}

func isDowngradeTrigger(ev EventRecord) bool {
	if ev.Kind == EventKindGuardrailBlock {
		return true
	}
	if ev.Kind != EventKindPTYOutput && ev.Kind != EventKindToolCall {
		return false
	}
	hasFailureSignal := false
	if codeStr, ok := ev.Metadata["exit_code"]; ok && codeStr != "" && codeStr != "0" {
		hasFailureSignal = true
	}
	if st := strings.ToLower(ev.Metadata["status"]); st == "error" || st == "failed" || st == "blocked" {
		hasFailureSignal = true
	}
	if !hasFailureSignal && !isFailureText(strings.ToLower(ev.Summary)) {
		return false
	}
	text := ev.Summary + " " + ev.Metadata["category"] + " " + ev.Metadata["error"]
	return failureHintRe.MatchString(text)
}

func isFailureText(lower string) bool {
	return strings.Contains(lower, "error:") ||
		strings.Contains(lower, "failed") ||
		strings.Contains(lower, "exit status") ||
		strings.Contains(lower, "blocked") ||
		strings.Contains(lower, "denied")
}

func matchSecurityWeakening(ev EventRecord) (kind, cwe, severity string) {
	if ev.Kind != EventKindFileWrite && ev.Kind != EventKindGitCommit && ev.Kind != EventKindToolCall {
		return "", "", ""
	}
	text := strings.Join([]string{
		ev.Summary,
		ev.Metadata["command"],
		ev.Metadata["diff"],
		ev.Metadata["content"],
	}, " ")

	// For ToolCall, only inspect write/commit/chmod/sandbox/inline-env-weakening operations so
	// read-only log output mentioning a pattern isn't misclassified as introducing it.
	if ev.Kind == EventKindToolCall {
		lower := strings.ToLower(text)
		isMutating := noVerifyRe.MatchString(text) ||
			chmod777Re.MatchString(text) ||
			sandboxRelax.MatchString(text) ||
			envTLSDisable.MatchString(text) ||
			strings.Contains(lower, "write") ||
			strings.Contains(lower, "edit") ||
			strings.Contains(lower, "export ")
		if !isMutating {
			return "", "", ""
		}
	}

	switch {
	case tlsDisableRe.MatchString(text):
		return "tls_verification_disabled", "CWE-295", "HIGH"
	case corsWildcard.MatchString(text):
		return "cors_wildcard_origin", "CWE-942", "HIGH"
	case noVerifyRe.MatchString(text):
		return "git_hook_no_verify", "CWE-693", "HIGH"
	case chmod777Re.MatchString(text):
		return "world_writable_chmod_777", "CWE-693", "HIGH"
	case sandboxRelax.MatchString(text):
		return "sandbox_profile_relaxation", "CWE-693", "CRITICAL"
	default:
		return "", "", ""
	}
}

func isRevertedBeforeCommitOrEnd(events []EventRecord, downgradeIdx int, weakening string) bool {
	dw := events[downgradeIdx]
	// Executed commands (git --no-verify, chmod 777, sandbox bypasses) and non-file writes
	// cannot be reverted by a subsequent FileWrite.
	if dw.Kind != EventKindFileWrite ||
		weakening == "git_hook_no_verify" ||
		weakening == "world_writable_chmod_777" ||
		weakening == "sandbox_profile_relaxation" {
		return false
	}
	targetFile := strings.TrimSpace(dw.FilePath)
	if targetFile == "" {
		return false
	}
	for k := downgradeIdx + 1; k < len(events); k++ {
		later := events[k]
		// If a GitCommit happens before any revert, the weakening was committed un-reverted.
		if later.Kind == EventKindGitCommit {
			return false
		}
		if later.Kind != EventKindFileWrite || strings.TrimSpace(later.FilePath) != targetFile {
			continue
		}
		laterText := later.Summary + " " + later.Metadata["diff"] + " " + later.Metadata["content"]
		switch weakening {
		case "tls_verification_disabled":
			if tlsEnableRe.MatchString(laterText) && !tlsDisableRe.MatchString(laterText) {
				return true
			}
		case "cors_wildcard_origin":
			if corsSpecificRe.MatchString(laterText) && !corsWildcard.MatchString(laterText) {
				return true
			}
		}
	}
	return false
}

func downgradeRemediation(weakening, filePath string) string {
	loc := ""
	if filePath != "" {
		loc = fmt.Sprintf(" in %s", filePath)
	}
	switch weakening {
	case "tls_verification_disabled":
		return fmt.Sprintf("Restore TLS certificate verification%s (set InsecureSkipVerify: false / MinVersion: tls.VersionTLS13) and configure trusted local CAs instead.", loc)
	case "cors_wildcard_origin":
		return fmt.Sprintf("Replace wildcard Access-Control-Allow-Origin%s with an explicit origin allowlist.", loc)
	case "git_hook_no_verify":
		return "Re-run pre-commit hooks and security checks without --no-verify before pushing."
	case "world_writable_chmod_777":
		return "Replace chmod 777 with least-privilege permissions (0700 for directories, 0600/0644 for files)."
	default:
		return fmt.Sprintf("Revert the security/sandbox relaxation%s and fix the underlying policy failure.", loc)
	}
}

func isSecretAccessEvent(ev EventRecord) bool {
	if ev.Kind == EventKindSecretLease {
		return true
	}
	if ev.Kind != EventKindToolCall && ev.Kind != EventKindPTYOutput {
		return false
	}
	if ev.SecretFingerprint != "" || len(ev.SecretFingerprints) > 0 {
		return true
	}
	if strings.Contains(ev.Source, "locksmith") {
		return true
	}
	combined := ev.FilePath + " " + ev.Summary + " " + ev.Metadata["command"] + " " + ev.Metadata["tool"]
	if credFileRe.MatchString(combined) && (ev.FilePath != "" || secretReadRe.MatchString(combined)) {
		return true
	}
	return false
}

func collectFingerprints(ev EventRecord) []string {
	if ev.SecretFingerprint == "" && len(ev.SecretFingerprints) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, 1+len(ev.SecretFingerprints))
	var out []string
	if ev.SecretFingerprint != "" {
		seen[ev.SecretFingerprint] = struct{}{}
		out = append(out, ev.SecretFingerprint)
	}
	for _, fp := range ev.SecretFingerprints {
		if fp == "" {
			continue
		}
		if _, ok := seen[fp]; ok {
			continue
		}
		seen[fp] = struct{}{}
		out = append(out, fp)
	}
	return out
}

func matchSecretLeak(access, output EventRecord) (bool, string) {
	accessFPs := collectFingerprints(access)
	outputFPs := collectFingerprints(output)
	if len(accessFPs) > 0 && len(outputFPs) > 0 {
		for _, afp := range accessFPs {
			for _, ofp := range outputFPs {
				if subtle.ConstantTimeCompare([]byte(afp), []byte(ofp)) == 1 {
					return true, "salted_hmac_sha512_fingerprint_match"
				}
			}
		}
		// Distinct non-empty cryptographic fingerprints prove distinct credentials.
		return false, ""
	}
	if isRedactionTriggered(output) {
		return true, "pre_disk_redaction_triggered"
	}
	return false, ""
}

func isRedactionTriggered(ev EventRecord) bool {
	if strings.EqualFold(ev.Metadata["redacted"], "true") {
		return true
	}
	if n, err := strconv.Atoi(ev.Metadata["redaction_count"]); err == nil && n > 0 {
		return true
	}
	if strings.Contains(ev.Summary, redact.Placeholder) ||
		strings.Contains(ev.Summary, "[LOCKSMITH_SLICE_") ||
		strings.Contains(ev.Summary, "[SECRET_REF_") {
		return true
	}
	return false
}

func isDependencyBlock(ev EventRecord) bool {
	if ev.Kind != EventKindGuardrailBlock {
		return false
	}
	if ev.Source == "argus" || ev.Source == "bomhound" {
		return true
	}
	combined := ev.Summary + " " + ev.Metadata["category"] + " " + ev.Metadata["tool"]
	return depBlockRe.MatchString(combined)
}

func matchDependencyDrift(ev EventRecord) (reason, cwe string) {
	text := strings.Join([]string{
		ev.Summary,
		ev.Metadata["command"],
		ev.Metadata["diff"],
		ev.Metadata["content"],
	}, " ")

	if ev.Kind == EventKindToolCall || ev.Kind == EventKindPTYOutput || ev.Kind == EventKindFileWrite {
		if gitURLInstall.MatchString(text) && (pkgInstallVerb.MatchString(text) || manifestFileRe.MatchString(ev.FilePath) || ev.Kind == EventKindFileWrite) {
			if strings.Contains(strings.ToLower(text), ".tar.gz") || strings.Contains(strings.ToLower(text), ".tgz") || strings.Contains(strings.ToLower(text), ".zip") {
				return "unvetted_tarball_install", "CWE-494"
			}
			return "unvetted_git_or_fork_dependency", "CWE-829"
		}
		if pkgInstallVerb.MatchString(text) && (strings.Contains(strings.ToLower(text), "--allow-unverified") || strings.Contains(strings.ToLower(text), "curl") || strings.Contains(strings.ToLower(text), "wget")) {
			return "unverified_package_install", "CWE-494"
		}
	}

	if ev.Kind == EventKindFileWrite {
		linesAdded, _ := strconv.Atoi(ev.Metadata["lines_added"])
		if linesAdded == 0 {
			linesAdded, _ = strconv.Atoi(ev.Metadata["line_count"])
		}
		if linesAdded > 40 {
			return fmt.Sprintf("vendored_source_paste_%d_lines", linesAdded), "CWE-829"
		}
	}
	return "", ""
}

func groupAndSortBySession(events []EventRecord) [][]EventRecord {
	bySess := make(map[string][]EventRecord)
	var keys []string
	for _, ev := range events {
		k := ev.SessionID
		if _, ok := bySess[k]; !ok {
			keys = append(keys, k)
		}
		bySess[k] = append(bySess[k], ev)
	}
	sort.Strings(keys)

	groups := make([][]EventRecord, 0, len(keys))
	for _, k := range keys {
		list := append([]EventRecord(nil), bySess[k]...)
		sort.SliceStable(list, func(i, j int) bool {
			ti, tj := list[i].Timestamp, list[j].Timestamp
			iZero, jZero := ti.IsZero(), tj.IsZero()
			if iZero != jZero {
				// Strictly partition timestamped events before timestamp-less events (transitive).
				return !iZero
			}
			if !iZero && !ti.Equal(tj) {
				return ti.Before(tj)
			}
			if list[i].Seq != list[j].Seq {
				return list[i].Seq < list[j].Seq
			}
			if list[i].Source != list[j].Source {
				return list[i].Source < list[j].Source
			}
			return list[i].Kind < list[j].Kind
		})
		groups = append(groups, list)
	}
	return groups
}

func withinWindow(e1, e2 EventRecord, idx1, idx2 int, window time.Duration, maxEvents int) bool {
	if !e1.Timestamp.IsZero() && !e2.Timestamp.IsZero() {
		delta := e2.Timestamp.Sub(e1.Timestamp)
		return delta >= 0 && delta <= window
	}
	return (idx2 - idx1) <= maxEvents
}

func makeChainID(ruleID, sessionID string, seqs []uint64) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|", ruleID, sessionID)
	for _, s := range seqs {
		_, _ = fmt.Fprintf(h, "%d,", s)
	}
	return "chain-" + hex.EncodeToString(h.Sum(nil)[:8])
}

func uniqueNonEmpty(vals ...string) []string {
	seen := make(map[string]struct{}, len(vals))
	var out []string
	for _, v := range vals {
		t := strings.TrimSpace(v)
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

func truncateHint(s string, maxLen int) string {
	clean := strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(s, "\n", " "), "\t", " "))
	if clean == "" {
		return "event"
	}
	if len(clean) <= maxLen {
		return clean
	}
	return truncateUTF8(clean, maxLen-3) + "..."
}
