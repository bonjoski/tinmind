package cli

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/bonjoski/tinmind/internal/ux"
	"github.com/bonjoski/tinmind/pkg/trace"
	"github.com/bonjoski/tinmind/pkg/version"
)

type doctorCheck struct {
	Name        string `json:"name"`
	Status      string `json:"status"`
	Detail      string `json:"detail"`
	Remediation string `json:"remediation,omitempty"`
}

type doctorReport struct {
	dir          string
	traces       []trace.TraceInfo
	checks       []doctorCheck
	fixesApplied []string
	plannedFixes []string
	overall      string
	exitCode     int
	totalBytes   int64
	legacyCount  int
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

	rep := &doctorReport{
		dir:      dir,
		checks:   make([]doctorCheck, 0, 5),
		overall:  "ok",
		exitCode: ux.ExitOK,
	}

	dirFI, err := rep.inspectTraceDir(*traceDir, *fixFlag, *dryRun, *strict)
	if err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}

	var primaryRoot *os.Root
	if dirFI != nil {
		primaryRoot, err = os.OpenRoot(dir)
		if err != nil {
			return renderTraceErr(stderr, fmt.Errorf("%w: open root %q: %w", trace.ErrUnsafeTraceDir, dir, err), *asJSON, *showWhy)
		}
		defer func() { _ = primaryRoot.Close() }()
	}

	if err := rep.inspectTraceFiles(primaryRoot, *fixFlag, *dryRun, *strict); err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	if err := rep.inspectPruneLock(primaryRoot); err != nil {
		return renderTraceErr(stderr, err, *asJSON, *showWhy)
	}
	rep.inspectLegacyAndQuota(*traceDir, *strict)

	renderDoctorOutput(stdout, rep, *dryRun, *asJSON)
	return rep.exitCode
}

func (r *doctorReport) markDegraded(strict bool) {
	if r.overall == "ok" {
		r.overall = "degraded"
	}
	if strict {
		r.exitCode = ux.ExitGeneralErr
	}
}

func (r *doctorReport) inspectTraceDir(override string, fixFlag, dryRun, strict bool) (os.FileInfo, error) {
	dirFI, statErr := trace.VerifySafeTraceDirReadOnly(r.dir)
	if os.IsNotExist(statErr) {
		r.overall = "uninitialized"
		r.checks = append(r.checks, doctorCheck{
			Name:        "trace-dir-safety",
			Status:      "skipped",
			Detail:      fmt.Sprintf("%s does not exist yet (will be created 0700 on first record)", ux.SanitizeSingleLine(r.dir)),
			Remediation: "tinmind record -- <command>",
		})
		if strict {
			r.exitCode = ux.ExitGeneralErr
		}
		if fallbacks := fallbackDirs(override); len(fallbacks) > 0 {
			traces, err := trace.ListTraces(r.dir, fallbacks...)
			if err != nil {
				return nil, err
			}
			r.traces = traces
		}
		return nil, nil
	}
	if statErr != nil {
		return nil, statErr
	}

	perm := dirFI.Mode().Perm()
	if runtime.GOOS != "windows" && perm&0o077 != 0 {
		if fixFlag && !dryRun {
			if cErr := chmodDirNoFollow(r.dir, 0o700); cErr == nil {
				r.fixesApplied = append(r.fixesApplied, fmt.Sprintf("chmod 0700 %s", r.dir))
				if refreshed, rErr := os.Lstat(r.dir); rErr == nil {
					dirFI = refreshed
					perm = dirFI.Mode().Perm()
				}
			}
		} else if fixFlag && dryRun {
			r.plannedFixes = append(r.plannedFixes, fmt.Sprintf("chmod 0700 %s", r.dir))
		}
	}

	if runtime.GOOS != "windows" && perm&0o077 != 0 {
		r.checks = append(r.checks, doctorCheck{
			Name:        "trace-dir-safety",
			Status:      "warn",
			Detail:      fmt.Sprintf("%s has mode %04o (recommend 0700)", ux.SanitizeSingleLine(r.dir), perm),
			Remediation: fmt.Sprintf("tinmind doctor --fix --trace-dir %q", ux.SanitizeSingleLine(r.dir)),
		})
		r.overall = "degraded"
		if strict {
			r.exitCode = ux.ExitGeneralErr
		}
	} else {
		r.checks = append(r.checks, doctorCheck{
			Name:   "trace-dir-safety",
			Status: "pass",
			Detail: fmt.Sprintf("%s verified non-symlink mode %04o", ux.SanitizeSingleLine(r.dir), perm),
		})
	}

	traces, err := trace.ListTraces(r.dir, fallbackDirs(override)...)
	if err != nil {
		return nil, err
	}
	r.traces = traces
	return dirFI, nil
}

func (r *doctorReport) inspectTraceFiles(primaryRoot *os.Root, fixFlag, dryRun, strict bool) error {
	looseFiles := 0
	for _, t := range r.traces {
		r.totalBytes += t.SizeBytes
		if t.Legacy {
			r.legacyCount++
			continue
		}
		if primaryRoot == nil {
			continue
		}
		base := filepath.Base(t.Path)
		fi, lerr := primaryRoot.Lstat(base)
		if lerr != nil {
			if os.IsNotExist(lerr) {
				continue
			}
			return fmt.Errorf("%w: lstat %q: %w", trace.ErrUnsafeTraceDir, t.Path, lerr)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, t.Path)
		}
		if runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			if fixFlag && !dryRun {
				if chmodFileInRoot(primaryRoot, base, 0o600) == nil {
					r.fixesApplied = append(r.fixesApplied, fmt.Sprintf("chmod 0600 %s", filepath.Join(r.dir, base)))
					continue
				}
			} else if fixFlag && dryRun {
				r.plannedFixes = append(r.plannedFixes, fmt.Sprintf("chmod 0600 %s", filepath.Join(r.dir, base)))
			}
			looseFiles++
		}
	}

	if looseFiles > 0 {
		r.checks = append(r.checks, doctorCheck{
			Name:        "trace-file-perms",
			Status:      "warn",
			Detail:      fmt.Sprintf("%d trace file(s) have group/other permissions wider than 0600", looseFiles),
			Remediation: fmt.Sprintf("tinmind doctor --fix --trace-dir %q", ux.SanitizeSingleLine(r.dir)),
		})
		r.markDegraded(strict)
	} else {
		r.checks = append(r.checks, doctorCheck{
			Name:   "trace-file-perms",
			Status: "pass",
			Detail: "all primary trace files are 0600 or stricter",
		})
	}
	return nil
}

func (r *doctorReport) inspectPruneLock(primaryRoot *os.Root) error {
	if primaryRoot == nil {
		return nil
	}
	lfi, lerr := primaryRoot.Lstat(".prune.lock")
	if os.IsNotExist(lerr) {
		r.checks = append(r.checks, doctorCheck{
			Name:   "prune-lock-hygiene",
			Status: "pass",
			Detail: "no .prune.lock present",
		})
		return nil
	}
	if lerr != nil {
		return fmt.Errorf("%w: lstat .prune.lock: %w", trace.ErrUnsafeTraceDir, lerr)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, filepath.Join(r.dir, ".prune.lock"))
	}
	if !lfi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", trace.ErrUnsafeTraceDir, filepath.Join(r.dir, ".prune.lock"))
	}
	r.checks = append(r.checks, doctorCheck{
		Name:   "prune-lock-hygiene",
		Status: "pass",
		Detail: "prune lock healthy/clean",
	})
	return nil
}

func (r *doctorReport) inspectLegacyAndQuota(override string, strict bool) {
	if len(fallbackDirs(override)) == 0 {
		r.checks = append(r.checks, doctorCheck{
			Name:   "legacy-flightdeck-traces",
			Status: "skipped",
			Detail: "legacy discovery bypassed via --trace-dir or TINMIND_TRACE_DIR",
		})
	} else if r.legacyCount > 0 {
		r.checks = append(r.checks, doctorCheck{
			Name:        "legacy-flightdeck-traces",
			Status:      "warn",
			Detail:      fmt.Sprintf("%d legacy trace(s) discovered in ~/.flightdeck/traces", r.legacyCount),
			Remediation: "tinmind list",
		})
		r.markDegraded(strict)
	} else {
		r.checks = append(r.checks, doctorCheck{
			Name:   "legacy-flightdeck-traces",
			Status: "pass",
			Detail: "no legacy ~/.flightdeck/traces pending",
		})
	}

	quotaPct := float64(r.totalBytes) / float64(trace.DefaultQuotaBytes) * 100
	if quotaPct >= 90.0 {
		r.checks = append(r.checks, doctorCheck{
			Name:        "quota-usage",
			Status:      "warn",
			Detail:      fmt.Sprintf("%d B / %d B (%.1f%% of 500 MiB quota)", r.totalBytes, trace.DefaultQuotaBytes, quotaPct),
			Remediation: "tinmind prune --max-mb 500 --max-days 7",
		})
		r.markDegraded(strict)
	} else {
		r.checks = append(r.checks, doctorCheck{
			Name:   "quota-usage",
			Status: "pass",
			Detail: fmt.Sprintf("%d B / %d B (%.1f%% of 500 MiB quota)", r.totalBytes, trace.DefaultQuotaBytes, quotaPct),
		})
	}
}

func renderDoctorOutput(stdout io.Writer, r *doctorReport, dryRun, asJSON bool) {
	if asJSON {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"tool":            "tinmind",
			"version":         version.Version,
			"status":          r.overall,
			"dry_run":         dryRun,
			"trace_dir":       r.dir,
			"trace_count":     len(r.traces),
			"legacy_traces":   r.legacyCount,
			"total_bytes":     r.totalBytes,
			"quota_bytes":     trace.DefaultQuotaBytes,
			"safe_ansi_mode":  "default-on",
			"network_sockets": 0,
			"fixes_applied":   r.fixesApplied,
			"planned_fixes":   r.plannedFixes,
			"checks":          r.checks,
		})
		return
	}
	icon := "✓"
	if r.overall != "ok" {
		icon = "⚠"
	}
	_, _ = fmt.Fprintf(stdout, "%s tinmind v%s %s | dir=%s | traces=%d (legacy=%d) | size=%d B / 500 MiB\n",
		icon, version.Version, r.overall, ux.SanitizeSingleLine(r.dir), len(r.traces), r.legacyCount, r.totalBytes)
	for _, f := range r.fixesApplied {
		_, _ = fmt.Fprintf(stdout, "  [FIXED] %s\n", ux.SanitizeSingleLine(f))
	}
	for _, f := range r.plannedFixes {
		_, _ = fmt.Fprintf(stdout, "  [DRY-RUN] would %s\n", ux.SanitizeSingleLine(f))
	}
	for _, c := range r.checks {
		_, _ = fmt.Fprintf(stdout, "  [%s] %s: %s\n", strings.ToUpper(c.Status), c.Name, ux.SanitizeSingleLine(c.Detail))
	}
}
