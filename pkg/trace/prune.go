package trace

import (
	"context"
	"os"
	"sort"
	"strings"
	"time"
)

// PruneResult summarizes a FIFO retention & quota sweep.
type PruneResult struct {
	DryRun       bool     `json:"dry_run,omitempty"`
	RemovedFiles int      `json:"removed_files"`
	FreedBytes   int64    `json:"freed_bytes"`
	KeptFiles    int      `json:"kept_files"`
	RemainingB   int64    `json:"remaining_bytes"`
	SkippedLock  bool     `json:"skipped_lock,omitempty"`
	CandidateIDs []string `json:"candidate_ids,omitempty"`
}

type pruneCandidate struct {
	name    string
	size    int64
	modTime time.Time
}

// Prune enforces the rolling retention TTL (7 days default) and total byte quota (500 MiB default)
// inside traceDir using non-blocking flock + os.OpenRoot (never follows symlinks).
func Prune(traceDir string, maxBytes int64, maxAge time.Duration) (*PruneResult, error) {
	return pruneWithOptions(context.Background(), traceDir, maxBytes, maxAge, false)
}

// PruneContext is like Prune but honors ctx for lock acquisition.
func PruneContext(ctx context.Context, traceDir string, maxBytes int64, maxAge time.Duration) (*PruneResult, error) {
	return pruneWithOptions(ctx, traceDir, maxBytes, maxAge, false)
}

// PruneDryRun previews eligible deletions and reclaimable bytes without mutating traceDir.
func PruneDryRun(traceDir string, maxBytes int64, maxAge time.Duration) (*PruneResult, error) {
	return pruneWithOptions(context.Background(), traceDir, maxBytes, maxAge, true)
}

// PruneDryRunContext is like PruneDryRun but honors ctx.
func PruneDryRunContext(ctx context.Context, traceDir string, maxBytes int64, maxAge time.Duration) (*PruneResult, error) {
	return pruneWithOptions(ctx, traceDir, maxBytes, maxAge, true)
}

func pruneWithOptions(ctx context.Context, traceDir string, maxBytes int64, maxAge time.Duration, dryRun bool) (*PruneResult, error) {
	if maxBytes <= 0 {
		maxBytes = DefaultQuotaBytes
	}
	if maxAge <= 0 {
		maxAge = DefaultRetention
	}
	if _, err := os.Lstat(traceDir); os.IsNotExist(err) {
		return &PruneResult{DryRun: dryRun}, nil
	}
	if dryRun {
		if _, err := VerifySafeTraceDirReadOnly(traceDir); err != nil {
			return nil, err
		}
	} else if err := EnsureSafeTraceDir(traceDir); err != nil {
		return nil, err
	}

	root, err := os.OpenRoot(traceDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()

	if !dryRun {
		unlock, busy, lErr := acquirePruneLock(ctx, traceDir)
		if lErr != nil {
			return nil, lErr
		}
		if busy {
			return &PruneResult{SkippedLock: true}, nil
		}
		defer unlock()
	}

	files, err := collectPruneCandidates(traceDir, root)
	if err != nil {
		return nil, err
	}
	return evictPruneCandidates(root, files, maxBytes, maxAge, dryRun), nil
}

func collectPruneCandidates(traceDir string, root *os.Root) ([]pruneCandidate, error) {
	entries, err := os.ReadDir(traceDir)
	if err != nil {
		return nil, err
	}
	var files []pruneCandidate
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".jsonl") && !strings.HasSuffix(name, ".jsonl.zst") {
			continue
		}
		fi, err := root.Lstat(name)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
			continue
		}
		files = append(files, pruneCandidate{name: name, size: fi.Size(), modTime: fi.ModTime()})
	}
	// Oldest first for FIFO eviction.
	sort.Slice(files, func(i, j int) bool {
		if files[i].modTime.Equal(files[j].modTime) {
			return files[i].name < files[j].name
		}
		return files[i].modTime.Before(files[j].modTime)
	})
	return files, nil
}

func evictPruneCandidates(root *os.Root, files []pruneCandidate, maxBytes int64, maxAge time.Duration, dryRun bool) *PruneResult {
	cutoff := time.Now().Add(-maxAge)
	res := &PruneResult{DryRun: dryRun}
	var kept []pruneCandidate
	var totalBytes int64

	tryRemove := func(f pruneCandidate) bool {
		if !dryRun {
			if err := root.Remove(f.name); err != nil {
				return false
			}
		}
		res.CandidateIDs = append(res.CandidateIDs, NormalizeID(f.name))
		res.RemovedFiles++
		res.FreedBytes += f.size
		return true
	}

	// Pass 1: Evict expired files older than maxAge.
	for _, f := range files {
		if f.modTime.Before(cutoff) && tryRemove(f) {
			continue
		}
		kept = append(kept, f)
		totalBytes += f.size
	}

	// Pass 2: Evict oldest remaining files until totalBytes <= maxBytes.
	removed := 0
	for _, f := range kept {
		if totalBytes <= maxBytes {
			break
		}
		if tryRemove(f) {
			totalBytes -= f.size
			removed++
		}
	}

	res.KeptFiles = len(kept) - removed
	res.RemainingB = totalBytes
	return res
}
