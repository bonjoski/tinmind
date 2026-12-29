//go:build unix

package trace

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestPrune_LockSecurityErrorsWrapped(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside.lock")
	if err := os.WriteFile(outside, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, ".prune.lock")); err != nil {
		t.Fatal(err)
	}
	if _, _, err := acquirePruneLock(context.Background(), dir); !errors.Is(err, ErrSymlinkRefused) {
		t.Fatalf("expected ErrSymlinkRefused on symlinked .prune.lock, got %v", err)
	}

	// Permissive lock file mode (0644) must wrap ErrUnsafeTraceDir.
	dir2 := t.TempDir()
	if err := os.Chmod(dir2, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, ".prune.lock"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := acquirePruneLock(context.Background(), dir2); !errors.Is(err, ErrUnsafeTraceDir) {
		t.Fatalf("expected ErrUnsafeTraceDir on permissive .prune.lock, got %v", err)
	}
}
