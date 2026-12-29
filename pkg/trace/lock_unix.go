//go:build unix

package trace

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"

	"github.com/bonjoski/kit/uds"
)

func verifyDirOwnership(path string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return nil
	}
	euid := uint32(os.Geteuid())
	if st.Uid != euid && st.Uid != 0 {
		return fmt.Errorf("%w: directory %q owned by uid %d (expected %d)", ErrUnsafeTraceDir, path, st.Uid, euid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: directory %q is group/world writable (mode %04o)", ErrUnsafeTraceDir, path, fi.Mode().Perm())
	}
	return nil
}

func acquirePruneLock(ctx context.Context, traceDir string) (unlock func(), busy bool, err error) {
	lockPath := filepath.Join(traceDir, ".prune.lock")
	var lock *uds.FileLock
	// Retry transient ENOENT from concurrent Darwin APFS openat(O_CREAT|O_NOFOLLOW) races.
	for attempt := 0; attempt < 5; attempt++ {
		lock, err = uds.LockFile(ctx, lockPath, uds.LockOptions{NonBlocking: true})
		if err == nil || !errors.Is(err, os.ErrNotExist) {
			break
		}
		runtime.Gosched()
	}
	if errors.Is(err, uds.ErrLockBusy) {
		return nil, true, nil
	}
	if err != nil {
		switch {
		case errors.Is(err, uds.ErrSymlink):
			return nil, false, fmt.Errorf("%w: %w", ErrSymlinkRefused, err)
		case errors.Is(err, uds.ErrPermTooOpen):
			return nil, false, fmt.Errorf("%w: %w", ErrUnsafeTraceDir, err)
		default:
			return nil, false, err
		}
	}
	return func() { _ = lock.Unlock() }, false, nil
}
