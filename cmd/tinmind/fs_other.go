//go:build !unix

package main

import (
	"fmt"
	"os"
	"sync"

	"github.com/bonjoski/tinmind/pkg/trace"
)

var nonUnixKeyMu sync.Mutex

func chmodDirNoFollow(dir string, mode os.FileMode) error {
	fi, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", trace.ErrUnsafeTraceDir, dir)
	}
	return os.Chmod(dir, mode)
}

func chmodFileInRoot(root *os.Root, name string, mode os.FileMode) error {
	fi, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, name)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", name)
	}
	f, err := root.OpenFile(name, os.O_RDONLY, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	return f.Chmod(mode)
}

func withExclusiveLock(_ *os.Root, _ string, fn func() error) error {
	nonUnixKeyMu.Lock()
	defer nonUnixKeyMu.Unlock()
	return fn()
}
