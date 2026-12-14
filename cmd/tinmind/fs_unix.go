//go:build unix

package main

import (
	"fmt"
	"os"

	"github.com/bonjoski/tinmind/pkg/trace"
	"golang.org/x/sys/unix"
)

func chmodDirNoFollow(dir string, mode os.FileMode) error {
	fd, err := unix.Open(dir, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_DIRECTORY, 0)
	if err != nil {
		if err == unix.ELOOP {
			return fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, dir)
		}
		return err
	}
	f := os.NewFile(uintptr(fd), dir)
	defer func() { _ = f.Close() }()
	fi, err := f.Stat()
	if err != nil {
		return err
	}
	if !fi.IsDir() {
		return fmt.Errorf("%w: %s is not a directory", trace.ErrUnsafeTraceDir, dir)
	}
	return f.Chmod(mode)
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
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	sfi, err := f.Stat()
	if err != nil {
		return err
	}
	if !sfi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", name)
	}
	return f.Chmod(mode)
}

func withExclusiveLock(root *os.Root, name string, fn func() error) error {
	if fi, err := root.Lstat(name); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, name)
	}
	lf, err := root.OpenFile(name, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		_ = unix.Flock(int(lf.Fd()), unix.LOCK_UN)
		_ = lf.Close()
	}()
	fi, err := lf.Stat()
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular lock file", name)
	}
	if err := unix.Flock(int(lf.Fd()), unix.LOCK_EX); err != nil {
		return err
	}
	return fn()
}
