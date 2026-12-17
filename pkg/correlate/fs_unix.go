//go:build unix

package correlate

import (
	"errors"
	"fmt"
	"os"

	"github.com/bonjoski/tinmind/pkg/trace"
	"golang.org/x/sys/unix"
)

func openRootFileNoFollow(root *os.Root, name string) (*os.File, error) {
	f, err := root.OpenFile(name, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("%w: %s", trace.ErrSymlinkRefused, name)
		}
		return nil, err
	}
	return f, nil
}

func verifySafeStreamFileMode(fi os.FileInfo, path string) error {
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("%w: %s has unsafe group/world write mode %04o", ErrMalformedStream, path, fi.Mode().Perm())
	}
	return nil
}
