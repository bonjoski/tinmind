//go:build !unix

package correlate

import "os"

func openRootFileNoFollow(root *os.Root, name string) (*os.File, error) {
	return root.Open(name)
}

func verifySafeStreamFileMode(_ os.FileInfo, _ string) error {
	return nil
}
