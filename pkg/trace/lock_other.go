//go:build !unix

package trace

import (
	"context"
	"os"
)

func verifyDirOwnership(_ string, _ os.FileInfo) error {
	return nil
}

func acquirePruneLock(_ context.Context, _ string) (unlock func(), busy bool, err error) {
	return func() {}, false, nil
}
