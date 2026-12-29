package version

import (
	"path/filepath"
	"testing"

	"github.com/bonjoski/kit/buildinfo"
)

func TestVersionMatchesFile(t *testing.T) {
	if err := buildinfo.CheckVersionFile(filepath.Join("..", "..", "VERSION"), Version); err != nil {
		t.Fatal(err)
	}
}
