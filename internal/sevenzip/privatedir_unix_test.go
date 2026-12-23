//go:build linux || darwin

package sevenzip

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHelperIsPrivate(t *testing.T) {
	tl := tool(t)
	info, err := os.Stat(filepath.Dir(tl.Path()))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("the helper's directory is %v, want it open to its owner alone", info.Mode().Perm())
	}
}
