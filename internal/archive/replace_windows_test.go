//go:build windows

package archive

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// hold opens a file the way a virus scanner does. Until it is released, nobody
// can give its name to another file.
func hold(t *testing.T, path string) (release func()) {
	t.Helper()
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	return func() { windows.CloseHandle(handle) }
}

func TestOverwriteWaitsForAFileInUse(t *testing.T) {
	dest := t.TempDir()
	target := filepath.Join(dest, "a.txt")
	if err := os.WriteFile(target, []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(100*time.Millisecond, hold(t, target))
	if _, err := Extract(context.Background(), bytes.NewReader(tarOf(t, item{"a.txt", 0o644, "new"})), ExtractOptions{Dest: dest, Overwrite: true}); err != nil {
		t.Errorf("the file was free again after a moment, and still: %v", err)
	}
	if got, _ := os.ReadFile(target); string(got) != "new" {
		t.Errorf("the file holds %q", got)
	}
}

// A file that could not be replaced is as it was, its read-only mark included.
func TestFileThatStaysKeepsItsReadOnlyMark(t *testing.T) {
	dest := t.TempDir()
	target := filepath.Join(dest, "a.txt")
	if err := os.WriteFile(target, []byte("old"), 0o444); err != nil {
		t.Fatal(err)
	}
	defer hold(t, target)()
	if _, err := Extract(context.Background(), bytes.NewReader(tarOf(t, item{"a.txt", 0o644, "new"})), ExtractOptions{Dest: dest, Overwrite: true}); err == nil {
		t.Error("a file that stays in use was replaced")
	}
	if info, err := os.Stat(target); err != nil || info.Mode().Perm() != 0o444 {
		t.Errorf("it is left as %v, %v", info.Mode().Perm(), err)
	}
	if entries, _ := os.ReadDir(dest); len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
}
