//go:build windows

package fileuse

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func TestRetryWaitsForAFileInUse(t *testing.T) {
	dir := t.TempDir()
	from, to := filepath.Join(dir, "from"), filepath.Join(dir, "to")
	if err := os.WriteFile(from, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	name, err := windows.UTF16PtrFromString(from)
	if err != nil {
		t.Fatal(err)
	}
	// As a scanner does it: open for reading, and nobody may delete or rename.
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(from, to); !inUse(err) {
		windows.CloseHandle(handle)
		t.Fatalf("renaming a file that is in use gave %v, so this proves nothing", err)
	}
	time.AfterFunc(100*time.Millisecond, func() { windows.CloseHandle(handle) })
	if err := Retry(func() error { return os.Rename(from, to) }); err != nil {
		t.Errorf("the file was free again after a moment, and still: %v", err)
	}
}

func TestRetryGivesUp(t *testing.T) {
	other := errors.New("something else")
	calls := 0
	if err := Retry(func() error { calls++; return other }); err != other || calls != 1 {
		t.Errorf("another error was tried %d times and came back as %v", calls, err)
	}
	started := time.Now()
	if err := Retry(func() error { return windows.ERROR_SHARING_VIOLATION }); !errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		t.Errorf("a file that stays in use: %v", err)
	}
	if took := time.Since(started); took < patience || took > 2*patience {
		t.Errorf("gave up after %v, want about %v", took, patience)
	}
}
