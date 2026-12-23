//go:build windows

package backup

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/windows"

	"github.com/patrickbergner/bond/internal/config"
)

// lockRange locks part of a file the way a mail program locks its store: the file
// opens, and reading that part fails. It reports whether that can be done here.
func lockRange(t *testing.T, path string, from, n uint32) bool {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	at := &windows.Overlapped{Offset: from}
	if err := windows.LockFileEx(windows.Handle(f.Fd()), windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, n, 0, at); err != nil {
		t.Fatal(err)
	}
	return true
}

// The checksum file is replaced after a key change that has already been made. A
// virus scanner that has it open for a moment must not leave the old one there.
func TestSidecarIsReplacedOnceItIsFree(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.bond")
	if err := os.WriteFile(path, []byte("before"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteSidecar(path, config.HashSHA256); err != nil {
		t.Fatal(err)
	}
	sidecar, err := ReadSidecar(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("after"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sidecar.NewHash()
	sum.Write([]byte("after"))

	name, err := windows.UTF16PtrFromString(sidecar.Path)
	if err != nil {
		t.Fatal(err)
	}
	handle, err := windows.CreateFile(name, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	time.AfterFunc(100*time.Millisecond, func() { windows.CloseHandle(handle) })
	if err := sidecar.Replace(sum); err != nil {
		t.Errorf("the file was free again after a moment, and still: %v", err)
	}
	if _, err := CheckSidecar(path); err != nil {
		t.Error(err)
	}
}
