//go:build windows

package sevenzip

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"testing"

	"golang.org/x/sys/windows"
)

// The access list is what is looked at, and not what a mode says: Go reports 0777
// for every directory on Windows, and a chmod to 0700 succeeds and does nothing.
// The parent is opened to everybody first, because in an ordinary temporary
// directory there would be nothing to inherit and the test would prove nothing.
func TestHelperIsPrivate(t *testing.T) {
	everybody, err := windows.SecurityDescriptorFromString("D:(A;OICI;FA;;;WD)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := everybody.DACL()
	if err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	if err := windows.SetNamedSecurityInfo(parent, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	system, err := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{user.User.Sid.String(), system.String(), "SY"}

	// Somebody's own file in the same place shows that the parent does hand
	// everybody's rights on.
	control := filepath.Join(parent, "control.txt")
	if err := os.WriteFile(control, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if who := trustees(t, control); !slices.Contains(who, "WD") {
		t.Fatalf("the parent directory is not open to everybody (%v), so this proves nothing", who)
	}

	tl, err := Extract(parent)
	if err != nil {
		t.Fatal(err)
	}
	defer tl.Close()
	for _, path := range []string{filepath.Dir(tl.Path()), tl.Path()} {
		who := trustees(t, path)
		if len(who) == 0 {
			t.Errorf("%s has no access list", path)
		}
		for _, sid := range who {
			if !slices.Contains(allowed, sid) {
				t.Errorf("%s is open to %s", path, sid)
			}
		}
	}
	// And it stays that way when somebody changes the parent's list later on.
	sd, err := windows.GetNamedSecurityInfo(filepath.Dir(tl.Path()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	if control, _, err := sd.Control(); err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		t.Errorf("the directory takes on what the one above it hands down: %v, %v", control, err)
	}
	if _, err := tl.Version(t.Context()); err != nil {
		t.Errorf("the helper cannot be run from its private directory: %v", err)
	}
}

var trusteePattern = regexp.MustCompile(`\([^()]*;([^;()]+)\)`)

// trustees lists whom the access list of path mentions.
func trustees(t *testing.T, path string) []string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(fmt.Errorf("%s: %w", path, err))
	}
	var out []string
	for _, m := range trusteePattern.FindAllStringSubmatch(sd.String(), -1) {
		out = append(out, m[1])
	}
	return out
}
