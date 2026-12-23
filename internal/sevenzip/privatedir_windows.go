//go:build windows

package sevenzip

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// makePrivateDir creates a new directory under parent that only this user and
// the system can open.
//
// os.MkdirTemp takes a mode of 0700 and drops it: on Windows a new directory has
// the permissions of the one it is in, and so has every file created there. The
// temporary directory of an account is private to it, but TEMP can be set to a
// directory that is not, and then everybody who may write there could replace
// the helper between the check of its contents and its first run. So the
// directory comes with an access list of its own, set in the same call that
// creates it – set afterwards, there would be a moment to get in – and closed to
// what it would inherit.
func makePrivateDir(parent, prefix string) (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", fmt.Errorf("looking up the current user: %w", err)
	}
	// D:P is a list that inherits nothing; OICI hands each entry on to whatever
	// is created inside; FA is full access; SY is the system, which virus
	// scanners and backup services run as.
	sd, err := windows.SecurityDescriptorFromString(fmt.Sprintf("D:P(A;OICI;FA;;;%s)(A;OICI;FA;;;SY)", user.User.Sid))
	if err != nil {
		return "", err
	}
	attributes := &windows.SecurityAttributes{SecurityDescriptor: sd}
	attributes.Length = uint32(unsafe.Sizeof(*attributes))

	// The name is unpredictable for the same reason the list is there. A name
	// that is taken all the same is somebody else's directory, so another one is
	// tried and never that one used.
	for range 100 {
		dir := filepath.Join(parent, prefix+rand.Text())
		name, err := windows.UTF16PtrFromString(dir)
		if err != nil {
			return "", err
		}
		err = windows.CreateDirectory(name, attributes)
		if err == nil {
			return dir, nil
		}
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return "", &os.PathError{Op: "mkdir", Path: dir, Err: err}
		}
	}
	return "", fmt.Errorf("no free name for a directory in %s", parent)
}
