//go:build windows

package fileuse

import (
	"errors"
	"time"

	"golang.org/x/sys/windows"
)

// patience is how long Retry goes on. The scanner that is in the way needs
// milliseconds; whoever still holds a file after this is really using it.
const patience = 2 * time.Second

// Retry runs op again for a little while if it fails because somebody else has
// the file open.
func Retry(op func() error) error {
	deadline := time.Now().Add(patience)
	for wait := time.Millisecond; ; wait = min(2*wait, 100*time.Millisecond) {
		err := op()
		if err == nil || !inUse(err) || time.Now().After(deadline) {
			return err
		}
		time.Sleep(wait)
	}
}

// inUse reports whether an error can go away by itself. "Access is denied" is
// among them: it is what renaming a file gives while another program has it
// open, and only waiting tells that from a permission that is missing.
func inUse(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED) ||
		errors.Is(err, windows.ERROR_SHARING_VIOLATION) ||
		errors.Is(err, windows.ERROR_LOCK_VIOLATION)
}
