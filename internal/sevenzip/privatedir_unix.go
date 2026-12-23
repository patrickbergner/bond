//go:build linux || darwin

package sevenzip

import "os"

// makePrivateDir creates a new directory under parent that only this user can
// open.
func makePrivateDir(parent, prefix string) (string, error) {
	dir, err := os.MkdirTemp(parent, prefix)
	if err != nil {
		return "", err
	}
	// It is made 0700 less the umask, which could take away what the owner needs.
	if err := os.Chmod(dir, 0o700); err != nil {
		os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}
