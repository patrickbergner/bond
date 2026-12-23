//go:build !windows

package backup

import "testing"

// A lock does not stop anybody from reading here. What follows from a file that
// opens and cannot be read is covered in internal/archive on every system.
func lockRange(*testing.T, string, uint32, uint32) bool { return false }
