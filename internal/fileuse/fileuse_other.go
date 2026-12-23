//go:build !windows

package fileuse

// Retry runs op, once. Here a file that somebody has open can be renamed.
func Retry(op func() error) error { return op() }
