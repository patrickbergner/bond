//go:build !windows && !darwin

package backup

// namesCanCollide is where two different names can be one file. Here a name is
// its bytes, and two different ones are two files.
const namesCanCollide = false

func foldName(path string) string { return path }
