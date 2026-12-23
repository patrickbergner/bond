//go:build darwin

package backup

import (
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"
)

// namesCanCollide is where two different names can be one file. It goes by
// platform, not by asking the destination: a case-sensitive volume on macOS is
// refused a restore it could have taken, which is the safe direction to be wrong
// in, and --include is the way round it.
const namesCanCollide = true

// foldName brings a path to the form in which APFS compares names: Unicode case
// folding, which is not the same as lower-casing ("ẞ" and "ß", "Σ" and "ς"),
// over normalization form C, because APFS treats a precomposed character and its
// decomposed spelling as one name.
func foldName(path string) string {
	return norm.NFC.String(nameFolder.String(norm.NFC.String(path)))
}

var nameFolder = cases.Fold()
