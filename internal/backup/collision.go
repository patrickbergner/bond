package backup

import (
	"fmt"
	"path"
	"unicode/utf8"

	"github.com/patrickbergner/bond/internal/archive"
)

// checkNameCollisions refuses a restore whose entries cannot all coexist on this
// system.
//
// A container written on Linux can hold Report.txt and report.txt. On Windows
// they are one file: without --overwrite the second one fails with "already
// exists", which is safe but says nothing about why, and with --overwrite the
// second silently wins and the restore reports two files where one exists. That
// is the quiet wrong answer this tool is built not to give, so it is refused
// before anything is written, which is the same rule the extraction path applies
// to a name that tries to escape.
//
// Only what is going to be restored counts. Taking one of the two with
// --include is what the message advises, and it used to be refused with the
// same message, because the other one was still in the container.
//
// It needs the file index; a container written with storeFileIndex off is
// restored as before and the collision surfaces as the "already exists" error.
func checkNameCollisions(index []archive.FileInfo, include func(string) bool) error {
	if !namesCanCollide {
		return nil
	}
	return collisions(index, include, foldName)
}

func collisions(index []archive.FileInfo, include func(string) bool, fold func(string) string) error {
	seen := make(map[string]string, len(index))
	var claim func(name string) error
	claim = func(name string) error {
		folded := fold(name)
		if first, taken := seen[folded]; taken {
			if first == name {
				return nil
			}
			return fmt.Errorf("this container holds both %q and %q, which are one name on this system; "+
				"restore it on a system that tells them apart, or use --include to take one of them", first, name)
		}
		seen[folded] = name
		// The directories it goes into are created with it, also when they were
		// not asked for by name – and two of those can be one as well.
		if dir := path.Dir(name); dir != "." {
			return claim(dir)
		}
		return nil
	}
	for _, f := range index {
		if include != nil && !include(f.Path) {
			continue
		}
		// A name that is not text cannot be created on the systems this applies
		// to. SafeJoin refuses it, by that name and for that reason.
		if !utf8.ValidString(f.Path) {
			continue
		}
		if err := claim(f.Path); err != nil {
			return err
		}
	}
	return nil
}
