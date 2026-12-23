package source

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// A backup must not read what it writes. With the output directory inside a
// source every run stores the containers of all the runs before it, and grows
// with each: a tree of 2 MB came to 220 MiB by the fifth. The container being
// written is in there as well, cut off at whatever length it had when the walk
// came past it.
//
// Such a run is refused and not quietly narrowed down. The directory may hold
// other things than containers – it may be the source itself – and a backup that
// leaves something out has to have been told to.

// WriteDir is a directory a backup writes to.
type WriteDir struct {
	What string // "output" or "work"
	Path string

	// Fixed is the part of Path that stays the same from run to run, for a path
	// made with a placeholder such as {{DATE}}. Leaving out today's directory
	// would only help today.
	Fixed string
}

// SelfInclusionError means that a source contains a directory the backup would
// write to.
type SelfInclusionError struct {
	Dir     WriteDir
	Source  string // the root of the source
	Rel     string // where the directory is in it; "" when it is the source itself
	Exclude string // the path to leave out, or "" when that is not possible
}

func (e *SelfInclusionError) Error() string {
	where := fmt.Sprintf("lies inside the source %s", e.Source)
	if e.Rel == "" {
		where = "is a source itself"
	}
	msg := fmt.Sprintf("the %s directory %s %s, so every backup would hold the ones before it, and part of itself; put it somewhere else",
		e.Dir.What, e.Dir.Path, where)
	if e.Exclude != "" {
		msg += fmt.Sprintf(", or leave it out of the source with \"excludedPaths\": [ %q ]", e.Exclude)
	}
	return msg
}

// CheckWriteDirs refuses a set of sources that contains one of dirs. All of them
// are named at once, so that one round of editing the control file is enough.
func CheckWriteDirs(specs []Spec, dirs []WriteDir) error {
	var found []error
	for _, spec := range specs {
		for _, dir := range dirs {
			rel, ok := spec.Reaches(dir.Path)
			if !ok {
				continue
			}
			err := &SelfInclusionError{Dir: dir, Source: spec.Root, Rel: rel, Exclude: rel}
			if dir.Fixed != "" {
				err.Exclude, _ = spec.Reaches(dir.Fixed)
			}
			found = append(found, err)
		}
	}
	return errors.Join(found...)
}

// Reaches reports whether a walk of this source gets to dir, and at which path
// inside it. The filters are asked about every directory on the way, so one that
// is excluded, or not included, is not reached.
//
// It goes by names and not by looking around, so that it can answer for a
// directory that does not exist yet: on a first run, and on a dry run, the
// output directory has not been created.
func (s Spec) Reaches(dir string) (rel string, ok bool) {
	rel, err := filepath.Rel(realPath(s.Root), realPath(dir))
	if err != nil {
		return "", false // on another volume
	}
	rel = filepath.ToSlash(rel)
	switch {
	case rel == ".":
		return "", true
	case rel == ".." || strings.HasPrefix(rel, "../"):
		return "", false
	}
	for i := range len(rel) {
		if rel[i] == '/' && !s.Filter.Dir(rel[:i]).Include {
			return "", false
		}
	}
	return rel, s.Filter.Dir(rel).Include
}

// realPath is a path with its links resolved, as far as it exists.
func realPath(path string) string {
	abs, err := filepath.Abs(path)
	if err != nil {
		return path
	}
	for there, rest := abs, ""; ; {
		if real, err := filepath.EvalSymlinks(there); err == nil {
			return filepath.Join(real, rest)
		}
		parent := filepath.Dir(there)
		if parent == there {
			return abs
		}
		there, rest = parent, filepath.Join(filepath.Base(there), rest)
	}
}

// checkWritesTo ends the walk at a directory the backup is being written to.
func (w *Walker) checkWritesTo(spec Spec, rel string, info fs.FileInfo) error {
	for i, there := range w.writesTo {
		if os.SameFile(there, info) {
			return &SelfInclusionError{Dir: w.WritesTo[i], Source: spec.Root, Rel: rel, Exclude: rel}
		}
	}
	return nil
}
