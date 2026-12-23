package archive

import (
	"cmp"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"time"
)

// dirTree looks after the directories of one restore.
//
// What the archive recorded for a directory cannot simply be set when it is
// made: a read-only one could not be filled, and every file created in it moves
// its modification time. Nor can it all be left for the end. A restore that is
// interrupted has no end, and what it had created until then stayed open to
// every account on the machine – as did, on a restore that ran to completion,
// the parents of anything picked out with a filter, because nothing was
// recorded for a directory that was not itself asked for.
//
// So a directory is created with its recorded permissions from the start, plus
// whatever its owner needs to fill it, and gets them exactly, and its time, when
// everything is in place.
type dirTree struct {
	recorded map[string]dirMeta     // by archive path: every directory entry seen
	ready    map[string]bool        // by path on disk: exists, and can be written to
	pending  map[string]string      // path on disk → archive path: to be finished at the end
	lent     map[string]fs.FileMode // by path on disk: see lend
}

type dirMeta struct {
	mode    fs.FileMode
	modTime time.Time
}

func newDirTree() *dirTree {
	return &dirTree{
		recorded: map[string]dirMeta{},
		ready:    map[string]bool{},
		pending:  map[string]string{},
		lent:     map[string]fs.FileMode{},
	}
}

// record keeps what the archive says about a directory, wanted or not.
func (d *dirTree) record(info FileInfo) {
	d.recorded[info.Path] = dirMeta{info.Mode, info.ModTime}
}

// restore brings back a directory that was asked for. It is given its recorded
// permissions and time even if it was there before.
func (d *dirTree) restore(disk, archive string) error {
	if err := d.ensure(disk, archive); err != nil {
		return err
	}
	d.pending[disk] = archive
	return nil
}

// ensureParent makes the directory an entry goes into.
func (d *dirTree) ensureParent(disk, archive string) error {
	return d.ensure(filepath.Dir(disk), path.Dir(archive))
}

// ensure makes a directory and the ones above it as far as they are missing.
// The destination itself, "." in the archive, is the operator's and is there.
func (d *dirTree) ensure(disk, archive string) error {
	if archive == "." || d.ready[disk] {
		return nil
	}
	if err := d.ensure(filepath.Dir(disk), path.Dir(archive)); err != nil {
		return err
	}

	// A directory the archive says nothing about gets what mkdir gives.
	perm := fs.FileMode(0o755)
	if meta, ok := d.recorded[archive]; ok {
		perm = meta.mode.Perm() | 0o700
	}
	switch err := makeDirectory(disk, perm); {
	case err == nil:
		d.pending[disk] = archive
	case os.IsExist(err):
		info, err := os.Stat(disk)
		if err != nil {
			return err
		}
		if !info.IsDir() {
			return fmt.Errorf("%s is in the way: the backup has a directory of that name", disk)
		}
		d.lend(disk, info.Mode())
	default:
		return err
	}
	d.ready[disk] = true
	return nil
}

// lend gives the owner of an existing read-only directory the right to write to
// it until the restore is done. Restoring a second time over the same tree meets
// every directory that was recorded read-only, and a file in it can be replaced
// only by somebody who may write to the directory. If that right cannot be had,
// creating the file says so better than this could.
func (d *dirTree) lend(disk string, mode fs.FileMode) {
	const needed = 0o700
	if onWindows || mode&needed == needed {
		return
	}
	keep := mode & (fs.ModePerm | fs.ModeSticky | fs.ModeSetuid | fs.ModeSetgid)
	if os.Chmod(disk, keep|needed) == nil {
		d.lent[disk] = keep
	}
}

// deepestFirst orders directories so that each is dealt with before the ones it
// is in. The other way round, taking a right away from a directory could put
// everything below it out of reach.
func deepestFirst[V any](dirs map[string]V) []string {
	paths := slices.Collect(maps.Keys(dirs))
	slices.SortFunc(paths, func(a, b string) int {
		return cmp.Or(cmp.Compare(len(b), len(a)), cmp.Compare(a, b))
	})
	return paths
}

// giveBack puts the directories that were there before the restore back to the
// permissions they had. It is what is left to do for a restore that failed: the
// directories it made keep their owner's rights, so that they can be filled by
// the next attempt, or deleted.
func (d *dirTree) giveBack() {
	for _, disk := range deepestFirst(d.lent) {
		_ = os.Chmod(disk, d.lent[disk])
	}
}

// finish applies what was recorded and returns what could not be applied. Both
// operations are attempted and reported separately: the restore is marked
// incomplete rather than passing silently, which is the whole point.
//
// There is deliberately no "the archive recorded no value" guard on the values.
// It reads like one is needed and it would be dead code: a tar directory header
// always carries ModeDir, so Mode is never zero, and a tar mtime round-trips
// through a Unix timestamp, so an unset one comes back as the epoch rather than
// the zero Time. Both guards existed here once and neither ever fired. What can
// be missing is the whole entry, for a directory that only the names of the
// files in it speak of.
func (d *dirTree) finish() []MetadataIssue {
	touched := make(map[string]bool, len(d.pending)+len(d.lent))
	for disk := range d.pending {
		touched[disk] = true
	}
	for disk := range d.lent {
		touched[disk] = true
	}

	var issues []MetadataIssue
	for _, disk := range deepestFirst(touched) {
		archive := d.pending[disk]
		meta, ok := d.recorded[archive]
		if archive == "" || !ok {
			if mode, ok := d.lent[disk]; ok {
				_ = os.Chmod(disk, mode)
			}
			continue
		}
		if err := chmodDirectory(disk, meta.mode&(fs.ModePerm|fs.ModeSticky)); err != nil {
			issues = append(issues, MetadataIssue{Path: archive, Operation: "permissions", Err: err})
		}
		if err := chtimesDirectory(disk, meta.modTime, meta.modTime); err != nil {
			issues = append(issues, MetadataIssue{Path: archive, Operation: "timestamps", Err: err})
		}
	}
	return issues
}
