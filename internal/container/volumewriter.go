package container

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/patrickbergner/bond/internal/format"
)

// volumeWriter lays the payload down across one or more files.
//
// A volume is closed and the next one begun only between shards, never inside
// one, so every shard stays readable from a single file. That costs a little
// unused space at the end of each volume and buys a reader that never has to
// stitch a shard back together.
type volumeWriter struct {
	base  string // path without any numbered suffix
	split bool
	limit int64 // payload bytes allowed in one volume

	files   []*volumeFile
	cur     *volumeFile
	logical int64 // payload bytes written across the whole set
}

// volumeFile is one file being written. Only the current one stays open: a
// volume is synced and closed when the next begins, and opened again briefly at
// the end to receive its header and mirror, so a set of thousands of volumes
// never holds thousands of descriptors.
type volumeFile struct {
	path         string
	f            *os.File // nil once the volume has been closed
	index        int
	payloadStart int64
	logicalStart int64
	payloadBytes int64
	digest       hash.Hash // SHA-256 of the payload slice, as written
	tailBytes    int64
}

// newVolumeWriter starts a set. maxVolumeBytes of zero means one file.
func newVolumeWriter(base string, maxVolumeBytes int64) (*volumeWriter, error) {
	w := &volumeWriter{base: base, split: maxVolumeBytes > 0}
	if w.split {
		limit, err := VolumePayloadLimit(maxVolumeBytes)
		if err != nil {
			return nil, err
		}
		w.limit = limit
	}
	if err := w.roll(); err != nil {
		return nil, err
	}
	return w, nil
}

// VolumePayloadLimit is how many payload bytes one volume may hold under
// maxVolumeBytes. A shard larger than this cannot be placed without the volume
// exceeding the limit, so whoever chooses the shard size needs the number too.
func VolumePayloadLimit(maxVolumeBytes int64) (int64, error) {
	// The head of a volume and the metadata at the end of it are not
	// payload, so they come off the budget.
	limit := maxVolumeBytes - format.PayloadOffset - tailReserve

	// The reserve is a courtesy, not a rule: it keeps the last volume
	// under the limit in the ordinary case. When the limit is small enough
	// that reserving would leave no room at all, it is given up and the
	// final volume is simply allowed to run over by the size of the
	// manifest. The mirrored header is not given up with it – every volume
	// carries one, so it is part of the floor rather than part of the
	// courtesy.
	if limit < minVolumePayload {
		limit = maxVolumeBytes - format.PayloadOffset - format.SuperblockSize
	}
	if limit < minVolumePayload {
		return 0, fmt.Errorf("maxVolumeBytes of %d leaves no room for payload; use at least %d",
			maxVolumeBytes, format.PayloadOffset+format.SuperblockSize+minVolumePayload)
	}
	return limit, nil
}

const (
	// tailReserve keeps room in every volume for the mirrored header it carries
	// and for the manifest that the last one adds. A file index of a million
	// files can exceed it, in which case the final volume is simply a little
	// larger than asked for – better than refusing to finish a backup over it.
	tailReserve = 4 << 20

	// minVolumePayload stops a limit so small that the set would be mostly
	// headers. One shard is the floor: a volume that cannot hold one is not a
	// volume.
	minVolumePayload = 64 << 10
)

// patch runs fn on the volume's file, opening and durably closing it again if
// the volume has already been closed.
func (vf *volumeFile) patch(fn func(f *os.File) error) error {
	if vf.f != nil {
		return fn(vf.f)
	}
	f, err := os.OpenFile(vf.path, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	if err := fn(f); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// roll starts a new volume.
func (w *volumeWriter) roll() error {
	if w.cur != nil && w.cur.f != nil {
		if err := w.cur.f.Sync(); err != nil {
			return err
		}
		if err := w.cur.f.Close(); err != nil {
			return err
		}
		w.cur.f = nil
	}
	index := len(w.files)
	path := w.base
	if w.split {
		path = w.base + VolumeSuffix(index)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := createStaging(path)
	if err != nil {
		return err
	}

	// Volume 1 carries the key slots as well as the header; the rest start
	// their payload straight after their header copy.
	start := int64(format.SuperblockSize)
	if index == 0 {
		start = format.PayloadOffset
	}
	if err := f.Truncate(start); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Seek(start, 0); err != nil {
		f.Close()
		return err
	}

	vf := &volumeFile{path: path, f: f, index: index, payloadStart: start, logicalStart: w.logical, digest: sha256.New()}
	w.files = append(w.files, vf)
	w.cur = vf
	return nil
}

// StagingSuffix is what a container is called while it is being assembled: its
// own name and this. A file that still carries it was never published.
const StagingSuffix = ".partial"

// CheckStaging refuses to assemble a container under a name that belongs to one
// of the files being read for it.
//
// A leftover under a staging name is deleted before anything is written there
// (createStaging), and after a crash that leftover can be the only copy of a
// backup. "bond repair backup.bond.partial --out backup.bond" is the natural
// thing to type then, and it deleted the container it was about to read, volume
// by volume: 18 MB in 23 files became 16 empty ones. Every new container that is
// made from another one asks here first, before it creates anything.
func CheckStaging(staging string, sources []string) error {
	dir, err := os.Stat(filepath.Dir(staging))
	if err != nil {
		if os.IsNotExist(err) {
			return nil // nothing in there to delete
		}
		return err
	}
	name := foldFileName(filepath.Base(staging))
	for i, source := range sources {
		base := foldFileName(filepath.Base(source))
		clash := false
		if base == name || numberedVolumeOf(name, base) {
			beside, err := os.Stat(filepath.Dir(source))
			if err != nil {
				return err
			}
			clash = os.SameFile(dir, beside)
		}
		// And the same file under another spelling, such as an 8.3 short name.
		for _, candidate := range []string{staging, staging + VolumeSuffix(i)} {
			clash = clash || sameFile(candidate, source)
		}
		if clash {
			return fmt.Errorf("%s is the container being read, and its name is the one the new copy would be assembled under, "+
				"so writing the copy would delete it; rename it first, or choose another name with --out", source)
		}
	}
	return nil
}

func sameFile(a, b string) bool {
	ia, err := os.Stat(a)
	if err != nil {
		return false
	}
	ib, err := os.Stat(b)
	return err == nil && os.SameFile(ia, ib)
}

// foldFileName makes names comparable the way the usual filesystem of this
// system compares them. It only has to be good enough to notice a clash that
// was typed in another case: where it says "the same" about two different
// files, the answer is a refusal and not a loss.
func foldFileName(name string) string {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		return strings.ToLower(name)
	}
	return name
}

// createStaging creates a staging file that did not exist a moment ago.
//
// A leftover from an interrupted run is removed first – the name, not what it
// points at – and the file is then created exclusively. Opening with O_TRUNC
// instead followed a symlink: in a working directory other users can write to,
// a link planted under the predictable staging name had the backup truncate and
// overwrite whatever it pointed at.
func createStaging(path string) (*os.File, error) {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
}

// WriteShard appends one shard, moving to a new volume first if this one is
// full.
func (w *volumeWriter) WriteShard(b []byte) error {
	if w.split && w.cur.payloadBytes > 0 && w.cur.payloadBytes+int64(len(b)) > w.limit {
		if err := w.roll(); err != nil {
			return err
		}
	}
	if _, err := w.cur.f.Write(b); err != nil {
		return err
	}
	w.cur.digest.Write(b)
	w.cur.payloadBytes += int64(len(b))
	w.logical += int64(len(b))
	return nil
}

// WriteTail appends the metadata that closes the last volume.
func (w *volumeWriter) WriteTail(b []byte) error {
	if _, err := w.cur.f.Write(b); err != nil {
		return err
	}
	w.cur.tailBytes += int64(len(b))
	return nil
}

// Count is how many volumes the set has.
func (w *volumeWriter) Count() int { return len(w.files) }

// Logical is how much payload has been written.
func (w *volumeWriter) Logical() int64 { return w.logical }

// TailOffset is where the trailing metadata begins in the last volume.
func (w *volumeWriter) TailOffset() int64 { return w.cur.payloadStart + w.cur.payloadBytes }

// headerFor renders the shared superblock as one volume's own: the copies
// differ only in which slice of the payload they describe.
//
// Both the leading header and the mirror come through here, so the two copies
// of a volume's header cannot drift apart – which is what lets a reader treat
// byte-identity between them as "there is nothing to choose between these".
func (w *volumeWriter) headerFor(sb *format.Superblock, vf *volumeFile) format.Superblock {
	vs := *sb
	vs.VolumeIndex = uint32(vf.index)
	vs.VolumeCount = uint32(len(w.files))
	vs.VolumeLogicalStart = uint64(vf.logicalStart)
	vs.VolumeLogicalLen = uint64(vf.payloadBytes)
	vs.PayloadSHA256 = vf.digest.Sum(nil)
	return vs
}

// WriteHeaders writes each volume's own header twice: at the front of the file
// and as the mirror that closes it.
//
// The two copies are one rendering, signed once. They have to be byte-identical
// – that is how a reader knows there is nothing to choose between them – and a
// writer signature is hedged, so signing the same header twice gives two
// different signatures and two copies that look like a damaged pair.
//
// It cannot be done when a volume is rolled: the tail offset, shard count and
// key commitment are only settled at Finish.
func (w *volumeWriter) WriteHeaders(sb *format.Superblock, sign func(*format.Superblock) error) error {
	for _, vf := range w.files {
		vs := w.headerFor(sb, vf)
		if err := sign(&vs); err != nil {
			return err
		}
		header := vs.Marshal()
		mirrorAt := vf.payloadStart + vf.payloadBytes + vf.tailBytes
		if err := vf.patch(func(f *os.File) error {
			if _, err := f.WriteAt(header, mirrorAt); err != nil {
				return err
			}
			_, err := f.WriteAt(header, 0)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// WriteHead writes the key-slot tables, which live only in volume 1.
func (w *volumeWriter) WriteHead(slotsA, slotsB []byte) error {
	return w.files[0].patch(func(first *os.File) error {
		if _, err := first.WriteAt(slotsA, format.SlotTableAOffset); err != nil {
			return err
		}
		_, err := first.WriteAt(slotsB, format.SlotTableBOffset)
		return err
	})
}

// Sync flushes every volume.
func (w *volumeWriter) Sync() error {
	for _, vf := range w.files {
		if vf.f == nil {
			continue // synced when it was closed
		}
		if err := vf.f.Sync(); err != nil {
			return err
		}
	}
	return nil
}

// Close closes every volume.
func (w *volumeWriter) Close() error {
	var err error
	for _, vf := range w.files {
		if vf.f == nil {
			continue
		}
		if closeErr := vf.f.Close(); err == nil {
			err = closeErr
		}
		vf.f = nil
	}
	return err
}

// Remove deletes every volume, for an abandoned backup.
func (w *volumeWriter) Remove() {
	w.Close()
	for _, vf := range w.files {
		os.Remove(vf.path)
	}
}

// Paths lists the files written.
func (w *volumeWriter) Paths() []string {
	out := make([]string, len(w.files))
	for i, vf := range w.files {
		out[i] = vf.path
	}
	return out
}

// Publish moves the set to its destination without replacing any existing
// container or checksum namespace. For split sets volume 1 is the commit point:
// every other volume and its directory entry are durable before it appears.
func (w *volumeWriter) Publish(dst string) ([]string, error) {
	if err := validatePublication(filepath.Dir(w.base), dst, w.Paths()); err != nil {
		return nil, err
	}
	targets := make([]string, len(w.files))
	for i := range w.files {
		target := dst
		if w.split {
			target = dst + VolumeSuffix(i)
		}
		targets[i] = target
	}

	order := make([]int, 0, len(w.files))
	if w.split {
		for i := 1; i < len(w.files); i++ {
			order = append(order, i)
		}
		order = append(order, 0)
	} else {
		order = append(order, 0)
	}

	var moved []int
	rollback := func(cause error) error {
		var rollbackErrs []error
		for i := len(moved) - 1; i >= 0; i-- {
			index := moved[i]
			if err := moveNoReplace(targets[index], w.files[index].path); err != nil {
				rollbackErrs = append(rollbackErrs, fmt.Errorf("returning %s to staging: %w", filepath.Base(targets[index]), err))
			}
		}
		return errors.Join(append([]error{cause}, rollbackErrs...)...)
	}

	for _, index := range order {
		if w.split && index == 0 {
			if err := syncDirectory(filepath.Dir(dst)); err != nil {
				return nil, rollback(err)
			}
		}
		if err := moveNoReplace(w.files[index].path, targets[index]); err != nil {
			return nil, rollback(fmt.Errorf("publishing %s without replacement: %w", filepath.Base(targets[index]), err))
		}
		moved = append(moved, index)
	}
	if err := syncDirectory(filepath.Dir(dst)); err != nil {
		return nil, rollback(err)
	}
	if filepath.Clean(filepath.Dir(w.base)) != filepath.Clean(filepath.Dir(dst)) {
		if err := syncDirectory(filepath.Dir(w.base)); err != nil {
			return nil, fmt.Errorf("syncing the staging directory after publication: %w", err)
		}
	}
	return targets, nil
}

var (
	moveNoReplace = renameNoReplace
	syncDirectory = syncDir
)

// ValidatePublication proves that a file can be moved from the staging directory
// into the destination, and that no part of the requested output namespace
// already exists. Callers do this before writing the payload; Publish checks
// the namespace again to close ordinary races.
func ValidatePublication(stagingDir, dst string) error {
	if err := validatePublication(stagingDir, dst, nil); err != nil {
		return err
	}
	if err := probeMove(stagingDir, filepath.Dir(dst)); err != nil {
		return fmt.Errorf("a finished container is put in place by one atomic move, and nothing can be moved that way from %s to %s: %w; "+
			"the two have to be on one filesystem, which in Docker means inside one mounted volume",
			stagingDir, filepath.Dir(dst), err)
	}
	return nil
}

// probeMove finds out whether a finished file can be moved from one directory to
// the other, by moving an empty one.
//
// Comparing device numbers looks like the same question and is not. Two bind
// mounts of one disk, which is what two volumes of a Docker container usually
// are, carry the same device number and refuse a rename between them. A backup
// passed that check, ran for hours, and failed at its very last step. Only a
// rename answers for a rename.
func probeMove(from, to string) error {
	if filepath.Clean(from) == filepath.Clean(to) {
		return nil
	}
	f, err := os.CreateTemp(from, ".bond-probe-*")
	if err != nil {
		return err
	}
	name := f.Name()
	if err := f.Close(); err != nil {
		os.Remove(name)
		return err
	}
	// Under another name, because the two can be one directory by way of a link,
	// and the file would then be in its own way.
	moved := filepath.Join(to, filepath.Base(name)+"-moved")
	if err := moveNoReplace(name, moved); err != nil {
		os.Remove(name)
		return err
	}
	// A destination that takes files and never lets go of them, as storage
	// guarded against ransomware does, is a good place for a backup. An empty
	// file left behind there is no reason to refuse it.
	_ = os.Remove(moved)
	return nil
}

// KeptError is the error for a container that was finished and checked and then
// could not be published.
//
// The files stay where they were assembled. They used to be deleted like any
// other failed run's, which turned hours of work that had succeeded into
// nothing over a move that had not – and with them went the one thing the
// operator could still have used, by moving it by hand.
type KeptError struct {
	Paths []string // the files, still under their staging names
	Dst   string   // where they were to go
	Cause error
}

func (e *KeptError) Error() string {
	msg := fmt.Sprintf("the container is complete and checked, but could not be moved to %s: %v\n", e.Dst, e.Cause)
	if n := len(e.Paths); n > 1 {
		return msg + fmt.Sprintf("it was kept, as the %d files from %s to %s; to use it, move them to %s and take %q out of their names",
			n, e.Paths[0], filepath.Base(e.Paths[n-1]), filepath.Dir(e.Dst), StagingSuffix)
	}
	return msg + fmt.Sprintf("it was kept as %s; to use it, move it there under that name", e.Paths[0])
}

func (e *KeptError) Unwrap() error { return e.Cause }

// KeptInStaging builds a KeptError out of the staged files that are still there.
// When none is, the failure came after the last move and there is nothing to
// point at.
func KeptInStaging(cause error, staged []string, dst string) error {
	var kept []string
	for _, path := range staged {
		if _, err := os.Lstat(path); err == nil {
			kept = append(kept, path)
		}
	}
	if len(kept) == 0 {
		return fmt.Errorf("publishing the container: %w", cause)
	}
	return &KeptError{Paths: kept, Dst: dst, Cause: cause}
}

// validatePublication takes the paths the caller is about to move, so the
// recheck inside Publish does not mistake the writer's own staging files for a
// competing container. That happens whenever workPath and outputPath name the
// same directory: the split staging volumes are called <base>.partial.001, and
// a rule that only looked at the trailing digits matched them. The preflight
// then passed, because nothing existed yet, and the recheck failed after the
// whole backup had been written.
func validatePublication(stagingDir, dst string, ours []string) error {
	if err := os.MkdirAll(stagingDir, 0o700); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return outputNamespaceAvailable(dst, ours)
}

// sidecarSuffixes are the checksum files WriteSidecar can produce. They are part
// of the namespace a publication claims, because a stale digest beside a new
// container is worse than no digest at all.
var sidecarSuffixes = []string{".sha256", ".sha384", ".sha512"}

// numberedVolumeOf reports whether name is base plus a volume suffix, by the
// same rule VolumeFiles uses to discover a set. Matching the trailing digits
// alone is not that rule: backup.bond.old.001 ends in a volume suffix but
// belongs to backup.bond.old, and VolumeFiles correctly ignores it.
func numberedVolumeOf(base, name string) bool {
	match := volumePattern.FindString(name)
	return match != "" && strings.TrimSuffix(name, match) == base
}

func occupiesNamespace(base, name string) bool {
	if name == base || numberedVolumeOf(base, name) {
		return true
	}
	for _, ext := range sidecarSuffixes {
		if stem := strings.TrimSuffix(name, ext); stem != name {
			if stem == base || numberedVolumeOf(base, stem) {
				return true
			}
		}
	}
	return false
}

func outputNamespaceAvailable(dst string, ours []string) error {
	dir := filepath.Dir(dst)
	base := filepath.Base(dst)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	staging := make(map[string]bool, len(ours))
	for _, p := range ours {
		staging[filepath.Clean(p)] = true
	}

	var taken []string
	for _, entry := range entries {
		full := filepath.Join(dir, entry.Name())
		if occupiesNamespace(base, entry.Name()) && !staging[filepath.Clean(full)] {
			taken = append(taken, entry.Name())
		}
	}
	if len(taken) == 0 {
		return nil
	}
	// Name them. BOND will not replace an existing backup, so the operator has
	// to decide what happens to these files, and they cannot do that from a
	// message that mentions only the first one it happened to see. A previous
	// split set can be a thousand files, though, and a thousand-name error is
	// no more usable than a one-name one.
	them, listed := "it", taken
	if len(taken) > 1 {
		them = "them"
	}
	const show = 8
	suffix := ""
	if len(listed) > show {
		suffix = fmt.Sprintf(" and %d more", len(listed)-show)
		listed = listed[:show]
	}
	return fmt.Errorf("%s already holds %s%s, which is the namespace this container would be published into; "+
		"BOND never replaces an existing backup, so move or delete %s first, or publish under another name",
		dir, strings.Join(listed, ", "), suffix, them)
}
