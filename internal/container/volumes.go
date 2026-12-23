package container

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/patrickbergner/bond/internal/crypto"
	"github.com/patrickbergner/bond/internal/format"
)

// A container may be split across several files, because a cloud object store
// that is happy with a hundred 5 GB files may refuse one 500 GB file.
//
// The split is purely physical. The payload is one logical byte range whatever
// it is stored in, and every volume records which slice of it that volume
// holds. Volume 1 carries the header and both key-slot tables; the last carries
// the manifest; and every volume has an authenticated leading header plus a
// required mirror at EOF so any one file can identify the set it belongs to.
//
// Volumes never split a shard, so any single shard is always readable from one
// file.

// VolumeSuffix formats the numbered extension: name.bond.001, .002, …
func VolumeSuffix(index int) string { return fmt.Sprintf(".%03d", index+1) }

var volumePattern = regexp.MustCompile(`\.(\d{3,})$`)

// VolumeBase strips a numbered suffix, giving the name the set is known by.
// backup.bond.003 and backup.bond both answer to backup.bond.
func VolumeBase(path string) string {
	if m := volumePattern.FindString(path); m != "" {
		n, err := strconv.ParseUint(m[1:], 10, 64)
		if err != nil || n == 0 {
			return path
		}
		return strings.TrimSuffix(path, m)
	}
	return path
}

// SetBase is VolumeBase for a file that is there to be looked at.
//
// A name alone cannot say whether ".2026" is a volume number or part of what
// someone called their backup, and going by the name made "photos.2026" a
// stray volume of "photos": the quick check went looking for photos.001, and a
// repair of it was named after a set that did not exist. So a numeric suffix
// counts as a volume number only when it is the first one, or when the first
// volume of that set is beside it.
func SetBase(path string) string {
	base := VolumeBase(path)
	if base == path {
		return path
	}
	if _, err := os.Stat(path); err != nil {
		return base // nothing to look at; the name is all there is
	}
	if strings.HasSuffix(path, VolumeSuffix(0)) && path == base+VolumeSuffix(0) {
		return base
	}
	if _, err := os.Stat(base + VolumeSuffix(0)); err == nil {
		return base
	}
	return path
}

// VolumeFiles discovers a container set by name without trusting a header.
// It is shared with quick verification so readers and checksum checks accept
// exactly the same numeric suffixes.
func VolumeFiles(path string) ([]string, error) {
	base := SetBase(path)
	dir := filepath.Dir(base)
	name := filepath.Base(base)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	type numbered struct {
		n    uint64
		path string
	}
	var found []numbered
	for _, entry := range entries {
		candidate := entry.Name()
		if !numberedVolumeOf(name, candidate) {
			continue
		}
		match := volumePattern.FindString(candidate)
		n, parseErr := strconv.ParseUint(match[1:], 10, 64)
		if parseErr != nil {
			return nil, fmt.Errorf("volume suffix %q is too large", match)
		}
		if n == 0 {
			return nil, fmt.Errorf("%s uses invalid volume number .000", candidate)
		}
		found = append(found, numbered{n: n, path: filepath.Join(dir, candidate)})
	}
	_, baseErr := os.Stat(base)
	baseExists := baseErr == nil
	if baseErr != nil && !os.IsNotExist(baseErr) {
		return nil, baseErr
	}
	if baseExists && len(found) > 0 {
		return nil, fmt.Errorf("both %s and a numbered set with the same base exist", filepath.Base(base))
	}
	if baseExists {
		return []string{base}, nil
	}
	if len(found) == 0 {
		return nil, fmt.Errorf("%s does not exist", path)
	}
	sort.Slice(found, func(i, j int) bool { return found[i].n < found[j].n })
	paths := make([]string, len(found))
	for i, volume := range found {
		want := uint64(i + 1)
		if volume.n != want {
			return nil, fmt.Errorf("numbered volume set is not contiguous: found .%03d where .%03d is required", volume.n, want)
		}
		paths[i] = volume.path
	}
	return paths, nil
}

// CheckComplete holds the files of a container, found by name, against what
// their own headers say: how many files there are, and which one each of them
// is.
//
// VolumeFiles can only report what is there. A volume missing from the middle
// leaves a gap in the numbers; one missing from the end leaves nothing, so an
// upload that stopped early looks exactly like a shorter set that is complete.
// Only the headers know how many there should be.
//
// It needs no key, and so authenticates nothing: it is for a caller that has
// already matched every file against its checksum. Two header copies that then
// turn out not to be the same mean that the damage was there before the checksum
// was taken, and that is reported rather than explained away. The one exception
// is a *format.VersionError, returned when all of the headers belong to a format
// this build does not read: nothing is known to be wrong, and nothing is known
// about the set either.
func CheckComplete(paths []string) error {
	if len(paths) == 0 {
		return errors.New("no container file was named")
	}
	var headers []*format.Superblock // of each file, in the order of paths
	var other *format.VersionError
	for _, path := range paths {
		scan, err := scanFile(path)
		switch {
		case errors.As(err, &other):
			continue
		case err != nil:
			return fmt.Errorf("%s: %w", filepath.Base(path), err)
		case !scan.twin:
			return fmt.Errorf("one of the two header copies in %s is damaged, and already was when its checksum was taken; run a full \"bond verify\"",
				filepath.Base(path))
		}
		headers = append(headers, scan.copies[0].sb)
	}
	if len(headers) == 0 {
		return other
	}
	if other != nil {
		// Not wrapped: to a caller a VersionError means "nothing known to be
		// wrong", and this set is.
		return fmt.Errorf("the files of this set are not all of one format: %v", other)
	}

	first := headers[0]
	for i, sb := range headers {
		if !bytes.Equal(sb.ContainerUUID, first.ContainerUUID) {
			return fmt.Errorf("%s and %s belong to different containers", filepath.Base(paths[0]), filepath.Base(paths[i]))
		}
	}

	declared := uint64(first.VolumeCount)
	switch found := uint64(len(paths)); {
	case declared > found:
		// Named one by one, because a list of what to fetch again is what the
		// reader of this message needs – but not a thousand of them.
		const show = 8
		base := VolumeBase(paths[0])
		var missing []string
		for i := found; i < declared && len(missing) < show; i++ {
			missing = append(missing, filepath.Base(base)+VolumeSuffix(int(i)))
		}
		more := ""
		if rest := declared - found - uint64(len(missing)); rest > 0 {
			more = fmt.Sprintf(" and %d more", rest)
		}
		return fmt.Errorf("this container is in %d files and only %d are here; missing: %s%s",
			declared, found, strings.Join(missing, ", "), more)
	case declared < found:
		return fmt.Errorf("this container is in %d files, and %d were found under its name; the ones past %s do not belong to it",
			declared, found, filepath.Base(paths[declared-1]))
	}
	for i, sb := range headers {
		if int(sb.VolumeIndex) != i {
			return fmt.Errorf("%s is volume %d of this container, not volume %d; the files have been renamed",
				filepath.Base(paths[i]), sb.VolumeIndex+1, i+1)
		}
	}
	return nil
}

// scanFile reads the header copies of one file.
func scanFile(path string) (headerScan, error) {
	f, err := os.Open(path)
	if err != nil {
		return headerScan{}, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return headerScan{}, err
	}
	return readSuperblocks(f, info.Size())
}

// headerPos is which of a volume's two header positions a copy came from.
type headerPos int

const (
	headerLeading headerPos = iota
	headerMirror
)

// headerCopy is one parsed copy of a volume's superblock, and where it was
// found.
type headerCopy struct {
	sb     *format.Superblock
	source string
	at     headerPos
}

// headerScan is what both of a volume's header positions yielded.
//
// The surviving copies alone cannot say what happened: a healthy volume yields
// one entry, because the mirror is identical and is dropped as no second
// opinion – and so does a volume whose mirror is unreadable, and so does one
// whose leading header is unreadable. Telling those three apart is what lets
// the reader say a container is down to its last copy of something, and what
// lets repair believe it and put the copy back.
type headerScan struct {
	copies []headerCopy // every copy that parsed, the leading position first
	twin   bool         // the mirror parsed and matched the leading copy byte for byte
}

// maxOpenVolumes is how many files of a set a reader keeps open at once.
//
// A set can be thousands of files – 400 GB in 100 MB volumes is four thousand –
// and holding a descriptor for each runs into the process limit long before it
// runs into anything else. Reading is sequential, so a handful is all that is
// ever in use; the rest are opened when a read reaches them and the oldest are
// closed to make room.
const maxOpenVolumes = 16

// volume is one file of a set.
type volume struct {
	path string
	f    *os.File // nil while closed; ReadAt opens it again
	set  *volumeSet
	size int64

	// scan holds the header copies that parsed, leading one first. Both are
	// kept rather than one being chosen at open time, because the choice cannot
	// be made yet: a header that parses is not the same as a header that is
	// right, and which one is authentic is only knowable once a key is in hand.
	scan  headerScan
	using int

	sb *format.Superblock // copies[using].sb, for convenience

	// payloadStart is where this volume's slice of the payload begins inside
	// the file; logicalStart is where that slice begins in the payload as a
	// whole.
	payloadStart int64
	logicalStart int64
	logicalLen   int64
}

// use adopts one of the header copies and recomputes everything derived from
// it, so switching copies cannot leave the volume half-described.
func (v *volume) use(i int) {
	v.using = i
	v.sb = v.scan.copies[i].sb
	v.payloadStart = format.SuperblockSize
	if v.sb.VolumeIndex == 0 {
		v.payloadStart = format.PayloadOffset
	}
	v.logicalStart = int64(v.sb.VolumeLogicalStart)
	v.logicalLen = int64(v.sb.VolumeLogicalLen)
}

func (v *volume) source() string { return v.scan.copies[v.using].source }

// headerNotice says what had to be worked around for this volume's header, or
// "" when both copies were intact. It means anything only after authenticate
// has settled which copy is real.
//
// A second copy needs no MAC of its own to be judged: the copy in use has
// authenticated, so one that differs from it by a single byte cannot also be
// authentic – that would be an HMAC collision. Missing, unparseable and
// unauthentic therefore collapse into one message, which is the right grain.
// The operator needs to know the volume is down to one header, not which of the
// three ways it got there.
func (v *volume) headerNotice(volumes int) string {
	where := ""
	if volumes > 1 {
		where = " of " + filepath.Base(v.path)
	}
	switch {
	case v.scan.copies[v.using].at != headerLeading:
		return "the header at the front" + where + " is damaged; the mirror at the end was used"
	case !v.scan.twin:
		return "the mirrored header at the end" + where + " is damaged; only one copy of it is left"
	}
	return ""
}

// authenticate finds the copy of this volume's header that carries a valid MAC,
// preferring the one already in use.
//
// This is the reason both copies are carried this far. A single flipped bit in
// the leading header often leaves it perfectly parseable and merely
// unauthentic, and refusing the container then – with an intact mirror sitting
// at the end of the same file – would throw away a backup over one bad byte.
func (v *volume) authenticate(keys *crypto.Keys) error {
	inUse := v.sb.Verify(keys)
	if inUse == nil {
		return nil
	}
	for i := range v.scan.copies {
		if i == v.using {
			continue
		}
		if v.scan.copies[i].sb.Verify(keys) == nil {
			v.use(i)
			return nil
		}
	}
	return inUse
}

// volumeSet presents a whole container, however many files it is in.
type volumeSet struct {
	vols []*volume
	open []*volume // the volumes holding a descriptor, oldest first

	// shortfall is why a larger set, which one copy of the header described,
	// could not be opened. It is nil in the ordinary case, and it is the answer
	// to give if that copy turns out to be the authentic one.
	shortfall error
}

// add puts a volume, already open, into the set.
func (vs *volumeSet) add(v *volume) {
	v.set = vs
	vs.vols = append(vs.vols, v)
	vs.opened(v)
}

// opened records that a volume holds a descriptor and closes the oldest ones
// beyond the limit.
func (vs *volumeSet) opened(v *volume) {
	vs.open = append(vs.open, v)
	for len(vs.open) > maxOpenVolumes {
		oldest := vs.open[0]
		vs.open = vs.open[1:]
		if oldest.f != nil {
			oldest.f.Close()
			oldest.f = nil
		}
	}
}

// ReadAt reads from the volume's file, opening it first if it is closed.
func (v *volume) ReadAt(p []byte, off int64) (int, error) {
	if v.f == nil {
		f, err := os.Open(v.path)
		if err != nil {
			return 0, err
		}
		v.f = f
		if v.set != nil {
			v.set.opened(v)
		}
	}
	return v.f.ReadAt(p, off)
}

// openVolumes opens the container that path belongs to.
//
// Any file of the set will do: each carries a header copy saying how many
// there are, so a restore started from volume 7 finds the rest.
func openVolumes(path string) (*volumeSet, *format.Superblock, string, error) {
	if match := volumePattern.FindString(path); match != "" {
		if n, err := strconv.ParseUint(match[1:], 10, 64); err != nil || n == 0 {
			return nil, nil, "", fmt.Errorf("invalid numbered volume suffix %q", match)
		}
	}
	f, err := os.Open(path)
	if err != nil {
		// A set written with splitting on is named .001 even when it turned
		// out to need only one file, so the obvious name is tried too.
		if os.IsNotExist(err) {
			if alt, altErr := os.Open(path + VolumeSuffix(0)); altErr == nil {
				f, path = alt, path+VolumeSuffix(0)
			} else {
				return nil, nil, "", err
			}
		} else {
			return nil, nil, "", err
		}
	}

	info, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, nil, "", err
	}
	if info.Size() < format.SuperblockSize {
		f.Close()
		return nil, nil, "", fmt.Errorf("%s is too small to be a container", path)
	}

	scan, err := readSuperblocks(f, info.Size())
	if err != nil {
		f.Close()
		return nil, nil, "", err
	}

	// Every copy of the header gets a turn at saying what this container is. The
	// volume count decides whether one file or twenty are opened, and a flipped
	// bit in it would otherwise send the reader hunting for volumes that were
	// never written – with the right answer sitting in the mirror all along.
	//
	// A copy that says "several files" goes first, whichever of the two it is.
	// The other files have headers of their own that bear it out or contradict
	// it, and "one file" is borne out by nothing: a single flipped bit makes a 1
	// of a 3, and a reader that took the leading copy at its word opened the
	// first volume of a set as though it were all of it.
	var shortfall error
	for i := range scan.copies {
		if scan.copies[i].sb.VolumeCount <= 1 {
			continue
		}
		set, err := openSet(path, scan.copies[i].sb)
		if err != nil {
			if shortfall == nil {
				shortfall = err
			}
			continue
		}
		f.Close()
		return set, set.First().sb, set.First().source(), nil
	}
	for i := range scan.copies {
		if scan.copies[i].sb.VolumeCount > 1 {
			continue
		}
		// No contiguity check here on purpose: with one file there is nothing to
		// line up, and refusing on a number nobody has authenticated yet would
		// throw away a container whose other header copy is perfectly good.
		// verifyAll checks it once the key has settled which copy is real.
		v := &volume{path: path, f: f, size: info.Size(), scan: scan}
		v.use(i)
		set := &volumeSet{shortfall: shortfall}
		set.add(v)
		return set, v.sb, v.source(), nil
	}
	f.Close()
	return nil, nil, "", shortfall
}

// openSet opens every file of a split container, with sb as the description of
// what the set should look like.
func openSet(path string, sb *format.Superblock) (*volumeSet, error) {
	base := VolumeBase(path)
	set := &volumeSet{}

	for i := range int(sb.VolumeCount) {
		vp := base + VolumeSuffix(i)
		vf, err := os.Open(vp)
		if err != nil {
			set.Close()
			return nil, fmt.Errorf("this container is in %d volumes and %s is missing: %w",
				sb.VolumeCount, filepath.Base(vp), err)
		}
		vi, err := vf.Stat()
		if err != nil {
			vf.Close()
			set.Close()
			return nil, err
		}
		scan, err := readSuperblocks(vf, vi.Size())
		if err != nil {
			vf.Close()
			set.Close()
			return nil, fmt.Errorf("%s: %w", filepath.Base(vp), err)
		}

		// Any copy that agrees with the set will do. Which one is authentic
		// still needs a key, so all that can be ruled out here are the copies
		// that cannot be – and committing to the leading one would refuse a
		// volume whose mirror says exactly the right thing. Volumes of two
		// different containers can have identical geometry, so the identity is
		// checked rather than inferred from the file names lining up.
		chosen := -1
		for j, c := range scan.copies {
			if c.sb.VolumeIndex == uint32(i) && c.sb.VolumeCount == sb.VolumeCount &&
				bytes.Equal(c.sb.ContainerUUID, sb.ContainerUUID) {
				chosen = j
				break
			}
		}
		if chosen < 0 {
			vsb := scan.copies[0].sb
			vf.Close()
			set.Close()
			if !bytes.Equal(vsb.ContainerUUID, sb.ContainerUUID) {
				return nil, fmt.Errorf("%s belongs to a different container (%x, not %x)",
					filepath.Base(vp), vsb.ContainerUUID[:8], sb.ContainerUUID[:8])
			}
			return nil, fmt.Errorf("%s says it is volume %d of %d, expected %d of %d",
				filepath.Base(vp), vsb.VolumeIndex+1, vsb.VolumeCount, i+1, sb.VolumeCount)
		}

		v := &volume{path: vp, f: vf, size: vi.Size(), scan: scan}
		v.use(chosen)
		set.add(v)
	}

	// A set whose volumes still carry a second header copy cannot be judged on
	// contiguity yet: the numbers come from copies nobody has authenticated, and
	// refusing here would throw away a container whose mirrors are perfectly
	// good. verifyAll checks it again once the key has settled which copy is
	// real – the same reasoning as the single-volume case in openVolumes.
	if err := set.checkContiguous(); err != nil && !set.hasSpareHeaders() {
		set.Close()
		return nil, err
	}
	return set, nil
}

// hasSpareHeaders reports whether any volume carries a second header copy that
// could still change the set's shape once a key is available.
func (vs *volumeSet) hasSpareHeaders() bool {
	for _, v := range vs.vols {
		if len(v.scan.copies) > 1 {
			return true
		}
	}
	return false
}

// readSuperblocks returns every copy of a volume's header that parses: the one
// at the front of the file, and the mirror at its end.
//
// It does not choose between them. Which copy is authentic needs a key, so the
// decision belongs to Unlock; all this can say is which copies are structurally
// a header at all.
func readSuperblocks(f *os.File, size int64) (headerScan, error) {
	var (
		scan     headerScan
		problems []error
	)

	head := make([]byte, format.SuperblockSize)
	if _, err := f.ReadAt(head, 0); err != nil {
		problems = append(problems, err)
	} else if sb, err := format.Unmarshal(head); err != nil {
		problems = append(problems, err)
	} else {
		scan.copies = append(scan.copies, headerCopy{sb, "header", headerLeading})
	}

	if size >= 2*format.SuperblockSize {
		mirror := make([]byte, format.SuperblockSize)
		if _, err := f.ReadAt(mirror, size-format.SuperblockSize); err != nil {
			problems = append(problems, err)
		} else if sb, err := format.Unmarshal(mirror); err != nil {
			problems = append(problems, err)
		} else if len(scan.copies) > 0 && scan.copies[0].sb.IdenticalTo(sb) {
			// An identical mirror is no second opinion, so it is not kept as
			// one. The comparison is on the bytes as they were read rather than
			// on a re-marshal: two copies that differ only in a region this
			// build does not interpret are still different headers, and one of
			// them is about to fail its MAC. Dropping it as a twin would leave
			// the reader holding the damaged one with nowhere to go.
			scan.twin = true
		} else {
			scan.copies = append(scan.copies, headerCopy{sb, "mirror at the end of the file", headerMirror})
		}
	}

	if len(scan.copies) > 0 {
		return scan, nil
	}
	if allNotContainer(problems) {
		return headerScan{}, format.ErrNotContainer
	}
	return headerScan{}, fmt.Errorf("both copies of the container header are damaged: %w", errors.Join(problems...))
}

func allNotContainer(errs []error) bool {
	for _, err := range errs {
		if err != format.ErrNotContainer {
			return false
		}
	}
	return len(errs) > 0
}

// checkContiguous makes the volumes describe one unbroken payload. A gap or an
// overlap means the files do not belong together, whatever their names say.
func (vs *volumeSet) checkContiguous() error {
	var next int64
	for _, v := range vs.vols {
		if v.logicalStart != next {
			return fmt.Errorf("%s covers the payload from %d, but %d was expected; these volumes are not one container",
				filepath.Base(v.path), v.logicalStart, next)
		}
		if v.payloadStart+v.logicalLen > v.size {
			return fmt.Errorf("%s claims %s of payload but is only %d bytes",
				filepath.Base(v.path), formatBytes(v.logicalLen), v.size)
		}
		next += v.logicalLen
	}
	return nil
}

func formatBytes(n int64) string { return strconv.FormatInt(n, 10) + " bytes" }

// ReadPayload reads from the payload as though it were one file.
func (vs *volumeSet) ReadPayload(p []byte, logical int64) error {
	for len(p) > 0 {
		v := vs.find(logical)
		if v == nil {
			return io.ErrUnexpectedEOF
		}
		within := logical - v.logicalStart
		n := min(int64(len(p)), v.logicalLen-within)
		if n <= 0 {
			return io.ErrUnexpectedEOF
		}
		if _, err := v.ReadAt(p[:n], v.payloadStart+within); err != nil {
			return err
		}
		p = p[n:]
		logical += n
	}
	return nil
}

func (vs *volumeSet) find(logical int64) *volume {
	for _, v := range vs.vols {
		if logical >= v.logicalStart && logical < v.logicalStart+v.logicalLen {
			return v
		}
	}
	return nil
}

// First is the volume holding the header and key slots.
func (vs *volumeSet) First() *volume { return vs.vols[0] }

// Last is the volume holding the manifest and the mirrored header.
func (vs *volumeSet) Last() *volume { return vs.vols[len(vs.vols)-1] }

// Count is how many files the container is in.
func (vs *volumeSet) Count() int { return len(vs.vols) }

// Paths lists the files, in order.
func (vs *volumeSet) Paths() []string {
	out := make([]string, len(vs.vols))
	for i, v := range vs.vols {
		out[i] = v.path
	}
	return out
}

// PayloadBytes is how much payload the set holds.
func (vs *volumeSet) PayloadBytes() int64 {
	var total int64
	for _, v := range vs.vols {
		total += v.logicalLen
	}
	return total
}

func (vs *volumeSet) Close() error {
	var err error
	for _, v := range vs.vols {
		if v.f != nil {
			if closeErr := v.f.Close(); err == nil {
				err = closeErr
			}
			v.f = nil
		}
	}
	vs.open = nil
	return err
}

// verifyAll authenticates every volume's own header, falling back to a mirror
// where one survives.
//
// The container UUID check at open time catches a volume from a different
// backup, but only this proves each file is the one that was written: the MAC
// is over that volume's own header, under the key only this container has.
func (vs *volumeSet) verifyAll(keys *crypto.Keys) error {
	for i, v := range vs.vols {
		if err := v.authenticate(keys); err != nil {
			return fmt.Errorf("%s (volume %d of %d): %w", filepath.Base(v.path), i+1, len(vs.vols), err)
		}
	}
	if err := vs.checkCount(); err != nil {
		return err
	}
	return vs.checkContiguous()
}

// checkCount holds the number of files that were opened against the number the
// first volume's header gives, which means something once that header has been
// authenticated. When they differ the reason is usually known already: the
// other files were looked for, and one of them was not there.
func (vs *volumeSet) checkCount() error {
	declared := vs.First().sb.VolumeCount
	if int(declared) == len(vs.vols) {
		return nil
	}
	if vs.shortfall != nil {
		return vs.shortfall
	}
	return fmt.Errorf("%s belongs to a container in %d files, and was opened as one of %d",
		filepath.Base(vs.First().path), declared, len(vs.vols))
}
