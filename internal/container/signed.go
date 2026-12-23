package container

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"path/filepath"

	"github.com/patrickbergner/bond/internal/crypto"
	"github.com/patrickbergner/bond/internal/format"
)

// SignedReport is what a check against a writer key found.
type SignedReport struct {
	Paths []string

	// Notices names what was worked around: a header copy that did not
	// verify, a damaged manifest copy, a key-slot table that cannot be read. As
	// with Reader.Notices, an empty list means every copy was intact.
	Notices []string
}

// VerifySigned checks a container against the key of the writer that is
// supposed to have written it, without any decryption key.
//
// Every volume's header has to carry that writer's signature; every volume's
// payload has to hash to the digest its signed header records; and the last
// volume's manifest has to match the digest the header records for it. That
// is the whole container except the key-slot tables, which change with every
// key change and which nothing signs – harmless, because a slot only yields
// the master key the signed header commits to.
//
// Harmless, that is, to what the container says, and not to whether it can be
// opened. A container that has lost both tables is exactly what its writer
// signed and is lost all the same, so the tables are looked at here as far as
// that goes without a key: both have to be readable, and, since every finished
// key change leaves them identical, they have to be the same.
//
// This is what lets a job holding nothing but the writer's public key prove
// that stored containers are the ones that were written. A checksum file
// cannot: it is as easy to replace as the container beside it.
func VerifySigned(path string, pub *crypto.WriterPublic) (*SignedReport, error) {
	vols, _, _, err := openVolumes(path)
	if err != nil {
		return nil, err
	}
	defer vols.Close()

	rep := &SignedReport{Paths: vols.Paths()}
	first := vols.First()
	for i, v := range vols.vols {
		chosen := -1
		var refusal error
		for j, c := range v.scan.copies {
			err := c.sb.VerifyWriter(pub)
			if err == nil {
				chosen = j
				break
			}
			if refusal == nil {
				refusal = err
			}
		}
		if chosen < 0 {
			return nil, fmt.Errorf("%s: %w", filepath.Base(v.path), refusal)
		}
		v.use(chosen)
		sb := v.sb
		if i == 0 {
			// Said in terms of the file that is missing, if one is.
			if err := vols.checkCount(); err != nil {
				return nil, err
			}
		}
		if int(sb.VolumeIndex) != i || int(sb.VolumeCount) != vols.Count() {
			return nil, fmt.Errorf("%s is signed as volume %d of %d, and was found as %d of %d",
				filepath.Base(v.path), sb.VolumeIndex+1, sb.VolumeCount, i+1, vols.Count())
		}
		if msg := v.headerNotice(vols.Count()); msg != "" {
			rep.Notices = append(rep.Notices, msg)
		}
	}
	for _, v := range vols.vols[1:] {
		if !bytes.Equal(v.sb.ContainerUUID, first.sb.ContainerUUID) {
			return nil, fmt.Errorf("%s belongs to a different container", filepath.Base(v.path))
		}
	}
	if err := vols.checkContiguous(); err != nil {
		return nil, err
	}

	for _, v := range vols.vols {
		h := sha256.New()
		if _, err := io.Copy(h, io.NewSectionReader(v, v.payloadStart, v.logicalLen)); err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(v.path), err)
		}
		if subtle.ConstantTimeCompare(h.Sum(nil), v.sb.PayloadSHA256) != 1 {
			return nil, fmt.Errorf("the payload of %s is not what its writer signed: the volume has been damaged or altered",
				filepath.Base(v.path))
		}
	}

	// As in readManifest, a file has to reach to the end of the first manifest
	// copy. One that stops after that has lost spare copies, which are reported
	// below and by headerNotice above.
	last := vols.Last()
	sb := last.sb
	need := sb.TailOffset + sb.TailLength
	if need < sb.TailOffset || need > uint64(last.size) {
		return nil, fmt.Errorf("%s is cut short: what its writer signed ends at byte %d, and the file is %d bytes",
			filepath.Base(last.path), need, last.size)
	}
	intact := 0
	for copyIndex := range 2 {
		// A copy the file no longer reaches to the end of fails its digest like
		// any other damaged one.
		buf := make([]byte, sb.TailLength)
		if _, err := last.ReadAt(buf, int64(sb.TailOffset+uint64(copyIndex)*sb.TailLength)); err != nil && err != io.EOF {
			return nil, err
		}
		if sum := sha256.Sum256(buf); subtle.ConstantTimeCompare(sum[:], sb.TailSHA256) == 1 {
			intact++
			continue
		}
		which := "first"
		if copyIndex == 1 {
			which = "second"
		}
		rep.Notices = append(rep.Notices, "the "+which+" copy of the manifest is damaged; only one copy of the file index and settings is left")
	}
	if intact == 0 {
		return nil, errors.New("both copies of the manifest are damaged")
	}

	tables, err := readTables(first)
	switch {
	case errors.Is(err, format.ErrNoSlotTable):
		return nil, fmt.Errorf("the contents are what the writer signed, and no key can open them any more: "+
			"both key-slot tables are damaged; restore from another copy (%w)", err)
	case err != nil:
		return nil, err
	case len(tables) == 1:
		rep.Notices = append(rep.Notices, "one of the two key-slot tables is unreadable; only one copy of this container's keys is left")
	case !tables[0].Table.IdenticalTo(tables[1].Table):
		rep.Notices = append(rep.Notices, "the two key-slot tables differ: one is damaged, or a key change was cut short; a check with a key can tell which")
	}
	return rep, nil
}
