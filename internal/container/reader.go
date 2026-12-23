package container

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"path/filepath"
	"sort"
	"strings"

	"github.com/patrickbergner/bond/internal/crypto"
	"github.com/patrickbergner/bond/internal/format"
	"github.com/patrickbergner/bond/internal/parity"
)

// Reader opens a container. Nothing it reports is trustworthy until Unlock has
// succeeded: the superblock's own MAC cannot be checked without a key, so
// everything before that point is treated as a claim rather than a fact.
type Reader struct {
	vols *volumeSet

	sb       *format.Superblock
	sbSource string // which copy of the header was used

	tables []format.TableCopy // parseable key-slot tables, newest first
	using  int                // index into tables

	keys     *crypto.Keys
	manifest *format.Manifest
	unlocked bool

	// manifestRaw is the sealed manifest as stored, kept so repair can write an
	// intact copy back; manifestDamaged names the copies (0, 1) that are not.
	manifestRaw     []byte
	manifestDamaged []int

	// recovered counts data shards that failed on the read path and were
	// rebuilt in memory from the stripe's recovery data.
	recovered int

	// expect is the writer the caller said to expect, and writerChecked says
	// whether every volume's header was found signed by it.
	expect        *crypto.WriterPublic
	writerChecked bool

	// opened is the slot the unlock went through, and openedSecret says which of
	// the secrets offered opened it. After a key change that was cut short the
	// slot can be one the current table no longer lists; see settleSlots.
	opened       *crypto.Slot
	openedSecret int

	// staleSlots is set when the file still holds the key-slot table from
	// before the last key change.
	staleSlots bool

	// notices records what had to be worked around to open this container. An
	// empty list means every first choice was intact.
	notices []string
}

// Open reads a container's header and key slots.
//
// Any file of a split set will do: each volume carries a header copy saying
// how many there are, so a restore started from the wrong one still finds the
// rest.
func Open(path string) (*Reader, error) {
	vols, sb, source, err := openVolumes(path)
	if err != nil {
		return nil, err
	}

	r := &Reader{vols: vols, sb: sb, sbSource: source}
	if err := r.readSlotTables(); err != nil {
		vols.Close()
		return nil, err
	}
	return r, nil
}

// Volumes is how many files the container is stored in.
func (r *Reader) Volumes() int { return r.vols.Count() }

// Paths lists the container's files, in order.
func (r *Reader) Paths() []string { return r.vols.Paths() }

func (r *Reader) readSlotTables() (err error) {
	r.tables, err = readTables(r.vols.First())
	return err
}

// readTables reads both key-slot tables of a first volume and returns the ones
// that parse, newest first.
func readTables(first *volume) ([]format.TableCopy, error) {
	a := make([]byte, format.SlotTableSize)
	b := make([]byte, format.SlotTableSize)
	if _, err := first.ReadAt(a, format.SlotTableAOffset); err != nil {
		return nil, fmt.Errorf("reading key slots: %w", err)
	}
	if _, err := first.ReadAt(b, format.SlotTableBOffset); err != nil {
		return nil, fmt.Errorf("reading key slots: %w", err)
	}
	return format.PickTables(a, b)
}

func (r *Reader) table() *format.SlotTable { return r.tables[r.using].Table }

// Notices lists what had to be worked around to open the container: a header
// read from the mirror, a key-slot table taken from the spare copy. They are
// worth printing – the container opened, but something about it is damaged and
// the next copy of it may not be so lucky.
func (r *Reader) Notices() []string { return r.notices }

// Superblock is the header as read, authenticated only after Unlock.
func (r *Reader) Superblock() *format.Superblock { return r.sb }

// HeaderSource says which copy of the header was used.
func (r *Reader) HeaderSource() string { return r.sbSource }

// Slots lists the ways this container can be opened: once it is unlocked, those
// of its current key-slot table, and before that those of the first table that
// parses, which is a claim like everything else read without a key.
func (r *Reader) Slots() []*crypto.Slot { return r.table().Slots }

// AllSlots lists the slots of every key-slot table that parses, each one once.
//
// This, and not Slots, is what decides which secrets are worth offering. Before
// a key is in hand nobody knows which table is the good one, and a flipped bit
// in a slot's type, or in the slot count, leaves the first table perfectly
// readable and wrong about what opens the container. A caller that went by that
// table alone turned the right key away before it was ever tried, with the
// intact copy 64 KiB further on.
func (r *Reader) AllSlots() []*crypto.Slot {
	var out []*crypto.Slot
	for _, t := range r.tables {
		for _, s := range t.Table.Slots {
			known := false
			for _, o := range out {
				if o.Type == s.Type && bytes.Equal(o.UUID, s.UUID) {
					known = true
					break
				}
			}
			if !known {
				out = append(out, s)
			}
		}
	}
	return out
}

// SpareSlots lists what the second key-slot table holds when it is not a copy
// of the first, which is something an operator deciding what key to fetch has to
// know. With two identical tables, or only one that parses, it returns false.
func (r *Reader) SpareSlots() ([]*crypto.Slot, bool) {
	if len(r.tables) < 2 || r.tables[0].Table.IdenticalTo(r.tables[1].Table) {
		return nil, false
	}
	return r.tables[1].Table.Slots, true
}

// SlotTables is how many of the two key-slot tables parse.
func (r *Reader) SlotTables() int { return len(r.tables) }

// Unlocked reports whether the container has been opened.
func (r *Reader) Unlocked() bool { return r.unlocked }

// Manifest is available once unlocked.
func (r *Reader) Manifest() *format.Manifest { return r.manifest }

// Keys are the container's subkeys, available once unlocked.
func (r *Reader) Keys() *crypto.Keys { return r.keys }

// AuthenticateWithKeys performs a strict metadata readback without opening a
// key slot. It is used by a writer that still holds the freshly generated keys,
// including when every slot is recipient-only.
func (r *Reader) AuthenticateWithKeys(keys *crypto.Keys) error {
	if keys == nil {
		return fmt.Errorf("no container keys were supplied")
	}
	for _, volume := range r.vols.vols {
		if !volume.scan.twin {
			return fmt.Errorf("%s does not contain two identical parseable header copies", filepath.Base(volume.path))
		}
		for _, copy := range volume.scan.copies {
			if err := copy.sb.Verify(keys); err != nil {
				return fmt.Errorf("%s %s: %w", filepath.Base(volume.path), copy.source, err)
			}
		}
	}
	if err := r.vols.verifyAll(keys); err != nil {
		return err
	}
	if len(r.tables) != 2 {
		return fmt.Errorf("both key-slot tables are required for a completed container")
	}
	for _, table := range r.tables {
		if err := table.Table.Verify(keys.Header); err != nil {
			return fmt.Errorf("key-slot table %c: %w", 'A'+table.Index, err)
		}
	}
	if err := r.unencryptedDisagreement(); err != nil {
		return err
	}
	r.keys = keys
	defer func() { r.keys = nil }()
	if err := r.readManifestStrict(); err != nil {
		return err
	}
	return r.crossCheck()
}

// UnlockOptions control work that happens before container metadata can be
// authenticated.
type UnlockOptions struct {
	KDFPolicy crypto.KDFPolicy

	// OnKDFDerivation is called immediately before an admitted Argon2
	// derivation. It is intended for diagnostics and resource-policy tests.
	OnKDFDerivation func(crypto.KDFParams)

	// ExpectWriter, if set, refuses a container whose every volume header is
	// not signed by this writer key. A container that only a public key was
	// needed to write proves nothing about who wrote it, and this is what does.
	ExpectWriter *crypto.WriterPublic
}

// Unlock tries each secret against each slot, then authenticates everything
// the header claims.
//
// The order matters: the key comes first, then the header MAC and the key
// commitment, then the manifest. Only after all three does any offset in the
// header get acted on, so a container that has been tampered with is refused
// before it can steer a single read.
//
// The whole sequence is attempted against every combination of the header
// copies and the key-slot tables. Both regions are stored twice precisely so
// that damage to one is survivable, and both have the same trap: a flipped bit
// usually leaves the copy parseable and merely unauthentic. Choosing between
// the copies before a key is available would therefore be choosing blind, and a
// flip in the container UUID or the nonce prefix derails the key derivation
// itself – so the switch has to happen around the whole sequence rather than at
// the point where the MAC fails.
//
// Four attempts at worst, and only ever more than one when something is
// actually damaged.
func (r *Reader) Unlock(secrets ...crypto.Unlocker) error {
	return r.UnlockWithOptions(UnlockOptions{KDFPolicy: crypto.DefaultKDFPolicy}, secrets...)
}

// UnlockWithOptions is Unlock with an explicit local Argon2 resource policy.
func (r *Reader) UnlockWithOptions(opts UnlockOptions, secrets ...crypto.Unlocker) error {
	if r.unlocked {
		return nil
	}
	if len(secrets) == 0 {
		return errors.New("no key was offered")
	}

	if opts.KDFPolicy == (crypto.KDFPolicy{}) {
		opts.KDFPolicy = crypto.DefaultKDFPolicy
	}
	budget := &unlockBudget{policy: opts.KDFPolicy, onDerivation: opts.OnKDFDerivation}
	r.expect = opts.ExpectWriter
	cache := make(map[[32]byte]unwrapResult)
	defer func() {
		for _, result := range cache {
			crypto.Wipe(result.fmk)
		}
	}()

	first := r.vols.First()
	var firstErr error
	var policyErr error
	var settledErr error
	for h := range first.scan.copies {
		first.use(h)
		r.sb, r.sbSource = first.sb, first.source()

		for t := range r.tables {
			r.using = t
			authentic, err := r.unlockWith(secrets, budget, cache)
			if err != nil {
				if authentic && settledErr == nil {
					settledErr = err
				}
				if policyErr == nil && errors.Is(err, crypto.ErrKDFPolicy) {
					policyErr = err
				}
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			r.noteMetadata(r.settleSlots())
			r.unlocked = true
			return nil
		}
	}

	// Nothing opened it. The reader goes back to describing what is actually at
	// the front of the file, so "bond inspect" still reports that.
	first.use(0)
	r.sb, r.sbSource = first.sb, first.source()
	r.using = 0
	// What went wrong under an authentic header is what is wrong with the
	// container: a volume that is missing, a writer that is not the expected one.
	// The complaint of the other copy, that it is damaged, is true and is not the
	// reason.
	if settledErr != nil {
		return settledErr
	}
	if policyErr != nil {
		return policyErr
	}
	return firstErr
}

type unlockBudget struct {
	policy       crypto.KDFPolicy
	started      uint32
	onDerivation func(crypto.KDFParams)
}

// admit decides whether one more Argon2 derivation may run. Only derivations
// that actually start are counted: the cache in unlockWith means the four
// header-copy × slot-table combinations cost one derivation, not four, so the
// count reflects distinct work rather than how hard the reader had to look.
func (b *unlockBudget) admit(p crypto.KDFParams) error {
	if err := p.Check(b.policy); err != nil {
		return err
	}
	if b.policy.AllowExpensive {
		return nil
	}
	if b.started >= b.policy.MaxDerivations {
		return fmt.Errorf("%w: this unlock has already run %d key derivations, the limit is %d",
			crypto.ErrKDFPolicy, b.started, b.policy.MaxDerivations)
	}
	b.started++
	return nil
}

func (b *unlockBudget) starting(p crypto.KDFParams) {
	if b.onDerivation != nil {
		b.onDerivation(p)
	}
}

type unwrapResult struct {
	fmk crypto.FMK
	err error
}

func unwrapAttemptID(containerUUID []byte, cipher uint32, slot *crypto.Slot, secretIndex int) [32]byte {
	h := sha256.New()
	h.Write(containerUUID)
	h.Write(binary.LittleEndian.AppendUint32(nil, cipher))
	h.Write([]byte{byte(slot.Type)})
	h.Write(slot.UUID)
	h.Write(slot.Nonce)
	h.Write(slot.Wrapped)
	h.Write(slot.Commitment)
	h.Write(slot.Salt)
	var numbers [20]byte
	binary.LittleEndian.PutUint32(numbers[0:], slot.KDF.MemoryKiB)
	binary.LittleEndian.PutUint32(numbers[4:], slot.KDF.Iterations)
	binary.LittleEndian.PutUint32(numbers[8:], slot.KDF.Parallelism)
	binary.LittleEndian.PutUint64(numbers[12:], uint64(secretIndex))
	h.Write(numbers[:])
	h.Write(slot.Encapsulation)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// HasPlaintextSlot reports whether the master key is stored inside the
// container. It is the authoritative answer to "can anyone holding this file
// read it": FlagUnencrypted in the header is advisory and can fall out of step
// with the slots, because key changes rewrite the slot table and never the
// header. Callers deciding what to tell an operator should ask this.
func (r *Reader) HasPlaintextSlot() bool {
	for _, slot := range r.Slots() {
		if slot.Type == crypto.SlotPlaintext {
			return true
		}
	}
	return false
}

// unencryptedDisagreement holds a freshly written container to the rule that
// the advisory flag matches its slots. A writer controls both, so a mismatch
// here is a bug in this build rather than the legitimate drift a long-lived
// container is allowed – which is why crossCheck does not apply it.
func (r *Reader) unencryptedDisagreement() error {
	flagged := r.sb.Flags&format.FlagUnencrypted != 0
	if flagged != r.HasPlaintextSlot() {
		return fmt.Errorf("this container was written with the unencrypted header flag %v and plaintext key slots %v",
			flagged, r.HasPlaintextSlot())
	}
	return nil
}

func (r *Reader) note(msg string) { r.notices = append(r.notices, msg) }

// noteMetadata records what had to be worked around, once the key has settled
// which copies are real.
//
// The rule is that a notice fires whenever the redundancy is not intact, not
// merely when the reader had to fall back. Those are different: a container
// whose *spare* copy is the damaged one opens on its first choice and looks
// perfectly healthy, while being one flip from unopenable. Repair reads the
// presence of any notice as "there is redundancy to put back", so a region that
// stays quiet here is a region that never gets healed.
func (r *Reader) noteMetadata(slotNotice string) {
	for _, v := range r.vols.vols {
		if msg := v.headerNotice(r.vols.Count()); msg != "" {
			r.note(msg)
		}
	}
	if slotNotice != "" {
		r.note(slotNotice)
	}
	if msg := r.manifestNotice(); msg != "" {
		r.note(msg)
	}
}

// settleSlots decides which key-slot table is the current one, now that there
// is a key to tell by, and returns what is wrong with the pair, or "".
//
// The tables need the MAC that the header copies did not. A header copy that
// differs from the authentic one is damaged, by definition; two tables can
// differ and both be authentic.
//
// That is what a key change leaves when it is cut short between its two writes:
// the new table in one place, and in the other the one it was to replace, which
// still opens the container for a key that was just removed. Nothing about it is
// damaged, so nothing used to be said, and a removed key went on working on a
// container that verified as healthy.
//
// The authentic table of the highest generation is the current one, whichever
// of them the key came out of. Everything from here on – a listing, a repair,
// the next key change – works from that one, or it would bring the removed key
// back.
func (r *Reader) settleSlots() string {
	if len(r.tables) == 1 {
		return "one of the two key-slot tables is unreadable; only one copy of this container's keys is left"
	}
	first, second := r.tables[0].Table, r.tables[1].Table
	switch {
	case first.Verify(r.keys.Header) != nil:
		return "the current key-slot table is damaged; the spare copy was used, which may not list the newest keys"
	case second.Verify(r.keys.Header) != nil:
		return "the spare key-slot table is damaged; only one copy of this container's keys is left"
	case first.IdenticalTo(second):
		return ""
	case first.Generation == second.Generation:
		// No sequence of key changes writes this. It takes two copies of the
		// container that were changed separately and then mixed, and nothing
		// says which of them is the newer – so the one that opened it stands.
		return "the two key-slot tables are both authentic and list different keys, as though parts of two copies had been mixed; the one this key opened was used"
	}

	r.using = 0
	r.staleSlots = true
	var gone []*crypto.Slot
	for _, s := range second.Slots {
		if !holdsSlot(first.Slots, s) {
			gone = append(gone, s)
		}
	}
	msg := "a key change was cut short, and the key-slot table from before it is still in the file"
	switch {
	case !holdsSlot(first.Slots, r.opened):
		return msg + "; the key used just now was removed by that change and still opens the container"
	case len(gone) > 0:
		return msg + "; keys that were removed still open the container: " + slotNames(gone)
	}
	return msg
}

// holdsSlot reports whether slots lists this very slot. A rotated passphrase is
// a new slot under the old label, so only the identifier can tell.
func holdsSlot(slots []*crypto.Slot, slot *crypto.Slot) bool {
	for _, s := range slots {
		if bytes.Equal(s.UUID, slot.UUID) {
			return true
		}
	}
	return false
}

// unlockWith is one attempt: the header copy and the key-slot table in use
// against every secret. authentic reports whether that header copy turned out to
// be the real one, whatever failed after that.
func (r *Reader) unlockWith(secrets []crypto.Unlocker, budget *unlockBudget, cache map[[32]byte]unwrapResult) (authentic bool, err error) {
	var fmk crypto.FMK
	var policyErr, damagedErr error
	var opened *crypto.Slot
	var openedSecret int
	for _, slot := range r.table().Slots {
		for secretIndex, secret := range secrets {
			attempt := unwrapAttemptID(r.sb.ContainerUUID, uint32(r.sb.Cipher), slot, secretIndex)
			result, found := cache[attempt]
			if !found {
				passphraseAttempt := false
				if slot.Type == crypto.SlotPassphrase {
					if _, matching := secret.(crypto.Passphrase); matching {
						passphraseAttempt = true
						result.err = budget.admit(slot.KDF)
					}
				}
				if result.err == nil {
					if passphraseAttempt {
						budget.starting(slot.KDF)
					}
					key, err := slot.Unwrap(r.sb.Cipher, r.sb.ContainerUUID, secret)
					result.err = err
					if key != nil {
						result.fmk = append(crypto.FMK(nil), key...)
						crypto.Wipe(key)
					}
				}
				cache[attempt] = result
			}
			key, err := append(crypto.FMK(nil), result.fmk...), result.err
			if errors.Is(err, crypto.ErrKDFPolicy) {
				if policyErr == nil {
					policyErr = err
				}
				continue
			}
			if errors.Is(err, crypto.ErrWrongKey) {
				continue
			}
			// The right key for a slot whose contents are damaged. Another slot,
			// or the other table, may still open; it is remembered so that the
			// refusal, if it comes to one, says damage and not "wrong key".
			if errors.Is(err, crypto.ErrSlotDamaged) {
				if damagedErr == nil {
					damagedErr = err
				}
				continue
			}
			if err != nil {
				return false, err
			}
			fmk = key
			opened, openedSecret = slot, secretIndex
			break
		}
		if fmk != nil {
			break
		}
	}
	if fmk == nil {
		if damagedErr != nil {
			return false, damagedErr
		}
		if policyErr != nil {
			return false, fmt.Errorf("%w; use --allow-expensive-kdf only if these parameters are expected", policyErr)
		}
		return false, fmt.Errorf("%w; this container has %s", crypto.ErrWrongKey, describeSlots(r.table().Slots))
	}

	keys, err := crypto.Derive(fmk, r.sb.ContainerUUID)
	if err != nil {
		return false, err
	}
	if err := r.sb.Verify(keys); err != nil {
		keys.Wipe()
		return false, err
	}
	if err := r.vols.verifyAll(keys); err != nil {
		keys.Wipe()
		return true, err
	}
	// The writer is checked on the copies the key settled on. A container
	// someone built from the recipient's public key passes everything above –
	// its MAC is its own – and this is the check it cannot pass.
	if r.expect != nil {
		for _, v := range r.vols.vols {
			if err := v.sb.VerifyWriter(r.expect); err != nil {
				keys.Wipe()
				return true, fmt.Errorf("%s: %w", filepath.Base(v.path), err)
			}
		}
	}
	if err := r.table().Verify(keys.Header); err != nil {
		keys.Wipe()
		return true, err
	}
	r.keys = keys

	if err := r.readManifest(); err != nil {
		r.keys = nil
		keys.Wipe()
		return true, err
	}
	if err := r.crossCheck(); err != nil {
		r.keys, r.manifest = nil, nil
		keys.Wipe()
		return true, err
	}
	r.opened, r.openedSecret = opened, openedSecret
	r.writerChecked = r.expect != nil
	return true, nil
}

// OpenedWith is the kind of slot the container was unlocked through.
func (r *Reader) OpenedWith() crypto.SlotType {
	if r.opened == nil {
		return 0
	}
	return r.opened.Type
}

// OpenedSlot is the slot the container was unlocked through. It is not always
// among Slots: see StaleSlots.
func (r *Reader) OpenedSlot() *crypto.Slot { return r.opened }

// OpenedSecret is the position, among the secrets given to Unlock, of the one
// that opened the container.
func (r *Reader) OpenedSecret() int { return r.openedSecret }

// StaleSlots reports whether the file still holds the key-slot table from before
// the last key change, so that a key which was removed or rotated away goes on
// opening it. That is not damage, and a caller that explains what a notice
// means has to be able to tell the two apart.
func (r *Reader) StaleSlots() bool { return r.staleSlots }

// WriterChecked reports whether every volume was found signed by the writer the
// caller said to expect.
func (r *Reader) WriterChecked() bool { return r.writerChecked }

// Signer names the writer that signed the first volume's header, or returns nil
// for an unsigned container. Before WriterChecked it is a claim and nothing more.
func (r *Reader) Signer() []byte {
	if r.sb.SignatureScheme == format.SignatureNone {
		return nil
	}
	return r.sb.SignerID
}

// checkWriterEverywhere holds a freshly written container to its signature in
// every copy of every header, as AuthenticateWithKeys holds it to its MAC.
func (r *Reader) checkWriterEverywhere(pub *crypto.WriterPublic) error {
	for _, v := range r.vols.vols {
		for _, c := range v.scan.copies {
			if err := c.sb.VerifyWriter(pub); err != nil {
				return fmt.Errorf("%s %s: %w", filepath.Base(v.path), c.source, err)
			}
		}
	}
	return nil
}

// readManifest takes whichever of the two tail copies is intact.
func (r *Reader) readManifest() error {
	// The tail sits in the last volume, so its offset is a position in that
	// file. Bounding it against the size of the whole set would let a truncated
	// last volume through, to fail further down as a bare read error instead of
	// as the truncation this check exists to name.
	//
	// One whole copy of the manifest is what a file has to reach to. What comes
	// after it, the second copy and the mirrored header, is stored elsewhere in
	// this container as well, so a file that stops there has lost redundancy and
	// not data. It opens, the loss is reported below like that of any other
	// copy, and a repair writes the end of the file again. Refusing it threw
	// away a backup that was all there over its last byte – while one that had
	// lost the mirror to the last byte was accepted.
	last := r.vols.Last()
	need := r.sb.TailOffset + r.sb.TailLength
	if need < r.sb.TailOffset || need > uint64(last.size) {
		return fmt.Errorf("%s is cut short: what it has to hold ends at byte %d, and the file is %d bytes",
			filepath.Base(last.path), need, last.size)
	}

	// Both copies are looked at even when the first one opens. The second is
	// only hashed – the header's digest is authenticated by now, so a copy that
	// matches it is the copy that was written – but it has to be looked at: a
	// container whose spare manifest has rotted opens perfectly on the first,
	// and is one flip from holding a payload nobody can interpret.
	r.manifest, r.manifestRaw, r.manifestDamaged = nil, nil, nil
	var problems []error
	for copyIndex := range 2 {
		buf := make([]byte, r.sb.TailLength)
		off := int64(r.sb.TailOffset + uint64(copyIndex)*r.sb.TailLength)
		if _, err := r.vols.Last().ReadAt(buf, off); err != nil {
			problems = append(problems, err)
			r.manifestDamaged = append(r.manifestDamaged, copyIndex)
			continue
		}
		if sum := sha256.Sum256(buf); subtle.ConstantTimeCompare(sum[:], r.sb.TailSHA256) != 1 {
			problems = append(problems, fmt.Errorf("copy %d does not match the digest in the header", copyIndex+1))
			r.manifestDamaged = append(r.manifestDamaged, copyIndex)
			continue
		}
		if r.manifest != nil {
			continue
		}
		m, err := format.OpenManifest(buf, r.sb.Cipher, r.keys.Manifest, r.sb.ContainerUUID)
		if err != nil {
			problems = append(problems, err)
			r.manifestDamaged = append(r.manifestDamaged, copyIndex)
			continue
		}
		r.manifest, r.manifestRaw = m, buf
	}
	if r.manifest == nil {
		return fmt.Errorf("both copies of the manifest are unusable: %v", errors.Join(problems...))
	}
	return nil
}

// manifestNotice says which manifest copy is damaged, or "" when both are
// intact.
func (r *Reader) manifestNotice() string {
	if len(r.manifestDamaged) == 0 {
		return ""
	}
	which := "second"
	if r.manifestDamaged[0] == 0 {
		which = "first"
	}
	return "the " + which + " copy of the manifest is damaged; only one copy of the file index and settings is left"
}

func (r *Reader) readManifestStrict() error {
	last := r.vols.Last()
	end := r.sb.TailOffset + 2*r.sb.TailLength + format.SuperblockSize
	if end < r.sb.TailOffset || end != uint64(last.size) {
		return fmt.Errorf("the final volume length does not exactly match its authenticated metadata")
	}
	var first *format.Manifest
	for copyIndex := range 2 {
		buf := make([]byte, r.sb.TailLength)
		off := int64(r.sb.TailOffset + uint64(copyIndex)*r.sb.TailLength)
		if _, err := last.ReadAt(buf, off); err != nil {
			return fmt.Errorf("reading manifest copy %d: %w", copyIndex+1, err)
		}
		if sum := sha256.Sum256(buf); subtle.ConstantTimeCompare(sum[:], r.sb.TailSHA256) != 1 {
			return fmt.Errorf("manifest copy %d does not match the authenticated digest", copyIndex+1)
		}
		manifest, err := format.OpenManifest(buf, r.sb.Cipher, r.keys.Manifest, r.sb.ContainerUUID)
		if err != nil {
			return fmt.Errorf("manifest copy %d: %w", copyIndex+1, err)
		}
		if first == nil {
			first = manifest
		}
	}
	r.manifest = first
	return nil
}

// crossCheck makes the manifest and the header agree. They are written
// together and sealed separately; a disagreement means one of them is not what
// it was.
func (r *Reader) crossCheck() error {
	m := r.manifest
	switch {
	case m.PaddedLength != int64(r.sb.StreamLength):
		return fmt.Errorf("the manifest says the padded stream is %d bytes, the header says %d", m.PaddedLength, r.sb.StreamLength)
	case m.DataShardCount != int64(r.sb.DataShardCount):
		return fmt.Errorf("the manifest counts %d shards, the header counts %d", m.DataShardCount, r.sb.DataShardCount)
	case m.ShardSize != int64(r.sb.ShardSize):
		return fmt.Errorf("the manifest says shards are %d bytes, the header says %d", m.ShardSize, r.sb.ShardSize)
	case !m.Created.Equal(r.sb.Created):
		return fmt.Errorf("the manifest and header record different creation times")
	case m.DataShards != int(r.sb.DataShards) || m.ParityShards != int(r.sb.ParityShards):
		return fmt.Errorf("the manifest records a %d+%d stripe, the header records %d+%d",
			m.DataShards, m.ParityShards, r.sb.DataShards, r.sb.ParityShards)
	}
	wantPlan, err := parity.For(m.RecoveryPercent)
	if err != nil || wantPlan != r.sb.Plan() {
		return fmt.Errorf("recovery percent %d does not match header stripe %s", m.RecoveryPercent, r.sb.Plan())
	}
	// FlagUnencrypted is deliberately *not* cross-checked against the slot set
	// here. The superblock does not authenticate the slot tables – it cannot,
	// or every key change would have to re-sign every volume header – so the
	// two drift apart legitimately: removing the plaintext slot from a NONE
	// container leaves the flag set on a header nobody may rewrite. Refusing
	// then would take a container that authenticates completely, whose payload
	// is intact, and whose keys work, and make it unopenable over an advisory
	// bit. What is safe to read is decided by the slots, and unlockersFor and
	// inspect both read the slots. See unencryptedDisagreement, which holds the
	// writer to the stricter rule for containers BOND has just produced.
	//
	// The manifest sits directly after the payload in the last volume, so the
	// check is against that file's own layout rather than the payload total.
	last := r.vols.Last()
	if end := uint64(last.payloadStart + last.logicalLen); end != r.sb.TailOffset {
		return fmt.Errorf("the payload ends at %d in the last volume but the manifest is recorded at %d",
			end, r.sb.TailOffset)
	}
	// And the volumes together must hold exactly the payload the header
	// describes: a set that is short or long is not this container.
	if got := uint64(r.vols.PayloadBytes()); got != r.sb.PayloadBytes() {
		return fmt.Errorf("the volumes hold %d bytes of payload, the header describes %d", got, r.sb.PayloadBytes())
	}
	return nil
}

func describeSlots(slots []*crypto.Slot) string {
	if len(slots) == 0 {
		return "no key slots at all"
	}
	return "these key slots: " + slotNames(slots)
}

func slotNames(slots []*crypto.Slot) string {
	names := make([]string, len(slots))
	for i, s := range slots {
		names[i] = s.Type.String()
		if s.Label != "" {
			names[i] += " (" + s.DisplayLabel() + ")"
		}
	}
	return strings.Join(names, ", ")
}

// Stream returns the compressed payload, decrypted and authenticated shard by
// shard. A shard that fails its tag stops the read: handing on bytes that
// failed authentication would defeat the point of having it.
func (r *Reader) Stream() (io.Reader, error) {
	if !r.unlocked {
		return nil, errors.New("the container is locked")
	}
	aead, err := crypto.AEAD(r.sb.Cipher, r.keys.Data)
	if err != nil {
		return nil, err
	}
	return &shardReader{
		r:      r,
		aead:   aead,
		digest: sha256.New(),
		// The stream's own length, from the manifest: what the shards hold
		// beyond it is padding and is never handed on.
		remaining: r.manifest.StreamLength,
	}, nil
}

type shardReader struct {
	r    *Reader
	aead interface {
		Open(dst, nonce, ct, ad []byte) ([]byte, error)
	}
	index   uint64
	buf     []byte
	scratch []byte
	pos     int
	stripe  stripeCache
	digest  hash.Hash // of the stream as it is handed on

	finished bool

	remaining int64
	err       error
}

func (s *shardReader) Read(p []byte) (int, error) {
	if s.err != nil {
		return 0, s.err
	}
	if s.remaining == 0 {
		if err := s.finish(); err != nil {
			s.err = err
			return 0, err
		}
		return 0, io.EOF
	}
	if s.pos >= len(s.buf) {
		if err := s.next(); err != nil {
			s.err = err
			return 0, err
		}
	}
	n := copy(p, s.buf[s.pos:])
	if int64(n) > s.remaining {
		n = int(s.remaining)
	}
	s.digest.Write(p[:n])
	s.pos += n
	s.remaining -= int64(n)
	return n, nil
}

// ErrStreamDigest means that every shard authenticated and what they add up to
// is still not the stream the manifest describes.
var ErrStreamDigest = errors.New("the contents are not what this container was written with")

// ErrPadding means that something other than zeros follows the end of the stream.
var ErrPadding = errors.New("the padding after the end of the stream is not empty; this container was not written by BOND, or was changed by someone who can open it")

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

// finish reads what lies beyond the end of the stream before the reader says
// EOF: the rest of the current shard and every shard after it.
//
// All of that is padding, and none of it is handed on. It is read anyway,
// because the promise of a restore is that the container it came from
// authenticated from end to end – a shard nobody looked at is a shard that
// could hold anything – and because padding that is not zeros is not something
// this format writes.
//
// The stream's digest is compared here too, and it is not a formality. A
// shard's tag proves that somebody with the master key sealed it, and every key
// slot hands that key out: whoever can open a container can seal other contents
// into it, tags and all. What they cannot change along with it, in a container
// signed by its writer, is the manifest digest under the signature – so this
// comparison is what "--expect-writer" rests on. Without a file index there are
// no per-file digests, and it is the only one.
func (s *shardReader) finish() error {
	if s.finished {
		return nil
	}
	for {
		if !allZero(s.buf[min(s.pos, len(s.buf)):]) {
			return ErrPadding
		}
		if s.index >= s.r.sb.DataShardCount {
			break
		}
		if err := s.next(); err != nil {
			return err
		}
	}
	if got, want := hex.EncodeToString(s.digest.Sum(nil)), s.r.manifest.StreamSHA256; got != want {
		return fmt.Errorf("%w: every shard authenticates, but the stream hashes to %s… and the manifest says %s…; "+
			"someone holding one of its keys changed it, or it went wrong while it was being written",
			ErrStreamDigest, got[:16], want[:min(16, len(want))])
	}
	s.buf, s.pos = nil, 0
	s.finished = true
	return nil
}

func (s *shardReader) next() error {
	if s.index >= s.r.sb.DataShardCount {
		return io.ErrUnexpectedEOF
	}
	plain, sealed, err := s.r.readShard(s.aead, s.index, s.scratch)
	s.scratch = sealed
	if err != nil {
		// The recovery data is in the same file, so a damaged shard is rebuilt
		// here rather than stopping the read and sending the operator off to
		// write a repaired copy of the whole container first – which, in the
		// middle of a real recovery, is the worst moment to need the space
		// twice. The rule that nothing unauthenticated is handed on still
		// holds: the rebuilt shard has to pass its own tag.
		rebuilt, rebuildErr := s.r.recoverShard(s.aead, s.index, &s.stripe)
		if rebuildErr != nil {
			return fmt.Errorf("%w; it could not be rebuilt: %v", err, rebuildErr)
		}
		plain = rebuilt
	}
	s.buf, s.pos = plain, 0
	s.index++
	return nil
}

// stripeCache holds what the last reconstruction rebuilt, so several damaged
// shards in one stripe cost one reconstruction.
type stripeCache struct {
	valid  bool
	stripe int
	plain  map[uint64][]byte
}

// RecoveredShards is how many damaged data shards were rebuilt from the
// recovery data while the payload was being read. Anything above zero means the
// container is damaged and should be repaired.
func (r *Reader) RecoveredShards() int { return r.recovered }

// recoverShard returns the plaintext of a data shard that failed on the read
// path, rebuilt from its stripe.
func (r *Reader) recoverShard(aead shardOpener, index uint64, cache *stripeCache) ([]byte, error) {
	l := r.sb.Layout()
	if !l.Plan.Enabled() {
		return nil, errors.New("this container carries no recovery data")
	}
	s, _ := l.StripeOf(index)
	if !cache.valid || cache.stripe != s {
		plain, err := r.rebuildStripe(aead, s)
		if err != nil {
			return nil, err
		}
		*cache = stripeCache{valid: true, stripe: s, plain: plain}
	}
	plain, ok := cache.plain[index]
	if !ok {
		return nil, fmt.Errorf("shard %d could not be read, but its stripe authenticates when read again", index)
	}
	return plain, nil
}

// rebuildStripe reads one stripe, authenticates every shard of it and rebuilds
// the data shards that fail, returning their plaintext by shard index.
//
// Reed-Solomon reconstructs and the tag decides whether the reconstruction is
// right, exactly as in Repair: a shard that does not authenticate goes in as
// missing, never as data, and a rebuilt one is returned only if it opens.
func (r *Reader) rebuildStripe(aead shardOpener, s int) (map[uint64][]byte, error) {
	l := r.sb.Layout()
	coder, err := parity.NewCoder(l.Plan)
	if err != nil {
		return nil, err
	}
	width := l.DataInStripe(s)
	first := uint64(s) * uint64(l.Plan.Data)

	data := make([][]byte, width)
	lengths := make([]uint32, width)
	var lost []int
	for j := range width {
		index := first + uint64(j)
		lengths[j] = l.DataLen(index)
		raw, err := r.rawShard(index)
		if err != nil || !shardAuthenticates(aead, r.sb, index, raw) {
			lost = append(lost, j)
			continue
		}
		data[j] = raw
	}

	parityShards := make([][]byte, l.ParityInStripe(s))
	lostParity := 0
	for q := range parityShards {
		raw, err := r.readParity(aead, s, q)
		if err != nil {
			lostParity++
			continue
		}
		parityShards[q] = raw
	}
	if len(lost)+lostParity > len(parityShards) {
		return nil, fmt.Errorf("stripe %d has lost %d shards and its recovery data covers %d",
			s, len(lost)+lostParity, len(parityShards))
	}

	if err := coder.Reconstruct(data, parityShards, lengths, l.ShardLen(s)); err != nil {
		return nil, fmt.Errorf("stripe %d: %w", s, err)
	}

	plain := make(map[uint64][]byte, len(lost))
	for _, j := range lost {
		index := first + uint64(j)
		nonce := crypto.ShardNonce(r.sb.NoncePrefix, index)
		aad := crypto.ShardAAD(r.sb.ContainerUUID, index, r.sb.ShardSize)
		opened, err := aead.Open(nil, nonce, data[j], aad)
		if err != nil {
			return nil, fmt.Errorf("shard %d was rebuilt but does not authenticate; the recovery data cannot restore it", index)
		}
		plain[index] = opened
	}
	r.recovered += len(lost)
	return plain, nil
}

// shardOpener is the half of an AEAD that reading needs.
type shardOpener interface {
	Open(dst, nonce, ct, ad []byte) ([]byte, error)
}

// readShard reads one sealed data shard and authenticates it.
//
// buf is a scratch buffer the caller keeps across calls: the ciphertext is
// read into it and decrypted in place, using the aliasing the AEAD interface
// documents (dst == ciphertext[:0]). Without this, a stream of many shards –
// a restore does one per ShardBytes of payload – would allocate two new
// buffers per shard, and Go only reclaims the previous ones on its own
// schedule, so the live heap tracks how far through the payload the read has
// got rather than staying flat at one shard.
func (r *Reader) readShard(aead interface {
	Open(dst, nonce, ct, ad []byte) ([]byte, error)
}, index uint64, buf []byte) (plain, sealed []byte, err error) {
	l := r.sb.Layout()
	n := int(l.DataLen(index))
	if cap(buf) < n {
		buf = make([]byte, n)
	}
	sealed = buf[:n]
	if err := r.vols.ReadPayload(sealed, int64(l.DataOffset(index))); err != nil {
		return nil, sealed, fmt.Errorf("shard %d: %w", index, err)
	}
	nonce := crypto.ShardNonce(r.sb.NoncePrefix, index)
	aad := crypto.ShardAAD(r.sb.ContainerUUID, index, r.sb.ShardSize)
	plain, err = aead.Open(sealed[:0], nonce, sealed, aad)
	if err != nil {
		return nil, sealed, fmt.Errorf("shard %d fails authentication; the container is damaged or has been altered", index)
	}
	return plain, sealed, nil
}

// rawShard reads a data shard without decrypting it. Reed-Solomon works on the
// stored ciphertext, so repair needs the bytes exactly as they sit on disk.
func (r *Reader) rawShard(index uint64) ([]byte, error) {
	l := r.sb.Layout()
	buf := make([]byte, l.DataLen(index))
	if err := r.vols.ReadPayload(buf, int64(l.DataOffset(index))); err != nil {
		return nil, err
	}
	return buf, nil
}

// readParity reads one parity shard and authenticates it, returning the raw
// coding bytes.
func (r *Reader) readParity(aead interface {
	Open(dst, nonce, ct, ad []byte) ([]byte, error)
}, stripe, q int) ([]byte, error) {
	l := r.sb.Layout()
	sealed := make([]byte, l.ParitySlot(stripe))
	if err := r.vols.ReadPayload(sealed, int64(l.ParityOffset(stripe, q))); err != nil {
		return nil, fmt.Errorf("stripe %d parity %d: %w", stripe, q, err)
	}
	index := parity.ParityNonceIndex(stripe, q)
	nonce := crypto.ShardNonce(r.sb.NoncePrefix, index)
	aad := crypto.ShardAAD(r.sb.ContainerUUID, index, r.sb.ShardSize)
	plain, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, fmt.Errorf("stripe %d parity %d fails authentication", stripe, q)
	}
	return plain, nil
}

// Report is what a verification found.
type Report struct {
	Shards        uint64
	DamagedShards []uint64
	StreamSHA256  string
	StreamMatches bool

	// ParityShards is how many recovery shards the container carries, and
	// DamagedParity names the ones that are themselves unreadable.
	ParityShards  int
	DamagedParity []ParityRef

	// Repairable is set when every damaged stripe has enough surviving shards
	// to be rebuilt.
	Repairable bool

	// Unrepairable lists the stripes that lost more than their parity covers.
	Unrepairable []int

	// DirtyPadding is set when something other than zeros follows the end of the
	// stream. A restore refuses that, so a check that passed it would be
	// promising a restore that then fails. No repair changes it.
	DirtyPadding bool
}

// ParityRef names one parity shard.
type ParityRef struct {
	Stripe int
	Index  int
}

// Healthy reports whether nothing was found wrong.
func (rep Report) Healthy() bool {
	return !rep.Damaged() && rep.StreamMatches && !rep.DirtyPadding
}

// Damaged reports whether any shard needs repair.
func (rep Report) Damaged() bool {
	return len(rep.DamagedShards) > 0 || len(rep.DamagedParity) > 0
}

// Verify authenticates every shard and re-hashes the compressed stream.
//
// It reads the whole payload but decompresses nothing, so it can be run
// against a copy fetched back from cloud storage without unpacking anything.
// Damaged shards are collected rather than fatal, because the useful answer is
// how much is wrong, not merely that something is.
func (r *Reader) Verify(progress func(shard, total uint64)) (Report, error) {
	if !r.unlocked {
		return Report{}, errors.New("the container is locked")
	}
	aead, err := crypto.AEAD(r.sb.Cipher, r.keys.Data)
	if err != nil {
		return Report{}, err
	}

	l := r.sb.Layout()
	rep := Report{Shards: r.sb.DataShardCount, ParityShards: l.ParityShardCount()}
	digest := sha256.New()
	remaining := r.manifest.StreamLength

	var scratch []byte
	for i := uint64(0); i < r.sb.DataShardCount; i++ {
		plain, sealed, err := r.readShard(aead, i, scratch)
		scratch = sealed
		if err != nil {
			rep.DamagedShards = append(rep.DamagedShards, i)
			// The stream digest is meaningless once a shard is missing, but
			// the scan continues so the report can say how much is damaged.
			remaining -= min(remaining, int64(r.sb.PlaintextPerShard()))
			if progress != nil {
				progress(i+1, r.sb.DataShardCount)
			}
			continue
		}
		n := min(remaining, int64(len(plain)))
		digest.Write(plain[:n])
		remaining -= n
		if !allZero(plain[n:]) {
			rep.DirtyPadding = true
		}
		if progress != nil {
			progress(i+1, r.sb.DataShardCount)
		}
	}

	// Recovery data can be the thing that rotted, and a repair has to know
	// which parity shards it may actually use.
	for s := range l.Stripes() {
		for q := range l.ParityInStripe(s) {
			if _, err := r.readParity(aead, s, q); err != nil {
				rep.DamagedParity = append(rep.DamagedParity, ParityRef{Stripe: s, Index: q})
			}
		}
	}

	rep.StreamSHA256 = fmt.Sprintf("%x", digest.Sum(nil))
	rep.StreamMatches = len(rep.DamagedShards) == 0 && rep.StreamSHA256 == r.manifest.StreamSHA256
	r.assess(&rep)
	return rep, nil
}

// assess decides, stripe by stripe, whether what survives is enough.
//
// Reed-Solomon recovers any combination of losses up to the number of parity
// shards in a stripe – but the count that matters is per stripe, not over the
// container. Ten losses spread across ten stripes are repairable; three in one
// stripe protected by two parity shards are not.
func (r *Reader) assess(rep *Report) {
	if !rep.Damaged() {
		rep.Repairable = false
		return
	}
	l := r.sb.Layout()
	if !l.Plan.Enabled() {
		return
	}

	lost := make(map[int]int)
	for _, i := range rep.DamagedShards {
		s, _ := l.StripeOf(i)
		lost[s]++
	}
	for _, p := range rep.DamagedParity {
		lost[p.Stripe]++
	}

	rep.Repairable = true
	for s, n := range lost {
		if n > l.ParityInStripe(s) {
			rep.Unrepairable = append(rep.Unrepairable, s)
			rep.Repairable = false
		}
	}
	sort.Ints(rep.Unrepairable)
}

// Close releases every volume and wipes the keys.
func (r *Reader) Close() error {
	if r.keys != nil {
		r.keys.Wipe()
	}
	return r.vols.Close()
}
