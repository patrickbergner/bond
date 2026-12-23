package container

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patrickbergner/bond/internal/crypto"
	"github.com/patrickbergner/bond/internal/format"
)

func writerKey(t *testing.T, fill byte) *crypto.WriterPrivate {
	t.Helper()
	w, err := crypto.WriterFromSeed(bytes.Repeat([]byte{fill}, crypto.WriterSeedLen))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.Wipe)
	return w
}

func recipientKey(t *testing.T, fill byte) *crypto.RecipientPrivate {
	t.Helper()
	priv, err := crypto.RecipientFromSeed(bytes.Repeat([]byte{fill}, crypto.SeedLen))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(priv.Wipe)
	return priv
}

func unlockExpecting(path string, expect *crypto.WriterPublic, secret crypto.Unlocker) (*Reader, error) {
	r, err := Open(path)
	if err != nil {
		return nil, err
	}
	err = r.UnlockWithOptions(UnlockOptions{ExpectWriter: expect}, secret)
	if err != nil {
		r.Close()
		return nil, err
	}
	return r, nil
}

// The attack a writer signature exists for: someone who has only the
// recipient's public key builds a container of their own, and it opens with the
// recovery card exactly like the real one. Without a signature to check nothing
// tells them apart; with one, the forgery is refused and the real one is not.
func TestExpectedWriterTellsAForgeryFromTheRealThing(t *testing.T) {
	card := recipientKey(t, 0x11)
	writer := writerKey(t, 0x22)
	keys := []KeySpec{{Recipient: card.Public(), Label: "the safe"}}

	genuine := build(t, []byte("what the writer really backed up"), Options{ShardSize: 8192, Keys: keys, Signer: writer})
	forged := build(t, []byte("what someone else would like restored"), Options{ShardSize: 8192, Keys: keys})
	otherWriter := build(t, []byte("signed, by somebody else"), Options{ShardSize: 8192, Keys: keys, Signer: writerKey(t, 0x33)})

	secret := crypto.RecipientSecret{Private: card}

	// Without an expected writer, all three open: that is the gap.
	for _, path := range []string{genuine, forged, otherWriter} {
		r, err := unlockExpecting(path, nil, secret)
		if err != nil {
			t.Fatalf("without an expected writer: %v", err)
		}
		if r.OpenedWith() != crypto.SlotRecipient || r.WriterChecked() {
			t.Errorf("opened with %v, writer checked %v", r.OpenedWith(), r.WriterChecked())
		}
		r.Close()
	}

	r, err := unlockExpecting(genuine, writer.Public(), secret)
	if err != nil {
		t.Fatalf("the genuine container was refused: %v", err)
	}
	if !r.WriterChecked() || !bytes.Equal(r.Signer(), writer.Fingerprint()) {
		t.Error("the genuine container opened without its writer being reported as checked")
	}
	r.Close()

	if _, err := unlockExpecting(forged, writer.Public(), secret); !errors.Is(err, format.ErrNotSigned) {
		t.Errorf("the unsigned forgery: got %v, want ErrNotSigned", err)
	}
	if _, err := unlockExpecting(otherWriter, writer.Public(), secret); err == nil || !strings.Contains(err.Error(), "not by the expected") {
		t.Errorf("a container signed by another writer: got %v", err)
	}
}

// That one copy of the header is damaged is true, and is not why the container is
// refused: the other one is whole, and signed by somebody else.
func TestWrongWriterIsNamedDespiteADamagedHeader(t *testing.T) {
	path := build(t, []byte("signed, by somebody else"), Options{ShardSize: 8192, Signer: writerKey(t, 0x33)})
	corrupt(t, path, 100, 4)
	if _, err := unlockExpecting(path, writerKey(t, 0x22).Public(), crypto.Passphrase(testPass)); err == nil || !strings.Contains(err.Error(), "not by the expected") {
		t.Errorf("error = %v, want the writer named as the reason", err)
	}
}

// A signed container's signature lives in its headers, which key changes and
// repairs leave as they are.
func TestSignatureSurvivesKeyChangesAndRepair(t *testing.T) {
	writer := writerKey(t, 0x44)
	payload := make([]byte, 200_000)
	rand.Read(payload)
	path := build(t, payload, Options{ShardSize: 8192, RecoveryPercent: 20, Signer: writer})

	r := openUnlocked(t, path)
	extra, err := crypto.NewSlot(r.Superblock().Cipher, r.Superblock().ContainerUUID, r.Keys().FMK(),
		crypto.KeyfileSecret(bytes.Repeat([]byte{9}, crypto.KeyLen)), crypto.KDFParams{}, "added")
	if err != nil {
		t.Fatal(err)
	}
	if err := UpdateSlots(path, r.Keys(), append(r.Slots(), extra)); err != nil {
		t.Fatal(err)
	}
	r.Close()
	if _, err := VerifySigned(path, writer.Public()); err != nil {
		t.Fatalf("after a key change: %v", err)
	}

	// Damage a data shard and the mirrored header, repair, and check again.
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	info, _ := f.Stat()
	f.WriteAt([]byte{0xff, 0xee}, format.PayloadOffset+100)
	f.WriteAt([]byte{0xff, 0xee}, info.Size()-200)
	f.Close()
	if _, err := VerifySigned(path, writer.Public()); err == nil {
		t.Fatal("a damaged payload passed the signed check")
	}

	damaged := openUnlocked(t, path)
	defer damaged.Close()
	report, err := damaged.Verify(nil)
	if err != nil {
		t.Fatal(err)
	}
	fixed := filepath.Join(t.TempDir(), "fixed.bond")
	if _, err := Repair(context.Background(), damaged, fixed, report, nil); err != nil {
		t.Fatal(err)
	}
	rep, err := VerifySigned(fixed, writer.Public())
	if err != nil {
		t.Fatalf("the repaired container no longer matches its signature: %v", err)
	}
	if len(rep.Notices) != 0 {
		t.Errorf("the repaired container still reports damage: %v", rep.Notices)
	}
}

// The keyless check covers everything a substitution would have to change.
func TestVerifySignedNeedsNoKeyAndMissesNothing(t *testing.T) {
	writer := writerKey(t, 0x55)
	payload := make([]byte, 400_000)
	rand.Read(payload)
	base := filepath.Join(t.TempDir(), "split.bond")
	w, err := Create(base, Options{
		ShardSize: 8192, RecoveryPercent: 10, MaxVolumeBytes: 205_000, Signer: writer,
		Keys: []KeySpec{{Secret: crypto.Passphrase(testPass), KDF: fastKDF}},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Destroy()
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := w.Finish(&format.Manifest{}); err != nil {
		t.Fatal(err)
	}
	if err := w.Validate(base + VolumeSuffix(0)); err != nil {
		t.Fatalf("Validate: %v", err)
	}
	volumes := w.Volumes()
	if volumes < 2 {
		t.Fatalf("want a split set, got %d volume", volumes)
	}

	rep, err := VerifySigned(base+VolumeSuffix(1), writer.Public())
	if err != nil {
		t.Fatal(err)
	}
	if len(rep.Paths) != volumes || len(rep.Notices) != 0 {
		t.Fatalf("report %+v for %d volumes", rep, volumes)
	}
	if _, err := VerifySigned(base+VolumeSuffix(0), writerKey(t, 0x56).Public()); err == nil {
		t.Error("the wrong writer key passed")
	}

	mutate := func(t *testing.T, name string, at func(size int64) int64) {
		t.Helper()
		dir := t.TempDir()
		for i := range volumes {
			data, err := os.ReadFile(base + VolumeSuffix(i))
			if err != nil {
				t.Fatal(err)
			}
			if i == volumes-1 {
				data[at(int64(len(data)))] ^= 0x01
			}
			os.WriteFile(filepath.Join(dir, "split.bond"+VolumeSuffix(i)), data, 0o600)
		}
		rep, err := VerifySigned(filepath.Join(dir, "split.bond"+VolumeSuffix(0)), writer.Public())
		switch name {
		case "mirror", "manifest copy":
			if err != nil || len(rep.Notices) != 1 {
				t.Errorf("%s: %v %+v; want it reported and survived", name, err, rep)
			}
		default:
			if err == nil {
				t.Errorf("a flipped bit in the %s passed the signed check", name)
			}
		}
	}
	mutate(t, "payload", func(size int64) int64 { return format.SuperblockSize + 10 })
	mutate(t, "mirror", func(size int64) int64 { return size - 100 })
	mutate(t, "manifest copy", func(size int64) int64 { return size - format.SuperblockSize - 40 })
}

// The slot tables are the one part of a container its writer does not sign, and
// the part without which nothing opens it. "OK" about a container that has lost
// both is the worst answer this check could give.
func TestVerifySignedLooksAtTheKeySlots(t *testing.T) {
	writer := writerKey(t, 0x71)
	pristine := build(t, bytes.Repeat([]byte("signed "), 3000), Options{ShardSize: 8192, Signer: writer})
	check := func(damage func(raw []byte)) (*SignedReport, error) {
		t.Helper()
		raw, err := os.ReadFile(pristine)
		if err != nil {
			t.Fatal(err)
		}
		damage(raw)
		path := filepath.Join(t.TempDir(), "damaged.bond")
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			t.Fatal(err)
		}
		return VerifySigned(path, writer.Public())
	}

	if rep, err := check(func([]byte) {}); err != nil || len(rep.Notices) != 0 {
		t.Fatalf("an intact container: %+v, %v", rep, err)
	}
	if _, err := check(func(raw []byte) { clear(raw[format.SlotTableAOffset:format.PayloadOffset]) }); !errors.Is(err, format.ErrNoSlotTable) {
		t.Errorf("both key-slot tables gone: got %v, want ErrNoSlotTable", err)
	}
	for name, damage := range map[string]func(raw []byte){
		"one table gone":             func(raw []byte) { clear(raw[format.SlotTableBOffset:format.PayloadOffset]) },
		"a flipped bit in a record":  func(raw []byte) { raw[format.SlotTableAOffset+64+120] ^= 1 },
		"a flipped bit in a padding": func(raw []byte) { raw[format.PayloadOffset-1] ^= 1 },
	} {
		if rep, err := check(damage); err != nil || len(rep.Notices) != 1 || !strings.Contains(rep.Notices[0], "key-slot tables") {
			t.Errorf("%s: %+v, %v; want it reported", name, rep, err)
		}
	}
}

// Bytes missing from the end are spare copies here as well: a repair puts them
// back, so this check has to report them and not call the file altered.
func TestVerifySignedReportsALostTail(t *testing.T) {
	writer := writerKey(t, 0x72)
	path := build(t, bytes.Repeat([]byte("signed "), 3000), Options{ShardSize: 8192, Signer: writer})
	probe := openUnlocked(t, path)
	need := int64(probe.Superblock().TailOffset + probe.Superblock().TailLength)
	probe.Close()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		size    int64
		notices int
	}{
		{info.Size() - 1, 1}, // the mirror
		{need, 2},            // and the second manifest copy
	} {
		if err := os.Truncate(path, tc.size); err != nil {
			t.Fatal(err)
		}
		if rep, err := VerifySigned(path, writer.Public()); err != nil || len(rep.Notices) != tc.notices {
			t.Errorf("cut to %d bytes: %+v, %v; want %d notices", tc.size, rep, err, tc.notices)
		}
	}
	if err := os.Truncate(path, need-1); err != nil {
		t.Fatal(err)
	}
	if _, err := VerifySigned(path, writer.Public()); err == nil || !strings.Contains(err.Error(), "cut short") {
		t.Errorf("cut into the first manifest copy: %v, want it refused as cut short", err)
	}
}
