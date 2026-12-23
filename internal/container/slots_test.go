package container

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/patrickbergner/bond/internal/crypto"
	"github.com/patrickbergner/bond/internal/format"
)

func keyfileOf(fill byte) crypto.KeyfileSecret {
	return crypto.KeyfileSecret(bytes.Repeat([]byte{fill}, crypto.KeyLen))
}

func openWith(t *testing.T, path string, secret crypto.Unlocker) *Reader {
	t.Helper()
	r, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	if err := r.Unlock(secret); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	return r
}

// A caller offers only the kinds of secret a container takes, and has to ask
// before anything is authenticated. Going by the first key-slot table alone, one
// flipped bit in a slot's type or in the slot count made it turn the right key
// away, with the intact copy never looked at.
func TestNoSingleBitInASlotTableHidesTheKey(t *testing.T) {
	secret := keyfileOf(0x21)
	path := build(t, []byte("still here"), Options{ShardSize: 8192, Keys: []KeySpec{{Secret: secret, Label: "usb"}}})
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	intact, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(intact.AllSlots()); n != 1 {
		t.Errorf("a container with one key slot lists %d", n)
	}
	intact.Close()

	// The table's header and its one record, in either copy.
	const used = 64 + 112 + 48 + 2 + 3 + 4
	flips := 0
	for _, table := range []int64{format.SlotTableAOffset, format.SlotTableBOffset} {
		for off := table; off < table+used; off++ {
			var b [1]byte
			if _, err := f.ReadAt(b[:], off); err != nil {
				t.Fatal(err)
			}
			for bit := range 8 {
				flips++
				if _, err := f.WriteAt([]byte{b[0] ^ 1<<bit}, off); err != nil {
					t.Fatal(err)
				}
				r, err := Open(path)
				if err != nil {
					t.Fatalf("bit %d at %d: %v", bit, off, err)
				}
				offered := false
				for _, s := range r.AllSlots() {
					offered = offered || s.Type == crypto.SlotKeyfile
				}
				if !offered {
					t.Errorf("bit %d at %d: no table is said to take the key file", bit, off)
				} else if err := r.Unlock(secret); err != nil {
					t.Errorf("bit %d at %d: %v", bit, off, err)
				} else if n := r.Notices(); len(n) != 1 || !strings.Contains(n[0], "damaged") && !strings.Contains(n[0], "unreadable") {
					// A table that is damaged is not one that a key change left behind.
					t.Errorf("bit %d at %d: the damage is reported as %q", bit, off, n)
				}
				r.Close()
			}
			if _, err := f.WriteAt(b[:], off); err != nil {
				t.Fatal(err)
			}
		}
	}
	t.Logf("%d flips, each opened and reported", flips)
}

// cutShort leaves a container the way a key change leaves it that lost power
// between its two writes: the new table in the spare place, and the one it was
// to replace still in the other.
func cutShort(t *testing.T, path string, keys *crypto.Keys, slots []*crypto.Slot) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := UpdateSlots(path, keys, slots); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(before[format.SlotTableAOffset:format.SlotTableBOffset], format.SlotTableAOffset); err != nil {
		t.Fatal(err)
	}
}

// Both tables of such a container authenticate, so nothing about it is damaged –
// and a key that was removed opens it. That has to be said, and nothing that is
// done with the container afterwards may bring the removed key back.
func TestUnfinishedKeyChangeIsReportedAndFinished(t *testing.T) {
	stays, leaked := keyfileOf(0x31), keyfileOf(0x32)
	payload := []byte("a removed key is a removed key")
	path := build(t, payload, Options{ShardSize: 8192, Keys: []KeySpec{
		{Secret: leaked, Label: "leaked"},
		{Secret: stays, Label: "stays"},
	}})
	r := openWith(t, path, stays)
	if got := r.OpenedSlot().Label; got != "stays" {
		t.Errorf("the container says it was opened through %q", got)
	}
	cutShort(t, path, r.Keys(), r.Slots()[1:])
	r.Close()

	for _, tc := range []struct {
		name   string
		secret crypto.Unlocker
		says   string
	}{
		{"with the key that stays", stays, "keyfile (leaked)"},
		{"with the removed key", leaked, "the key used just now was removed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := openWith(t, path, tc.secret)
			if n := r.Notices(); len(n) != 1 || !strings.Contains(n[0], "cut short") || !strings.Contains(n[0], tc.says) {
				t.Errorf("notices = %q, want one about the unfinished key change saying %q", n, tc.says)
			}
			if !r.StaleSlots() {
				t.Error("StaleSlots is false")
			}
			if got := r.Slots(); len(got) != 1 || got[0].Label != "stays" {
				t.Errorf("the current slots are given as %q, want only the one that stays", slotNames(got))
			}

			report, err := r.Verify(nil)
			if err != nil {
				t.Fatal(err)
			}
			fixed := filepath.Join(t.TempDir(), "fixed.bond")
			if _, err := Repair(context.Background(), r, fixed, report, nil); err != nil {
				t.Fatalf("Repair: %v", err)
			}
			again := openWith(t, fixed, stays)
			if n := again.Notices(); len(n) != 0 {
				t.Errorf("the repaired copy still reports %q", n)
			}
			gone, err := Open(fixed)
			if err != nil {
				t.Fatal(err)
			}
			defer gone.Close()
			if err := gone.Unlock(leaked); err == nil {
				t.Error("the repair brought the removed key back")
			}
		})
	}

	// Another key change finishes it as well, whichever key it was opened with.
	r = openWith(t, path, leaked)
	if err := UpdateSlots(path, r.Keys(), r.Slots()); err != nil {
		t.Fatal(err)
	}
	r.Close()
	gone, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer gone.Close()
	if err := gone.Unlock(leaked); err == nil {
		t.Error("the removed key still opens the container after the next key change")
	}
	if n := openWith(t, path, stays).Notices(); len(n) != 0 {
		t.Errorf("after the next key change: %q", n)
	}
}

// Two authentic tables of one generation that differ come from mixing two copies
// of a container. Which is newer cannot be known, so neither is dropped in
// silence.
func TestConflictingSlotTablesAreReported(t *testing.T) {
	path := build(t, []byte("mixed"), Options{ShardSize: 8192})
	r := openUnlocked(t, path)
	other := *r.Slots()[0]
	other.Label = "from another copy"
	table, err := (&format.SlotTable{Generation: 1, Slots: []*crypto.Slot{&other}}).Marshal(r.Keys().Header)
	if err != nil {
		t.Fatal(err)
	}
	r.Close()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt(table, format.SlotTableBOffset); err != nil {
		t.Fatal(err)
	}
	f.Close()

	again := openUnlocked(t, path)
	if n := again.Notices(); len(n) != 1 || !strings.Contains(n[0], "both authentic") {
		t.Errorf("notices = %q, want the conflict named", n)
	}
	if again.StaleSlots() {
		t.Error("a conflict was taken for an unfinished key change")
	}
	if spare, differ := again.SpareSlots(); !differ || len(spare) != 1 {
		t.Errorf("SpareSlots = %v, %v; want the other table's slot", spare, differ)
	}
}

// Whatever a key-slot table cannot hold used to be found out by the last write
// of a backup that had run for hours.
func TestUnstorableSlotsAreRefusedBeforeAnythingIsWritten(t *testing.T) {
	tooMany := make([]KeySpec, format.MaxSlots+1)
	for i := range tooMany {
		tooMany[i] = KeySpec{Secret: keyfileOf(byte(i))}
	}
	for name, specs := range map[string][]KeySpec{
		"a label that is too long": {{Secret: keyfileOf(1), Label: strings.Repeat("ü", format.MaxLabelLen/2+1)}},
		"one slot too many":        tooMany,
	} {
		dir := t.TempDir()
		w, err := Create(filepath.Join(dir, "x.bond"), Options{ShardSize: 8192, Keys: specs})
		if err == nil {
			w.Abort()
			t.Errorf("%s was accepted", name)
			continue
		}
		if left, _ := os.ReadDir(dir); len(left) != 0 {
			t.Errorf("%s: refused only after %s had been created", name, left[0].Name())
		}
	}
	w, err := Create(filepath.Join(t.TempDir(), "x.bond"), Options{ShardSize: 8192,
		Keys: []KeySpec{{Secret: keyfileOf(1), Label: strings.Repeat("ü", format.MaxLabelLen/2)}}})
	if err != nil {
		t.Fatalf("a label of exactly the length the format allows was refused: %v", err)
	}
	w.Abort()
}
