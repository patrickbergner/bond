package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/patrickbergner/bond/internal/backup"
	"github.com/patrickbergner/bond/internal/container"
	"github.com/patrickbergner/bond/internal/crypto"
	"github.com/patrickbergner/bond/internal/format"
)

// These tests drive the commands as main does and look at what an operator sees:
// the exit code, the two streams, and what is on disk afterwards.

type outcome struct {
	code     int
	out, err string
}

func (o outcome) String() string {
	return fmt.Sprintf("exit %d\n--- stdout\n%s--- stderr\n%s", o.code, o.out, o.err)
}

// bond runs one command with the given standard input.
func bond(t *testing.T, stdin string, args ...string) outcome {
	t.Helper()
	dir := t.TempDir()
	stream := func(name, content string) *os.File {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	in, out, errs := stream("in", stdin), stream("out", ""), stream("err", "")
	keepIn, keepOut, keepErr := os.Stdin, os.Stdout, os.Stderr
	os.Stdin, os.Stdout, os.Stderr = in, out, errs
	var code int
	func() {
		defer func() { os.Stdin, os.Stdout, os.Stderr = keepIn, keepOut, keepErr }()
		code = run(args)
	}()
	read := func(f *os.File) string {
		f.Close()
		data, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	in.Close()
	return outcome{code, read(out), read(errs)}
}

// expect runs a command and holds it to an exit code.
func expect(t *testing.T, code int, args ...string) outcome {
	t.Helper()
	o := bond(t, "", args...)
	if o.code != code {
		t.Fatalf("bond %s: want exit %d, got %s", strings.Join(args, " "), code, o)
	}
	return o
}

// place is a directory with a source tree, two key files and a control file.
type place struct {
	t      *testing.T
	dir    string
	key    string
	key2   string
	config string
}

func newPlace(t *testing.T, files map[string]string) *place {
	t.Helper()
	// The real Argon2 settings take a third of a second and half a gigabyte for
	// every passphrase that is tried.
	keep := crypto.DefaultKDF
	crypto.DefaultKDF = crypto.KDFParams{MemoryKiB: 8 * 1024, Iterations: 1, Parallelism: 1}
	t.Cleanup(func() { crypto.DefaultKDF = keep })

	p := &place{t: t, dir: t.TempDir()}
	for name, content := range files {
		writeFile(t, p.path("src", filepath.FromSlash(name)), content)
	}
	p.key, p.key2, p.config = p.path("one.key"), p.path("two.key"), p.path("config.json")
	writeFile(t, p.key, strings.Repeat("1", crypto.KeyLen))
	writeFile(t, p.key2, strings.Repeat("2", crypto.KeyLen))
	return p
}

func (p *place) path(parts ...string) string {
	return filepath.Join(append([]string{p.dir}, parts...)...)
}

// configure writes a control file with one target per name, all of the same tree.
func (p *place) configure(settings string, targets ...string) {
	p.t.Helper()
	if len(targets) == 0 {
		targets = []string{"t"}
	}
	var list []string
	for _, id := range targets {
		list = append(list, fmt.Sprintf(`{ "id": %q, "sources": [ { "path": %q } ] }`, id, p.path("src")))
	}
	if settings != "" {
		settings += ","
	}
	writeFile(p.t, p.config, fmt.Sprintf(`{ "targets": [ %s ], "settings": { "compressionLevel": 0, %s "outputPath": %q, "workPath": %q } }`,
		strings.Join(list, ", "), settings, p.path("out"), p.path("work")))
}

// backup makes one container with the first key file and returns its path, or
// that of the set it is split into.
func (p *place) backup(settings string) string {
	p.t.Helper()
	if settings != "" {
		settings = ", " + settings
	}
	p.configure(`"encryptionMethod": "KEYFILE"` + settings)
	expect(p.t, exitOK, "backup", "--config", p.config, "--keyfile", p.key)
	return p.container()
}

func (p *place) container() string {
	p.t.Helper()
	found, err := filepath.Glob(p.path("out", "*.bond*"))
	if err != nil || len(found) == 0 {
		p.t.Fatalf("no container was written: %v", err)
	}
	return regexp.MustCompile(`\.bond.*$`).ReplaceAllString(found[0], ".bond")
}

func flip(t *testing.T, path string, offset int64, mask byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var b [1]byte
	if _, err := f.ReadAt(b[:], offset); err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{b[0] ^ mask}, offset); err != nil {
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------------------
// Keys

// Two people, a passphrase each. One changes theirs, and it is theirs that has
// to change.
func TestRotateReplacesThePassphraseThatWasUsed(t *testing.T) {
	const alice, bob, bobNew = "alice has a passphrase", "bob has one as well", "bob has changed his mind"
	p := newPlace(t, map[string]string{"a.txt": "hello"})
	p.configure("")
	if o := bond(t, alice+"\n", "backup", "--config", p.config); o.code != exitOK {
		t.Fatal(o)
	}
	c := p.container()
	t.Setenv("ALICE", alice)
	t.Setenv("BOB", bob)
	t.Setenv("BOB_NEW", bobNew)
	if o := bond(t, bob+"\n", "keys", "add", c, "--passphrase-env", "ALICE", "--new-passphrase", "--label", "bob"); o.code != exitOK {
		t.Fatal(o)
	}

	o := bond(t, bobNew+"\n", "keys", "rotate-passphrase", c, "--passphrase-env", "BOB")
	if o.code != exitOK || !strings.Contains(o.out, "[1] passphrase (bob)") {
		t.Fatalf("rotating bob's passphrase: %s", o)
	}
	expect(t, exitOK, "list", c, "--passphrase-env", "ALICE")
	expect(t, exitOK, "list", c, "--passphrase-env", "BOB_NEW")
	expect(t, exitFailure, "list", c, "--passphrase-env", "BOB")

	// Opened with something else, there is no telling whose is meant.
	expect(t, exitOK, "keys", "add", c, "--passphrase-env", "ALICE", "--new-keyfile", p.key)
	o = bond(t, bob+"\n", "keys", "rotate-passphrase", c, "--keyfile", p.key)
	if o.code != exitUsage || !strings.Contains(o.err, "--slot") || !strings.Contains(o.err, "[1] passphrase (bob)") {
		t.Errorf("two passphrases, and opened with a key file: %s", o)
	}
	if o := bond(t, bob+"\n", "keys", "rotate-passphrase", c, "--keyfile", p.key, "--slot", "bob"); o.code != exitOK {
		t.Errorf("with the slot named: %s", o)
	}
	expect(t, exitOK, "list", c, "--passphrase-env", "BOB")
	expect(t, exitFailure, "list", c, "--passphrase-env", "BOB_NEW")
	if o := bond(t, bob+"\n", "keys", "rotate-passphrase", c, "--keyfile", p.key, "--slot", "2"); o.code != exitFailure || !strings.Contains(o.err, "is not a passphrase") {
		t.Errorf("a key file named as the passphrase to rotate: %s", o)
	}

	// With only one passphrase there is nothing to choose.
	expect(t, exitOK, "keys", "remove", c, "--keyfile", p.key, "--slot", "bob", "--yes")
	if o := bond(t, bobNew+"\n", "keys", "rotate-passphrase", c, "--keyfile", p.key); o.code != exitOK {
		t.Errorf("one passphrase, and opened with a key file: %s", o)
	}
}

// The passphrase that was used can be one that has been removed: a key change
// that was cut short leaves a list that still opens for it. The one passphrase
// that is left belongs to somebody else, and stays.
func TestRotateWithARemovedPassphraseReplacesNobodyElses(t *testing.T) {
	const alice, bob = "alice has a passphrase", "bob has one as well"
	p := newPlace(t, map[string]string{"a.txt": "hello"})
	p.configure("")
	if o := bond(t, alice+"\n", "backup", "--config", p.config); o.code != exitOK {
		t.Fatal(o)
	}
	c := p.container()
	t.Setenv("ALICE", alice)
	t.Setenv("BOB", bob)
	if o := bond(t, bob+"\n", "keys", "add", c, "--passphrase-env", "ALICE", "--new-passphrase", "--label", "bob"); o.code != exitOK {
		t.Fatal(o)
	}
	cutShort(t, c, func() {
		expect(t, exitOK, "keys", "remove", c, "--passphrase-env", "ALICE", "--slot", "bob", "--yes")
	})
	o := bond(t, "bob has changed his mind\n", "keys", "rotate-passphrase", c, "--passphrase-env", "BOB")
	if o.code != exitFailure || !strings.Contains(o.err, "already been removed") {
		t.Errorf("rotating a passphrase that is no longer listed: %s", o)
	}
	expect(t, exitOK, "list", c, "--passphrase-env", "ALICE")
}

// The checksum file is what the check without a key goes by. Taken anew from a
// container that is damaged, it says for good that nothing is wrong.
func TestKeyChangeDoesNotVouchForDamage(t *testing.T) {
	p := newPlace(t, map[string]string{"a.txt": strings.Repeat("content ", 10_000)})
	c := p.backup(`"recoveryPercent": 0`)

	o := expect(t, exitOK, "keys", "add", c, "--keyfile", p.key, "--new-keyfile", p.key2)
	if !strings.Contains(o.out, "checksum") {
		t.Errorf("a key change on a sound container does not mention its checksum file: %s", o)
	}
	expect(t, exitOK, "verify", "--quick", c)

	flip(t, c, format.PayloadOffset+1000, 1)
	expect(t, exitFailure, "verify", "--quick", c)
	o = expect(t, exitFailure, "keys", "remove", c, "--keyfile", p.key, "--slot", "two.key", "--yes")
	if !strings.Contains(o.err, "the key slots were changed, but") || !strings.Contains(o.err, "bond verify") {
		t.Errorf("a key change on a damaged container: %s", o)
	}
	expect(t, exitFailure, "verify", "--quick", c)
	// The change itself was made: a leaked key has to go, damage or not.
	if o := expect(t, exitFailure, "verify", c, "--keyfile", p.key2); !strings.Contains(o.err, "wrong passphrase or key") {
		t.Errorf("the removed key: %s", o)
	}
}

// The kinds of key a container takes are read before anything vouches for them.
// Three single bits in the first copy of that list, with the second one whole.
func TestOneFlippedBitDoesNotTurnTheKeyAway(t *testing.T) {
	p := newPlace(t, map[string]string{"a.txt": "hello"})
	c := p.backup("")
	for name, at := range map[string]struct {
		offset int64
		mask   byte
	}{
		"key file reads as unencrypted":  {format.SlotTableAOffset + 64 + 6, 1},
		"key file reads as unknown":      {format.SlotTableAOffset + 64 + 6, 2},
		"one slot reads as none":         {format.SlotTableAOffset + 6, 1},
		"a bit in the wrapped key":       {format.SlotTableAOffset + 64 + 120, 1},
		"the same in the second copy":    {format.SlotTableBOffset + 64 + 6, 1},
		"a bit in the padding after all": {format.SlotTableBOffset - 1, 1},
	} {
		flip(t, c, at.offset, at.mask)
		o := expect(t, exitFailure, "verify", c, "--keyfile", p.key)
		if !strings.Contains(o.err, "the payload is intact") || !strings.Contains(o.out, "bond repair") {
			t.Errorf("%s: %s", name, o)
		}
		expect(t, exitOK, "restore", c, "--keyfile", p.key, "--to", t.TempDir())
		if o := expect(t, exitOK, "inspect", c, "--keyfile", p.key); !strings.Contains(o.out, "with the key – authenticated") {
			t.Errorf("%s: inspect was given the right key and shows nothing with it: %s", name, o)
		}
		fixed := filepath.Join(t.TempDir(), "fixed.bond")
		expect(t, exitOK, "repair", c, "--keyfile", p.key, "--out", fixed)
		expect(t, exitOK, "verify", fixed, "--keyfile", p.key)
		flip(t, c, at.offset, at.mask)
	}
	expect(t, exitOK, "verify", c, "--keyfile", p.key)

	// A copy too far gone to list anything.
	flip(t, c, format.SlotTableBOffset, 1)
	if o := expect(t, exitOK, "keys", "list", c); !strings.Contains(o.out, "second copy of this list is unreadable") {
		t.Errorf("keys list with one copy left: %s", o)
	}
}

// cutShort leaves a container the way a key change does when power fails between
// its two writes: the second copy of the list is new, and the first is still the
// one from before.
func cutShort(t *testing.T, path string, change func()) {
	t.Helper()
	before, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	change()
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(before[format.SlotTableAOffset:format.SlotTableBOffset], format.SlotTableAOffset); err != nil {
		t.Fatal(err)
	}
}

// Nothing about such a container is damaged, and a key that was removed opens it.
func TestUnfinishedKeyChangeIsNotCalledHealthy(t *testing.T) {
	p := newPlace(t, map[string]string{"a.txt": "hello"})
	c := p.backup("")
	expect(t, exitOK, "keys", "add", c, "--keyfile", p.key, "--new-keyfile", p.key2)
	cutShort(t, c, func() {
		expect(t, exitOK, "keys", "remove", c, "--keyfile", p.key, "--slot", "two.key", "--yes")
	})

	o := expect(t, exitFailure, "verify", c, "--keyfile", p.key)
	if !strings.Contains(o.out, "keyfile (two.key)") || !strings.Contains(o.err, "never finished") || strings.Contains(o.out, "  OK  ") {
		t.Errorf("verify: %s", o)
	}
	if o := expect(t, exitOK, "keys", "list", c); !strings.Contains(o.out, "second copy of this list is a different one") || !strings.Contains(o.out, "two.key") {
		t.Errorf("keys list: %s", o)
	}
	if o := expect(t, exitOK, "inspect", c); !strings.Contains(o.out, "second copy of this list is a different one") {
		t.Errorf("inspect: %s", o)
	}
	// With the removed key it can still be repaired, and not opened after that.
	fixed := p.path("fixed.bond")
	if o := expect(t, exitOK, "repair", c, "--keyfile", p.key2, "--out", fixed); !strings.Contains(o.out, "opens with    keyfile (key file)") {
		t.Errorf("repair does not say which keys the copy opens with: %s", o)
	}
	expect(t, exitFailure, "verify", fixed, "--keyfile", p.key2)
	expect(t, exitOK, "verify", fixed, "--keyfile", p.key)
}

// A key on the command line that the container does not get. The operator would
// find out on the day it is needed.
func TestKeysNobodyUsesAreRefused(t *testing.T) {
	p := newPlace(t, map[string]string{"a.txt": "hello"})
	t.Setenv("SECRET", "long enough to be accepted")
	pass := []string{"--passphrase-env", "SECRET"}
	keyfile := []string{"--keyfile", p.key}
	writeFile(t, p.path("card.txt"), "BOND-R1-…")

	for _, tc := range []struct {
		name, settings string
		args           []string
		says           string // "" for a run that has to succeed
	}{
		{"key file for a passphrase backup", `"encryptionMethod": "PROMPT_KEYPHRASE"`, append(pass, keyfile...), "--keyfile was given"},
		{"passphrase for a key file backup", `"encryptionMethod": "KEYFILE"`, append(keyfile, pass...), "a passphrase was given"},
		{"passphrase for an unencrypted backup", `"encryptionMethod": "NONE"`, pass, "a passphrase was given"},
		{"recovery key", `"encryptionMethod": "NONE"`, []string{"--recovery-key-file", p.path("card.txt")}, "public key, in keySlots"},
		{"expected writer", `"encryptionMethod": "NONE"`, []string{"--expect-writer", "x.pub"}, "signingKey"},
		{"allow-unencrypted, encrypted", `"encryptionMethod": "KEYFILE"`, append(keyfile, "--allow-unencrypted"), "none of the targets of this run is unencrypted"},
		{"expensive KDF", `"encryptionMethod": "KEYFILE"`, append(keyfile, "--allow-expensive-kdf"), "default Argon2 settings"},
		{"two passphrases", `"encryptionMethod": "PROMPT_KEYPHRASE"`, append(pass, "--passphrase", "another one, also long enough"), "would get only one of them"},
		{"the right key file", `"encryptionMethod": "KEYFILE"`, keyfile, ""},
		{"the right passphrase", `"encryptionMethod": "PROMPT_KEYPHRASE"`, pass, ""},
		{"allow-unencrypted, unencrypted", `"encryptionMethod": "NONE"`, []string{"--allow-unencrypted"}, ""},
	} {
		p.configure(tc.settings)
		os.RemoveAll(p.path("out"))
		args := append([]string{"backup", "--config", p.config}, tc.args...)
		if tc.says == "" {
			expect(t, exitOK, args...)
			continue
		}
		for _, dry := range [][]string{nil, {"--dry-run"}} {
			if o := expect(t, exitUsage, append(args, dry...)...); !strings.Contains(o.err, tc.says) {
				t.Errorf("%s: %s", tc.name, o)
			}
		}
		if _, err := os.Stat(p.path("out")); err == nil {
			t.Errorf("%s: refused, and something was written", tc.name)
		}
	}
	// It is about the targets of this run and not about the first one of them.
	writeFile(t, p.config, fmt.Sprintf(`{ "targets": [
		{ "id": "a", "sources": [ { "path": %[1]q } ], "settings": { "encryptionMethod": "NONE" } },
		{ "id": "b", "sources": [ { "path": %[1]q } ], "settings": { "encryptionMethod": "KEYFILE" } } ],
		"settings": { "compressionLevel": 0, "outputPath": %[2]q, "workPath": %[3]q } }`, p.path("src"), p.path("out"), p.path("work")))
	expect(t, exitOK, "backup", "--config", p.config, "--keyfile", p.key)
	expect(t, exitUsage, "backup", "--config", p.config, "--keyfile", p.key, "--target", "a")
}

func TestKeygenMakesOneThingAndMakesItWhole(t *testing.T) {
	dir := t.TempDir()
	in := func(name string) string { return filepath.Join(dir, name) }

	for _, args := range [][]string{
		{"--keyfile", in("a.key"), "--recovery-card", in("a.txt")},
		{"--recipient", in("a.txt"), "--signing-key", in("a.key")},
		{"--keyfile", in("a.key"), in("b.key")},
		{"--recovery-card", in("a.txt"), "--label", strings.Repeat("ü", format.MaxLabelLen/2+1)},
	} {
		expect(t, exitUsage, append([]string{"keygen"}, args...)...)
	}
	if left, _ := os.ReadDir(dir); len(left) != 0 {
		t.Fatalf("refused, and %s was written", left[0].Name())
	}

	// The card is printed and deleted, as its last line says to. Its public half
	// stays. The next card of that name must not be left beside it.
	for _, kind := range []string{"--recovery-card", "--recipient", "--signing-key"} {
		expect(t, exitOK, "keygen", kind, in("card"))
		if err := os.Remove(in("card")); err != nil {
			t.Fatal(err)
		}
		public, err := os.ReadFile(in("card.pub"))
		if err != nil {
			t.Fatal(err)
		}
		if o := expect(t, exitFailure, "keygen", kind, in("card")); !strings.Contains(o.err, "card.pub already exists") || !strings.Contains(o.err, "Nothing was written") {
			t.Errorf("%s: %s", kind, o)
		}
		if _, err := os.Stat(in("card")); err == nil {
			t.Errorf("%s: a secret half was left beside the public half of another key", kind)
		}
		if now, _ := os.ReadFile(in("card.pub")); !bytes.Equal(now, public) {
			t.Errorf("%s: the public half that was there has changed", kind)
		}
		os.Remove(in("card.pub"))
	}

	// The same if the second half cannot be written for any other reason.
	blocked := in("no-such-kind-of-directory")
	writeFile(t, blocked, "a file")
	if err := writePair(in("secret"), []byte("s"), filepath.Join(blocked, "public"), []byte("p")); err == nil {
		t.Error("writing below a file succeeded")
	}
	if _, err := os.Stat(in("secret")); err == nil {
		t.Error("the secret half was left behind alone")
	}
}

// Without a name of its own a slot is called after the key file, and that name
// can be longer than a slot has room for.
func TestSlotLabelsFitOrAreRefusedAtOnce(t *testing.T) {
	p := newPlace(t, map[string]string{"a.txt": "hello"})
	c := p.backup("")
	long := p.path(strings.Repeat("ü", 40) + ".key")
	writeFile(t, long, strings.Repeat("3", crypto.KeyLen))
	expect(t, exitOK, "keys", "add", c, "--keyfile", p.key, "--new-keyfile", long)
	if o := expect(t, exitOK, "keys", "list", c); !strings.Contains(o.out, strings.Repeat("ü", format.MaxLabelLen/2)) {
		t.Errorf("the slot is not named after its key file: %s", o)
	}
	expect(t, exitUsage, "keys", "add", c, "--keyfile", p.key, "--new-keyfile", p.key2, "--label", strings.Repeat("x", format.MaxLabelLen+1))
	expect(t, exitOK, "rekey", c, "--keyfile", p.key, "--new-keyfile", long, "--out", p.path("rekeyed.bond"))

	// In the control file it is found when that is read, dry run included.
	p.configure(fmt.Sprintf(`"encryptionMethod": "KEYFILE", "keySlots": [ { "type": "keyfile", "path": %q, "label": %q } ]`, p.key2, strings.Repeat("x", 65)))
	for _, dry := range [][]string{nil, {"--dry-run"}} {
		if o := expect(t, exitFailure, append([]string{"backup", "--config", p.config, "--keyfile", p.key}, dry...)...); !strings.Contains(o.err, "65 bytes long") {
			t.Errorf("a label that is too long: %s", o)
		}
	}
}

// ---------------------------------------------------------------------------
// Passphrase files

func utf16LE(text string) string {
	out := []byte{0xff, 0xfe}
	for _, unit := range utf16.Encode([]rune(text)) {
		out = binary.LittleEndian.AppendUint16(out, unit)
	}
	return string(out)
}

// "..." > pass.txt in Windows PowerShell gives UTF-16. The passphrase in that
// file is the text, which is what will be typed when the file is gone.
func TestPassphraseFileIsReadAsText(t *testing.T) {
	const pass = "Grüße aus dem Tresor"
	p := newPlace(t, map[string]string{"a.txt": "hello"})
	t.Setenv("TYPED", pass)
	for name, content := range map[string]string{
		"utf16.txt": utf16LE(pass + "\r\n"),
		"utf8.txt":  "\ufeff" + pass + "\r\n",
	} {
		file := p.path(name)
		writeFile(t, file, content)
		p.configure("")
		os.RemoveAll(p.path("out"))
		expect(t, exitOK, "backup", "--config", p.config, "--passphrase-file", file)
		expect(t, exitOK, "verify", p.container(), "--passphrase-env", "TYPED")
		if o := expect(t, exitOK, "verify", p.container(), "--passphrase-file", file); strings.Contains(o.err, "byte order mark") {
			t.Errorf("%s: a warning about a container that is as it should be: %s", name, o)
		}

		// What an earlier version made of the same file: its first line, byte by
		// byte. That container still opens with the file, and the operator hears
		// that nothing else will do.
		old, _, _ := strings.Cut(content, "\n")
		c := filepath.Join(t.TempDir(), "old.bond")
		w, err := container.Create(c, container.Options{ShardSize: 64 << 10,
			Keys: []container.KeySpec{{Secret: crypto.Passphrase(strings.TrimRight(old, "\r")), KDF: crypto.DefaultKDF}}})
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Finish(&format.Manifest{}); err != nil {
			t.Fatal(err)
		}
		w.Destroy()
		if o := expect(t, exitOK, "verify", c, "--passphrase-file", file); !strings.Contains(o.err, "byte order mark") {
			t.Errorf("%s: an old container opened, and nothing was said about its passphrase: %s", name, o)
		}
		if o := expect(t, exitOK, "inspect", c, "--passphrase-file", file); !strings.Contains(o.err, "byte order mark") {
			t.Errorf("%s: the same with inspect: %s", name, o)
		}
		expect(t, exitFailure, "verify", c, "--passphrase-env", "TYPED")
	}

	// Without the mark nothing says what the file is, and what comes out of it
	// cannot be a passphrase.
	file := p.path("unmarked.txt")
	writeFile(t, file, utf16LE(pass)[2:])
	p.configure("")
	if o := expect(t, exitFailure, "backup", "--config", p.config, "--passphrase-file", file); !strings.Contains(o.out, "UTF-16") {
		t.Errorf("UTF-16 without a byte order mark: %s", o)
	}
	if o := bond(t, "\n", "backup", "--config", p.config); o.code != exitFailure || !strings.Contains(o.out, "an empty passphrase is not a passphrase") {
		t.Errorf("an empty line on standard input: %s", o)
	}
}

// ---------------------------------------------------------------------------
// Checking and restoring

func TestQuickVerifyKnowsHowManyVolumesThereShouldBe(t *testing.T) {
	p := newPlace(t, map[string]string{"a.bin": strings.Repeat("0123456789abcdef", 250_000)})
	c := p.backup(`"maxVolumeBytes": 1048576`)
	volumes, err := container.VolumeFiles(c)
	if err != nil || len(volumes) < 4 {
		t.Fatalf("%d volumes, %v; want a few", len(volumes), err)
	}
	expect(t, exitOK, "verify", "--quick", c)

	last := volumes[len(volumes)-1]
	for _, path := range []string{last, last + ".sha384"} {
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	if o := expect(t, exitFailure, "verify", "--quick", c); !strings.Contains(o.err, filepath.Base(last)) {
		t.Errorf("the missing volume is not named: %s", o)
	}
}

// A container of another format is not a damaged one. Its checksum file can still
// be held against it, and what cannot be told without reading it is said.
func TestQuickVerifyOfAnotherFormatVersion(t *testing.T) {
	p := newPlace(t, map[string]string{"a.txt": "hello"})
	c := p.backup("")
	sidecar, err := backup.ReadSidecar(c)
	if err != nil || sidecar == nil {
		t.Fatalf("no checksum file: %v", err)
	}
	raw, err := os.ReadFile(c)
	if err != nil {
		t.Fatal(err)
	}
	const versionMajor = 8
	for _, header := range []int{0, len(raw) - format.SuperblockSize} {
		binary.LittleEndian.PutUint16(raw[header+versionMajor:], format.VersionMajor+1)
	}
	writeFile(t, c, string(raw))
	sum := sidecar.NewHash()
	sum.Write(raw)
	if err := sidecar.Replace(sum); err != nil {
		t.Fatal(err)
	}
	if o := expect(t, exitOK, "verify", "--quick", c); !strings.Contains(o.err, "whether every volume is here was not checked") {
		t.Errorf("nothing says what was left out: %s", o)
	}
	flip(t, c, format.PayloadOffset, 1)
	expect(t, exitFailure, "verify", "--quick", c)
}

// Data hidden behind the end of the stream, sealed by somebody with a key. No
// shard is damaged by it and no digest covers it.
func TestDirtyPaddingIsNotCalledHealthy(t *testing.T) {
	p := newPlace(t, map[string]string{"a.txt": strings.Repeat("content ", 5_000)})
	c := p.backup("")
	key, err := os.ReadFile(p.key)
	if err != nil {
		t.Fatal(err)
	}
	r, err := container.Open(c)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Unlock(crypto.KeyfileSecret(key)); err != nil {
		t.Fatal(err)
	}
	if m := r.Manifest(); m.StreamLength >= m.PaddedLength {
		t.Fatalf("a stream of %d bytes leaves no padding to hide anything in", m.StreamLength)
	}
	sb := r.Superblock()
	last := sb.DataShardCount - 1
	aead, err := crypto.AEAD(sb.Cipher, r.Keys().Data)
	if err != nil {
		t.Fatal(err)
	}
	nonce, aad := crypto.ShardNonce(sb.NoncePrefix, last), crypto.ShardAAD(sb.ContainerUUID, last, sb.ShardSize)
	f, err := os.OpenFile(c, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	at, sealed := int64(format.PayloadOffset+sb.ShardOffset(last)), make([]byte, sb.ShardBytes(last))
	if _, err := f.ReadAt(sealed, at); err != nil {
		t.Fatal(err)
	}
	plain, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		t.Fatal(err)
	}
	plain[len(plain)-1] = 1
	if _, err := f.WriteAt(aead.Seal(nil, nonce, plain, aad), at); err != nil {
		t.Fatal(err)
	}

	says := "the padding after the end of the stream is not empty"
	if o := expect(t, exitFailure, "verify", c, "--keyfile", p.key); !strings.Contains(o.err, says) || strings.Contains(o.out, "  OK  ") {
		t.Errorf("verify: %s", o)
	}
	if o := expect(t, exitFailure, "restore", c, "--keyfile", p.key, "--to", p.path("restored")); !strings.Contains(o.err, says) {
		t.Errorf("restore: %s", o)
	}
	fixed := p.path("fixed.bond")
	if o := expect(t, exitFailure, "repair", c, "--keyfile", p.key, "--out", fixed); !strings.Contains(o.err, says) || count(fixed+"*") != 0 {
		t.Errorf("repair: %s", o)
	}
}

func TestSignedQuickVerifySaysWhatItCovers(t *testing.T) {
	p := newPlace(t, map[string]string{"a.txt": "hello"})
	writer := p.path("writer.key")
	expect(t, exitOK, "keygen", "--signing-key", writer)
	c := p.backup(fmt.Sprintf(`"hashAlgorithm": "NONE", "signingKey": %q`, writer))
	if o := expect(t, exitOK, "verify", "--quick", c, "--expect-writer", writer+".pub"); !strings.Contains(o.out, "key slots") || !strings.Contains(o.out, "OK") {
		t.Errorf("an intact container: %s", o)
	}
	raw, err := os.ReadFile(c)
	if err != nil {
		t.Fatal(err)
	}
	clear(raw[format.SlotTableAOffset:format.PayloadOffset])
	if err := os.WriteFile(c, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if o := expect(t, exitFailure, "verify", "--quick", c, "--expect-writer", writer+".pub"); strings.Contains(o.out, "OK") || !strings.Contains(o.err, "no key can open them") {
		t.Errorf("both key-slot tables gone: %s", o)
	}
}

// "restored 0 files" and exit code 0 is what a script takes for success.
func TestIncludeThatMatchesNothingIsAnError(t *testing.T) {
	const decomposed = "Bu\u0308cher"
	p := newPlace(t, map[string]string{"Fotos/2024/a.jpg": "x", "Fotos/2025/b.jpg": "y", decomposed + "/c.txt": "z"})
	dest := p.path("restored")
	restore := func(c string, code int, includes ...string) outcome {
		t.Helper()
		if err := os.RemoveAll(dest); err != nil {
			t.Fatal(err)
		}
		args := []string{"restore", c, "--keyfile", p.key, "--to", dest}
		for _, i := range includes {
			args = append(args, "--include", i)
		}
		return expect(t, code, args...)
	}
	restored := func(names ...string) {
		t.Helper()
		var got []string
		filepath.WalkDir(dest, func(path string, d os.DirEntry, err error) error {
			if err == nil && !d.IsDir() {
				got = append(got, d.Name())
			}
			return nil
		})
		if strings.Join(got, " ") != strings.Join(names, " ") {
			t.Errorf("restored %q, want %q", got, names)
		}
	}

	c := p.backup("")
	for _, ok := range []string{"src/Fotos/2024", "src/Fotos/2024/", "./src/Fotos/2024/a.jpg", "/src/Fotos/2024"} {
		restore(c, exitOK, ok)
		restored("a.jpg")
	}
	for _, spelled := range []string{"src/B\u00fccher", "src/" + decomposed} {
		restore(c, exitOK, spelled)
		restored("c.txt")
	}
	if runtime.GOOS == "windows" {
		restore(c, exitOK, `src\Fotos\2025`)
		restored("b.jpg")
	}

	// With the index it is known beforehand, and then nothing is written: also
	// not the part that does exist.
	o := restore(c, exitFailure, "src/Fotos/2024", "src/fotos/2025", "src/Fotos/202")
	if !strings.Contains(o.err, `"src/fotos/2025", "src/Fotos/202"`) || strings.Contains(o.err, `"src/Fotos/2024"`) {
		t.Errorf("not every name that matches nothing is given, or one that does: %s", o)
	}
	if _, err := os.Stat(dest); err == nil {
		t.Error("refused, and the destination was created")
	}
	for _, nothing := range []string{"", ".", "/", "./"} {
		restore(c, exitUsage, nothing)
	}

	// Without one it takes the whole archive to know.
	if err := os.RemoveAll(p.path("out")); err != nil {
		t.Fatal(err)
	}
	c = p.backup(`"storeFileIndex": false`)
	if o := restore(c, exitFailure, "src/Fotos/2024", "src/nothing"); !strings.Contains(o.err, `"src/nothing"`) || !strings.Contains(o.out, "restored    1 file,") {
		t.Errorf("without a file index: %s", o)
	}
	restored("a.jpg")
	restore(c, exitOK, "src/Fotos/2024")
}

// ---------------------------------------------------------------------------
// What the backup reads, and what it writes

func TestBackupIntoItsOwnSourceIsRefused(t *testing.T) {
	p := newPlace(t, map[string]string{"a.txt": "hello"})
	inside, outside := filepath.ToSlash(p.path("src"))+"/", filepath.ToSlash(p.dir)+"/"
	for _, tc := range []struct{ output, work, exclude string }{
		{inside + "backups", outside + "work", "backups"},
		{inside + "backups/{{DATE}}", outside + "work", "backups"},
		{inside + "backups/of-{{TIMESTAMP}}/x", outside + "work", "backups"},
		{inside + "backups/{{TARGET_ID}}", outside + "work", "backups/t"},
		{outside + "out", inside + "backups/tmp", "backups/tmp"},
		{outside + "out", inside + "backups/tmp/{{DATE}}", "backups/tmp"},
	} {
		write := func(filter string) {
			writeFile(t, p.config, fmt.Sprintf(`{ "targets": [ { "id": "t", "sources": [ { "path": %q%s } ] } ],
				"settings": { "compressionLevel": 0, "encryptionMethod": "NONE", "outputPath": %q, "workPath": %q } }`,
				p.path("src"), filter, tc.output, tc.work))
		}
		write("")
		for _, dry := range [][]string{nil, {"--dry-run"}} {
			o := expect(t, exitFailure, append([]string{"backup", "--config", p.config}, dry...)...)
			if !strings.Contains(o.out, fmt.Sprintf(`"excludedPaths": [ %q ]`, tc.exclude)) {
				t.Errorf("%+v %v: the way out is not given: %s", tc, dry, o)
			}
		}
		write(fmt.Sprintf(`, "excludedPaths": [ %q ]`, tc.exclude))
		expect(t, exitOK, "backup", "--config", p.config, "--dry-run")
		expect(t, exitOK, "backup", "--config", p.config)
		for _, written := range []string{p.path("src", "backups"), p.path("out")} {
			if err := os.RemoveAll(written); err != nil {
				t.Fatal(err)
			}
		}
	}
}

// ---------------------------------------------------------------------------
// Interruption

// cancelledWhen is a context that is over once a condition holds, which is a
// Ctrl-C at a moment of the test's choosing.
type cancelledWhen struct {
	context.Context
	cancel func()
	when   func() bool
}

func (c *cancelledWhen) Err() error {
	if c.when() {
		c.cancel()
	}
	return c.Context.Err()
}

func interruptWhen(t *testing.T, when func() bool) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	keep := rootCtx
	rootCtx = &cancelledWhen{ctx, cancel, when}
	t.Cleanup(func() { cancel(); rootCtx = keep })
}

func count(pattern string) int {
	found, _ := filepath.Glob(pattern)
	return len(found)
}

// "Nothing was published and the working files were removed" was the answer to
// every Ctrl-C, after two containers and after 500 restored files alike.
func TestInterruptSaysWhatIsLeft(t *testing.T) {
	files := map[string]string{}
	for i := range 40 {
		files[fmt.Sprintf("f%02d.txt", i)] = strings.Repeat("content ", 20_000)
	}

	t.Run("a backup before its first container", func(t *testing.T) {
		p := newPlace(t, files)
		p.configure(`"encryptionMethod": "NONE"`, "a", "b")
		interruptWhen(t, func() bool { return count(p.path("work", "*.partial")) > 0 })
		o := expect(t, exitFailure, "backup", "--config", p.config)
		if !strings.Contains(o.err, "interrupted; no container was published; the working files of the one in progress were removed") {
			t.Errorf("%s", o)
		}
		if n := count(p.path("work", "*")); n != 0 {
			t.Errorf("%d working files are left", n)
		}
	})

	t.Run("a backup after its first container", func(t *testing.T) {
		p := newPlace(t, files)
		p.configure(`"encryptionMethod": "NONE"`, "a", "b", "c")
		interruptWhen(t, func() bool { return count(p.path("work", "b-*")) > 0 })
		o := expect(t, exitFailure, "backup", "--config", p.config)
		if !strings.Contains(o.err, "interrupted; 1 container written before that, listed above, is complete") || strings.Contains(o.out, "\nc\n") {
			t.Errorf("%s", o)
		}
		if n := count(p.path("out", "*.bond")); n != 1 {
			t.Errorf("%d containers are there, and the message is about one", n)
		}
	})

	t.Run("a backup between two containers", func(t *testing.T) {
		p := newPlace(t, files)
		p.configure(`"encryptionMethod": "NONE"`, "a", "b")
		interruptWhen(t, func() bool { return count(p.path("out", "a-*.bond")) > 0 })
		o := expect(t, exitFailure, "backup", "--config", p.config)
		if !strings.Contains(o.err, "listed above, is complete; the targets after that were not started") || strings.Contains(o.out, "\nb\n") {
			t.Errorf("%s", o)
		}
		expect(t, exitOK, "verify", p.container(), "--allow-unencrypted")
	})

	// A container that is finished and could not be moved is the news, and it is
	// not among the files that were removed.
	t.Run("a container that was kept", func(t *testing.T) {
		interruptWhen(t, func() bool { return true })
		kept := &container.KeptError{Paths: []string{"x.bond.partial"}, Dst: "x.bond", Cause: errors.New("the disk went away")}
		if err := ifInterrupted(fmt.Errorf("target t: %w", kept), "everything was removed"); strings.Contains(err.Error(), "everything was removed") {
			t.Errorf("%v", err)
		}
	})

	t.Run("a restore", func(t *testing.T) {
		p := newPlace(t, files)
		c := p.backup("")
		dest := p.path("restored")
		interruptWhen(t, func() bool { return count(filepath.Join(dest, "src", "*")) >= 10 })
		o := expect(t, exitFailure, "restore", c, "--keyfile", p.key, "--to", dest)
		n := count(filepath.Join(dest, "src", "*"))
		if !strings.Contains(o.err, fmt.Sprintf("interrupted; %d files restored", n)) || !strings.Contains(o.out, "interrupted") {
			t.Errorf("%d files are there: %s", n, o)
		}
	})

	t.Run("a repair", func(t *testing.T) {
		p := newPlace(t, files)
		c := p.backup("")
		flip(t, c, 100, 1)
		fixed := p.path("fixed.bond")
		interruptWhen(t, func() bool { return count(fixed+"*") > 0 })
		o := expect(t, exitFailure, "repair", c, "--keyfile", p.key, "--out", fixed)
		if !strings.Contains(o.err, "interrupted; the repaired copy was not finished") || count(fixed+"*") != 0 {
			t.Errorf("%d files are left: %s", count(fixed+"*"), o)
		}
	})

	t.Run("a rekey", func(t *testing.T) {
		p := newPlace(t, files)
		c := p.backup("")
		copied := p.path("copy.bond")
		interruptWhen(t, func() bool { return count(copied+"*") > 0 })
		o := expect(t, exitFailure, "rekey", c, "--keyfile", p.key, "--new-keyfile", p.key2, "--out", copied)
		if !strings.Contains(o.err, "interrupted; the copy was not finished") || count(copied+"*") != 0 {
			t.Errorf("%d files are left: %s", count(copied+"*"), o)
		}
	})
}
