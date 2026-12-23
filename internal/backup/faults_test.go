package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbergner/bond/internal/archive"
	"github.com/patrickbergner/bond/internal/config"
	"github.com/patrickbergner/bond/internal/container"
	"github.com/patrickbergner/bond/internal/crypto"
	"github.com/patrickbergner/bond/internal/format"
	"github.com/patrickbergner/bond/internal/sevenzip"
	"github.com/patrickbergner/bond/internal/source"
)

// What goes wrong around a backup or a restore, and what is left afterwards.

var passKey = []container.KeySpec{{Secret: crypto.Passphrase(pass), KDF: fastKDF}}

func xz(t *testing.T) *sevenzip.Tool {
	t.Helper()
	tool, err := sevenzip.Extract(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tool.Close() })
	return tool
}

func unlocked(t *testing.T, path string, opts container.UnlockOptions, secret crypto.Unlocker) *container.Reader {
	t.Helper()
	r, err := container.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { r.Close() })
	if err := r.UnlockWithOptions(opts, secret); err != nil {
		t.Fatal(err)
	}
	return r
}

// into is a backup of root to an output and a work directory of its own.
func into(t *testing.T, root string, s config.Resolved) CreateOptions {
	t.Helper()
	dir := t.TempDir()
	return CreateOptions{
		Target:     &config.Target{ID: "test", Sources: []config.Source{{Path: root}}},
		Settings:   s,
		Keys:       passKey,
		WorkDir:    filepath.Join(dir, "work"),
		OutputPath: filepath.Join(dir, "out", "test.bond"),
	}
}

// Listing a tree and reading it are two moments. A file that is gone by the
// second one is an unreadable path like any other: it stops the backup, unless
// whoever decides about those says to go on.
func TestFileThatVanishesIsAskedAbout(t *testing.T) {
	root, files := fixture(t)
	victim := filepath.Join(root, "docs", "notes.txt")
	opts := into(t, root, settings(t, 0))
	opts.OnEntry = func(e archive.Entry) {
		if e.Disk == victim {
			os.Remove(victim)
		}
	}
	if _, err := Create(context.Background(), opts); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("without anybody to ask: %v, want the backup to stop at the missing file", err)
	}

	if err := os.WriteFile(victim, files["docs/notes.txt"], 0o644); err != nil {
		t.Fatal(err)
	}
	stop := errors.New("stop here")
	opts.OnProblem = func(string, error) error { return stop }
	if _, err := Create(context.Background(), opts); !errors.Is(err, stop) {
		t.Errorf("told to stop: %v", err)
	}

	if err := os.WriteFile(victim, files["docs/notes.txt"], 0o644); err != nil {
		t.Fatal(err)
	}
	var asked []string
	opts.OnProblem = func(path string, err error) error { asked = append(asked, path); return nil }
	result, err := Create(context.Background(), opts)
	if err != nil {
		t.Fatalf("told to go on: %v", err)
	}
	if !slices.Equal(asked, []string{victim}) {
		t.Errorf("asked about %q, want %q", asked, victim)
	}
	if result.Stats.Files != len(files)-1 || result.Manifest.Files != len(files)-1 {
		t.Errorf("the summary counts %d files and the manifest %d, want %d", result.Stats.Files, result.Manifest.Files, len(files)-1)
	}
	delete(files, "docs/notes.txt")
	dest := t.TempDir()
	restoreContainer(t, result.Path, dest, crypto.Passphrase(pass))
	compare(t, dest, "src", files)
}

// A file that opens and does not let itself be read used to end the backup of
// everything else, --ignore-errors or not.
func TestLockedFileDoesNotCostTheOthers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		from   uint32
		stored bool
	}{
		{"from its first byte", 0, false},
		{"from somewhere in the middle", 400_000, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root, files := fixture(t)
			content := make([]byte, 600_000)
			rand.Read(content)
			store := filepath.Join(root, "mail.pst")
			if err := os.WriteFile(store, content, 0o644); err != nil {
				t.Fatal(err)
			}
			if !lockRange(t, store, tc.from, 100_000) {
				t.Skip("a file that opens can be read here")
			}

			opts := into(t, root, settings(t, 0))
			var problems []string
			opts.OnProblem = func(path string, err error) error { problems = append(problems, path+": "+err.Error()); return nil }
			result, err := Create(context.Background(), opts)
			if err != nil {
				t.Fatalf("one locked file, and there is no backup: %v", err)
			}
			if len(problems) != 1 || !strings.HasPrefix(problems[0], store) {
				t.Errorf("reported: %q, want the locked file", problems)
			}
			if result.Stats.Files != result.Manifest.Files {
				t.Errorf("the summary counts %d files and the manifest %d", result.Stats.Files, result.Manifest.Files)
			}
			dest := t.TempDir()
			restoreContainer(t, result.Path, dest, crypto.Passphrase(pass))
			compare(t, dest, "src", files)

			got, err := os.ReadFile(filepath.Join(dest, "src", "mail.pst"))
			switch {
			case !tc.stored && !errors.Is(err, fs.ErrNotExist):
				t.Errorf("nothing of it could be read, and it was stored all the same: %d bytes, %v", len(got), err)
			case tc.stored && (len(got) != len(content) || !bytes.Equal(got[:300_000], content[:300_000])):
				t.Errorf("what could be read of it was not stored: %d bytes, %v", len(got), err)
			}
		})
	}
}

// 7-Zip is a process of its own, and whatever ends early has to end it as well. As
// long as it runs Windows does not let its program be deleted, so every such run
// left a copy of it in the temporary directory.
func TestWhateverEndsEarlyEndsTheHelper(t *testing.T) {
	root, _ := fixture(t)
	noise := make([]byte, 2<<20) // more than fits into a pipe that nobody empties
	rand.Read(noise)
	if err := os.WriteFile(filepath.Join(root, "noise.bin"), noise, 0o644); err != nil {
		t.Fatal(err)
	}
	created := createContainer(t, root, settings(t, 1), passKey)

	for name, run := range map[string]func(tool *sevenzip.Tool) error{
		"a backup that stops at a missing file": func(tool *sevenzip.Tool) error {
			opts := into(t, root, settings(t, 1))
			opts.Tool = tool
			opts.OnEntry = func(e archive.Entry) {
				if strings.HasSuffix(e.Path, "zz-last.txt") {
					os.Remove(e.Disk)
				}
			}
			if err := os.WriteFile(filepath.Join(root, "zz-last.txt"), []byte("x"), 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := Create(context.Background(), opts)
			return err
		},
		"a restore of two names that are one": func(tool *sevenzip.Tool) error {
			r := unlocked(t, created.Path, container.UnlockOptions{}, crypto.Passphrase(pass))
			other := r.Manifest().Index[len(r.Manifest().Index)-1]
			other.Path = strings.ToUpper(other.Path)
			r.Manifest().Index = append(r.Manifest().Index, other)
			_, err := Restore(context.Background(), r, RestoreOptions{Dest: t.TempDir(), Tool: tool})
			return err
		},
		"a restore that finds a file in the way": func(tool *sevenzip.Tool) error {
			r := unlocked(t, created.Path, container.UnlockOptions{}, crypto.Passphrase(pass))
			dest := t.TempDir()
			if err := os.WriteFile(filepath.Join(dest, "src"), nil, 0o644); err != nil {
				t.Fatal(err)
			}
			_, err := Restore(context.Background(), r, RestoreOptions{Dest: dest, Tool: tool})
			return err
		},
	} {
		tool, err := sevenzip.Extract(t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		if err := run(tool); err == nil {
			t.Errorf("%s: it did not fail, so this proves nothing", name)
		}
		if err := tool.Close(); err != nil {
			t.Errorf("%s: the helper is still in use: %v", name, err)
		}
	}
}

// Every run of such a backup would store the containers of all runs before it.
func TestBackupRefusesToReadWhatItWrites(t *testing.T) {
	for _, tc := range []struct{ name, out, work string }{
		{"output", "backups", ""},
		{"work", "", "docs/tmp"},
	} {
		root, _ := fixture(t)
		opts := into(t, root, settings(t, 0))
		if tc.out != "" {
			opts.OutputPath = filepath.Join(root, tc.out, "test.bond")
		}
		if tc.work != "" {
			opts.WorkDir = filepath.Join(root, filepath.FromSlash(tc.work))
		}
		_, err := Create(context.Background(), opts)
		var inside *source.SelfInclusionError
		if !errors.As(err, &inside) || inside.Dir.What != tc.name {
			t.Errorf("%s directory inside the source: %v", tc.name, err)
		}
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(tc.out+tc.work))); err == nil {
			t.Errorf("%s directory inside the source: refused, and created there all the same", tc.name)
		}

		// Left out by the filters, it is no concern.
		opts.Target.Sources[0].ExcludedPaths = []string{tc.out + tc.work}
		if _, err := Create(context.Background(), opts); err != nil {
			t.Errorf("%s directory inside the source and excluded: %v", tc.name, err)
		}
	}
}

// A link in the source can lead to the output, and no name shows it. With recovery
// data the tree is walked once beforehand, to choose the shard size, and nothing
// is done in vain. Without, it comes out when the walk gets there.
func TestLinkToTheOutputIsNoticed(t *testing.T) {
	for _, percent := range []int{0, 10} {
		root, _ := fixture(t)
		s := settings(t, 0)
		s.RecoveryPercent = percent
		opts := into(t, root, s)
		out := filepath.Dir(opts.OutputPath)
		if err := os.MkdirAll(out, 0o755); err != nil {
			t.Fatal(err)
		}
		link, above := filepath.Join(root, "zz-shortcut"), filepath.Dir(out)
		if runtime.GOOS == "windows" {
			if msg, err := exec.Command("cmd", "/c", "mklink", "/J", link, above).CombinedOutput(); err != nil {
				t.Skipf("cannot create a junction here: %v: %s", err, msg)
			}
		} else if err := os.Symlink(above, link); err != nil {
			t.Skipf("symlinks are not available here: %v", err)
		}

		stored := 0
		opts.OnEntry = func(archive.Entry) { stored++ }
		_, err := Create(context.Background(), opts)
		var inside *source.SelfInclusionError
		if !errors.As(err, &inside) || !strings.HasPrefix(inside.Rel, "zz-shortcut/") {
			t.Errorf("recovery %d%%: %v, want the output found behind the link", percent, err)
		}
		if percent > 0 && stored > 0 {
			t.Errorf("recovery %d%%: %d entries had been backed up by the time it was noticed", percent, stored)
		}
	}
}

// Hours of compressing and encrypting are not thrown away because the last step,
// a move, did not work. Here something took the name in the meantime.
func TestFinishedContainerIsKeptWhenItCannotBePublished(t *testing.T) {
	root, files := fixture(t)
	opts := into(t, root, settings(t, 0))
	opts.OnEntry = func(archive.Entry) {
		if err := os.WriteFile(opts.OutputPath, []byte("somebody else's"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := Create(context.Background(), opts)
	var kept *container.KeptError
	if !errors.As(err, &kept) || len(kept.Paths) != 1 || !strings.Contains(err.Error(), kept.Paths[0]) {
		t.Fatalf("error = %v, want one that says where the finished container is", err)
	}
	if got, _ := os.ReadFile(opts.OutputPath); string(got) != "somebody else's" {
		t.Error("the file that was in the way was replaced")
	}
	dest := t.TempDir()
	restoreContainer(t, kept.Paths[0], dest, crypto.Passphrase(pass))
	compare(t, dest, "src", files)
}

// whenAsked is a context that does something every time somebody asks whether it
// is over. It is a way into the middle of an operation that reports nothing.
type whenAsked struct {
	context.Context
	do func()
}

func (c whenAsked) Err() error {
	c.do()
	return c.Context.Err()
}

func TestFinishedRekeyIsKeptWhenItCannotBePublished(t *testing.T) {
	root, files := fixture(t)
	created := createContainer(t, root, settings(t, 0), passKey)
	r := unlocked(t, created.Path, container.UnlockOptions{}, crypto.Passphrase(pass))
	dir := t.TempDir()
	dst := filepath.Join(dir, "new.bond")
	ctx := whenAsked{context.Background(), func() {
		if err := os.WriteFile(dst, []byte("somebody else's"), 0o600); err != nil {
			t.Fatal(err)
		}
	}}
	_, err := Rekey(ctx, r, dst, passKey, false, dir, 0, nil)
	var kept *container.KeptError
	if !errors.As(err, &kept) || len(kept.Paths) != 1 {
		t.Fatalf("error = %v, want one that says where the finished container is", err)
	}
	dest := t.TempDir()
	restoreContainer(t, kept.Paths[0], dest, crypto.Passphrase(pass))
	compare(t, dest, "src", files)
}

// A shard is as large as asked for or as large as a volume can take, and a volume
// that cannot take the smallest one is refused.
func TestShardFitsItsVolume(t *testing.T) {
	const smallest = format.PayloadOffset + format.SuperblockSize + minShardBytes
	for _, volume := range []int64{0, smallest + 4096, 1 << 20, 5 << 20, 1 << 30} {
		for _, shard := range []int64{8192, minShardBytes, 4 << 20} {
			got, err := fitShard(shard, volume)
			if err != nil {
				t.Errorf("fitShard(%d, %d): %v", shard, volume, err)
				continue
			}
			room := int64(1 << 40)
			if volume > 0 {
				if room, err = container.VolumePayloadLimit(volume); err != nil {
					t.Fatal(err)
				}
			}
			if got > shard || got%4096 != 0 || got+crypto.TagLen > room {
				t.Errorf("fitShard(%d, %d) = %d, for a volume with room for %d", shard, volume, got, room)
			}
			if got < shard && got+4096+crypto.TagLen <= room {
				t.Errorf("fitShard(%d, %d) = %d, smaller than it had to be", shard, volume, got)
			}
		}
	}
	// Room for the smallest shard, and none for the tag its parity has.
	if got, err := fitShard(4<<20, smallest); err == nil {
		t.Errorf("fitShard = %d for a volume that is too small, want a refusal", got)
	}
}

func TestRekeyKeepsToTheLimitItIsGiven(t *testing.T) {
	root := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	noise := make([]byte, 9<<20)
	rand.Read(noise)
	if err := os.WriteFile(filepath.Join(root, "large.bin"), noise, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, percent := range []int{0, 10} {
		s := settings(t, 0)
		s.ShardBytes = 4 << 20
		s.RecoveryPercent = percent
		created := createContainer(t, root, s, passKey)
		r := unlocked(t, created.Path, container.UnlockOptions{}, crypto.Passphrase(pass))

		const limit = 1_200_000
		dir := t.TempDir()
		result, err := Rekey(context.Background(), r, filepath.Join(dir, "new.bond"), passKey, false, dir, limit, nil)
		if err != nil {
			t.Fatal(err)
		}
		if result.Volumes < 8 {
			t.Errorf("recovery %d%%: %d volumes for 9 MiB under a limit of %d", percent, result.Volumes, limit)
		}
		for _, path := range result.Paths {
			if info, err := os.Stat(path); err != nil || info.Size() > limit {
				t.Errorf("recovery %d%%: %s is %d bytes, over the limit of %d", percent, filepath.Base(path), info.Size(), limit)
			}
		}
		dest := t.TempDir()
		restoreContainer(t, result.Paths[0], dest, crypto.Passphrase(pass))
		compare(t, dest, "src", map[string][]byte{"large.bin": noise})
	}
}

// The copy is assembled as new.bond.partial, which after a crash can be the name
// of the only container there is.
func TestRekeyNeverDeletesWhatItReads(t *testing.T) {
	root, _ := fixture(t)
	created := createContainer(t, root, settings(t, 0), passKey)
	dir := t.TempDir()
	left := filepath.Join(dir, "new.bond"+container.StagingSuffix)
	if err := os.Rename(created.Path, left); err != nil {
		t.Fatal(err)
	}
	r := unlocked(t, left, container.UnlockOptions{}, crypto.Passphrase(pass))
	_, err := Rekey(context.Background(), r, filepath.Join(dir, "new.bond"), passKey, false, dir, 0, nil)
	if err == nil || !strings.Contains(err.Error(), "is the container being read") {
		t.Errorf("Rekey = %v, want a refusal that says why", err)
	}
	if _, err := os.Stat(left); err != nil {
		t.Errorf("the container that was to be read is gone: %v", err)
	}
}

// Whoever has a key to a container can seal other contents into it, shard by
// shard, under the header its writer signed. With the file index the per-file
// digests show it. Without one there is only the digest of the whole stream.
func TestExpectedWriterVouchesForTheContents(t *testing.T) {
	writer, err := crypto.WriterFromSeed(bytes.Repeat([]byte{7}, crypto.WriterSeedLen))
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Wipe()
	mine, theirs := crypto.KeyfileSecret(bytes.Repeat([]byte{1}, 32)), crypto.KeyfileSecret(bytes.Repeat([]byte{2}, 32))

	for _, index := range []bool{true, false} {
		root := filepath.Join(t.TempDir(), "src")
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, "authorized_keys"), []byte("ssh-ed25519 GENUINE admin\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		s := settings(t, 0)
		s.StoreFileIndex = index
		opts := into(t, root, s)
		opts.Signer = writer
		opts.Keys = []container.KeySpec{{Secret: mine}, {Secret: theirs}}
		created, err := Create(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		forge(t, created.Path, theirs, "GENUINE", "MALLORY")

		r := unlocked(t, created.Path, container.UnlockOptions{ExpectWriter: writer.Public()}, mine)
		if !r.WriterChecked() {
			t.Fatal("the header no longer carries the writer's signature, so this proves nothing")
		}
		result, err := Restore(context.Background(), r, RestoreOptions{Dest: t.TempDir()})
		if err == nil {
			t.Errorf("storeFileIndex %v: other contents were restored as the writer's", index)
		}
		// It takes the whole stream to know, so by then they are on disk.
		if result == nil || result.Stats.Files != 1 {
			t.Errorf("storeFileIndex %v: the result does not say that a file was written: %+v", index, result)
		}
	}
}

func forge(t *testing.T, path string, key crypto.Unlocker, from, to string) {
	t.Helper()
	r := unlocked(t, path, container.UnlockOptions{}, key)
	sb := r.Superblock()
	aead, err := crypto.AEAD(sb.Cipher, r.Keys().Data)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	changed := false
	for i := range sb.DataShardCount {
		sealed := make([]byte, sb.ShardBytes(i))
		at := int64(format.PayloadOffset + sb.ShardOffset(i))
		if _, err := f.ReadAt(sealed, at); err != nil {
			t.Fatal(err)
		}
		nonce, aad := crypto.ShardNonce(sb.NoncePrefix, i), crypto.ShardAAD(sb.ContainerUUID, i, sb.ShardSize)
		plain, err := aead.Open(nil, nonce, sealed, aad)
		if err != nil {
			t.Fatal(err)
		}
		edited := bytes.ReplaceAll(plain, []byte(from), []byte(to))
		changed = changed || !bytes.Equal(edited, plain)
		if _, err := f.WriteAt(aead.Seal(nil, nonce, edited, aad), at); err != nil {
			t.Fatal(err)
		}
	}
	if !changed {
		t.Fatal("nothing was changed, so this proves nothing")
	}
}

// Damage beyond the recovery data stops a restore somewhere in the middle. The
// error has to name the damage, also when 7-Zip stands in between, and the
// result what is on disk by then.
func TestFailedRestoreSaysWhatHappenedAndHowFarItGot(t *testing.T) {
	root := filepath.Join(t.TempDir(), "src")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	contents := map[string][]byte{}
	for _, name := range []string{"a.bin", "b.bin", "c.bin", "d.bin"} {
		contents[name] = make([]byte, 1_500_000)
		rand.Read(contents[name])
		if err := os.WriteFile(filepath.Join(root, name), contents[name], 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, level := range []int{0, 1} {
		created := createContainer(t, root, settings(t, level), passKey)
		f, err := os.OpenFile(created.Path, os.O_RDWR, 0)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.WriteAt([]byte("damage"), format.PayloadOffset+4_000_000); err != nil {
			t.Fatal(err)
		}
		f.Close()

		r := unlocked(t, created.Path, container.UnlockOptions{}, crypto.Passphrase(pass))
		dest := t.TempDir()
		result, err := Restore(context.Background(), r, RestoreOptions{Dest: dest, Tool: xz(t)})
		if err == nil || !strings.Contains(err.Error(), "fails authentication") {
			t.Fatalf("level %d: error = %v, want the shard that is damaged", level, err)
		}
		if result == nil || result.Stats.Files == 0 || result.Stats.Files == len(contents) {
			t.Fatalf("level %d: result = %+v, want the files restored until then", level, result)
		}
		left, err := os.ReadDir(filepath.Join(dest, "src"))
		if err != nil {
			t.Fatal(err)
		}
		if len(left) != result.Stats.Files {
			t.Errorf("level %d: %d files are on disk, and the result counts %d", level, len(left), result.Stats.Files)
		}
		for _, e := range left {
			if got, _ := os.ReadFile(filepath.Join(dest, "src", e.Name())); !bytes.Equal(got, contents[e.Name()]) {
				t.Errorf("level %d: %s was left behind with other contents than were backed up", level, e.Name())
			}
		}
	}
}

// Two names that are one on this system. Restoring both is refused before
// anything is written, and restoring one of them is what the message advises.
func TestOneOfTwoCollidingNamesCanBeRestored(t *testing.T) {
	if !namesCanCollide {
		t.Skip("two names are two files here")
	}
	path := filepath.Join(t.TempDir(), "linux.bond")
	w, err := container.Create(path, container.Options{ShardSize: 64 << 10, Keys: passKey})
	if err != nil {
		t.Fatal(err)
	}
	defer w.Destroy()
	src := t.TempDir()
	tw := archive.NewWriter(w)
	for _, name := range []string{"Report.txt", "report.txt"} {
		disk := filepath.Join(src, "content")
		if err := os.WriteFile(disk, []byte(name), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := tw.Add(archive.Entry{Path: name, Disk: disk, Kind: archive.KindFile}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Finish(&format.Manifest{Files: 2, Bytes: tw.Bytes(), IndexStored: true, Index: tw.Index()}); err != nil {
		t.Fatal(err)
	}

	r := unlocked(t, path, container.UnlockOptions{}, crypto.Passphrase(pass))
	dest := t.TempDir()
	if _, err := Restore(context.Background(), r, RestoreOptions{Dest: dest}); err == nil || !strings.Contains(err.Error(), "one name on this system") {
		t.Errorf("restoring both: %v, want a refusal", err)
	}
	if left, _ := os.ReadDir(dest); len(left) != 0 {
		t.Errorf("the refused restore wrote %v", left)
	}
	for _, name := range []string{"Report.txt", "report.txt"} {
		dest := t.TempDir()
		if _, err := Restore(context.Background(), r, RestoreOptions{Dest: dest, Include: func(p string) bool { return p == name }}); err != nil {
			t.Errorf("restoring %s alone: %v", name, err)
			continue
		}
		if got, _ := os.ReadFile(filepath.Join(dest, name)); string(got) != name {
			t.Errorf("restoring %s alone gave the contents %q", name, got)
		}
	}
}
