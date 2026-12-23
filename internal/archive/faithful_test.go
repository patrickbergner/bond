package archive

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// What this file is about: a restore gives back what was there, a backup says
// when it could not read what was there, and neither leaves something behind
// that only looks like it.

var stamp = time.Unix(1_700_000_000, 0)

type item struct {
	name    string
	mode    int64
	content string // directories end in "/"
}

func tarOf(t *testing.T, items ...item) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, it := range items {
		hdr := &tar.Header{Name: it.name, Typeflag: tar.TypeReg, Mode: it.mode, Size: int64(len(it.content)), ModTime: stamp, Format: tar.FormatPAX}
		if strings.HasSuffix(it.name, "/") {
			hdr.Typeflag = tar.TypeDir
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(tw, it.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func only(want ...string) func(string) bool {
	return func(p string) bool { return slices.Contains(want, p) }
}

// ---------------------------------------------------------------------------
// Reading what is to be backed up

// failingReader gives n bytes and then an error, like a file whose rest is
// locked by another program or lies on a bad sector.
type failingReader struct {
	left int
	err  error
}

func (r *failingReader) Read(p []byte) (int, error) {
	if r.left == 0 {
		return 0, r.err
	}
	n := min(len(p), r.left)
	for i := range p[:n] {
		p[i] = 'x'
	}
	r.left -= n
	return n, nil
}

var errLocked = errors.New("another process has locked a portion of the file")

// A file that cannot be read concerns that file. The archive has to come out of
// it in order, so that the next entry can follow.
func TestUnreadableFileLeavesTheArchiveInOrder(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)

	var src *SourceError
	err := w.Add(Entry{Path: "vanished.txt", Disk: filepath.Join(t.TempDir(), "vanished.txt"), Kind: KindFile})
	if !errors.As(err, &src) || src.Stored || !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("a file that is gone: %v, want a SourceError for an entry that was not stored", err)
	}

	// The path is something else by the time it is opened.
	one, two := filepath.Join(t.TempDir(), "one"), filepath.Join(t.TempDir(), "two")
	for _, path := range []string{one, two} {
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	listed, err := os.Stat(one)
	if err != nil {
		t.Fatal(err)
	}
	for name, e := range map[string]Entry{
		"a directory by now":  {Path: "x", Disk: t.TempDir(), Kind: KindFile},
		"another file by now": {Path: "x", Disk: two, Kind: KindFile, Expected: listed},
	} {
		if err := w.Add(e); !errors.As(err, &src) || src.Stored {
			t.Errorf("%s: %v, want a SourceError for an entry that was not stored", name, err)
		}
	}

	_, err = w.writeRegular("locked.pst", &failingReader{0, errLocked}, 500_000, 0o644, stamp)
	if !errors.As(err, &src) || src.Stored || !errors.Is(err, errLocked) {
		t.Errorf("a file that cannot be read at all: %v, want a SourceError for an entry that was not stored", err)
	}

	const readable = 2*blockSize + 100
	_, err = w.writeRegular("half.pst", &failingReader{readable, errLocked}, 500_000, 0o644, stamp)
	if !errors.As(err, &src) || !src.Stored || !errors.Is(err, errLocked) {
		t.Errorf("a file that cannot be read to its end: %v, want a SourceError for an entry that was stored", err)
	}

	if _, err := w.writeRegular("fine.txt", strings.NewReader("fine"), 4, 0o644, stamp); err != nil {
		t.Fatalf("the next file: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}

	dest := t.TempDir()
	stats, err := Extract(context.Background(), &buf, ExtractOptions{Dest: dest})
	if err != nil {
		t.Fatalf("the archive does not read back: %v", err)
	}
	if stats.Files != 2 || len(w.Index()) != 2 {
		t.Errorf("%d files restored and %d in the index, want the two that were stored", stats.Files, len(w.Index()))
	}
	half, err := os.ReadFile(filepath.Join(dest, "half.pst"))
	if err != nil {
		t.Fatal(err)
	}
	if want := append(bytes.Repeat([]byte("x"), readable), make([]byte, 500_000-readable)...); !bytes.Equal(half, want) {
		t.Error("the half that could be read is not what was stored")
	}
	if got, _ := os.ReadFile(filepath.Join(dest, "fine.txt")); string(got) != "fine" {
		t.Errorf("the file after the unreadable ones came back as %q", got)
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("the disk is full") }

// Carrying on is for files that cannot be read, not for an archive that cannot
// be written.
func TestArchiveThatCannotBeWrittenIsNotASourceError(t *testing.T) {
	w := NewWriter(brokenWriter{})
	_, err := w.writeRegular("a.txt", strings.NewReader("content"), 7, 0o644, stamp)
	var src *SourceError
	if err == nil || errors.As(err, &src) {
		t.Errorf("error = %v, want one that is not about the source", err)
	}
}

// rewriter changes the file while its content passes through, the way a database
// does: in place, and without changing its size.
type rewriter struct {
	bytes.Buffer
	path string
	size int
	done bool
}

func (r *rewriter) Write(p []byte) (int, error) {
	if !r.done && r.Len() > r.size/4 {
		r.done = true
		f, err := os.OpenFile(r.path, os.O_WRONLY, 0)
		if err != nil {
			return 0, err
		}
		if _, err := f.WriteAt(bytes.Repeat([]byte("B"), r.size), 0); err != nil {
			return 0, err
		}
		if err := f.Close(); err != nil {
			return 0, err
		}
	}
	return r.Buffer.Write(p)
}

func TestChangeInPlaceWhileReadingIsWarnedAbout(t *testing.T) {
	const size = 2_000_000
	path := filepath.Join(t.TempDir(), "database")
	if err := os.WriteFile(path, bytes.Repeat([]byte("A"), size), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chtimes(path, stamp, stamp); err != nil {
		t.Fatal(err)
	}

	add := func(sink io.Writer) (warnings []string) {
		t.Helper()
		w := NewWriter(sink)
		w.OnWarning = func(_, msg string) { warnings = append(warnings, msg) }
		if err := w.Add(Entry{Path: "database", Disk: path, Kind: KindFile}); err != nil {
			t.Fatal(err)
		}
		return warnings
	}
	if got := add(io.Discard); len(got) != 0 {
		t.Errorf("a file nobody touched: %q", got)
	}
	sink := &rewriter{path: path, size: size}
	got := add(sink)
	if raw := sink.Bytes(); !bytes.Contains(raw, []byte("AAAA")) || !bytes.Contains(raw, []byte("BBBB")) {
		t.Fatal("the file was not caught in the middle, so this proves nothing")
	}
	if len(got) != 1 || !strings.Contains(got[0], "written to while being read") {
		t.Errorf("warnings = %q, want one saying that old and new may be mixed", got)
	}

	// A log file that grows says so, and nothing more: what is stored of it is
	// not a mixture.
	got = add(writerFunc(func(p []byte) (int, error) {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			return 0, err
		}
		defer f.Close()
		if _, err := f.WriteString("one more line\n"); err != nil {
			return 0, err
		}
		return len(p), nil
	}))
	if len(got) != 1 || !strings.Contains(got[0], "grew while being read") {
		t.Errorf("warnings = %q, want one saying that the file grew", got)
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

func TestWindowsFilesAreNotRecordedAsWorldWritable(t *testing.T) {
	for _, tc := range []struct{ goes, windows, elsewhere fs.FileMode }{
		{0o666, 0o644, 0o666},
		{0o444, 0o444, 0o444},
		{fs.ModeDir | 0o777, fs.ModeDir | 0o755, fs.ModeDir | 0o777},
		{0o600, 0o600, 0o600},
	} {
		if got := recordedMode(tc.goes, true); got != tc.windows {
			t.Errorf("on Windows %v is recorded as %v, want %v", tc.goes, got, tc.windows)
		}
		if got := recordedMode(tc.goes, false); got != tc.elsewhere {
			t.Errorf("elsewhere %v is recorded as %v, want %v", tc.goes, got, tc.elsewhere)
		}
	}

	path := filepath.Join(t.TempDir(), "f.txt")
	if err := os.WriteFile(path, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Dir(path))
	if err != nil {
		t.Fatal(err)
	}
	w := NewWriter(io.Discard)
	for _, e := range []Entry{{Path: "d", Kind: KindDir, Mode: info.Mode()}, {Path: "d/f.txt", Disk: path, Kind: KindFile}} {
		if err := w.Add(e); err != nil {
			t.Fatal(err)
		}
	}
	for _, e := range w.Index() {
		if e.Mode.Perm()&0o002 != 0 {
			t.Errorf("%s is recorded as %v, writable by everybody", e.Path, e.Mode)
		}
	}
}

// ---------------------------------------------------------------------------
// Giving it back

// 0000 is a mode like any other, and /etc/shadow has it on some systems.
func TestModeZeroIsNotTakenForMissing(t *testing.T) {
	dest := t.TempDir()
	var got []fs.FileMode
	if _, err := Extract(context.Background(), bytes.NewReader(tarOf(t, item{"etc/shadow", 0, "root:$6$…"})),
		ExtractOptions{Dest: dest, OnEntry: func(fi FileInfo) { got = append(got, fi.Mode) }}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != 0 {
		t.Errorf("restored with mode %v, want 0", got)
	}
	info, err := os.Stat(filepath.Join(dest, "etc", "shadow"))
	if err != nil {
		t.Fatal(err)
	}
	if want := fs.FileMode(0); runtime.GOOS != "windows" && info.Mode().Perm() != want {
		t.Errorf("on disk it is %v, want %v", info.Mode().Perm(), want)
	}
	os.Chmod(filepath.Join(dest, "etc", "shadow"), 0o600) // so that the test directory can be removed
}

// A directory is never more open than it was recorded, not even while it is
// being filled or after a restore that never got to its end. That goes for the
// parents of a file picked with --include as well, which used to be made 0755
// whatever they had been.
func TestDirectoriesAreNeverMoreOpenThanRecorded(t *testing.T) {
	data := tarOf(t,
		item{"home/", 0o755, ""},
		item{"home/private/", 0o700, ""},
		item{"home/private/keys/", 0o500, ""},
		item{"home/private/keys/id", 0o600, "secret"},
		item{"home/tmp/", 0o1777, ""},
		item{"unlisted/file", 0o644, "x"},
	)
	want := map[string]fs.FileMode{"home": 0o755, "private": 0o700, "keys": 0o500, "tmp": 0o777 | fs.ModeSticky}

	for name, include := range map[string]func(string) bool{
		"everything":        nil,
		"one file, by name": only("home/private/keys/id"),
	} {
		t.Run(name, func(t *testing.T) {
			created, final := map[string]fs.FileMode{}, map[string]fs.FileMode{}
			var order []string
			originalMake, originalChmod := makeDirectory, chmodDirectory
			t.Cleanup(func() { makeDirectory, chmodDirectory = originalMake, originalChmod })
			makeDirectory = func(path string, mode fs.FileMode) error {
				created[filepath.Base(path)] = mode
				return originalMake(path, mode)
			}
			chmodDirectory = func(path string, mode fs.FileMode) error {
				final[filepath.Base(path)] = mode
				order = append(order, filepath.Base(path))
				return nil
			}
			dest := t.TempDir()
			stats, err := Extract(context.Background(), bytes.NewReader(data), ExtractOptions{Dest: dest, Include: include})
			if err != nil || len(stats.MetadataIssues) != 0 {
				t.Fatalf("Extract: %+v, %v", stats, err)
			}
			for dir, mode := range created {
				if dir == "unlisted" {
					continue // nothing was recorded for this one
				}
				if open := mode.Perm() &^ (want[dir].Perm() | 0o700); open != 0 {
					t.Errorf("%s was created as %v, and is recorded as %v", dir, mode, want[dir])
				}
				if final[dir] != want[dir] {
					t.Errorf("%s ends up as %v, want %v", dir, final[dir], want[dir])
				}
			}
			// From the inside out, or a directory could take away the way to
			// the ones in it.
			if inner, outer := slices.Index(order, "keys"), slices.Index(order, "home"); inner > outer {
				t.Errorf("permissions were set in the order %q", order)
			}
			for _, dir := range []string{"home", "private", "keys"} {
				if _, ok := created[dir]; !ok {
					t.Errorf("%s was not created", dir)
				}
				if info, err := os.Stat(filepath.Join(dest, map[string]string{
					"home": "home", "private": "home/private", "keys": "home/private/keys"}[dir])); err != nil || !info.ModTime().Equal(stamp) {
					t.Errorf("%s did not get its recorded time back: %v", dir, err)
				}
			}
		})
	}
}

func TestStickyBitOfADirectorySurvives(t *testing.T) {
	var buf bytes.Buffer
	w := NewWriter(&buf)
	if err := w.Add(Entry{Path: "tmp", Kind: KindDir, Mode: fs.ModeDir | fs.ModeSticky | fs.ModeSetgid | 0o755, ModTime: stamp}); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	hdr, err := tar.NewReader(bytes.NewReader(buf.Bytes())).Next()
	if err != nil {
		t.Fatal(err)
	}
	if hdr.Mode != 0o1755 {
		t.Errorf("stored as %04o, want the sticky bit and not setgid: 1755", hdr.Mode)
	}
}

// interrupted delivers the first n bytes of an archive and then fails, as a
// damaged shard, a full disk or Ctrl-C would.
func interrupted(data []byte, n int) io.Reader {
	return io.MultiReader(bytes.NewReader(data[:n]), &failingReader{0, errors.New("shard 7 fails authentication")})
}

// A restore that fails in the middle of a file leaves the files before it, and
// of that one nothing: neither half of it under its real name, nor half of it
// where a good copy had been.
func TestFailedRestoreLeavesOnlyWholeFiles(t *testing.T) {
	big := strings.Repeat("new content ", 50_000)
	data := tarOf(t, item{"a.txt", 0o644, "first"}, item{"b.bin", 0o644, big}, item{"c.txt", 0o644, "never reached"})
	cut := bytes.Index(data, []byte("new content ")) + len(big)/2

	t.Run("into an empty directory", func(t *testing.T) {
		dest := t.TempDir()
		stats, err := Extract(context.Background(), interrupted(data, cut), ExtractOptions{Dest: dest})
		if err == nil || !strings.Contains(err.Error(), "shard 7") {
			t.Fatalf("error = %v, want the reason", err)
		}
		if stats.Files != 1 {
			t.Errorf("the stats count %d files, want the one that is complete", stats.Files)
		}
		entries, _ := os.ReadDir(dest)
		if len(entries) != 1 || entries[0].Name() != "a.txt" {
			t.Errorf("left behind: %v, want a.txt alone", entries)
		}
	})

	t.Run("over a good copy", func(t *testing.T) {
		dest := t.TempDir()
		for _, name := range []string{"a.txt", "b.bin", "c.txt"} {
			if err := os.WriteFile(filepath.Join(dest, name), []byte("good copy of "+name), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := Extract(context.Background(), interrupted(data, cut), ExtractOptions{Dest: dest, Overwrite: true}); err == nil {
			t.Fatal("the restore did not fail")
		}
		for name, want := range map[string]string{"a.txt": "first", "b.bin": "good copy of b.bin", "c.txt": "good copy of c.txt"} {
			if got, err := os.ReadFile(filepath.Join(dest, name)); err != nil || string(got) != want {
				t.Errorf("%s now holds %.40q (%v), want %q", name, got, err, want)
			}
		}
		if entries, _ := os.ReadDir(dest); len(entries) != 3 {
			t.Errorf("left behind: %v, want the three files", entries)
		}

		if _, err := Extract(context.Background(), bytes.NewReader(data), ExtractOptions{Dest: dest, Overwrite: true}); err != nil {
			t.Fatal(err)
		}
		if got, _ := os.ReadFile(filepath.Join(dest, "b.bin")); string(got) != big {
			t.Error("a restore that succeeds did not replace the file")
		}
		if entries, _ := os.ReadDir(dest); len(entries) != 3 {
			t.Errorf("after the restore that succeeded: %v", entries)
		}
	})
}

// Replacing a file means giving its name to a new one. A second name for the old
// one keeps the old content, where writing over it in place changed both.
func TestOverwriteReplacesTheFileAndNotItsContent(t *testing.T) {
	dest := t.TempDir()
	target, other := filepath.Join(dest, "a.txt"), filepath.Join(t.TempDir(), "elsewhere.txt")
	if err := os.WriteFile(target, []byte("old"), 0o444); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, other); err != nil {
		t.Skipf("hard links are not available here: %v", err)
	}
	if _, err := Extract(context.Background(), bytes.NewReader(tarOf(t, item{"a.txt", 0o644, "new"})), ExtractOptions{Dest: dest, Overwrite: true}); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(target); string(got) != "new" {
		t.Errorf("the restored file holds %q", got)
	}
	if got, _ := os.ReadFile(other); string(got) != "old" {
		t.Errorf("the other name of the old file holds %q", got)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm()&0o200 == 0 || !info.ModTime().Equal(stamp) {
		t.Errorf("it has the mode %v and the time %v, want those that were recorded", info.Mode().Perm(), info.ModTime())
	}
}

func TestOverwriteDoesNotTurnADirectoryIntoAFile(t *testing.T) {
	dest := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dest, "thing", "inside"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, overwrite := range []bool{false, true} {
		_, err := Extract(context.Background(), bytes.NewReader(tarOf(t, item{"thing", 0o644, "x"})), ExtractOptions{Dest: dest, Overwrite: overwrite})
		if err == nil || !strings.Contains(err.Error(), "move it out of the way") {
			t.Errorf("error = %v, want it to say what is in the way", err)
		}
	}
	if err := os.WriteFile(filepath.Join(dest, "taken"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	_, err := Extract(context.Background(), bytes.NewReader(tarOf(t, item{"taken/x", 0o644, "x"})), ExtractOptions{Dest: dest, Overwrite: true})
	if err == nil || !strings.Contains(err.Error(), "is in the way") {
		t.Errorf("error = %v, want it to say what is in the way", err)
	}
}

// Restoring twice over the same tree meets what was restored read-only the first
// time: directories that take no new files, and on Windows files that cannot be
// replaced. Neither is in the way, and both are read-only again afterwards – also
// when only something inside was asked for, and also after a failure.
func TestReadOnlyTreeCanBeRestoredOver(t *testing.T) {
	data := tarOf(t, item{"mod/", 0o555, ""}, item{"mod/file", 0o444, strings.Repeat("v2", 1000)})
	dest := t.TempDir()
	mod := filepath.Join(dest, "mod")
	t.Cleanup(func() { os.Chmod(mod, 0o755) })
	if _, err := Extract(context.Background(), bytes.NewReader(data), ExtractOptions{Dest: dest}); err != nil {
		t.Fatal(err)
	}
	cut := bytes.Index(data, []byte("v2v2")) + 100
	for name, run := range map[string]func() error{
		"everything": func() error {
			_, err := Extract(context.Background(), bytes.NewReader(data), ExtractOptions{Dest: dest, Overwrite: true})
			return err
		},
		"the file alone": func() error {
			_, err := Extract(context.Background(), bytes.NewReader(data), ExtractOptions{Dest: dest, Overwrite: true, Include: only("mod/file")})
			return err
		},
		"a restore that fails": func() error {
			if _, err := Extract(context.Background(), interrupted(data, cut), ExtractOptions{Dest: dest, Overwrite: true}); err == nil {
				return errors.New("it did not fail")
			}
			return nil
		},
	} {
		if err := run(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if info, err := os.Stat(mod); err != nil || info.Mode().Perm() != 0o555 {
			t.Errorf("%s: the directory is left as %v, %v", name, info.Mode().Perm(), err)
		} else if name == "everything" && !info.ModTime().Equal(stamp) {
			t.Errorf("a directory that was there before was asked for and keeps the time %v", info.ModTime())
		}
		file := filepath.Join(mod, "file")
		if got, err := os.ReadFile(file); err != nil || len(got) != 2000 {
			t.Errorf("%s: the file in it has %d bytes, %v", name, len(got), err)
		}
		if info, err := os.Stat(file); err != nil || info.Mode().Perm() != 0o444 {
			t.Errorf("%s: the file in it is left as %v, %v", name, info.Mode().Perm(), err)
		}
	}
}
