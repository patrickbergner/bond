package container

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/patrickbergner/bond/internal/crypto"
	"github.com/patrickbergner/bond/internal/format"
)

func filesIn(t *testing.T, dir string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]string, len(entries))
	for _, e := range entries {
		data, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		out[e.Name()] = string(data)
	}
	return out
}

// After a crash the only copy of a backup can be the one still called ".partial",
// and "repair backup.bond.partial --out backup.bond" is what anybody would type.
// The repair assembles its copy under exactly that name, and deletes what is
// there first. More volumes than a reader holds open, because it was the ones it
// had closed that were lost.
func TestRepairNeverDeletesWhatItReads(t *testing.T) {
	base, _ := splitOf(t, maxOpenVolumes+4, nil)
	dir := t.TempDir()
	for i := range maxOpenVolumes + 4 {
		if err := copyFile(base+VolumeSuffix(i), filepath.Join(dir, "backup.bond.partial"+VolumeSuffix(i))); err != nil {
			t.Fatal(err)
		}
	}
	corrupt(t, filepath.Join(dir, "backup.bond.partial.002"), 100, 4) // something to repair
	before := filesIn(t, dir)

	r := openUnlocked(t, filepath.Join(dir, "backup.bond.partial"))
	report, err := r.Verify(nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = Repair(context.Background(), r, filepath.Join(dir, "backup.bond"), report, nil)
	if err == nil || !strings.Contains(err.Error(), "is the container being read") {
		t.Errorf("Repair = %v, want a refusal that says why", err)
	}
	r.Close()
	after := filesIn(t, dir)
	for name, content := range before {
		if after[name] != content {
			t.Errorf("%s was %d bytes and is %d now", name, len(content), len(after[name]))
		}
	}
	if len(after) != len(before) {
		t.Errorf("the refused repair changed the number of files from %d to %d", len(before), len(after))
	}
}

func TestCheckStagingTellsAClashFromANeighbour(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	put := func(dir, name string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	staging := filepath.Join(dir, "a.bond.partial")

	for _, source := range []string{
		put(dir, "a.bond"),
		put(dir, "a.bond.partial.old"),
		put(dir, "aa.bond.partial"),
		put(dir, "a.bond.partial.old.001"),
		put(elsewhere, "a.bond.partial"),
	} {
		if err := CheckStaging(staging, []string{source}); err != nil {
			t.Errorf("%s would not be touched, and was refused: %v", source, err)
		}
	}
	if err := CheckStaging(filepath.Join(dir, "no", "such", "a.bond.partial"), []string{staging}); err != nil {
		t.Errorf("a staging directory that does not exist yet holds nothing to delete: %v", err)
	}

	clashes := []string{put(dir, "a.bond.partial.017"), put(dir, "a.bond.partial")}
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		clashes = append(clashes, filepath.Join(dir, "A.Bond.PARTIAL"), filepath.Join(dir, "A.Bond.PARTIAL.017"))
	}
	// Under another name altogether, as a symlink or an 8.3 short name gives it.
	alias := filepath.Join(elsewhere, "alias")
	if err := os.Link(staging, alias); err != nil {
		t.Logf("without a hard link: %v", err)
	} else {
		clashes = append(clashes, alias)
	}
	for _, source := range clashes {
		if err := CheckStaging(staging, []string{put(elsewhere, "first.001"), source}); err == nil {
			t.Errorf("%s would have been deleted, and was accepted", source)
		}
	}
}

// Device numbers cannot answer whether a file can be moved: two bind mounts of
// one disk have the same one and refuse the rename. So a file is moved, by the
// same call that will publish the container, before any work is done.
func TestPreflightMovesAFile(t *testing.T) {
	dir := t.TempDir()
	work, out := filepath.Join(dir, "work"), filepath.Join(dir, "out")
	if err := ValidatePublication(work, filepath.Join(out, "x.bond")); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{work, out} {
		if left := filesIn(t, d); len(left) != 0 {
			t.Errorf("the preflight left %v in %s", left, d)
		}
	}

	// One directory under two names is as good as one.
	alias := filepath.Join(dir, "alias")
	if runtime.GOOS == "windows" {
		if msg, err := exec.Command("cmd", "/c", "mklink", "/J", alias, out).CombinedOutput(); err != nil {
			t.Skipf("cannot create a junction here: %v: %s", err, msg)
		}
	} else if err := os.Symlink(out, alias); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	if err := ValidatePublication(alias, filepath.Join(out, "x.bond")); err != nil {
		t.Errorf("the work directory is the output directory by another name: %v", err)
	}
	if left := filesIn(t, out); len(left) != 0 {
		t.Errorf("the preflight left %v behind", left)
	}

	original := moveNoReplace
	t.Cleanup(func() { moveNoReplace = original })
	var tried []string
	moveNoReplace = func(from, to string) error {
		tried = append(tried, filepath.Dir(from)+" -> "+filepath.Dir(to))
		return errors.New("invalid cross-device link")
	}
	err := ValidatePublication(work, filepath.Join(out, "x.bond"))
	if err == nil || !strings.Contains(err.Error(), "cross-device") || !strings.Contains(err.Error(), "Docker") {
		t.Errorf("error = %v, want the reason and what to do about it", err)
	}
	if len(tried) != 1 || tried[0] != work+" -> "+out {
		t.Errorf("moves tried: %q, want one from %s to %s", tried, work, out)
	}
	if left := filesIn(t, work); len(left) != 0 {
		t.Errorf("a refused preflight left %v behind", left)
	}
}

// A repair whose copy passed every check and could not be renamed at the end has
// done its work. The copy stays, and the message says where.
func TestFinishedRepairIsKeptWhenItCannotBePublished(t *testing.T) {
	path := build(t, []byte("worth keeping"), Options{ShardSize: 8192})
	corrupt(t, path, 100, 4)
	r := openUnlocked(t, path)
	report, err := r.Verify(nil)
	if err != nil {
		t.Fatal(err)
	}

	original := moveNoReplace
	t.Cleanup(func() { moveNoReplace = original })
	moveNoReplace = func(string, string) error { return errors.New("the disk went away") }
	dst := filepath.Join(t.TempDir(), "fixed.bond")
	_, err = Repair(context.Background(), r, dst, report, nil)
	moveNoReplace = original
	if err == nil || !strings.Contains(err.Error(), "the disk went away") || !strings.Contains(err.Error(), dst+StagingSuffix) {
		t.Fatalf("error = %v, want the cause and the place of the finished copy", err)
	}
	if n := openUnlocked(t, dst+StagingSuffix).Notices(); len(n) != 0 {
		t.Errorf("the copy that was kept is not whole: %q", n)
	}
}

func TestKeptInStagingNamesOnlyWhatIsThere(t *testing.T) {
	dir := t.TempDir()
	staged := []string{}
	for i := range 3 {
		staged = append(staged, filepath.Join(dir, "x.bond"+StagingSuffix+VolumeSuffix(i)))
	}
	cause := errors.New("no")
	if err := KeptInStaging(cause, staged, "x.bond"); !errors.Is(err, cause) || strings.Contains(err.Error(), "kept") {
		t.Errorf("nothing was kept, and the message is %v", err)
	}
	for _, path := range staged[:2] {
		if err := os.WriteFile(path, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := KeptInStaging(cause, staged, "x.bond"); !errors.Is(err, cause) || !strings.Contains(err.Error(), "2 files") {
		t.Errorf("two of three files are there, and the message is %v", err)
	}
}

// A leftover that nobody is reading is what createStaging deletes it for: a run
// that crashed must not stand in the way of the next one.
func TestOccupiedStagingNameOfAnotherRunIsStillReplaced(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.bond"+StagingSuffix)
	if err := os.WriteFile(path, []byte("left over from a run that crashed"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := Create(path, Options{ShardSize: 8192, Keys: []KeySpec{{Secret: crypto.Passphrase(testPass), KDF: fastKDF}}})
	if err != nil {
		t.Fatalf("a leftover of an earlier run blocked this one: %v", err)
	}
	defer w.Destroy()
	if err := w.Finish(&format.Manifest{}); err != nil {
		t.Fatal(err)
	}
	openUnlocked(t, path)
}
