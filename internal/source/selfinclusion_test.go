package source

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/patrickbergner/bond/internal/config"
)

func specFor(t *testing.T, s config.Source) Spec {
	t.Helper()
	specs, _, err := Prepare(&config.Target{ID: "t", Sources: []config.Source{s}})
	if err != nil {
		t.Fatal(err)
	}
	return specs[0]
}

func TestReachesFollowsTheFiltersToADirectory(t *testing.T) {
	root := tree(t) // conf, conf/management, conf/security, lib, empty
	for _, tc := range []struct {
		name   string
		source config.Source
		dir    string
		rel    string
		ok     bool
	}{
		{"inside", config.Source{}, "empty", "empty", true},
		{"inside, not created yet", config.Source{}, "backups/2026/new", "backups/2026/new", true},
		{"the source itself", config.Source{}, ".", "", true},
		{"beside it", config.Source{}, "../tools-backup", "", false},
		{"above it", config.Source{}, "..", "", false},
		{"excluded", config.Source{ExcludedPaths: []string{"empty"}}, "empty", "", false},
		{"below an excluded one", config.Source{ExcludedPaths: []string{"conf"}}, "conf/management", "", false},
		{"excluded by name", config.Source{ExcludedDirectoryNames: []string{"management"}}, "conf/management/x", "", false},
		{"not included", config.Source{IncludedPaths: []string{"lib"}}, "conf/management", "", false},
		{"included", config.Source{IncludedPaths: []string{"conf"}}, "conf/management", "conf/management", true},
	} {
		tc.source.Path = root
		rel, ok := specFor(t, tc.source).Reaches(filepath.Join(root, filepath.FromSlash(tc.dir)))
		if ok != tc.ok || (ok && rel != tc.rel) {
			t.Errorf("%s: Reaches = %q, %v; want %q, %v", tc.name, rel, ok, tc.rel, tc.ok)
		}
	}
}

// The message has to end the matter: it names the directory, and the line to add.
func TestSelfInclusionIsExplained(t *testing.T) {
	root := tree(t)
	specs := []Spec{specFor(t, config.Source{Path: root})}
	outside := t.TempDir()

	if err := CheckWriteDirs(specs, []WriteDir{{What: "output", Path: outside}, {What: "work", Path: filepath.Join(outside, "work")}}); err != nil {
		t.Errorf("directories elsewhere: %v", err)
	}
	err := CheckWriteDirs(specs, []WriteDir{{What: "output", Path: filepath.Join(root, "backups")}})
	if err == nil || !strings.Contains(err.Error(), `"excludedPaths": [ "backups" ]`) || !strings.Contains(err.Error(), "output directory") {
		t.Errorf("error = %v, want the directory and the exclusion that settles it", err)
	}
	err = CheckWriteDirs(specs, []WriteDir{{What: "output", Path: filepath.Join(root, "backups")}, {What: "work", Path: filepath.Join(root, "tmp")}})
	if err == nil || !strings.Contains(err.Error(), `"backups"`) || !strings.Contains(err.Error(), `"tmp"`) {
		t.Errorf("error = %v, want both directories named at once", err)
	}
	// A new directory every day: leaving out today's is no advice for tomorrow.
	err = CheckWriteDirs(specs, []WriteDir{{What: "output", Path: filepath.Join(root, "backups", "2026-12-23"), Fixed: filepath.Join(root, "backups")}})
	if err == nil || !strings.Contains(err.Error(), `"excludedPaths": [ "backups" ]`) {
		t.Errorf("error = %v, want it to exclude the part that stays the same", err)
	}
	// Where the only thing to exclude would be the source, there is no such advice.
	for _, dir := range []WriteDir{{What: "work", Path: root}, {What: "output", Path: filepath.Join(root, "2026-12-23"), Fixed: root}} {
		if err := CheckWriteDirs(specs, []WriteDir{dir}); err == nil || strings.Contains(err.Error(), "excludedPaths") {
			t.Errorf("%+v: error = %v, want a refusal without that advice", dir, err)
		}
	}
	if err := CheckWriteDirs(specs, []WriteDir{{What: "work", Path: root}}); err == nil || !strings.Contains(err.Error(), "is a source itself") {
		t.Errorf("error = %v, want it to say that the directory is the source", err)
	}
}

// The same directory by way of a link, as macOS has one in /tmp.
func TestReachesLooksThroughLinks(t *testing.T) {
	root := tree(t)
	alias := filepath.Join(t.TempDir(), "alias")
	if err := os.Symlink(root, alias); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}
	if rel, ok := specFor(t, config.Source{Path: root}).Reaches(filepath.Join(alias, "backups", "new")); !ok || rel != "backups/new" {
		t.Errorf("Reaches = %q, %v; want the directory found behind the link", rel, ok)
	}
}

// A link can lead into the output directory from a place no name gives away. The
// walk notices when it gets there.
func TestWalkStopsAtADirectoryItWritesTo(t *testing.T) {
	root := tree(t)
	parent := t.TempDir()
	output := filepath.Join(parent, "bond-output")
	if err := os.Mkdir(output, 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "shortcut")
	if runtime.GOOS == "windows" {
		if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, parent).CombinedOutput(); err != nil {
			t.Skipf("cannot create a junction here: %v: %s", err, out)
		}
	} else if err := os.Symlink(parent, link); err != nil {
		t.Skipf("symlinks are not available here: %v", err)
	}

	// What is written to can be the source itself, too.
	var self *SelfInclusionError
	w := &Walker{WritesTo: []WriteDir{{What: "work", Path: root}}}
	if _, err := w.Walk([]Spec{specFor(t, config.Source{Path: root})}, func(Entry) error { return nil }); !errors.As(err, &self) || self.Rel != "" {
		t.Errorf("a walk of the work directory gave %v, want it stopped at once", err)
	}

	walkWith := func(follow bool, s config.Source) error {
		s.Path = root
		w := &Walker{FollowSymlinks: follow, WritesTo: []WriteDir{{What: "work", Path: filepath.Join(parent, "not-there")}, {What: "output", Path: output}}}
		_, err := w.Walk([]Spec{specFor(t, s)}, func(Entry) error { return nil })
		return err
	}
	if err := walkWith(true, config.Source{}); !errors.As(err, &self) || self.Rel != "shortcut/bond-output" || self.Dir.What != "output" {
		t.Errorf("the walk through the link gave %v, want it stopped at shortcut/bond-output", err)
	}
	if err := walkWith(false, config.Source{}); err != nil {
		t.Errorf("links are not followed, and still: %v", err)
	}
	if err := walkWith(true, config.Source{ExcludedPaths: []string{"shortcut"}}); err != nil {
		t.Errorf("the link is excluded, and still: %v", err)
	}
}

// What could not be stored is not in the backup, and the stats describe the
// backup.
func TestWalkDoesNotCountWhatWasSkipped(t *testing.T) {
	root := tree(t)
	target := &config.Target{ID: "t", Sources: []config.Source{{Path: root}, {Path: filepath.Join(filepath.Dir(root), "single.txt")}}}
	if err := os.WriteFile(target.Sources[1].Path, []byte("123"), 0o644); err != nil {
		t.Fatal(err)
	}
	specs, _, err := Prepare(target)
	if err != nil {
		t.Fatal(err)
	}
	all, err := (&Walker{}).Walk(specs, func(Entry) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	some, err := (&Walker{}).Walk(specs, func(e Entry) error {
		if e.Rel == "lib/native.so" || e.Rel == "" && e.Kind == KindFile {
			return ErrSkipped
		}
		return nil
	})
	if err != nil {
		t.Fatalf("a skipped entry ended the walk: %v", err)
	}
	if some.Files != all.Files-2 || some.Bytes != all.Bytes-int64(len("binary")+3) || some.Dirs != all.Dirs {
		t.Errorf("counted %+v with two files skipped, and %+v with none", some, all)
	}
}
