package backup

import (
	"context"
	"crypto/rand"
	"hash"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/patrickbergner/bond/internal/archive"
	"github.com/patrickbergner/bond/internal/config"
	"github.com/patrickbergner/bond/internal/container"
	"github.com/patrickbergner/bond/internal/crypto"
	"github.com/patrickbergner/bond/internal/sevenzip"
)

// The recovery data sits in the file being read, so a restore uses it. Stopping
// at the first damaged shard meant writing a repaired copy of the whole
// container before a single file could come back.
func TestRestoreRebuildsDamagedShardsFromTheRecoveryData(t *testing.T) {
	root, files := fixture(t)
	s := settings(t, 1)
	s.RecoveryPercent = 20
	created := createContainer(t, root, s, []container.KeySpec{{Secret: crypto.Passphrase(pass), KDF: fastKDF}})

	f, err := os.OpenFile(created.Path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	// Inside the first shard: the header, key slots and manifest stay intact.
	if _, err := f.WriteAt([]byte("tampered with"), 140_000); err != nil {
		t.Fatal(err)
	}
	f.Close()

	tool, err := sevenzip.Extract(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer tool.Close()
	r, err := container.Open(created.Path)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := r.Unlock(crypto.Passphrase(pass)); err != nil {
		t.Fatal(err)
	}

	dest := t.TempDir()
	if _, err := Restore(context.Background(), r, RestoreOptions{Dest: dest, Tool: tool}); err != nil {
		t.Fatalf("a restore the recovery data covers failed: %v", err)
	}
	compare(t, dest, "src", files)
	if r.RecoveredShards() == 0 {
		t.Error("the restore succeeded without reporting that it had to rebuild a shard")
	}
}

// A volume never splits a shard, so a shard larger than a volume's budget used
// to make every volume larger than the limit it was written under.
func TestVolumesStayUnderTheLimitWhateverTheShardSize(t *testing.T) {
	root, _ := fixture(t)
	noise := make([]byte, 3<<20)
	rand.Read(noise)
	if err := os.WriteFile(filepath.Join(root, "large.bin"), noise, 0o644); err != nil {
		t.Fatal(err)
	}

	for _, percent := range []int{0, 10} {
		s := settings(t, 0)
		s.RecoveryPercent = percent
		s.ShardBytes = 4 << 20
		s.MaxVolumeBytes = 1 << 20
		s.HashAlgorithm = config.HashNone
		created := createContainer(t, root, s, []container.KeySpec{{Secret: crypto.Passphrase(pass), KDF: fastKDF}})

		if len(created.VolumePaths) < 3 {
			t.Fatalf("recovery %d%%: %d volumes for more than 3 MiB under a 1 MiB limit", percent, len(created.VolumePaths))
		}
		for _, path := range created.VolumePaths {
			info, err := os.Stat(path)
			if err != nil {
				t.Fatal(err)
			}
			if info.Size() > s.MaxVolumeBytes {
				t.Errorf("recovery %d%%: %s is %d bytes, over the limit of %d", percent, filepath.Base(path), info.Size(), s.MaxVolumeBytes)
			}
		}
		restoreContainer(t, created.VolumePaths[0], t.TempDir(), crypto.Passphrase(pass))
	}
}

// A key change rewrites part of the first volume. Its checksum file has to
// follow, or the quick check reports an intact container as damaged – and it can
// only follow a file that it matched before.
func TestSidecarFollowsAChangeInPlace(t *testing.T) {
	root, _ := fixture(t)
	created := createContainer(t, root, settings(t, 0), []container.KeySpec{{Secret: crypto.Passphrase(pass), KDF: fastKDF}})

	sidecar, err := ReadSidecar(created.Path)
	if err != nil || sidecar == nil || sidecar.Path != created.SidecarPath {
		t.Fatalf("ReadSidecar = %+v, %v; want the one at %q", sidecar, err, created.SidecarPath)
	}
	// The digest comes out of the same reading that proves the payload untouched.
	hashed := func() hash.Hash {
		t.Helper()
		h := sidecar.NewHash()
		if _, err := container.PayloadDigest([]string{created.Path}, h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	if !sidecar.Matches(hashed()) {
		t.Fatal("a fresh container does not match its own checksum file")
	}

	f, err := os.OpenFile(created.Path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteAt([]byte{0xff}, 5000); err != nil {
		t.Fatal(err)
	}
	f.Close()
	changed := hashed()
	if sidecar.Matches(changed) {
		t.Fatal("the checksum file still matches a file that was changed")
	}
	if _, err := CheckSidecar(created.Path); err == nil {
		t.Fatal("CheckSidecar passes a file that was changed")
	}
	if err := sidecar.Replace(changed); err != nil {
		t.Fatal(err)
	}
	if _, err := CheckSidecar(created.Path); err != nil {
		t.Errorf("after the checksum file was replaced: %v", err)
	}

	// No checksum file, none invented.
	s := settings(t, 0)
	s.HashAlgorithm = config.HashNone
	bare := createContainer(t, root, s, []container.KeySpec{{Secret: crypto.Passphrase(pass), KDF: fastKDF}})
	if sidecar, err := ReadSidecar(bare.Path); err != nil || sidecar != nil {
		t.Errorf("ReadSidecar on a container without a checksum file = %+v, %v", sidecar, err)
	}
}

// An interrupted backup comes back through the ordinary failure path: nothing
// is published and nothing is left in the working directory.
func TestCancelledBackupLeavesNoPartial(t *testing.T) {
	root, _ := fixture(t)
	dir := t.TempDir()
	tool, err := sevenzip.Extract(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer tool.Close()

	// Cancelled in the middle of the run, with the compressor started and the
	// staging file open, which is where an interrupt usually lands.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	target := &config.Target{ID: "test", Sources: []config.Source{{Path: root}}}
	_, err = Create(ctx, CreateOptions{
		Target:     target,
		Settings:   settings(t, 1),
		Keys:       []container.KeySpec{{Secret: crypto.Passphrase(pass), KDF: fastKDF}},
		WorkDir:    filepath.Join(dir, "work"),
		OutputPath: filepath.Join(dir, "out", "test.bond"),
		Tool:       tool,
		OnEntry:    func(archive.Entry) { cancel() },
	})
	if err == nil {
		t.Fatal("a cancelled backup reported success")
	}
	for _, sub := range []string{"work", "out"} {
		left, _ := os.ReadDir(filepath.Join(dir, sub))
		if len(left) != 0 {
			t.Errorf("%s still holds %s after a cancelled backup", sub, left[0].Name())
		}
	}
}

// Whether two names are one file is for the filesystem to say, and each one has
// its own answer: Unicode's rules are not NTFS's. So nothing is asserted about a
// pair except that foldName and the disk agree about it.
func TestFoldNameAgreesWithTheFilesystem(t *testing.T) {
	dir := t.TempDir()
	oneFile := func(a, b string) bool {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, a), nil, 0o600); err != nil {
			t.Fatal(err)
		}
		defer os.Remove(filepath.Join(dir, a))
		_, err := os.Stat(filepath.Join(dir, b))
		return err == nil
	}
	if oneFile("probe", "PROBE") != namesCanCollide {
		t.Skip("the temporary directory is not on the kind of filesystem this system usually has")
	}
	for _, pair := range [][2]string{
		{"Report.TXT", "report.txt"},
		{"b.txt", "c.txt"},
		{"Hauptstraße", "Hauptstrasse"},
		{"Hauptstraße", "HAUPTSTRASSE"},
		{"STRAẞE", "straße"},
		{"ΌΣΟΣ", "όσος"},
		{"ΌΣΟΣ", "όσοσ"},
		{"Gr\u00fc\u00dfe", "GR\u00dc\u00dfE"},
		{"Gr\u00fcn", "Gru\u0308n"}, // one ü as one character and as two
		{"\u212a200", "k200"},       // the Kelvin sign
		{"\u2126", "\u03c9"},        // the ohm sign and a small omega
		{"\u0130stanbul", "istanbul"},
		{"\u01c4", "\u01c6"}, // Ǆ and ǆ
		{"𐐀", "𐐨"},           // a pair outside the first 65,536 characters
	} {
		if want, got := oneFile(pair[0], pair[1]), foldName(pair[0]) == foldName(pair[1]); got != want {
			t.Errorf("%+q and %+q: one file on this disk is %v, and foldName says %v", pair[0], pair[1], want, got)
		}
	}
}

// The rule for what counts, with the folding of a system that ignores case
// standing in, so that it is checked everywhere.
func TestCollisionsAreAboutWhatIsRestored(t *testing.T) {
	index := []archive.FileInfo{
		{Path: "src", Kind: archive.KindDir},
		{Path: "src/Report.txt"},
		{Path: "src/report.txt"},
		{Path: "Docs", Kind: archive.KindDir},
		{Path: "Docs/a.txt"},
		{Path: "docs", Kind: archive.KindDir},
		{Path: "docs/b.txt"},
	}
	pick := func(names ...string) func(string) bool {
		return func(p string) bool { return slices.Contains(names, p) }
	}
	for _, tc := range []struct {
		name    string
		include func(string) bool
		clash   bool
	}{
		{"everything", nil, true},
		{"one of the pair", pick("src/Report.txt"), false},
		{"the other one", pick("src/report.txt"), false},
		{"both", pick("src/Report.txt", "src/report.txt"), true},
		{"neither", pick("src", "Docs/a.txt"), false},
		{"files in two directories that become one", pick("Docs/a.txt", "docs/b.txt"), true},
	} {
		if err := collisions(index, tc.include, strings.ToLower); (err != nil) != tc.clash {
			t.Errorf("%s: %v, want a collision: %v", tc.name, err, tc.clash)
		}
	}
	if err := collisions([]archive.FileInfo{{Path: "caf\xe8"}, {Path: "caf\xe9"}}, nil, strings.ToLower); err != nil {
		t.Errorf("names that are not text are refused one by one, and not as a pair: %v", err)
	}
}
