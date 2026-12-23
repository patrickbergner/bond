package archive

import (
	"archive/tar"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/patrickbergner/bond/internal/fileuse"
)

// ExtractOptions govern a restore.
type ExtractOptions struct {
	// Dest is the lexical root for archive entry names. Existing filesystem
	// links or redirections below it retain their ordinary operating-system
	// semantics.
	Dest string

	// Include, when set, selects which entries to restore. Everything else is
	// skipped without being read.
	Include func(archivePath string) bool

	// Overwrite replaces files that already exist at the destination. Each one
	// is replaced as a whole, by a new file that takes its name once it is
	// complete, and never written over in place.
	Overwrite bool

	// OnEntry, if set, is called for each entry restored.
	OnEntry func(FileInfo)

	// OnArchiveEntry observes every validated tar header, including entries
	// excluded from a partial restore.
	OnArchiveEntry func(FileInfo) error

	// OnArchiveFile observes every file after its bytes have been read and
	// hashed, including files excluded from a partial restore.
	OnArchiveFile func(FileInfo) error

	// OnWarning reports an entry that was skipped for a reason worth naming.
	OnWarning func(path, msg string)
}

// ExtractStats summarises a restore.
type ExtractStats struct {
	Files          int
	Dirs           int
	Skipped        int
	Bytes          int64
	MetadataIssues []MetadataIssue
	ArchiveFiles   int
	ArchiveDirs    int
	ArchiveBytes   int64
}

// MetadataIssue records directory metadata that could not be restored after
// all content had been extracted.
type MetadataIssue struct {
	Path      string
	Operation string
	Err       error
}

// Variables make the directory operations available to deterministic tests: the
// two best-effort metadata ones to fail on purpose, and the creation to be
// watched on a system that has no permissions to look at afterwards. File
// metadata deliberately uses os directly because a file metadata failure must
// remain immediately fatal.
var (
	makeDirectory    = os.Mkdir
	chmodDirectory   = os.Chmod
	chtimesDirectory = os.Chtimes
)

// Extract writes a tar stream into opts.Dest.
//
// Every name is checked before anything is created, and any name that fails
// aborts the whole restore rather than being skipped: an archive containing a
// path that tries to escape is not a backup with one bad entry, it is a
// backup that cannot be trusted.
//
// When it returns an error, the entries counted in the stats are on disk and
// complete. The one it was working on is not there: a file that was cut off
// would sit under its real name looking like all the others.
func Extract(ctx context.Context, r io.Reader, opts ExtractOptions) (stats ExtractStats, err error) {
	dest, err := filepath.Abs(opts.Dest)
	if err != nil {
		return stats, err
	}
	if err := os.MkdirAll(dest, 0o755); err != nil {
		return stats, err
	}

	dirs := newDirTree()
	defer func() {
		if err != nil {
			dirs.giveBack()
		}
	}()

	tr := tar.NewReader(r)
	for {
		if err := ctx.Err(); err != nil {
			return stats, err
		}
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return stats, fmt.Errorf("reading the archive: %w", err)
		}

		name := hdr.Name
		clean := trimSlash(name)

		target, err := SafeJoin(dest, name)
		if err != nil {
			return stats, fmt.Errorf("refusing to restore %q: %w", clean, err)
		}

		var archived FileInfo
		switch hdr.Typeflag {
		case tar.TypeDir:
			archived = FileInfo{Path: clean, Kind: KindDir, Mode: hdr.FileInfo().Mode(), ModTime: hdr.ModTime}
			stats.ArchiveDirs++
			// Also of one that is not going to be restored: something inside it
			// may be, and then it is created after all.
			dirs.record(archived)
		case tar.TypeReg:
			archived = FileInfo{Path: clean, Kind: KindFile, Size: hdr.Size, Mode: hdr.FileInfo().Mode(), ModTime: hdr.ModTime}
			stats.ArchiveFiles++
			stats.ArchiveBytes += hdr.Size
		default:
			return stats, fmt.Errorf("refusing to restore %q: unsupported entry type %q", clean, hdr.Typeflag)
		}
		if opts.OnArchiveEntry != nil {
			if err := opts.OnArchiveEntry(archived); err != nil {
				return stats, err
			}
		}

		if opts.Include != nil && !opts.Include(clean) {
			stats.Skipped++
			if hdr.Typeflag == tar.TypeReg {
				digest := sha256.New()
				n, err := io.Copy(digest, tr)
				if err != nil {
					return stats, fmt.Errorf("reading excluded file %q: %w", clean, err)
				}
				archived.Size = n
				archived.SHA256 = hex.EncodeToString(digest.Sum(nil))
				if opts.OnArchiveFile != nil {
					if err := opts.OnArchiveFile(archived); err != nil {
						return stats, err
					}
				}
			}
			continue
		}

		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := dirs.restore(target, clean); err != nil {
				return stats, err
			}
			stats.Dirs++
			opts.entry(FileInfo{Path: clean, Kind: KindDir, Mode: hdr.FileInfo().Mode(), ModTime: hdr.ModTime})

		case tar.TypeReg:
			if err := dirs.ensureParent(target, clean); err != nil {
				return stats, err
			}
			info, err := writeFile(target, tr, hdr, opts)
			if err != nil {
				return stats, err
			}
			info.Path = clean
			if opts.OnArchiveFile != nil {
				if err := opts.OnArchiveFile(info); err != nil {
					return stats, err
				}
			}
			stats.Files++
			stats.Bytes += info.Size
			opts.entry(info)

		}
	}

	for _, issue := range dirs.finish() {
		stats.MetadataIssues = append(stats.MetadataIssues, issue)
		opts.warn(issue.Path, "directory "+issue.Operation+" were not restored: "+issue.Err.Error())
	}
	return stats, nil
}

// replaceFile gives the name of an existing file to the one at written.
//
// Windows refuses that while the existing one is marked read-only. Restoring a
// read-only file leaves exactly such a mark, and restoring over the same tree a
// second time stopped at the first of them. The mark is taken off for the
// moment of the move, and put back if the old file has to stay after all.
func replaceFile(written, target string) error {
	if info, err := os.Lstat(target); onWindows && err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o200 == 0 {
		if os.Chmod(target, 0o600) == nil {
			defer func() {
				if _, err := os.Lstat(written); err == nil {
					_ = os.Chmod(target, info.Mode().Perm())
				}
			}()
		}
	}
	return fileuse.Retry(func() error { return os.Rename(written, target) })
}

func writeFile(target string, r io.Reader, hdr *tar.Header, opts ExtractOptions) (_ FileInfo, err error) {
	// Written with permissions that always allow the write itself; the
	// recorded mode is applied once the content is in place, so a read-only
	// file restores read-only without blocking its own restore.
	f, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		// Asked first, because allowing to overwrite does not help here, and
		// because Windows does not call this one "already exists".
		if info, statErr := os.Lstat(target); statErr == nil && info.IsDir() {
			return FileInfo{}, fmt.Errorf("%s is a directory, and the backup holds a file of that name; move it out of the way first", target)
		}
	}
	replacing := false
	if errors.Is(err, fs.ErrExist) {
		if !opts.Overwrite {
			return FileInfo{}, fmt.Errorf("%s already exists; restore into an empty directory or allow overwriting", target)
		}
		// Not opened and truncated: from that moment until the last byte has been
		// written there is no good copy of the file, and a damaged shard or a
		// full disk in between leaves it that way. The new content is
		// written beside the old one, under a name short enough for any file
		// system, and takes its place when it is complete.
		replacing = true
		f, err = os.CreateTemp(filepath.Dir(target), ".bond-restore-*")
	}
	if err != nil {
		return FileInfo{}, err
	}
	written := f.Name()
	defer func() {
		if err != nil {
			os.Remove(written)
		}
	}()

	digest := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, digest), r)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return FileInfo{}, fmt.Errorf("%s: %w", hdr.Name, err)
	}

	// The mode is applied as it was recorded, 0000 included. That is how some
	// systems ship /etc/shadow, for root alone to read; taken for "none was
	// recorded" it came back as 0644, with every password hash in it.
	mode := hdr.FileInfo().Mode().Perm()
	if err := os.Chmod(written, mode); err != nil {
		return FileInfo{}, err
	}
	if !hdr.ModTime.IsZero() {
		if err := os.Chtimes(written, hdr.ModTime, hdr.ModTime); err != nil {
			return FileInfo{}, err
		}
	}
	if replacing {
		if err := replaceFile(written, target); err != nil {
			return FileInfo{}, err
		}
	}

	return FileInfo{
		Kind:    KindFile,
		Size:    n,
		Mode:    mode,
		ModTime: hdr.ModTime,
		SHA256:  hex.EncodeToString(digest.Sum(nil)),
	}, nil
}

func (o ExtractOptions) entry(info FileInfo) {
	if o.OnEntry != nil {
		o.OnEntry(info)
	}
}

func (o ExtractOptions) warn(path, msg string) {
	if o.OnWarning != nil {
		o.OnWarning(path, msg)
	}
}

func trimSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}
