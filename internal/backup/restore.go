package backup

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/patrickbergner/bond/internal/archive"
	"github.com/patrickbergner/bond/internal/container"
	"github.com/patrickbergner/bond/internal/sevenzip"
)

// RestoreOptions describe one restore.
type RestoreOptions struct {
	Dest string

	Include   func(archivePath string) bool
	Overwrite bool
	Tool      *sevenzip.Tool

	OnEntry   func(archive.FileInfo)
	OnWarning func(path, msg string)
}

// RestoreResult reports what came back.
type RestoreResult struct {
	Stats    archive.ExtractStats
	Elapsed  time.Duration
	Verified int
	Mismatch []string
}

// ErrIncompleteRestore identifies a restore whose file data completed but
// whose directory metadata could not be reproduced exactly.
var ErrIncompleteRestore = errors.New("restore completed with metadata omissions")

type IncompleteRestoreError struct {
	Issues []archive.MetadataIssue
}

func (e *IncompleteRestoreError) Error() string {
	return fmt.Sprintf("%d directory metadata operations failed; restored data is present but the restore is incomplete", len(e.Issues))
}

func (e *IncompleteRestoreError) Unwrap() error { return ErrIncompleteRestore }

// Restore writes a container's contents to disk.
//
// The order is the reverse of Create and just as strict: every shard is
// authenticated as it is read, so nothing that failed its tag ever reaches the
// decompressor, and every archive name is checked before a single file is
// created.
//
// Once anything may have been written the result comes back along with the
// error, saying how much is on disk. The stream's digest, and what follows its
// end, can only be checked when all of it has been read, so an error from there
// is about files that have already been restored.
func Restore(ctx context.Context, r *container.Reader, opts RestoreOptions) (*RestoreResult, error) {
	started := time.Now()
	if !r.Unlocked() {
		return nil, fmt.Errorf("the container is locked")
	}

	if opts.Dest == "" {
		return nil, fmt.Errorf("no destination was given")
	}

	// Before anything is started that would have to be stopped again.
	if err := checkNameCollisions(r.Manifest().Index, opts.Include); err != nil {
		return nil, err
	}

	stream, err := r.Stream()
	if err != nil {
		return nil, err
	}

	// The stream is the slow end of a restore, so it is where an interrupt is
	// noticed.
	var source io.Reader = &contextReader{ctx: ctx, r: stream}
	stream = source
	var closer io.Closer
	switch r.Manifest().Compression.Format {
	case "xz":
		if opts.Tool == nil {
			return nil, fmt.Errorf("this container is compressed but no 7-Zip is available")
		}
		decompressor, err := opts.Tool.XZReader(ctx, stream)
		if err != nil {
			return nil, err
		}
		source, closer = decompressor, decompressor
	case "none":
		// The authenticated manifest says the stream is raw tar.
	default:
		return nil, fmt.Errorf("unsupported compression format %q", r.Manifest().Compression.Format)
	}

	// Digests recorded at backup time are checked against what lands on disk,
	// which turns a restore into a verification of the same data path.
	want := make(map[string]string)
	for _, f := range r.Manifest().Index {
		if f.SHA256 != "" {
			want[f.Path] = f.SHA256
		}
	}

	result := &RestoreResult{}
	indexPosition := 0
	stats, err := archive.Extract(ctx, source, archive.ExtractOptions{
		Dest:      opts.Dest,
		Include:   opts.Include,
		Overwrite: opts.Overwrite,
		OnWarning: opts.OnWarning,
		OnArchiveEntry: func(actual archive.FileInfo) error {
			if !r.Manifest().IndexStored {
				return nil
			}
			if indexPosition >= len(r.Manifest().Index) {
				return fmt.Errorf("archive contains unexpected entry %q beyond the manifest index", actual.Path)
			}
			expected := r.Manifest().Index[indexPosition]
			indexPosition++
			if actual.Path != expected.Path || actual.Kind != expected.Kind || actual.Size != expected.Size ||
				actual.Mode.Perm() != expected.Mode.Perm() || !actual.ModTime.Equal(expected.ModTime) {
				return fmt.Errorf("archive entry %q does not match manifest index entry %q", actual.Path, expected.Path)
			}
			return nil
		},
		// Every file in the stream is hashed, including the ones a partial
		// restore excludes: a container is one sealed object and checking only
		// the slice asked for would leave the rest unexamined. A mismatch
		// anywhere is worth reporting.
		//
		// Verified counts only what was written, though. It is printed as
		// "N files match the digests recorded at backup time", and a file that
		// was never restored has nothing on disk to match.
		OnArchiveFile: func(fi archive.FileInfo) error {
			expected, ok := want[fi.Path]
			if !ok {
				return nil
			}
			if expected != fi.SHA256 {
				result.Mismatch = append(result.Mismatch, fi.Path)
				return nil
			}
			if opts.Include == nil || opts.Include(fi.Path) {
				result.Verified++
			}
			return nil
		},
		OnEntry: func(fi archive.FileInfo) {
			if opts.OnEntry != nil {
				opts.OnEntry(fi)
			}
		},
	})
	result.Stats = stats
	result.Elapsed = time.Since(started)
	if err != nil {
		if closer != nil {
			closer.Close()
		}
		return result, err
	}
	if closer != nil {
		if err := closer.Close(); err != nil {
			return result, fmt.Errorf("the compressed stream did not end cleanly: %w", err)
		}
	}
	// A tar reader stops at the archive's end marker and a decompressor at the
	// end of its stream; neither asks for what follows. What follows is the
	// container's padding, and it is read here so that the restore has
	// authenticated every shard, not only the ones that carried data. It is also
	// what makes the reader compare the stream with its digest.
	if _, err := io.Copy(io.Discard, stream); err != nil {
		return result, fmt.Errorf("the files were written, and then the container turned out not to be sound to its end: %w", err)
	}
	result.Elapsed = time.Since(started)
	if r.Manifest().IndexStored && indexPosition != len(r.Manifest().Index) {
		return result, fmt.Errorf("archive ended after %d entries, manifest index records %d", indexPosition, len(r.Manifest().Index))
	}
	if !r.Manifest().IndexStored && (stats.ArchiveFiles != r.Manifest().Files || stats.ArchiveDirs != r.Manifest().Dirs || stats.ArchiveBytes != r.Manifest().Bytes) {
		return result, fmt.Errorf("archive totals are %d files, %d directories and %d bytes; manifest records %d, %d and %d",
			stats.ArchiveFiles, stats.ArchiveDirs, stats.ArchiveBytes,
			r.Manifest().Files, r.Manifest().Dirs, r.Manifest().Bytes)
	}
	if len(result.Mismatch) > 0 {
		return result, fmt.Errorf("%d restored files do not match the digests recorded when they were backed up: %s",
			len(result.Mismatch), strings.Join(truncate(result.Mismatch, 5), ", "))
	}
	if len(stats.MetadataIssues) > 0 {
		return result, &IncompleteRestoreError{Issues: stats.MetadataIssues}
	}
	return result, nil
}

func truncate(s []string, n int) []string {
	if len(s) <= n {
		return s
	}
	return append(s[:n:n], "…")
}

// ListEntries returns the file index recorded in the manifest.
//
// It answers from a few hundred kilobytes of metadata rather than by
// decompressing the payload, which is the reason the index is stored at all.
func ListEntries(r *container.Reader) ([]archive.FileInfo, error) {
	if !r.Unlocked() {
		return nil, fmt.Errorf("the container is locked")
	}
	m := r.Manifest()
	if !m.IndexStored {
		return nil, fmt.Errorf("this container was written without a file index (storeFileIndex was off); restore it to see what is inside")
	}
	return m.Index, nil
}
