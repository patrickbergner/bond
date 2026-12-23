package archive

import (
	"archive/tar"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"
	"time"
)

// Writer streams entries into a tar. Nothing is buffered: the bytes go
// straight through to whatever the tar was opened on, which in a backup is the
// xz encoder and then the container.
type Writer struct {
	tw    *tar.Writer
	index []FileInfo
	bytes int64
	buf   []byte // one block of file content, kept from file to file

	// OnWarning reports something worth telling the operator that is not bad
	// enough to abandon the backup, such as a file that changed while it was
	// being read.
	OnWarning func(path string, msg string)
}

// NewWriter starts a tar stream on w.
func NewWriter(w io.Writer) *Writer {
	return &Writer{tw: tar.NewWriter(w)}
}

// Index is what was stored, in the order it was written.
func (w *Writer) Index() []FileInfo { return w.index }

// Bytes is the total file content written, excluding tar overhead.
func (w *Writer) Bytes() int64 { return w.bytes }

// SourceError is a file that could not be read, as opposed to an archive that
// could not be written.
//
// The two used to come back as the same bare error, so a run told to carry on
// past unreadable files stopped at one that opened and could not be read – a
// mailbox another program holds a lock on – and at one that had been deleted
// since the directory was listed. After a SourceError the archive is in order
// and the next entry can follow. Any other error from Add is about the archive
// itself, and there is no carrying on from that.
type SourceError struct {
	Path string // in the archive
	Err  error

	// Stored is set when reading failed partway. The entry's header, with its
	// size, was already in the stream by then, so the entry is there: what could
	// be read, and zeros for the rest.
	Stored bool
}

func (e *SourceError) Error() string { return e.Path + ": " + e.Err.Error() }
func (e *SourceError) Unwrap() error { return e.Err }

// recordedMode is what the archive says about an entry's permissions.
//
// Windows has none. Go makes up 0666 for a file there and 0777 for a directory,
// less the write bits for a read-only one, and stored like that a restore on
// Linux or macOS handed every file to every account on the machine. What is
// recorded instead is what those systems would give a new file.
func recordedMode(mode fs.FileMode, windows bool) fs.FileMode {
	if windows {
		return mode &^ 0o022
	}
	return mode
}

const onWindows = runtime.GOOS == "windows"

// Add stores one entry. An error that is a *SourceError concerns that entry
// alone.
func (w *Writer) Add(e Entry) error {
	switch e.Kind {
	case KindDir:
		return w.addDir(e)
	default:
		return w.addFile(e)
	}
}

func (w *Writer) addDir(e Entry) error {
	mode := recordedMode(e.Mode, onWindows)
	hdr := &tar.Header{
		Typeflag: tar.TypeDir,
		Name:     e.Path + "/",
		Mode:     int64(mode.Perm()),
		ModTime:  e.ModTime,
		Format:   tar.FormatPAX,
	}
	// The sticky bit is what keeps the users of a shared directory from deleting
	// each other's files, so a directory that comes back open to everybody has
	// to come back with it. Setuid and setgid are left out on purpose: they lend
	// out the rights of an owner, and a restore does not bring the owner back.
	if mode&fs.ModeSticky != 0 {
		hdr.Mode |= tarSticky
	}
	if err := w.tw.WriteHeader(hdr); err != nil {
		return fmt.Errorf("%s: %w", e.Path, err)
	}
	w.index = append(w.index, FileInfo{Path: e.Path, Kind: KindDir, Mode: mode, ModTime: e.ModTime})
	return nil
}

// tarSticky is the sticky bit as a tar header stores it.
const tarSticky = 0o1000

func (w *Writer) addFile(e Entry) error {
	f, err := os.Open(e.Disk)
	if err != nil {
		return &SourceError{Path: e.Path, Err: err}
	}
	defer f.Close()

	// The size is taken from the open handle rather than from enumeration: a
	// backup runs against a live tree, and minutes can pass between walking a
	// directory and reaching this file. That closes most of the window but not
	// all of it, which is what writeRegular has to survive.
	info, err := f.Stat()
	if err != nil {
		return &SourceError{Path: e.Path, Err: err}
	}
	// The walker only hands over regular files. This is the same rule held at
	// the point of reading, for a path that became something else in between.
	if !info.Mode().IsRegular() {
		return &SourceError{Path: e.Path, Err: fmt.Errorf("it is not a regular file (%s); refusing to archive it", info.Mode().Type())}
	}
	if e.Expected != nil && !os.SameFile(e.Expected, info) {
		return &SourceError{Path: e.Path, Err: errors.New("it changed identity between enumeration and opening; refusing to archive a substituted path")}
	}
	resized, err := w.writeRegular(e.Path, f, info.Size(), info.Mode(), info.ModTime())
	if err != nil {
		return err
	}
	// A database rewrites its file in place, at the same size, and then nothing
	// in the reading itself gives it away: the first half is the old file and
	// the second half the new one. The file's own times are what shows it.
	if after, err := f.Stat(); err == nil && !resized && !after.ModTime().Equal(info.ModTime()) {
		w.warn(e.Path, "was written to while being read; what is stored may be part old and part new")
	}
	return nil
}

// blockSize is how much of a file is read at a time.
const blockSize = 128 << 10

// writeRegular streams exactly size bytes from r, whatever r actually holds, and
// reports whether r turned out to hold another number of them.
//
// It copies by hand because io.Copy returns one error for both ends, and which
// end it was is the question: see SourceError.
func (w *Writer) writeRegular(name string, r io.Reader, size int64, mode fs.FileMode, modTime time.Time) (resized bool, err error) {
	if w.buf == nil {
		w.buf = make([]byte, blockSize)
	}
	remaining := size
	read := func() ([]byte, error) {
		n, err := io.ReadFull(r, w.buf[:min(remaining, blockSize)])
		if err == io.ErrUnexpectedEOF {
			err = io.EOF
		}
		return w.buf[:n], err
	}

	// The first block is read before the header is written. A file that opens
	// and cannot be read nearly always fails right there, while it can still be
	// left out as though it had never been listed.
	block, readErr := read()
	if readErr != nil && readErr != io.EOF {
		return false, &SourceError{Path: name, Err: readErr}
	}

	mode = recordedMode(mode, onWindows)
	hdr := &tar.Header{
		Typeflag: tar.TypeReg,
		Name:     name,
		Size:     size,
		Mode:     int64(mode.Perm()),
		ModTime:  modTime,
		Format:   tar.FormatPAX,
	}
	if err := w.tw.WriteHeader(hdr); err != nil {
		return false, fmt.Errorf("%s: %w", name, err)
	}

	digest := sha256.New()
	for {
		if _, err := w.tw.Write(block); err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
		digest.Write(block)
		remaining -= int64(len(block))
		if readErr != nil || remaining == 0 {
			break
		}
		block, readErr = read()
	}

	var failed error
	if remaining > 0 {
		// The header promised a length, and tar demands exactly that many bytes,
		// so pad and say so; the digest covers the padding, which keeps a later
		// verification honest about what is actually stored.
		written := size - remaining
		if err := w.pad(digest, remaining); err != nil {
			return false, fmt.Errorf("%s: %w", name, err)
		}
		if readErr == io.EOF {
			resized = true
			w.warn(name, fmt.Sprintf("shrank while being read (%d of %d bytes); the rest was stored as zeros", written, size))
		} else {
			failed = &SourceError{Path: name, Stored: true,
				Err: fmt.Errorf("could be read only up to byte %d of %d, and the rest was stored as zeros: %w", written, size, readErr)}
		}
	} else if n, _ := io.ReadFull(r, w.buf[:1]); n > 0 {
		// Still more to read means it grew. The header is already committed,
		// so the tail is left out rather than corrupting the stream.
		resized = true
		w.warn(name, fmt.Sprintf("grew while being read; stored the first %d bytes", size))
	}

	w.bytes += size
	w.index = append(w.index, FileInfo{
		Path:    name,
		Kind:    KindFile,
		Size:    size,
		Mode:    mode,
		ModTime: modTime,
		SHA256:  hex.EncodeToString(digest.Sum(nil)),
	})
	return resized, failed
}

func (w *Writer) pad(digest io.Writer, n int64) error {
	if n <= 0 {
		return nil
	}
	zeros := make([]byte, 32<<10)
	for n > 0 {
		chunk := int64(len(zeros))
		if n < chunk {
			chunk = n
		}
		if _, err := w.tw.Write(zeros[:chunk]); err != nil {
			return err
		}
		if _, err := digest.Write(zeros[:chunk]); err != nil {
			return err
		}
		n -= chunk
	}
	return nil
}

func (w *Writer) warn(path, msg string) {
	if w.OnWarning != nil {
		w.OnWarning(path, msg)
	}
}

// Close finishes the tar stream. It does not close the underlying writer.
func (w *Writer) Close() error { return w.tw.Close() }
