// Command zip packs a directory into a release archive; dist/package.sh uses it. It writes permissions and times itself
// instead of taking them from the disk: Windows has no executable bit to take, and with fixed times the same files always
// give the same archive, on every system.
//
//	zip -exec NAME -time UNIX-SECONDS ARCHIVE DIRECTORY
//
// The archive holds the directory under its own name. NAME is the one file in it that gets the executable bit.
package main

import (
	"archive/zip"
	"compress/flate"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"time"
)

func main() {
	executable := flag.String("exec", "", "`name` of the executable in the directory")
	seconds := flag.Int64("time", 0, "modification time of all files, in Unix `seconds`")
	flag.Parse()
	if flag.NArg() != 2 || *executable == "" || *seconds <= 0 {
		fmt.Fprintln(os.Stderr, "usage: zip -exec NAME -time UNIX-SECONDS ARCHIVE DIRECTORY")
		os.Exit(2)
	}
	if err := pack(flag.Arg(0), flag.Arg(1), *executable, time.Unix(*seconds, 0).UTC()); err != nil {
		fmt.Fprintln(os.Stderr, "zip:", err)
		os.Exit(1)
	}
}

func pack(archive, dir, executable string, modified time.Time) (err error) {
	if _, err := os.Stat(filepath.Join(dir, executable)); err != nil {
		return err
	}
	out, err := os.Create(archive)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, out.Close()) }()

	w := zip.NewWriter(out)
	w.RegisterCompressor(zip.Deflate, func(out io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(out, flate.BestCompression)
	})
	root := filepath.Base(dir)
	// WalkDir goes through the files in lexical order, so their order in the archive is fixed too.
	err = filepath.WalkDir(dir, func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, file)
		if err != nil {
			return err
		}
		header := &zip.FileHeader{Name: path.Join(root, filepath.ToSlash(rel)), Modified: modified}
		if entry.IsDir() {
			header.Name += "/"
			header.SetMode(fs.ModeDir | 0o755)
			_, err := w.CreateHeader(header)
			return err
		}
		if !entry.Type().IsRegular() {
			return fmt.Errorf("%s is not a regular file", file)
		}
		header.Method = zip.Deflate
		header.SetMode(0o644)
		if rel == executable {
			header.SetMode(0o755)
		}
		content, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		f, err := w.CreateHeader(header)
		if err != nil {
			return err
		}
		_, err = f.Write(content)
		return err
	})
	if err != nil {
		return err
	}
	return w.Close()
}
