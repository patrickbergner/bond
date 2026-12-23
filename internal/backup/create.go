// Package backup joins the pieces up: enumeration, tar, compression,
// encryption and the container, in one streaming pass each way.
package backup

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/patrickbergner/bond/internal/archive"
	"github.com/patrickbergner/bond/internal/config"
	"github.com/patrickbergner/bond/internal/container"
	"github.com/patrickbergner/bond/internal/crypto"
	"github.com/patrickbergner/bond/internal/fileuse"
	"github.com/patrickbergner/bond/internal/format"
	"github.com/patrickbergner/bond/internal/parity"
	"github.com/patrickbergner/bond/internal/sevenzip"
	"github.com/patrickbergner/bond/internal/source"
)

// CreateOptions describe one container to build.
type CreateOptions struct {
	Target   *config.Target
	Settings config.Resolved
	Keys     []container.KeySpec

	// Unencrypted mirrors the settings' encryptionMethod NONE, and is what
	// puts the advisory flag in the header.
	Unencrypted bool

	WorkDir    string
	OutputPath string
	Tool       *sevenzip.Tool

	// Signer, if set, signs the container (Settings.SigningKey, loaded).
	Signer *crypto.WriterPrivate

	OnEntry   func(archive.Entry)
	OnWarning func(path, msg string)

	// OnProblem decides about a path that cannot be read, whether that shows when
	// the tree is listed or only when the file is. Returning nil carries on
	// without it; without a function the backup stops there.
	OnProblem func(path string, err error) error
}

// writesTo lists the directories this backup writes to, which none of its
// sources may contain.
func (o *CreateOptions) writesTo() []source.WriteDir {
	return []source.WriteDir{
		{What: "output", Path: filepath.Dir(o.OutputPath)},
		{What: "work", Path: o.WorkDir},
	}
}

// CreateResult reports what was written.
type CreateResult struct {
	Path        string
	Stats       source.Stats
	StreamBytes int64
	Size        int64
	VolumePaths []string
	ShardSize   int64
	Shards      int64
	Elapsed     time.Duration
	Sidecars    []string
	SidecarPath string
	Manifest    *format.Manifest
}

// Volumes is how many files the container was written to.
func (r *CreateResult) Volumes() int { return len(r.VolumePaths) }

// Ratio is the compressed size against the content that went in.
func (r *CreateResult) Ratio() float64 {
	if r.Stats.Bytes == 0 {
		return 0
	}
	return float64(r.Size) / float64(r.Stats.Bytes)
}

// Create builds one container.
//
// The whole pipeline is one pass with nothing buffered to disk: files are
// walked into a tar, the tar goes through 7-Zip's xz encoder, the compressed
// bytes are sealed into shards as they arrive, and the header is patched at
// the end. A backup of a terabyte therefore needs a terabyte of space on the
// destination's filesystem, where it is staged and renamed, and nothing else.
func Create(ctx context.Context, opts CreateOptions) (*CreateResult, error) {
	started := time.Now()

	specs, layout, err := source.Prepare(opts.Target)
	if err != nil {
		return nil, err
	}
	if err := source.CheckWriteDirs(specs, opts.writesTo()); err != nil {
		return nil, err
	}
	plan, err := parity.For(opts.Settings.RecoveryPercent)
	if err != nil {
		return nil, err
	}
	shardSize, err := shardSizeFor(opts, specs, plan)
	if err != nil {
		return nil, err
	}
	if err := container.ValidatePublication(opts.WorkDir, opts.OutputPath); err != nil {
		return nil, err
	}

	work := filepath.Join(opts.WorkDir, filepath.Base(opts.OutputPath)+container.StagingSuffix)
	w, err := container.Create(work, container.Options{
		ShardSize:       shardSize,
		Keys:            opts.Keys,
		Unencrypted:     opts.Unencrypted,
		RecoveryPercent: opts.Settings.RecoveryPercent,
		MaxVolumeBytes:  opts.Settings.MaxVolumeBytes,
		Signer:          opts.Signer,
	})
	if err != nil {
		return nil, err
	}
	defer w.Destroy()
	// Anything that goes wrong from here leaves no trace: the partial file is
	// removed and the destination is never touched. That ends where the container
	// is finished and has passed its checks.
	finished := false
	defer func() {
		if !finished {
			w.Abort()
		}
	}()

	// The compressor is optional. At level 0 the tar goes straight into the
	// container, which is the right thing for trees of video or music where
	// LZMA2 would burn hours to save nothing.
	var (
		sink       io.Writer = w
		compressor io.WriteCloser
	)
	if opts.Settings.CompressionLevel > 0 {
		if opts.Tool == nil {
			return nil, fmt.Errorf("compression was asked for but no 7-Zip is available")
		}
		running, stop := context.WithCancel(ctx)
		defer stop()
		compressor, err = opts.Tool.XZWriter(running, w, sevenzip.Options{Level: opts.Settings.CompressionLevel})
		if err != nil {
			return nil, err
		}
		// 7-Zip writes into the container from a process of its own, and on a
		// failure it has to be gone before the container is. It used to go on
		// until BOND ended: writing into what was being removed, and keeping its
		// program in use, which Windows then does not delete. Every backup that
		// stopped at an unreadable file left a copy in the temporary directory.
		defer func() {
			if !finished {
				stop()
				compressor.Close()
			}
		}()
		sink = compressor
	}

	tw := archive.NewWriter(sink)
	tw.OnWarning = opts.OnWarning

	walker := &source.Walker{
		FollowSymlinks: opts.Settings.FollowSymlinks,
		OnProblem:      opts.OnProblem,
		OnWarning:      opts.OnWarning,
		WritesTo:       opts.writesTo(),
	}
	stats, err := walker.Walk(specs, func(e source.Entry) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		entry := archive.Entry{
			Path:     e.Archive,
			Disk:     e.Abs,
			Kind:     archiveKind(e.Kind),
			Size:     e.Size,
			Mode:     e.Mode,
			ModTime:  e.ModTime,
			Expected: e.Expected,
		}
		if opts.OnEntry != nil {
			opts.OnEntry(entry)
		}
		err := tw.Add(entry)
		// The walk has opened this file once already, so what fails here is a
		// file that has gone since, or that opens and does not let itself be
		// read. That is as much an unreadable path as any the walk finds, and
		// the same rule decides about it.
		var unreadable *archive.SourceError
		if !errors.As(err, &unreadable) || opts.OnProblem == nil {
			return err
		}
		if err := opts.OnProblem(e.Abs, unreadable.Err); err != nil {
			return err
		}
		if unreadable.Stored {
			return nil
		}
		return source.ErrSkipped
	})
	if err != nil {
		return nil, err
	}

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("finishing the archive: %w", err)
	}
	if compressor != nil {
		if err := compressor.Close(); err != nil {
			return nil, fmt.Errorf("finishing compression: %w", err)
		}
	}

	m := buildManifest(opts, layout, stats, tw)
	if err := w.Finish(m); err != nil {
		return nil, fmt.Errorf("completing the container: %w", err)
	}
	if err := w.Validate(work); err != nil {
		return nil, fmt.Errorf("the completed staging container fails authenticated readback: %w", err)
	}
	finished = true
	paths, err := w.Publish(opts.OutputPath)
	if err != nil {
		return nil, container.KeptInStaging(err, w.Paths(), opts.OutputPath)
	}
	if err := w.Validate(paths[0]); err != nil {
		return nil, fmt.Errorf("the published container fails authenticated readback: %w", err)
	}

	// The published file stays where it is if this fails. It may be the only
	// copy of the data, and deleting it on the strength of a self-check would
	// be a worse bug than the one being reported.
	if err := confirmReadable(paths[0], opts.Keys); err != nil {
		return nil, err
	}

	var total int64
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return nil, err
		}
		total += info.Size()
	}

	result := &CreateResult{
		Path:        opts.OutputPath,
		ShardSize:   shardSize,
		Shards:      m.DataShardCount,
		Stats:       stats,
		StreamBytes: m.StreamLength,
		Size:        total,
		VolumePaths: paths,
		Elapsed:     time.Since(started),
		Manifest:    m,
	}

	if opts.Settings.HashAlgorithm != config.HashNone {
		// Every volume gets its own checksum file: they are uploaded and
		// checked one at a time, so one digest over the set would be no use.
		for _, p := range paths {
			sidecar, err := WriteSidecar(p, opts.Settings.HashAlgorithm)
			if err != nil {
				return result, fmt.Errorf("writing the checksum file: %w", err)
			}
			result.Sidecars = append(result.Sidecars, sidecar)
		}
		result.SidecarPath = result.Sidecars[0]
	}
	return result, nil
}

// confirmReadable opens the container that was just written and unlocks it.
//
// Nothing else does. Publish renames a file into place and the run reports
// success on the strength of the writer not having returned an error, which is
// exactly how a container that no tool could open was once written, checksummed
// and reported as a finished backup. The bug that did it lived in the header
// bounds check and only ever fired for one shape of container, so no round-trip
// test caught it – but any re-open would have.
//
// This is deliberately not a full verification: it parses the headers, assembles
// the volume set, checks every volume's MAC, the key commitment, the manifest
// and the cross-check between them, and stops. The payload is not read back,
// because doubling the I/O of every backup to re-check bytes that were sealed a
// moment ago is what "bond verify" is for.
//
// Recipient-only containers have already passed Writer.Validate with their
// generated keys. They cannot prove the printed private recovery key on this
// machine; that remains the purpose of a restore drill.
func confirmReadable(path string, keys []container.KeySpec) error {
	r, err := container.Open(path)
	if err != nil {
		return fmt.Errorf("the container was written but cannot be opened again; this is a bug in bond: %w", err)
	}
	defer r.Close()

	var secrets []crypto.Unlocker
	for _, k := range keys {
		if k.Secret != nil {
			secrets = append(secrets, k.Secret)
		}
	}
	if len(secrets) == 0 {
		return nil
	}
	if err := r.Unlock(secrets...); err != nil {
		return fmt.Errorf("the container was written but does not unlock with the key that made it; this is a bug in bond: %w", err)
	}
	return nil
}

// shardSizeFor picks the shard size, treating the configured value as a
// maximum rather than a fixed choice.
//
// A stripe cannot be narrower than one shard, so a payload smaller than
// k shards cannot reach the requested recovery percentage: at the extreme, a
// 3 MiB backup in 4 MiB shards is one data shard and one parity shard, which
// is 100% overhead for a container that asked for 10%. Sizing the shards to
// the payload fixes that, and costs one metadata-only pass over the tree –
// nothing next to what compressing it will take.
//
// Without parity there is no stripe to fill and the configured size stands.
func shardSizeFor(opts CreateOptions, specs []source.Spec, plan parity.Plan) (int64, error) {
	configured, err := fitShard(opts.Settings.ShardBytes, opts.Settings.MaxVolumeBytes)
	if err != nil {
		return 0, err
	}
	if !plan.Enabled() {
		return configured, nil
	}

	// Errors are ignored here: this walk only estimates, and the real one
	// still applies the caller's policy about what an unreadable path means.
	// The exception is a source that contains what is being written, which no
	// policy allows and which is better found now than in the middle of the run.
	var estimate int64
	walker := &source.Walker{
		FollowSymlinks: opts.Settings.FollowSymlinks,
		OnProblem:      func(string, error) error { return nil },
		WritesTo:       opts.writesTo(),
	}
	stats, err := walker.Walk(specs, func(source.Entry) error { return nil })
	var inside *source.SelfInclusionError
	switch {
	case errors.As(err, &inside):
		return 0, err
	case err == nil:
		estimate = stats.Bytes
	}

	want := (estimate/int64(plan.Data) + 4095) / 4096 * 4096
	return max(minShardBytes, min(configured, want)), nil
}

// minShardBytes is the smallest shard a backup is written with.
const minShardBytes = 64 << 10

// fitShard cuts a shard to what one volume can hold.
//
// A volume never splits a shard, so one that is larger than a volume's payload
// budget makes every volume larger than the limit – silently, and the object
// store the limit was set for then refuses the upload. Everything that writes a
// container under a limit has to come through here: rekey once did not, and
// answered a limit of 2 MB with volumes of 4.3. A parity shard is one tag longer
// than a data shard, which is what the 16 bytes are for.
func fitShard(shard, maxVolumeBytes int64) (int64, error) {
	if maxVolumeBytes <= 0 {
		return shard, nil
	}
	limit, err := container.VolumePayloadLimit(maxVolumeBytes)
	if err != nil {
		return 0, err
	}
	fits := (limit - crypto.TagLen) / 4096 * 4096
	if fits < minShardBytes {
		return 0, fmt.Errorf("maxVolumeBytes of %d cannot hold a single shard of the smallest size (%d bytes)",
			maxVolumeBytes, minShardBytes)
	}
	return min(shard, fits), nil
}

// archiveKind translates between the two packages' entry kinds. They happen to
// use the same order, but writing it out means a new kind in one of them
// cannot silently become the wrong kind in the other.
func archiveKind(k source.Kind) archive.Kind {
	switch k {
	case source.KindDir:
		return archive.KindDir
	default:
		return archive.KindFile
	}
}

func buildManifest(opts CreateOptions, layout *source.Layout, stats source.Stats, tw *archive.Writer) *format.Manifest {
	m := &format.Manifest{
		TargetID:        opts.Target.ID,
		Tool:            "bond",
		ArchiveRoot:     layout.Root,
		SyntheticRoots:  layout.Synthetic,
		FollowSymlinks:  opts.Settings.FollowSymlinks,
		SkippedSymlinks: stats.SkippedSymlinks,
		IndexStored:     opts.Settings.StoreFileIndex,
		Compression: format.Compression{
			Format: "none",
			Level:  opts.Settings.CompressionLevel,
			Solid:  true,
		},
	}
	if opts.Settings.CompressionLevel > 0 {
		m.Compression.Format = "xz"
	}
	if opts.Settings.StoreFileIndex {
		m.Index = tw.Index()
	}
	for _, entry := range tw.Index() {
		switch entry.Kind {
		case archive.KindDir:
			m.Dirs++
		default:
			m.Files++
			m.Bytes += entry.Size
		}
	}
	return m
}

// WriteSidecar writes a checksum next to the container in the format the
// standard sha256sum and sha384sum tools read, so a copy in cloud storage can
// be checked with nothing but a shell.
func WriteSidecar(path, algorithm string) (string, error) {
	var (
		h   hash.Hash
		ext string
	)
	switch algorithm {
	case config.HashSHA256:
		h, ext = sha256.New(), ".sha256"
	case config.HashSHA384:
		h, ext = sha512.New384(), ".sha384"
	case config.HashSHA512:
		h, ext = sha512.New(), ".sha512"
	default:
		return "", fmt.Errorf("unknown hash algorithm %q", algorithm)
	}

	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}

	sidecar := path + ext
	line := fmt.Sprintf("%s  %s\n", hex.EncodeToString(h.Sum(nil)), filepath.Base(path))
	fout, err := os.OpenFile(sidecar, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return "", err
	}
	if _, err := io.WriteString(fout, line); err != nil {
		fout.Close()
		return "", err
	}
	if err := fout.Sync(); err != nil {
		fout.Close()
		return "", err
	}
	if err := fout.Close(); err != nil {
		return "", err
	}
	return sidecar, nil
}

// SidecarAlgorithm reports which checksum file, if any, sits next to a
// container file.
func SidecarAlgorithm(path string) string {
	for _, c := range []struct{ ext, alg string }{
		{".sha256", config.HashSHA256},
		{".sha384", config.HashSHA384},
		{".sha512", config.HashSHA512},
	} {
		if _, err := os.Stat(path + c.ext); err == nil {
			return c.alg
		}
	}
	return ""
}

// Sidecar is the checksum file beside a container file, as it stands on disk.
type Sidecar struct {
	Path      string
	Algorithm string

	container string
	recorded  string
}

// ReadSidecar reads the checksum file beside a container file. It returns nil
// when there is none.
func ReadSidecar(path string) (*Sidecar, error) {
	algorithm := SidecarAlgorithm(path)
	if algorithm == "" {
		return nil, nil
	}
	s := &Sidecar{Path: path + "." + strings.ToLower(algorithm), Algorithm: algorithm, container: path}
	data, err := os.ReadFile(s.Path)
	if err != nil {
		return nil, err
	}
	s.recorded, _, _ = strings.Cut(strings.TrimSpace(string(data)), " ")
	return s, nil
}

// NewHash starts a digest of the kind this checksum file holds.
func (s *Sidecar) NewHash() hash.Hash {
	switch s.Algorithm {
	case config.HashSHA256:
		return sha256.New()
	case config.HashSHA384:
		return sha512.New384()
	default:
		return sha512.New()
	}
}

// Matches reports whether h, fed with the container file, comes to what the
// checksum file records.
func (s *Sidecar) Matches(h hash.Hash) bool {
	return hex.EncodeToString(h.Sum(nil)) == s.recorded
}

// Replace makes the checksum file record h.
//
// It is for a container file that was just changed in place, which is what a key
// change does to the first volume: without it the checksum goes on describing
// bytes that are no longer there, and the next quick check reports an intact
// container as damaged. The caller has to have seen the old one match before the
// change. A checksum taken of a damaged file vouches for the damage, and the
// check that would have found it passes from then on.
func (s *Sidecar) Replace(h hash.Hash) error {
	line := fmt.Sprintf("%x  %s\n", h.Sum(nil), filepath.Base(s.container))

	// Written beside the old one and renamed over it, so an interruption leaves
	// either checksum file whole rather than half of one.
	tmp := s.Path + ".new"
	if err := os.WriteFile(tmp, []byte(line), 0o644); err != nil {
		return err
	}
	if err := fileuse.Retry(func() error { return os.Rename(tmp, s.Path) }); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// CheckSidecar re-hashes a container and compares it with its checksum file.
// It needs no key, which makes it the check to run straight after an upload or
// a download.
func CheckSidecar(path string) (string, error) {
	s, err := ReadSidecar(path)
	if err != nil {
		return "", err
	}
	if s == nil {
		return "", fmt.Errorf("no checksum file next to %s", filepath.Base(path))
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := s.NewHash()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	if !s.Matches(h) {
		return "", fmt.Errorf("%s does not match %s\n  recorded %s\n  actual   %x",
			filepath.Base(path), filepath.Base(s.Path), s.recorded, h.Sum(nil))
	}
	return s.Algorithm, nil
}
