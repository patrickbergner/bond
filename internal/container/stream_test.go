package container

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/patrickbergner/bond/internal/crypto"
	"github.com/patrickbergner/bond/internal/format"
)

// reseal rewrites one data shard the way somebody can who holds a key to the
// container: edit changes the plaintext, and the result is sealed again under
// the right key, nonce and position.
func reseal(t *testing.T, path string, secret crypto.Unlocker, shard uint64, edit func(plain []byte)) {
	t.Helper()
	r := openWith(t, path, secret)
	defer r.Close()
	sb := r.Superblock()
	aead, err := crypto.AEAD(sb.Cipher, r.Keys().Data)
	if err != nil {
		t.Fatal(err)
	}
	plain, _, err := r.readShard(aead, shard, nil)
	if err != nil {
		t.Fatal(err)
	}
	edit(plain)
	sealed := aead.Seal(nil, crypto.ShardNonce(sb.NoncePrefix, shard), plain, crypto.ShardAAD(sb.ContainerUUID, shard, sb.ShardSize))

	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteAt(sealed, int64(format.PayloadOffset+sb.Layout().DataOffset(shard))); err != nil {
		t.Fatal(err)
	}
}

// Every shard of this container authenticates, and its headers carry the
// signature of the expected writer. What was changed is what is in it, by
// somebody with a key of their own – which only the stream's digest shows.
func TestStreamIsHeldToTheDigestTheWriterSigned(t *testing.T) {
	writer := writerKey(t, 0x61)
	mine, theirs := keyfileOf(0x41), keyfileOf(0x42)
	path := build(t, bytes.Repeat([]byte("genuine "), 5000), Options{ShardSize: 8192, Signer: writer,
		Keys: []KeySpec{{Secret: mine}, {Secret: theirs}}})
	read := func() error {
		r, err := unlockExpecting(path, writer.Public(), mine)
		if err != nil {
			t.Fatalf("the container no longer opens as its writer's: %v", err)
		}
		defer r.Close()
		_, err = io.Copy(io.Discard, mustStream(t, r))
		return err
	}
	if err := read(); err != nil {
		t.Fatalf("the genuine container: %v", err)
	}
	reseal(t, path, theirs, 2, func(plain []byte) { copy(plain, "FORGED!!") })
	if err := read(); !errors.Is(err, ErrStreamDigest) {
		t.Errorf("reading changed contents to the end gave %v, want ErrStreamDigest", err)
	}
}

// A restore refuses padding that is not zeros. A check that passes the same
// container has promised a restore that fails.
func TestVerifyAndRestoreAgreeAboutPadding(t *testing.T) {
	secret := keyfileOf(0x51)
	// 40,000 bytes pad to 40,960, which leaves room for something to hide in.
	path := build(t, bytes.Repeat([]byte{7}, 40_000), Options{ShardSize: 8192, Keys: []KeySpec{{Secret: secret}}})
	last := openWith(t, path, secret).Superblock().DataShardCount - 1
	reseal(t, path, secret, last, func(plain []byte) { plain[len(plain)-1] = 1 })

	r := openWith(t, path, secret)
	if _, err := io.Copy(io.Discard, mustStream(t, r)); !errors.Is(err, ErrPadding) {
		t.Errorf("reading to the end gave %v, want ErrPadding", err)
	}
	report, err := r.Verify(nil)
	if err != nil {
		t.Fatal(err)
	}
	if report.Healthy() || !report.DirtyPadding {
		t.Errorf("Verify calls it healthy: %+v", report)
	}
	if report.Damaged() || !report.StreamMatches {
		t.Errorf("Verify blames something other than the padding: %+v", report)
	}

	// With a damaged shard as well there is something to rebuild, and the copy
	// would still be refused by a restore. Two stripes, because the parity of
	// the one that was resealed no longer fits it.
	path = build(t, bytes.Repeat([]byte{7}, 200_000), Options{ShardSize: 8192, RecoveryPercent: 10, Keys: []KeySpec{{Secret: secret}}})
	last = openWith(t, path, secret).Superblock().DataShardCount - 1
	reseal(t, path, secret, last, func(plain []byte) { plain[len(plain)-1] = 1 })
	corrupt(t, path, format.PayloadOffset+10, 4)
	r = openWith(t, path, secret)
	if report, err = r.Verify(nil); err != nil || len(report.DamagedShards) != 1 || !report.DirtyPadding {
		t.Fatalf("%+v, %v; want one damaged shard and dirty padding", report, err)
	}
	if _, err := Repair(context.Background(), r, filepath.Join(t.TempDir(), "fixed.bond"), report, nil); !errors.Is(err, ErrPadding) {
		t.Errorf("Repair gave %v, want ErrPadding", err)
	}
}
