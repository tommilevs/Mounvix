package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"syscall"
)

const maxVerifiedCopyBytes = 64 << 20

var ErrVerifiedConflict = errors.New("backup destination conflict; existing file preserved")
var ErrRemoteUnverified = errors.New("remote/WebDAV target is not verified")

type VerifiedCopyReceipt struct {
	Generation string       `json:"generation"`
	Entry      ScrubEntry   `json:"entry"`
	Pair       ManifestPair `json:"pair"`
	MAC        string       `json:"mac"`
}
type VerifiedCopyRequest struct {
	TargetType string
	Generation string
	Entry      ManifestInput
	MaxBytes   int64
}

func receiptMAC(r VerifiedCopyReceipt, key []byte) (string, error) {
	r.MAC = ""
	return privateMAC(key, "mounvix-copy-receipt-v1", r, 8192)
}

// VerifiedCopyStage is explicit opt-in, not used by legacy Manager.Run.
// Source must open read-only from pinned root; dest must be pinned parent
// of Entry.Path and receipts private directory dedicated to this destination.
// Caller freezes writes and ensures only trusted writers/no mount swaps.
// Per-file bound; larger files need a separate resumable copy implementation.
// Never replaces existing data. If a failure follows publication, the verified
// file remains and retry compares it again. A receipt is not a full manifest.
func VerifiedCopyStage(ctx context.Context, req VerifiedCopyRequest, source ScrubOpen, dest, receipts *os.Root, key []byte) (VerifiedCopyReceipt, error) {
	if req.TargetType != "local" {
		return VerifiedCopyReceipt{}, ErrRemoteUnverified
	}
	if ctx == nil || source == nil || dest == nil || receipts == nil || req.MaxBytes < 0 || req.MaxBytes > maxVerifiedCopyBytes || len(key) < 32 {
		return VerifiedCopyReceipt{}, errors.New("invalid verified copy request")
	}
	if _, err := NewManifestBuilder(req.Generation, []ManifestInput{req.Entry}); err != nil {
		return VerifiedCopyReceipt{}, err
	}
	if err := ctx.Err(); err != nil {
		return VerifiedCopyReceipt{}, err
	}
	name := path.Base(req.Entry.Path)
	s, err := source(ctx, req.Entry.Path)
	if err != nil || s == nil {
		if s != nil {
			_ = s.Close()
		}
		return VerifiedCopyReceipt{}, errors.New("source unavailable")
	}
	defer s.Close()
	before, err := s.Snapshot()
	if err != nil || !validStamp(before) || before.Size > req.MaxBytes {
		return VerifiedCopyReceipt{}, errors.New("source identity or size invalid")
	}
	d, err := verifiedOpen(dest, name)
	var stage string
	if errors.Is(err, os.ErrNotExist) {
		d, stage, err = verifiedStage(dest)
		if err != nil {
			return VerifiedCopyReceipt{}, err
		}
		defer func() {
			if stage != "" {
				_ = dest.Remove(stage)
			}
		}()
	} else if err != nil {
		return VerifiedCopyReceipt{}, ErrVerifiedConflict
	}
	defer d.Close()
	initial, err := scrubFileStamp(d)
	if err != nil || stage == "" && !validPair(ManifestPair{Source: before, Destination: initial}) {
		return VerifiedCopyReceipt{}, ErrVerifiedConflict
	}
	h := sha256.New()
	a, b := make([]byte, scrubChunk), make([]byte, scrubChunk)
	for off := int64(0); off < before.Size; {
		if err := ctx.Err(); err != nil {
			return VerifiedCopyReceipt{}, err
		}
		n := min(int64(len(a)), before.Size-off)
		if err := verifiedRead(s, a[:n], off); err != nil {
			return VerifiedCopyReceipt{}, err
		}
		if stage != "" {
			if written, e := d.Write(a[:n]); e != nil || written != int(n) {
				return VerifiedCopyReceipt{}, errors.New("staged write failed")
			}
		} else if err := verifiedRead(d, b[:n], off); err != nil || !bytes.Equal(a[:n], b[:n]) {
			return VerifiedCopyReceipt{}, ErrVerifiedConflict
		}
		_, _ = h.Write(a[:n])
		off += n
	}
	digest := hex.EncodeToString(h.Sum(nil))
	if err := d.Sync(); err != nil {
		return VerifiedCopyReceipt{}, errors.New("backup file sync failed")
	}
	checked, err := scrubFileStamp(d)
	if err != nil || checked.Size != before.Size || stage == "" && checked != initial {
		return VerifiedCopyReceipt{}, errors.New("destination changed")
	}
	if err := verifiedHash(ctx, d, checked, digest); err != nil {
		return VerifiedCopyReceipt{}, err
	}
	if err := verifiedSource(ctx, source, req.Entry.Path, s, before); err != nil {
		return VerifiedCopyReceipt{}, err
	}
	if err := ctx.Err(); err != nil {
		return VerifiedCopyReceipt{}, err
	}
	if stage != "" {
		// Atomic no-clobber publication in the same pinned parent; never rename
		// over existing data. A failed link preserves the destination.
		if err := dest.Link(stage, name); err != nil {
			return VerifiedCopyReceipt{}, ErrVerifiedConflict
		}
		if err := dest.Remove(stage); err != nil {
			return VerifiedCopyReceipt{}, errors.New("published staging cleanup failed")
		}
		stage = ""
	}
	if err := verifiedSyncRoot(dest); err != nil {
		return VerifiedCopyReceipt{}, err
	}
	final, err := scrubFileStamp(d)
	if err != nil || final.Size != before.Size {
		return VerifiedCopyReceipt{}, errors.New("published identity unavailable")
	}
	// Link + unlink changes ctime; read back the final inode and compare digest.
	if err := verifiedHash(ctx, d, final, digest); err != nil {
		return VerifiedCopyReceipt{}, err
	}
	f, err := verifiedOpen(dest, name)
	if err != nil {
		return VerifiedCopyReceipt{}, errors.New("published path unavailable")
	}
	actual, e := scrubFileStamp(f)
	closeErr := f.Close()
	if e != nil || closeErr != nil || actual != final {
		return VerifiedCopyReceipt{}, errors.New("published path changed")
	}
	if err := verifiedSource(ctx, source, req.Entry.Path, s, before); err != nil {
		return VerifiedCopyReceipt{}, err
	}
	if err := ctx.Err(); err != nil {
		return VerifiedCopyReceipt{}, err
	}
	pair := ManifestPair{Source: before, Destination: final}
	if !validPair(pair) {
		return VerifiedCopyReceipt{}, ErrVerifiedConflict
	}
	r := VerifiedCopyReceipt{Generation: req.Generation, Entry: ScrubEntry{Path: req.Entry.Path, Kind: req.Entry.Kind, Size: before.Size, SHA256: digest}, Pair: pair}
	r.MAC, err = receiptMAC(r, key)
	if err != nil {
		return VerifiedCopyReceipt{}, err
	}
	if err := verifiedPersistReceipt(receipts, r, key); err != nil {
		return VerifiedCopyReceipt{}, err
	}
	return r, nil
}
func verifiedRead(r io.ReaderAt, b []byte, off int64) error {
	n, e := r.ReadAt(b, off)
	if n != len(b) || (e != nil && !errors.Is(e, io.EOF)) {
		return errors.New("verified read incomplete")
	}
	return nil
}
func verifiedOpen(root *os.Root, name string) (*os.File, error) {
	return root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
func verifiedStage(root *os.Root) (*os.File, string, error) {
	var raw [16]byte
	if _, e := rand.Read(raw[:]); e != nil {
		return nil, "", errors.New("staging identity unavailable")
	}
	name := ".mounvix-stage-" + hex.EncodeToString(raw[:])
	f, e := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, "", errors.New("exclusive stage unavailable")
	}
	return f, name, nil
}
func verifiedSyncRoot(root *os.Root) error {
	d, e := root.Open(".")
	if e != nil {
		return errors.New("directory unavailable")
	}
	e = d.Sync()
	c := d.Close()
	if e != nil || c != nil {
		return errors.New("directory sync failed")
	}
	return nil
}
func verifiedHash(ctx context.Context, f *os.File, expected ScrubStamp, digest string) error {
	h := sha256.New()
	b := make([]byte, scrubChunk)
	for off := int64(0); off < expected.Size; {
		if err := ctx.Err(); err != nil {
			return err
		}
		n := min(int64(len(b)), expected.Size-off)
		if err := verifiedRead(f, b[:n], off); err != nil {
			return err
		}
		_, _ = h.Write(b[:n])
		off += n
	}
	after, e := scrubFileStamp(f)
	if e != nil || after != expected || hex.EncodeToString(h.Sum(nil)) != digest {
		return errors.New("backup readback changed or mismatch")
	}
	return nil
}
func verifiedSource(ctx context.Context, open ScrubOpen, name string, original ScrubReadFile, expected ScrubStamp) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	stamp, e := original.Snapshot()
	if e != nil || stamp != expected {
		return errors.New("source changed")
	}
	f, e := open(ctx, name)
	if e != nil || f == nil {
		if f != nil {
			_ = f.Close()
		}
		return errors.New("source path unavailable")
	}
	actual, e := f.Snapshot()
	c := f.Close()
	if e != nil || c != nil || actual != expected {
		return errors.New("source path changed")
	}
	return nil
}
func verifiedPersistReceipt(root *os.Root, r VerifiedCopyReceipt, key []byte) error {
	h := sha256.Sum256([]byte("mounvix-receipt-v1\x00" + r.Generation + "\x00" + r.Entry.Path))
	name := hex.EncodeToString(h[:]) + ".json"
	checkExisting := func() error {
		f, e := verifiedOpen(root, name)
		if e != nil {
			return errors.New("existing receipt unavailable")
		}
		defer f.Close()
		st, e := f.Stat()
		if e != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
			return errors.New("existing receipt unsafe")
		}
		var prev VerifiedCopyReceipt
		if e := decodeBoundedJSON(f, &prev, 8192); e != nil || prev != r {
			return errors.New("existing receipt conflict")
		}
		want, e := receiptMAC(prev, key)
		if e != nil || !authentic(prev.MAC, want) {
			return errors.New("receipt authentication failed")
		}
		if e := f.Sync(); e != nil {
			return errors.New("receipt sync failed")
		}
		return verifiedSyncRoot(root)
	}
	f, e := verifiedOpen(root, name)
	if e == nil {
		_ = f.Close()
		return checkExisting()
	}
	if !errors.Is(e, os.ErrNotExist) {
		return errors.New("receipt path unsafe")
	}
	stage, temp, e := verifiedStage(root)
	if e != nil {
		return e
	}
	defer stage.Close()
	defer func() {
		if temp != "" {
			_ = root.Remove(temp)
		}
	}()
	data, e := json.Marshal(r)
	if e != nil || len(data) > 8192 {
		return errors.New("receipt too large")
	}
	if n, e := stage.Write(data); e != nil || n != len(data) {
		return errors.New("receipt write failed")
	}
	if e := stage.Sync(); e != nil {
		return errors.New("receipt sync failed")
	}
	if e := root.Link(temp, name); e != nil {
		return checkExisting()
	}
	if e := root.Remove(temp); e != nil {
		return errors.New("receipt cleanup failed")
	}
	temp = ""
	return verifiedSyncRoot(root)
}
