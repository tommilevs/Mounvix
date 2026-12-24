package fileversions

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// RestoreAuthority is deliberately distinct from snapshot/storage read-only
// claims. It must fence all conflicting writers to BOTH exact verified mount
// instances, including every public writer to the target, for this lifetime.
type RestoreAuthority interface {
	ClaimVersionRestore(volumeguard.Identity, volumeguard.Identity) (RestoreClaim, error)
}
type RestoreClaim interface {
	VerifyVersionRestore(volumeguard.Identity, volumeguard.Identity) error
	CloseAfterDrain(error) error
}
type RestoreRequest struct {
	Owner, RequestKey, Target string
	Confirmed                 Receipt
}
type RestoreResult struct {
	Metadata FileMetadata `json:",omitzero"`

	ID, Owner, VersionID, Target, SHA256 string
	Size                                 int64
}
type RestoreOptions struct {
	Authority RestoreAuthority
	Isolated  func(*volumeguard.PinnedRoot, *volumeguard.PinnedRoot) bool
	// ConfirmGrant must check the actual trusted index receipt, explicit
	// operation confirmation and stable current READ(original version/object)
	// + WRITE(target) ACL; hold both scopes through intent, rename and receipt.
	// It must not invoke Provider/Index recursively or release while executing.
	ConfirmGrant func(context.Context, RestoreRequest) (Receipt, func(), error)
	// Pure current target metadata policy while the stable exact grant is held.
	// Must NOT recursively acquire ACL/config locks. Known metadata is denied
	// unless explicitly permitted; unknown legacy remains private 0400.
	PermitMetadata func(context.Context, RestoreRequest, FileMetadata) error

	MaxReceipts  int
	ReserveBytes uint64
	WorkTimeout  time.Duration
}
type restoreReceipt struct {
	Version                              int
	SourceHash, StorageHash, RequestHash string
	Confirmed                            Receipt
	Result                               RestoreResult
	TargetStamp                          objectStamp
}
type restoreExecutor struct {
	mu                  sync.Mutex
	target, storage     *volumeguard.PinnedRoot
	src, stage          *volumeguard.VersionObjectRoot
	targetID, storageID volumeguard.Identity
	opts                RestoreOptions
	verify              func() error
	claim               RestoreClaim
	closed, uncertain   bool
	httpBound           bool
	closeErr            error
}

// newRestorePinned is deliberately package-private; only synthetic tests use
// it. An actual production constructor must acquire and prove distinct mounted
// UUIDs and the trusted external restore authority, never just PinDirectory.
func newRestorePinned(target, storage *volumeguard.PinnedRoot, targetID, storageID volumeguard.Identity, check func() error, o RestoreOptions) (r *restoreExecutor, err error) {
	if target == nil || storage == nil {
		return nil, ErrInvalid
	}
	var claim RestoreClaim
	var source, stage *volumeguard.VersionObjectRoot
	defer func() {
		if r != nil {
			return
		}
		var cleanup error
		if source != nil {
			cleanup = source.Close()
		}
		if stage != nil {
			cleanup = errors.Join(cleanup, stage.Close())
		}
		cleanup = errors.Join(cleanup, target.Close(), storage.Close())
		if errors.Is(err, volumeguard.ErrVersionObjectsCleanupUncertain) {
			cleanup = errors.Join(cleanup, ErrProviderCleanupUncertain)
		}
		if claim != nil {
			cleanup = errors.Join(cleanup, claim.CloseAfterDrain(cleanup))
		}
		if cleanup != nil {
			err = errors.Join(err, ErrProviderCleanupUncertain)
		}
	}()
	if !distinctStorage(targetID, storageID) || check == nil || o.Authority == nil || o.Isolated == nil || o.ConfirmGrant == nil || o.MaxReceipts < 1 || o.MaxReceipts > maxRecords || o.ReserveBytes == 0 || o.WorkTimeout <= 0 || o.WorkTimeout > 5*time.Minute {
		return nil, ErrInvalid
	}
	if check() != nil || !o.Isolated(target, storage) {
		return nil, ErrUnavailable
	}
	claim, err = o.Authority.ClaimVersionRestore(targetID, storageID)
	if err != nil || claim == nil {
		return nil, ErrUnavailable
	}
	verify := func() error {
		if check() != nil || claim.VerifyVersionRestore(targetID, storageID) != nil || !o.Isolated(target, storage) {
			return ErrUnavailable
		}
		return nil
	}
	if e := verify(); e != nil {
		return nil, e
	}
	source, err = volumeguard.OpenExistingVersionObjects(storage, verify)
	if err != nil {
		return nil, err
	}
	// The target namespace is initialized only after explicit request grant
	// (at execution); constructor itself performs no target storage write.
	return &restoreExecutor{target: target, storage: storage, src: source, targetID: targetID, storageID: storageID, opts: o, verify: verify, claim: claim}, nil
}
func (r *restoreExecutor) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return r.closeErr
	}
	r.closed = true
	var cleanup error
	if r.stage != nil {
		cleanup = r.stage.Close()
	}
	cleanup = errors.Join(cleanup, r.src.Close(), r.target.Close(), r.storage.Close())
	if r.uncertain {
		cleanup = errors.Join(cleanup, ErrProviderCleanupUncertain)
	}
	r.closeErr = errors.Join(cleanup, r.claim.CloseAfterDrain(cleanup))
	return r.closeErr
}
func (r *restoreExecutor) check(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || r.verify() != nil || r.src.Verify() != nil || r.stage != nil && r.stage.Verify() != nil {
		return ErrUnavailable
	}
	return nil
}
func (r *restoreExecutor) closeFile(f *os.File) error {
	if e := f.Close(); e != nil {
		r.uncertain = true
		return ErrProviderCleanupUncertain
	}
	return nil
}
func restoreID(id volumeguard.Identity, q RestoreRequest) (string, string) {
	key := hashText(q.Owner + "\x00" + q.Confirmed.ID + "\x00" + q.Target + "\x00" + q.RequestKey)
	return hashText("restore\x00" + identityHash(id) + "\x00" + key)[:32], key
}
func (r *restoreExecutor) readReceipt(name string) (restoreReceipt, error) {
	var v restoreReceipt
	if e := r.stage.CheckRestoreReceipt(name); e != nil {
		return v, ErrCorrupt
	}
	f, e := r.stage.OpenSealed(name, "receipt.json")
	if e != nil {
		return v, ErrCorrupt
	}
	raw, e := io.ReadAll(io.LimitReader(f, maxObjectReceipt+1))
	ce := r.closeFile(f)
	if e != nil || ce != nil || len(raw) > maxObjectReceipt {
		return v, ErrCorrupt
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e = d.Decode(&v); e != nil {
		return v, ErrCorrupt
	}
	canonical, e := json.Marshal(v)
	if e != nil || !bytes.Equal(raw, canonical) || v.Version != 1 || v.SourceHash != identityHash(r.targetID) || v.StorageHash != identityHash(r.storageID) || !validHex(v.RequestHash, 32) || name != v.Result.ID || name != hashText("restore\x00" + identityHash(r.targetID) + "\x00" + v.RequestHash)[:32] || !validReceipt(v.Confirmed) || v.Result.Owner != v.Confirmed.Owner || v.Result.VersionID != v.Confirmed.ID || !safePath(v.Result.Target) || v.Result.SHA256 != v.Confirmed.SHA256 || v.Result.Size != v.Confirmed.Size || v.TargetStamp.Size != v.Result.Size || v.TargetStamp.Inode == 0 || v.Result.Metadata != v.Confirmed.Metadata || !v.Result.Metadata.matches(v.TargetStamp) || !v.Result.Metadata.Known && v.TargetStamp.Mode != 0400 || v.Result.Metadata.Known && v.TargetStamp.Mode&0400 == 0 || v.TargetStamp.Links != 1 {
		return v, ErrCorrupt
	}
	return v, nil
}
func sameRestoreFile(a, b objectStamp) bool {
	// rename may change ctime: the historical stage stamp is deliberately not
	// mistaken for a post-rename timestamp. Require same inode/owner/mode/mtime,
	// exact length, one link plus full digest and stable post-rename ctime.
	a.CtimeNS = 0
	b.CtimeNS = 0
	return a == b
}
func (r *restoreExecutor) readback(ctx context.Context, v restoreReceipt) error {
	if e := r.check(ctx); e != nil {
		return e
	}
	f, e := r.target.OpenFile(v.Result.Target, os.O_RDONLY, 0)
	if e != nil {
		return ErrConflict
	}
	before, e := f.Stat()
	if e != nil {
		r.closeFile(f)
		return ErrCorrupt
	}
	st, e := fileStamp(before)
	if e != nil || !sameRestoreFile(st, v.TargetStamp) {
		r.closeFile(f)
		return ErrConflict
	}
	digest, e := hashStream(ctx, f, v.Result.Size, nil)
	after, ae := f.Stat()
	ce := r.closeFile(f)
	end, se := fileStamp(after)
	now, ne := r.target.Stat(v.Result.Target)
	named, nse := fileStamp(now)
	if e != nil || ae != nil || ce != nil || se != nil || ne != nil || nse != nil || st != end || end != named || !os.SameFile(before, now) || digest != v.Result.SHA256 {
		return ErrCorrupt
	}
	return r.check(ctx)
}

func (r *restoreExecutor) Restore(ctx context.Context, q RestoreRequest) (out RestoreResult, err error) {
	if ctx == nil || !textOK(q.Owner, 128) || q.Owner != q.Confirmed.Owner || !validReceipt(q.Confirmed) || !validHex(q.Confirmed.ObjectID, 16) || !safePath(q.Target) || !opaque(q.RequestKey, 64) || q.Confirmed.Size > maxVersionCopy {
		return out, ErrInvalid
	}
	if !r.mu.TryLock() {
		return out, ErrBusy
	}
	defer r.mu.Unlock()
	if r.closed || r.uncertain {
		return out, ErrUnavailable
	}
	defer func() {
		if errors.Is(err, volumeguard.ErrVersionObjectsCleanupUncertain) || errors.Is(err, ErrProviderCleanupUncertain) {
			r.uncertain = true
		}
	}()
	c, cancel := context.WithTimeout(ctx, r.opts.WorkTimeout)
	defer cancel()
	if e := r.check(c); e != nil {
		return out, e
	}
	confirmed, release, e := r.opts.ConfirmGrant(c, q)
	if e != nil || release == nil || confirmed != q.Confirmed {
		if release != nil {
			release()
		}
		return out, ErrForbidden
	}
	defer release()
	if e = r.check(c); e != nil {
		return out, e
	}
	// Read historical snapshot proof without recursively acquiring an ACL grant:
	// this operation already holds the exact stable dual-scope confirmation.
	p := &Provider{source: r.target, destination: r.storage, objects: r.src, sourceID: r.targetID, storageID: r.storageID, verify: r.verify}
	snap, e := p.readReceipt(confirmed.ObjectID)
	if p.uncertain {
		r.uncertain = true
		return out, ErrProviderCleanupUncertain
	}
	if e != nil || snap.Owner != confirmed.Owner || snap.Path != confirmed.Path || snap.SHA256 != confirmed.SHA256 || snap.Size != confirmed.Size || confirmed.Metadata.Known && snap.Metadata != confirmed.Metadata {
		return out, ErrCorrupt
	}
	// An older index receipt remains explicitly unknown even if the storage
	// has metadata. No opportunistic upgrade or client-supplied mode/time.
	metadata := confirmed.Metadata
	if metadata.Known && (metadata.Mode&0400 == 0 || r.opts.PermitMetadata == nil || r.opts.PermitMetadata(c, q, metadata) != nil) {
		return out, ErrForbidden
	}
	// Pure policy callbacks must honor the work deadline; never admit a
	// late successful callback into stage initialization or mutation.
	if e = r.check(c); e != nil {
		return out, e
	}
	if r.stage == nil {
		r.stage, e = volumeguard.OpenVersionObjects(r.target, r.verify)
		if e != nil {
			return out, e
		}
	}
	id, key := restoreID(r.targetID, q)
	if _, e = r.stage.StatEntry(id); e == nil {
		v, e := r.readReceipt(id)
		if e != nil {
			return out, e
		}
		if v.RequestHash != key || v.Confirmed != confirmed || v.Result.Target != q.Target {
			return out, ErrConflict
		}
		if e = p.verifyBlob(c, snap); e != nil {
			if p.uncertain {
				r.uncertain = true
				return out, ErrProviderCleanupUncertain
			}
			return out, e
		}
		if e = r.readback(c, v); e != nil {
			return out, e
		}
		if e = r.stage.SyncStage(); e != nil {
			return out, e
		}
		return v.Result, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, ErrCorrupt
	}
	// Bounded receipt-only registry. Any interrupted intent or foreign object
	// remains intact and blocks new restore; no automatic reconciliation.
	items, e := r.stage.Entries(r.opts.MaxReceipts + 1)
	if e != nil {
		return out, e
	}
	if len(items) >= r.opts.MaxReceipts {
		return out, ErrQuota
	}
	for _, it := range items {
		if !it.IsDir() || !validHex(it.Name(), 16) {
			return out, ErrCorrupt
		}
		if _, e = r.readReceipt(it.Name()); e != nil {
			return out, e
		}
	}
	if _, e = r.target.Stat(q.Target); e == nil {
		return out, ErrCollision
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, ErrUnavailable
	}
	// Verify actual sealed source descriptor and identity before copying.
	src, e := r.src.OpenSealed(snap.ObjectID, "blob")
	if e != nil {
		return out, ErrCorrupt
	}
	defer func() {
		if ce := r.closeFile(src); ce != nil {
			out = RestoreResult{}
			err = ce
		}
	}()
	info, e := src.Stat()
	if e != nil {
		return out, e
	}
	st, e := fileStamp(info)
	if e != nil || st != snap.Blob {
		return out, ErrCorrupt
	}
	const overhead = uint64(64 << 10)
	if r.opts.ReserveBytes > ^uint64(0)-overhead-uint64(snap.Size) || r.stage.FreeAtLeast(r.opts.ReserveBytes+overhead+uint64(snap.Size)) != nil {
		return out, ErrQuota
	}
	if e = r.stage.CreateScratch(id); e != nil {
		return out, e
	}
	dst, e := r.stage.CreateScratchFile(id, "blob")
	if e != nil {
		return out, e
	}
	defer func() {
		if ce := r.closeFile(dst); ce != nil {
			out = RestoreResult{}
			err = ce
		}
	}()
	digest, e := hashStream(c, src, snap.Size, dst)
	if e != nil || digest != snap.SHA256 {
		return out, ErrCorrupt
	}
	if e = dst.Sync(); e != nil {
		return out, e
	}
	if e = dst.Chmod(0400); e != nil {
		return out, e
	}
	if e = dst.Sync(); e != nil {
		return out, e
	}
	if _, e = dst.Seek(0, io.SeekStart); e != nil {
		return out, e
	}
	copied, e := hashStream(c, dst, snap.Size, nil)
	if e != nil || copied != digest {
		return out, ErrCorrupt
	}
	di, e := dst.Stat()
	if e != nil {
		return out, e
	}
	ds, e := fileStamp(di)
	if e != nil || ds.Mode != 0400 || ds.Links != 1 || os.SameFile(info, di) {
		return out, ErrCorrupt
	}
	// Source remains exact, including ctime, and source name still points to
	// verified sealed same physical object.
	checkSource := func() error {
		if e := r.check(c); e != nil {
			return e
		}
		after, e := src.Stat()
		if e != nil {
			return ErrCorrupt
		}
		now, e := fileStamp(after)
		if e != nil || now != st {
			return ErrCorrupt
		}
		f, e := r.src.OpenSealed(snap.ObjectID, "blob")
		if e != nil {
			return ErrCorrupt
		}
		named, e := f.Stat()
		ce := r.closeFile(f)
		nst, nse := fileStamp(named)
		if e != nil || ce != nil || nse != nil || nst != st || !os.SameFile(info, named) {
			return ErrCorrupt
		}
		return nil
	}
	if e = checkSource(); e != nil {
		return out, e
	}
	// Set safe mode and exact mtime on the private, already-digest-verified
	// descriptor only. Recheck exact metadata before writing durable intent.
	if metadata.Known {
		if e = applyVersionMetadata(dst, metadata); e != nil {
			return out, e
		}
		after, e := dst.Stat()
		if e != nil {
			return out, e
		}
		applied, e := fileStamp(after)
		if e != nil || !os.SameFile(di, after) || applied.Inode != ds.Inode || applied.Links != 1 || applied.Size != ds.Size || applied.UID != ds.UID || applied.GID != ds.GID || !metadata.matches(applied) || after.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
			return out, ErrCorrupt
		}
		ds = applied
	}
	v := restoreReceipt{Version: 1, SourceHash: identityHash(r.targetID), StorageHash: identityHash(r.storageID), RequestHash: key, Confirmed: confirmed, Result: RestoreResult{Metadata: metadata, ID: id, Owner: q.Owner, VersionID: confirmed.ID, Target: q.Target, SHA256: digest, Size: snap.Size}, TargetStamp: ds}
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > maxObjectReceipt {
		return out, ErrCorrupt
	}
	receipt, e := r.stage.CreateScratchFile(id, "receipt.json")
	if e != nil {
		return out, e
	}
	n, e := receipt.Write(raw)
	if e == nil && n != len(raw) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = receipt.Sync()
	}
	if e == nil {
		e = receipt.Chmod(0400)
	}
	if e == nil {
		e = receipt.Sync()
	}
	ce := r.closeFile(receipt)
	if e == nil {
		e = ce
	}
	if e != nil {
		return out, e
	}
	if e = checkSource(); e != nil {
		return out, e
	}
	if e = r.stage.PublishRestore(id, q.Target, dst, os.FileMode(ds.Mode), ds.MtimeNS); e != nil {
		if errors.Is(e, os.ErrExist) {
			return out, ErrCollision
		}
		return out, e
	}
	// No success without actual public target readback followed by durable
	// receipt. Errors leave the pending record and any published target intact.
	if e = r.readback(c, v); e != nil {
		return out, e
	}
	if e = checkSource(); e != nil {
		return out, e
	}
	if e = r.stage.CompleteRestore(id); e != nil {
		return out, e
	}
	return v.Result, nil
}
