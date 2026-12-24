package fileversions

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const maxVersionCopy = 64 << 20
const maxObjectReceipt = 4096

var ErrSourceChanged = errors.New("source changed during version snapshot")
var ErrProviderCleanupUncertain = errors.New("version provider cleanup uncertain")

type CopyOperation string

const (
	OpSnapshot        CopyOperation = "snapshot_copy"
	OpVerifyImmutable CopyOperation = "verify_immutable"
)

type CopyAccess struct {
	Metadata FileMetadata

	Operation                     CopyOperation
	Owner, Path, ObjectID, SHA256 string
	Size                          int64
}

// SnapshotAuthority must prove a dedicated independent destination mount,
// immutable private object namespace and a stable source read scope, fencing
// all conflicting writers for the lifetime. It is not a bare identity check
// or a reusable trash/upload claim. No production authority is implemented.
type SnapshotAuthority interface {
	ClaimVersionStorage(volumeguard.Identity, volumeguard.Identity) (SnapshotClaim, error)
}
type SnapshotClaim interface {
	VerifyVersionStorage(volumeguard.Identity, volumeguard.Identity) error
	CloseAfterDrain(error) error
}
type ProviderOptions struct {
	MaxFileBytes, MaxStoredBytes int64
	MaxObjects                   int
	ReserveBytes                 uint64
	WorkTimeout                  time.Duration
	Authority                    SnapshotAuthority
	// Must stay safe/nonblocking while ReadGrant is held.
	Isolated  func(*volumeguard.PinnedRoot, *volumeguard.PinnedRoot) bool
	Authorize func(context.Context, CopyAccess) error
	// Stable current principal/owner/read path grant through copy/receipt or
	// verification. No stale admission snapshot may substitute.
	ReadGrant func(context.Context, CopyAccess) (func(), error)
	Now       func() time.Time
}
type SnapshotRequest struct{ Owner, Path, RequestKey, ExpectedSHA256 string }
type SnapshotResult struct {
	Metadata FileMetadata

	Owner, Path, ObjectID, SHA256 string
	Size                          int64
	CreatedAt                     time.Time
	keyHash                       string
}

// IndexRequest binds the provider receipt to the exact original idempotency
// key. It is an ephemeral trusted request, not an authorization or restore.
func (s SnapshotResult) IndexRequest(key string) (Request, error) {
	if !opaque(key, 64) || snapshotKey(s.Owner, s.Path, key) != s.keyHash {
		return Request{}, ErrInvalid
	}
	return Request{Owner: s.Owner, Path: s.Path, ObjectID: s.ObjectID, SHA256: s.SHA256, Size: s.Size, RequestKey: key}, nil
}

type objectStamp struct {
	Inode, Links           uint64
	UID, GID, Mode         uint32
	Size, MtimeNS, CtimeNS int64
}
type snapshotReceipt struct {
	Metadata FileMetadata `json:",omitzero"`

	Version                                       int
	SourceHash, StorageHash, RequestHash          string
	Owner, Path, ObjectID, SHA256, ExpectedSHA256 string
	Size                                          int64
	CreatedAt                                     time.Time
	Source, Blob                                  objectStamp
}

func (r snapshotReceipt) result() SnapshotResult {
	return SnapshotResult{Metadata: r.Metadata, Owner: r.Owner, Path: r.Path, ObjectID: r.ObjectID, SHA256: r.SHA256, Size: r.Size, CreatedAt: r.CreatedAt, keyHash: r.RequestHash}
}
func (r snapshotReceipt) access(op CopyOperation) CopyAccess {
	return CopyAccess{Metadata: r.Metadata, Operation: op, Owner: r.Owner, Path: r.Path, ObjectID: r.ObjectID, SHA256: r.SHA256, Size: r.Size}
}

type Provider struct {
	mu                  sync.Mutex
	source, destination *volumeguard.PinnedRoot
	objects             *volumeguard.VersionObjectRoot
	sourceID, storageID volumeguard.Identity
	claim               SnapshotClaim
	verify              func() error
	opts                ProviderOptions
	closed, uncertain   bool
	closeErr            error
}

func validProvider(o ProviderOptions) bool {
	return o.MaxFileBytes >= 0 && o.MaxFileBytes <= maxVersionCopy && o.MaxStoredBytes > 0 && o.MaxFileBytes <= o.MaxStoredBytes && o.MaxObjects > 0 && o.MaxObjects <= maxRecords && o.ReserveBytes > 0 && o.WorkTimeout > 0 && o.WorkTimeout <= 5*time.Minute && o.Authority != nil && o.Isolated != nil && o.Authorize != nil && o.ReadGrant != nil
}
func distinctStorage(a, b volumeguard.Identity) bool {
	if a.Validate() != nil || b.Validate() != nil || a.UUID == b.UUID || a.MountPoint == b.MountPoint {
		return false
	}
	within := func(parent, child string) bool {
		rel, e := filepath.Rel(parent, child)
		return e != nil || rel == "." || !filepath.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
	}
	return !within(a.MountPoint, b.MountPoint) && !within(b.MountPoint, a.MountPoint)
}
func snapshotKey(owner, file, key string) string {
	return hashText(owner + "\x00" + file + "\x00" + key)
}
func objectID(source volumeguard.Identity, keyHash string) string {
	return hashText(identityHash(source) + "\x00" + keyHash)[:32]
}

// OpenProvider verifies BOTH actual UUID/mountpoint/marker identities, and
// insists on distinct filesystems before acquiring a typed private storage
// authority. It is not wired into App. No restore/purge API is exposed.
func OpenProvider(sourceID, storageID volumeguard.Identity, o ProviderOptions) (*Provider, error) {
	if !validProvider(o) || !distinctStorage(sourceID, storageID) {
		return nil, ErrInvalid
	}
	src, e := volumeguard.Open(sourceID)
	if e != nil {
		return nil, ErrUnavailable
	}
	dst, e := volumeguard.Open(storageID)
	if e != nil {
		src.Close()
		return nil, ErrUnavailable
	}
	return openProviderPinned(src, dst, sourceID, storageID, func() error {
		if src.VerifyTrashAttached(sourceID) != nil || dst.VerifyTrashAttached(storageID) != nil {
			return ErrUnavailable
		}
		return nil
	}, o, true)
}

// Takes ownership of fresh pinned roots. Synthetic fixture may disable only
// the distinct-filesystem check; never available as a production constructor.
func openProviderPinned(src, dst *volumeguard.PinnedRoot, sourceID, storageID volumeguard.Identity, check func() error, o ProviderOptions, separate bool) (p *Provider, err error) {
	if src == nil || dst == nil {
		return nil, ErrInvalid
	}
	var stage *volumeguard.VersionObjectRoot
	var claim SnapshotClaim
	uncertain := false
	defer func() {
		if p != nil {
			return
		}
		var cleanup error
		if stage != nil {
			cleanup = stage.Close()
		}
		cleanup = errors.Join(cleanup, src.Close(), dst.Close())
		if uncertain {
			cleanup = errors.Join(cleanup, ErrProviderCleanupUncertain)
		}
		if claim != nil {
			cleanup = errors.Join(cleanup, claim.CloseAfterDrain(cleanup))
		}
		if cleanup != nil {
			err = errors.Join(err, ErrProviderCleanupUncertain)
		}
	}()
	if check == nil || !validProvider(o) || !distinctStorage(sourceID, storageID) {
		return nil, ErrInvalid
	}
	if check() != nil || !o.Isolated(src, dst) {
		return nil, ErrUnavailable
	}
	info, e := dst.Stat(".")
	if e != nil || !info.IsDir() || separate && src.SharesFilesystem(info) {
		return nil, ErrUnavailable
	}
	claim, err = o.Authority.ClaimVersionStorage(sourceID, storageID)
	if err != nil || claim == nil {
		return nil, ErrUnavailable
	}
	verify := func() error {
		if check() != nil || claim.VerifyVersionStorage(sourceID, storageID) != nil || !o.Isolated(src, dst) {
			return ErrUnavailable
		}
		return nil
	}
	if e = verify(); e != nil {
		return nil, e
	}
	stage, err = volumeguard.OpenVersionObjects(dst, verify)
	if err != nil {
		uncertain = errors.Is(err, volumeguard.ErrVersionObjectsCleanupUncertain)
		return nil, ErrUnavailable
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &Provider{source: src, destination: dst, objects: stage, sourceID: sourceID, storageID: storageID, claim: claim, verify: verify, opts: o}, nil
}
func (p *Provider) lock() error {
	if !p.mu.TryLock() {
		return ErrBusy
	}
	if p.closed || p.uncertain {
		p.mu.Unlock()
		return ErrUnavailable
	}
	return nil
}
func (p *Provider) Close() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return p.closeErr
	}
	p.closed = true
	cleanup := errors.Join(p.objects.Close(), p.source.Close(), p.destination.Close())
	if p.uncertain {
		cleanup = errors.Join(cleanup, ErrProviderCleanupUncertain)
	}
	p.closeErr = errors.Join(cleanup, p.claim.CloseAfterDrain(cleanup))
	if p.closeErr != nil {
		p.closeErr = errors.Join(p.closeErr, ErrProviderCleanupUncertain)
	}
	return p.closeErr
}
func (p *Provider) closeFile(f *os.File) error {
	if f == nil {
		return nil
	}
	if e := f.Close(); e != nil {
		p.uncertain = true
		return ErrProviderCleanupUncertain
	}
	return nil
}
func (p *Provider) checkStorage(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || p.verify() != nil || p.objects.Verify() != nil {
		return ErrUnavailable
	}
	return nil
}
func (p *Provider) authorize(ctx context.Context, a CopyAccess) error {
	if e := p.checkStorage(ctx); e != nil {
		return e
	}
	if e := p.opts.Authorize(ctx, a); e != nil {
		return ErrForbidden
	}
	return nil
}
func (p *Provider) grant(ctx context.Context, a CopyAccess) (func(), error) {
	if e := p.authorize(ctx, a); e != nil {
		return nil, e
	}
	release, e := p.opts.ReadGrant(ctx, a)
	if e != nil || release == nil {
		if release != nil {
			release()
		}
		return nil, ErrForbidden
	}
	if e = p.checkStorage(ctx); e != nil {
		release()
		return nil, e
	}
	return release, nil
}
func (p *Provider) readReceipt(name string) (snapshotReceipt, error) {
	var r snapshotReceipt
	if e := p.objects.CheckComplete(name); e != nil {
		return r, ErrCorrupt
	}
	f, e := p.objects.OpenSealed(name, "receipt.json")
	if e != nil {
		return r, ErrCorrupt
	}
	b, e := io.ReadAll(io.LimitReader(f, maxObjectReceipt+1))
	ce := p.closeFile(f)
	if e != nil || ce != nil || len(b) > maxObjectReceipt {
		return r, ErrCorrupt
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(&r); e != nil {
		return r, ErrCorrupt
	}
	canonical, e := json.Marshal(r)
	if e != nil || !bytes.Equal(b, canonical) {
		return r, ErrCorrupt
	}
	if r.Version != 1 || r.SourceHash != identityHash(p.sourceID) || r.StorageHash != identityHash(p.storageID) || !validHex(r.RequestHash, 32) || objectID(p.sourceID, r.RequestHash) != r.ObjectID ||
		name != r.ObjectID || !textOK(r.Owner, 128) || !safePath(r.Path) || !validHex(r.SHA256, 32) || (r.ExpectedSHA256 != "" && r.ExpectedSHA256 != r.SHA256) || r.Size < 0 || r.Size > maxVersionCopy || r.CreatedAt.IsZero() ||
		!r.Metadata.matches(r.Source) || r.Source.Size != r.Size || r.Blob.Size != r.Size || r.Source.Links != 1 || r.Blob.Links != 1 || r.Source.Inode == 0 || r.Blob.Inode == 0 || r.Blob.Mode != 0400 {
		return r, ErrCorrupt
	}
	return r, nil
}
func (p *Provider) scan() (int, int64, error) {
	items, e := p.objects.Entries(p.opts.MaxObjects + 1)
	if e != nil {
		return 0, 0, ErrUnavailable
	}
	if len(items) > p.opts.MaxObjects {
		return 0, 0, ErrQuota
	}
	var total int64
	for _, item := range items {
		// Unknown staging intent is evidence, never automatic deletion or cleanup.
		if !item.IsDir() || !validHex(item.Name(), 16) {
			return 0, 0, ErrCorrupt
		}
		r, e := p.readReceipt(item.Name())
		if e != nil || r.Size > math.MaxInt64-total {
			return 0, 0, ErrCorrupt
		}
		f, e := p.objects.OpenSealed(r.ObjectID, "blob")
		if e != nil {
			return 0, 0, ErrCorrupt
		}
		info, e := f.Stat()
		ce := p.closeFile(f)
		if e != nil || ce != nil {
			return 0, 0, ErrCorrupt
		}
		st, e := fileStamp(info)
		if e != nil || st != r.Blob {
			return 0, 0, ErrCorrupt
		}
		total += r.Size
	}
	return len(items), total, nil
}
func hashStream(ctx context.Context, src io.Reader, n int64, dst io.Writer) (string, error) {
	if n < 0 || n > maxVersionCopy {
		return "", ErrInvalid
	}
	h := sha256.New()
	buf := make([]byte, 32<<10)
	var total int64
	for {
		if e := ctx.Err(); e != nil {
			return "", e
		}
		got, e := src.Read(buf)
		if got > 0 {
			if int64(got) > n-total {
				return "", ErrSourceChanged
			}
			_, _ = h.Write(buf[:got])
			if dst != nil {
				w, we := dst.Write(buf[:got])
				if we != nil {
					return "", we
				}
				if w != got {
					return "", io.ErrShortWrite
				}
			}
			total += int64(got)
		}
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil {
			return "", e
		}
		if got == 0 {
			return "", io.ErrNoProgress
		}
	}
	if total != n {
		return "", ErrSourceChanged
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}
func sourceUnchanged(p *Provider, name string, f *os.File, expected objectStamp) error {
	info, e := f.Stat()
	if e != nil {
		return ErrSourceChanged
	}
	s, e := fileStamp(info)
	if e != nil || s != expected {
		return ErrSourceChanged
	}
	current, e := p.source.Stat(name)
	if e != nil || !os.SameFile(info, current) {
		return ErrSourceChanged
	}
	now, e := fileStamp(current)
	if e != nil || now != expected {
		return ErrSourceChanged
	}
	return nil
}
func (p *Provider) verifyBlob(ctx context.Context, r snapshotReceipt) error {
	if e := p.checkStorage(ctx); e != nil {
		return e
	}
	f, e := p.objects.OpenSealed(r.ObjectID, "blob")
	if e != nil {
		return ErrCorrupt
	}
	info, e := f.Stat()
	if e != nil {
		p.closeFile(f)
		return ErrCorrupt
	}
	st, e := fileStamp(info)
	if e != nil || st != r.Blob {
		p.closeFile(f)
		return ErrCorrupt
	}
	digest, e := hashStream(ctx, f, r.Size, nil)
	after, ae := f.Stat()
	ce := p.closeFile(f)
	end, se := fileStamp(after)
	if e != nil || ae != nil || ce != nil || se != nil || end != r.Blob || digest != r.SHA256 {
		return ErrCorrupt
	}
	return p.checkStorage(ctx)
}

// Snapshot copies the exact already-pinned regular source into an independent
// private O_EXCL file; no hardlink/dedup. Current stable read grant survives
// actual copy, source ctime/inode/size rechecks, sealed readback and atomic
// receipt+blob publication. Interrupted scratch is intentionally retained.
func (p *Provider) Snapshot(ctx context.Context, q SnapshotRequest) (out SnapshotResult, err error) {
	if !textOK(q.Owner, 128) || !safePath(q.Path) || !opaque(q.RequestKey, 64) || (q.ExpectedSHA256 != "" && !validHex(q.ExpectedSHA256, 32)) {
		return out, ErrInvalid
	}
	if e := p.lock(); e != nil {
		return out, e
	}
	defer p.mu.Unlock()
	defer func() {
		if errors.Is(err, volumeguard.ErrVersionObjectsCleanupUncertain) || errors.Is(err, ErrProviderCleanupUncertain) {
			p.uncertain = true
		}
	}()
	if ctx == nil {
		return out, ErrInvalid
	}
	c, cancel := context.WithTimeout(ctx, p.opts.WorkTimeout)
	defer cancel()
	key := snapshotKey(q.Owner, q.Path, q.RequestKey)
	id := objectID(p.sourceID, key)
	a := CopyAccess{Operation: OpSnapshot, Owner: q.Owner, Path: q.Path, ObjectID: id, SHA256: q.ExpectedSHA256}
	if e := p.authorize(c, a); e != nil {
		return out, e
	}
	if _, e := p.objects.StatEntry(id); e == nil {
		r, e := p.readReceipt(id)
		if e != nil {
			return out, e
		}
		if r.Owner != q.Owner || r.Path != q.Path || r.ExpectedSHA256 != q.ExpectedSHA256 || r.RequestHash != key {
			return out, ErrConflict
		}
		release, e := p.grant(c, r.access(OpSnapshot))
		if e != nil {
			return out, e
		}
		defer release()
		if e = p.verifyBlob(c, r); e != nil {
			return out, e
		}
		if e = p.objects.SyncStage(); e != nil {
			return out, e
		}
		return r.result(), nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return out, ErrCorrupt
	}
	count, total, e := p.scan()
	if e != nil {
		return out, e
	}
	src, e := p.source.OpenFile(q.Path, os.O_RDONLY, 0)
	if e != nil {
		return out, ErrUnavailable
	}
	defer func() {
		if ce := p.closeFile(src); ce != nil {
			out = SnapshotResult{}
			err = ce
		}
	}()
	info, e := src.Stat()
	if e != nil {
		return out, ErrUnavailable
	}
	stamp, e := fileStamp(info)
	if e != nil || stamp.Links != 1 {
		return out, ErrUnavailable
	}
	if stamp.Size > p.opts.MaxFileBytes || count >= p.opts.MaxObjects || total > p.opts.MaxStoredBytes || stamp.Size > p.opts.MaxStoredBytes-total {
		return out, ErrQuota
	}
	if e = sourceUnchanged(p, q.Path, src, stamp); e != nil {
		return out, e
	}
	a.Size = stamp.Size
	a.Metadata, e = captureMetadata(info, stamp)
	if e != nil {
		return out, e
	}
	release, e := p.grant(c, a)
	if e != nil {
		return out, e
	}
	defer release()
	if e = sourceUnchanged(p, q.Path, src, stamp); e != nil {
		return out, e
	}
	const overhead = uint64(64 << 10)
	if p.opts.ReserveBytes > ^uint64(0)-overhead-uint64(stamp.Size) {
		return out, ErrQuota
	}
	if e = p.objects.FreeAtLeast(p.opts.ReserveBytes + overhead + uint64(stamp.Size)); e != nil {
		return out, ErrQuota
	}
	if e = p.objects.CreateScratch(id); e != nil {
		return out, e
	}
	blob, e := p.objects.CreateScratchFile(id, "blob")
	if e != nil {
		return out, e
	}
	defer func() {
		if blob != nil {
			if ce := p.closeFile(blob); ce != nil {
				out = SnapshotResult{}
				err = ce
			}
		}
	}()
	digest, e := hashStream(c, src, stamp.Size, blob)
	if e != nil {
		return out, e
	}
	if q.ExpectedSHA256 != "" && q.ExpectedSHA256 != digest {
		return out, ErrConflict
	}
	if e = blob.Sync(); e != nil {
		return out, e
	}
	if e = blob.Chmod(0400); e != nil {
		return out, e
	}
	if e = blob.Sync(); e != nil {
		return out, e
	}
	if _, e = blob.Seek(0, io.SeekStart); e != nil {
		return out, e
	}
	copied, e := hashStream(c, blob, stamp.Size, nil)
	if e != nil || copied != digest {
		return out, ErrCorrupt
	}
	bi, e := blob.Stat()
	if e != nil {
		return out, ErrUnavailable
	}
	bs, e := fileStamp(bi)
	if e != nil || bs.Links != 1 || bs.Mode != 0400 || os.SameFile(info, bi) {
		return out, ErrCorrupt
	}
	e = p.closeFile(blob)
	blob = nil
	if e != nil {
		return out, e
	}
	if e = p.checkStorage(c); e != nil {
		return out, e
	}
	if e = sourceUnchanged(p, q.Path, src, stamp); e != nil {
		return out, e
	}
	r := snapshotReceipt{Metadata: a.Metadata, Version: 1, SourceHash: identityHash(p.sourceID), StorageHash: identityHash(p.storageID), RequestHash: key, Owner: q.Owner, Path: q.Path, ObjectID: id, SHA256: digest, ExpectedSHA256: q.ExpectedSHA256, Size: stamp.Size, CreatedAt: p.opts.Now().UTC(), Source: stamp, Blob: bs}
	raw, e := json.Marshal(r)
	if e != nil || len(raw) > maxObjectReceipt {
		return out, ErrCorrupt
	}
	receipt, e := p.objects.CreateScratchFile(id, "receipt.json")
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
	ce := p.closeFile(receipt)
	if e == nil {
		e = ce
	}
	if e != nil {
		return out, e
	}
	if e = p.checkStorage(c); e != nil {
		return out, e
	}
	if e = sourceUnchanged(p, q.Path, src, stamp); e != nil {
		return out, e
	}
	if e = p.objects.Publish(id); e != nil {
		if errors.Is(e, os.ErrExist) {
			return out, ErrCollision
		}
		return out, e
	}
	return r.result(), nil
}

// VerifyObject supplies the version index's exact immutable proof. It must
// read back the sealed private object under a current stable read grant and
// verified source/destination authority. Historical source data is not read,
// and no restore is performed.
func (p *Provider) VerifyObject(ctx context.Context, q ObjectRequest) (proof ObjectProof, err error) {
	if q.Identity != p.sourceID || !textOK(q.Owner, 128) || !safePath(q.Path) || !validHex(q.ObjectID, 16) || !validHex(q.SHA256, 32) || q.Size < 0 || q.Size > maxVersionCopy {
		return proof, ErrInvalid
	}
	if e := p.lock(); e != nil {
		return proof, e
	}
	defer p.mu.Unlock()
	defer func() {
		if errors.Is(err, volumeguard.ErrVersionObjectsCleanupUncertain) || errors.Is(err, ErrProviderCleanupUncertain) {
			p.uncertain = true
		}
	}()
	if ctx == nil {
		return proof, ErrInvalid
	}
	c, cancel := context.WithTimeout(ctx, p.opts.WorkTimeout)
	defer cancel()
	a := CopyAccess{Operation: OpVerifyImmutable, Owner: q.Owner, Path: q.Path, ObjectID: q.ObjectID, SHA256: q.SHA256, Size: q.Size}
	if e := p.authorize(c, a); e != nil {
		return proof, e
	}
	r, e := p.readReceipt(q.ObjectID)
	if e != nil {
		return proof, e
	}
	if r.Owner != q.Owner || r.Path != q.Path || r.SHA256 != q.SHA256 || r.Size != q.Size {
		return proof, ErrForbidden
	}
	a.Metadata = r.Metadata
	release, e := p.grant(c, a)
	if e != nil {
		return proof, e
	}
	defer release()
	if e = p.verifyBlob(c, r); e != nil {
		return proof, e
	}
	// This proof relies on the explicitly injected trusted immutable-storage
	// authority; chmod alone is NOT claimed to be a hardware immutability seal.
	return ObjectProof{Metadata: r.Metadata, ObjectRequest: q, IndependentCopy: true, Immutable: true, Links: 1}, nil
}
