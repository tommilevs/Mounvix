// Package fileversions is a bounded, receipt-only immutable file version index.
// It does not copy, deduplicate, restore, purge or delete user media. A trusted
// future snapshot provider must supply a verified independent immutable object
// on the configured volume; callers may not infer versions from a hardlink or
// a mutable source file. Production routes are intentionally absent.
package fileversions

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const stateName = "file-version-index-v1.json"
const tempName = "file-version-index-v1.next"
const maxStateBytes = 512 << 10
const maxRecords = 256
const maxVersionsPerFile = 32

var (
	ErrInvalid     = errors.New("invalid file version request")
	ErrUnavailable = errors.New("verified file version storage unavailable")
	ErrForbidden   = errors.New("file version access forbidden")
	ErrNotFound    = errors.New("file version receipt not found")
	ErrConflict    = errors.New("file version receipt conflict")
	ErrQuota       = errors.New("file version limit exceeded")
	ErrBusy        = errors.New("file version index busy")
	ErrCorrupt     = errors.New("file version state unknown or corrupt")
	ErrCollision   = errors.New("restore destination exists")
)

type Limits struct {
	MaxRecords, MaxPerFile, KeepLatest         int
	MaxFileBytes, MaxTotalBytes, MaxOwnerBytes int64
	MaxAge                                     time.Duration
}
type Operation string

const (
	OpInitialize  Operation = "initialize"
	OpRecord      Operation = "record"
	OpList        Operation = "list"
	OpRetention   Operation = "retention_dry_run"
	OpRestorePlan Operation = "restore_plan"
)

type Access struct {
	Metadata FileMetadata

	Operation                                        Operation
	Owner, Path, VersionID, ObjectID, SHA256, Target string
	Size                                             int64
}
type Receipt struct {
	Metadata FileMetadata `json:",omitzero"`

	ID, Owner, Path, ObjectID, SHA256 string
	Size                              int64
	CreatedAt                         time.Time
}
type Request struct {
	Owner, Path, ObjectID, SHA256, RequestKey string
	Size                                      int64
}

// ObjectRequest is exact, root scoped, and uses an opaque immutable-object
// registry ID, never a path, URL, password, or bearer credential.
type ObjectRequest struct {
	Identity                      volumeguard.Identity
	Owner, Path, ObjectID, SHA256 string
	Size                          int64
}

// ObjectProof is supplied only by trusted server-side immutable storage,
// which must prove exact digest/size, independent physical copy, one link,
// and immutability against external writers. This index does not establish
// those facts from a client assertion or create any object itself.
type ObjectProof struct {
	Metadata FileMetadata

	ObjectRequest
	IndependentCopy, Immutable bool
	Links                      uint64
}
type Options struct {
	Limits Limits
	Now    func() time.Time
	// Isolated verifies current app state/config isolation against pinned volume.
	Isolated  func(*volumeguard.PinnedRoot) bool
	Authorize func(context.Context, Access) error
	// RecordGrant must hold stable exact current owner/path/object ACL through
	// the receipt metadata commit. No stale admission snapshot may substitute.
	RecordGrant func(context.Context, Access) (func(), error)
	// Bounded trusted proof callback; obey context cancellation, do not return
	// user contents or perform heavy work on the router.
	VerifyObject func(context.Context, ObjectRequest) (ObjectProof, error)
	ProofTimeout time.Duration
}
type record struct {
	Seq         uint64
	Receipt     Receipt
	RequestHash string
}
type diskState struct {
	Version    int
	VolumeHash string
	NextSeq    uint64
	Records    []record
}
type Index struct {
	mu          sync.Mutex
	state       *os.Root
	stateInfo   os.FileInfo
	lockFD      *os.File
	volume      *volumeguard.PinnedRoot
	verify      func() error
	destination func(string) error
	identity    volumeguard.Identity
	volumeHash  string
	opts        Options
	closed      bool
	closeErr    error
}

func validLimits(l Limits) bool {
	return l.MaxRecords > 0 && l.MaxRecords <= maxRecords && l.MaxPerFile > 0 && l.MaxPerFile <= maxVersionsPerFile && l.MaxPerFile <= l.MaxRecords && l.KeepLatest > 0 && l.KeepLatest <= l.MaxPerFile && l.MaxFileBytes >= 0 && l.MaxTotalBytes > 0 && l.MaxOwnerBytes > 0 && l.MaxOwnerBytes <= l.MaxTotalBytes && l.MaxFileBytes <= l.MaxTotalBytes && l.MaxAge > 0 && l.MaxAge <= 365*24*time.Hour
}
func textOK(s string, max int) bool {
	if len(s) == 0 || len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
func safePath(s string) bool {
	if !textOK(s, 512) || path.Clean(s) != s || strings.ContainsAny(s, "\\:\x00") || strings.HasPrefix(s, "/") {
		return false
	}
	parts := strings.Split(s, "/")
	if len(parts) > 16 {
		return false
	}
	for _, p := range parts {
		if p == "" || p == "." || p == ".." || len(p) > 255 || strings.HasPrefix(p, ".mounvix-") {
			return false
		}
	}
	return true
}
func opaque(s string, max int) bool {
	if len(s) == 0 || len(s) > max {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}
func validHex(s string, n int) bool {
	if len(s) != 2*n || strings.ToLower(s) != s {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == n
}
func hashText(s string) string { b := sha256.Sum256([]byte(s)); return hex.EncodeToString(b[:]) }
func identityHash(id volumeguard.Identity) string {
	return hashText(id.MountPoint + "\x00" + id.UUID + "\x00" + id.Marker)
}
func (r Receipt) access(op Operation, target string) Access {
	return Access{Metadata: r.Metadata, Operation: op, Owner: r.Owner, Path: r.Path, VersionID: r.ID, ObjectID: r.ObjectID, SHA256: r.SHA256, Size: r.Size, Target: target}
}
func validReceipt(r Receipt) bool {
	return validHex(r.ID, 16) && textOK(r.Owner, 128) && safePath(r.Path) && opaque(r.ObjectID, 64) && validHex(r.SHA256, 32) && r.Size >= 0 && !r.CreatedAt.IsZero() && r.Metadata.valid()
}
func validOptions(o Options) bool {
	return validLimits(o.Limits) && o.Isolated != nil && o.Authorize != nil && o.RecordGrant != nil && o.VerifyObject != nil && o.ProofTimeout > 0 && o.ProofTimeout <= 10*time.Second
}

// OpenGuarded validates actual ext4 UUID, marker and current mount instance
// read-only. App-private metadata root is owned by caller and must be on a
// separate filesystem, with dedicated ownership and no untrusted writers.
// Exclusive directory flock prevents cooperating index processes clobbering
// each other's metadata. Snapshot/restore volume writers must use their own
// verified feature lease; this receipt index never writes to the user volume.
func OpenGuarded(ctx context.Context, id volumeguard.Identity, state *os.Root, o Options) (*Index, error) {
	if ctx == nil || state == nil || id.Validate() != nil || !validOptions(o) {
		return nil, ErrInvalid
	}
	p, e := volumeguard.Open(id)
	if e != nil {
		return nil, ErrUnavailable
	}
	idx, e := openPinned(ctx, id, p, state, func() error { return p.VerifyTrashAttached(id) }, o, true)
	if e != nil {
		p.Close()
		return nil, e
	}
	return idx, nil
}

// Synthetic instances may pin disposable directories and disable only the
// separate-device check. This helper is not a public production constructor.
func openPinned(ctx context.Context, id volumeguard.Identity, p *volumeguard.PinnedRoot, state *os.Root, check func() error, o Options, separate bool) (*Index, error) {
	if ctx == nil || p == nil || state == nil || check == nil || id.Validate() != nil || !validOptions(o) {
		return nil, ErrInvalid
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	ri, e := state.Stat(".")
	if e != nil || !privateState(ri, true) || separate && p.SharesFilesystem(ri) {
		return nil, ErrUnavailable
	}
	d, e := state.Open(".")
	if e != nil {
		return nil, ErrUnavailable
	}
	st, e := d.Stat()
	if e != nil || !os.SameFile(st, ri) || !privateState(st, true) {
		d.Close()
		return nil, ErrUnavailable
	}
	if e = lockDirectory(d); e != nil {
		d.Close()
		return nil, ErrBusy
	}
	idx := &Index{state: state, stateInfo: ri, lockFD: d, volume: p, identity: id, volumeHash: identityHash(id), opts: o}
	idx.verify = func() error {
		now, e := state.Stat(".")
		if e != nil || !os.SameFile(now, ri) || !privateState(now, true) || separate && p.SharesFilesystem(now) || check() != nil || !o.Isolated(p) {
			return ErrUnavailable
		}
		return nil
	}
	idx.destination = func(target string) error {
		if !safePath(target) {
			return ErrInvalid
		}
		parent, e := p.Stat(path.Dir(target))
		if e != nil || !parent.IsDir() {
			return ErrUnavailable
		}
		if _, e = p.Stat(target); e == nil {
			return ErrCollision
		} else if !errors.Is(e, os.ErrNotExist) {
			return ErrUnavailable
		}
		return nil
	}
	if e = idx.guard(ctx, Access{Operation: OpInitialize}); e != nil {
		d.Close()
		return nil, e
	}
	if _, e = idx.load(); e != nil {
		d.Close()
		return nil, e
	}
	return idx, nil
}
func (i *Index) lock() error {
	if !i.mu.TryLock() {
		return ErrBusy
	}
	if i.closed {
		i.mu.Unlock()
		return ErrUnavailable
	}
	return nil
}
func (i *Index) guard(ctx context.Context, a Access) error {
	if ctx == nil || ctx.Err() != nil || i.verify() != nil {
		return ErrUnavailable
	}
	if e := i.opts.Authorize(ctx, a); e != nil {
		return ErrForbidden
	}
	return nil
}
func (i *Index) Close() error {
	if i == nil {
		return nil
	}
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.closed {
		return i.closeErr
	}
	i.closed = true
	i.closeErr = errors.Join(i.lockFD.Close(), i.volume.Close())
	return i.closeErr
}
func (i *Index) regular(name string) (os.FileInfo, error) {
	st, e := i.state.Lstat(name)
	if errors.Is(e, os.ErrNotExist) {
		return nil, ErrNotFound
	}
	if e != nil || !privateState(st, false) {
		return nil, ErrCorrupt
	}
	return st, nil
}
func (i *Index) load() (diskState, error) {
	if i.verify() != nil {
		return diskState{}, ErrUnavailable
	}
	// Any unknown pending write is evidence, not garbage. Never discard it,
	// infer an empty index, or automatically roll metadata back.
	if _, e := i.state.Lstat(tempName); !errors.Is(e, os.ErrNotExist) {
		return diskState{}, ErrCorrupt
	}
	st, e := i.regular(stateName)
	if errors.Is(e, ErrNotFound) {
		return diskState{Version: 1, VolumeHash: i.volumeHash, NextSeq: 1, Records: []record{}}, nil
	}
	if e != nil {
		return diskState{}, e
	}
	f, e := i.state.Open(stateName)
	if e != nil {
		return diskState{}, ErrUnavailable
	}
	now, e := f.Stat()
	if e != nil || !privateState(now, false) || !os.SameFile(st, now) {
		f.Close()
		return diskState{}, ErrCorrupt
	}
	b, e := io.ReadAll(io.LimitReader(f, maxStateBytes+1))
	ce := f.Close()
	if e != nil || ce != nil || len(b) > maxStateBytes {
		return diskState{}, ErrCorrupt
	}
	var ds diskState
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if e = dec.Decode(&ds); e != nil || !validDisk(ds, i.volumeHash) {
		return diskState{}, ErrCorrupt
	}
	// The store only writes canonical JSON. Refuse duplicates/unknown encoding
	// or noncanonical old formats rather than guessing which receipt is true.
	canonical, e := json.Marshal(ds)
	if e != nil || !bytes.Equal(b, canonical) {
		return diskState{}, ErrCorrupt
	}
	return ds, nil
}
func validDisk(ds diskState, volumeHash string) bool {
	if ds.Version != 1 || ds.VolumeHash != volumeHash || ds.NextSeq == 0 || ds.Records == nil || len(ds.Records) > maxRecords {
		return false
	}
	keys := map[string]bool{}
	ids := map[string]bool{}
	objects := map[string]bool{}
	seqs := map[uint64]bool{}
	counts := map[string]int{}
	var total int64
	for _, r := range ds.Records {
		v := r.Receipt
		if !validReceipt(v) || !validHex(r.RequestHash, 32) || keys[r.RequestHash] || ids[v.ID] || objects[v.ObjectID] || r.Seq == 0 || r.Seq >= ds.NextSeq || seqs[r.Seq] || v.Size > math.MaxInt64-total {
			return false
		}
		total += v.Size
		key := v.Owner + "\x00" + v.Path
		counts[key]++
		if counts[key] > maxVersionsPerFile {
			return false
		}
		keys[r.RequestHash] = true
		ids[v.ID] = true
		objects[v.ObjectID] = true
		seqs[r.Seq] = true
	}
	return true
}
func (i *Index) save(ds diskState) error {
	if i.verify() != nil {
		return ErrUnavailable
	}
	if !validDisk(ds, i.volumeHash) {
		return ErrCorrupt
	}
	b, e := json.Marshal(ds)
	if e != nil || len(b) > maxStateBytes {
		return ErrQuota
	}
	// Preserve old receipt state and any ambiguous pending intent. Only this
	// writer creates the known temp exclusively. No cleanup or purge on error.
	f, e := i.state.OpenFile(tempName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return ErrUnavailable
	}
	st, e := f.Stat()
	if e != nil || !privateState(st, false) {
		f.Close()
		return ErrCorrupt
	}
	n, e := f.Write(b)
	if e == nil && n != len(b) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return ErrUnavailable
	}
	if i.verify() != nil {
		return ErrUnavailable
	}
	if e = i.state.Rename(tempName, stateName); e != nil {
		return ErrUnavailable
	}
	if e = i.lockFD.Sync(); e != nil {
		return ErrUnavailable
	}
	return nil
}
func (i *Index) verifyObject(ctx context.Context, r Receipt) error {
	_, e := i.objectMetadata(ctx, r)
	return e
}
func (i *Index) objectMetadata(ctx context.Context, r Receipt) (FileMetadata, error) {
	if i.verify() != nil {
		return FileMetadata{}, ErrUnavailable
	}
	q := ObjectRequest{Identity: i.identity, Owner: r.Owner, Path: r.Path, ObjectID: r.ObjectID, SHA256: r.SHA256, Size: r.Size}
	c, cancel := context.WithTimeout(ctx, i.opts.ProofTimeout)
	defer cancel()
	proof, e := i.opts.VerifyObject(c, q)
	if e != nil || c.Err() != nil || proof.ObjectRequest != q || !proof.Immutable || !proof.IndependentCopy || proof.Links != 1 || !proof.Metadata.valid() || r.Metadata.Known && r.Metadata != proof.Metadata {
		return FileMetadata{}, ErrUnavailable
	}
	if i.verify() != nil {
		return FileMetadata{}, ErrUnavailable
	}
	return proof.Metadata, nil
}

// Record registers only a proved immutable version receipt. Unique object IDs
// are never reused across receipts, even if file digests match. No hardlink
// dedup and no implicit copy. Duplicate request keys are idempotent only for
// the exact owner/path/object/digest/size and revalidated proof.
func (i *Index) Record(ctx context.Context, r Request) (Receipt, error) {
	if !textOK(r.Owner, 128) || !safePath(r.Path) || !opaque(r.ObjectID, 64) || !opaque(r.RequestKey, 64) || !validHex(r.SHA256, 32) || r.Size < 0 {
		return Receipt{}, ErrInvalid
	}
	if e := i.lock(); e != nil {
		return Receipt{}, e
	}
	defer i.mu.Unlock()
	v := Receipt{Owner: r.Owner, Path: r.Path, ObjectID: r.ObjectID, SHA256: r.SHA256, Size: r.Size}
	if e := i.guard(ctx, v.access(OpRecord, "")); e != nil {
		return Receipt{}, e
	}
	ds, e := i.load()
	if e != nil {
		return Receipt{}, e
	}
	key := hashText(r.Owner + "\x00" + r.Path + "\x00" + r.RequestKey)
	var ownerBytes, total int64
	count := 0
	for _, entry := range ds.Records {
		q := entry.Receipt
		if entry.RequestHash == key {
			if q.Owner != r.Owner || q.Path != r.Path || q.ObjectID != r.ObjectID || q.SHA256 != r.SHA256 || q.Size != r.Size {
				return Receipt{}, ErrConflict
			}
			if e = i.guard(ctx, q.access(OpRecord, "")); e != nil {
				return Receipt{}, e
			}
			if e = i.verifyObject(ctx, q); e != nil {
				return Receipt{}, e
			}
			if e = i.guard(ctx, q.access(OpRecord, "")); e != nil {
				return Receipt{}, e
			}
			return q, nil
		}
		if q.ObjectID == r.ObjectID {
			return Receipt{}, ErrConflict
		}
		total += q.Size
		if q.Owner == r.Owner {
			ownerBytes += q.Size
			if q.Path == r.Path {
				count++
			}
		}
	}
	l := i.opts.Limits
	if len(ds.Records) >= l.MaxRecords || count >= l.MaxPerFile || r.Size > l.MaxFileBytes || total > l.MaxTotalBytes || ownerBytes > l.MaxOwnerBytes || r.Size > l.MaxTotalBytes-total || r.Size > l.MaxOwnerBytes-ownerBytes || ds.NextSeq == ^uint64(0) {
		return Receipt{}, ErrQuota
	}
	var raw [16]byte
	if _, e = rand.Read(raw[:]); e != nil {
		return Receipt{}, ErrUnavailable
	}
	v.ID = hex.EncodeToString(raw[:])
	v.CreatedAt = i.opts.Now().UTC()
	for _, entry := range ds.Records {
		if entry.Receipt.ID == v.ID {
			return Receipt{}, ErrConflict
		}
	}
	v.Metadata, e = i.objectMetadata(ctx, v)
	if e != nil {
		return Receipt{}, e
	}
	if e = i.guard(ctx, v.access(OpRecord, "")); e != nil {
		return Receipt{}, e
	}
	release, e := i.opts.RecordGrant(ctx, v.access(OpRecord, ""))
	if e != nil || release == nil {
		if release != nil {
			release()
		}
		return Receipt{}, ErrForbidden
	}
	defer release()
	if ctx.Err() != nil || i.verify() != nil {
		return Receipt{}, ErrUnavailable
	}
	ds.Records = append(ds.Records, record{Seq: ds.NextSeq, Receipt: v, RequestHash: key})
	ds.NextSeq++
	if e = i.save(ds); e != nil {
		return Receipt{}, e
	}
	return v, nil
}

func (i *Index) scoped(ctx context.Context, op Operation, owner, file string) ([]record, error) {
	if !textOK(owner, 128) || !safePath(file) {
		return nil, ErrInvalid
	}
	if e := i.guard(ctx, Access{Operation: op, Owner: owner, Path: file}); e != nil {
		return nil, e
	}
	ds, e := i.load()
	if e != nil {
		return nil, e
	}
	result := []record{}
	for _, q := range ds.Records {
		r := q.Receipt
		if r.Owner != owner || r.Path != file {
			continue
		}
		if e = i.guard(ctx, r.access(op, "")); e != nil {
			return nil, e
		}
		result = append(result, q)
	}
	sort.Slice(result, func(a, b int) bool { return result[a].Seq > result[b].Seq })
	return result, nil
}

// Receipts is historical metadata, not a guarantee of current object availability.
func (i *Index) Receipts(ctx context.Context, owner, file string) ([]Receipt, error) {
	if e := i.lock(); e != nil {
		return nil, e
	}
	defer i.mu.Unlock()
	records, e := i.scoped(ctx, OpList, owner, file)
	if e != nil {
		return nil, e
	}
	out := make([]Receipt, 0, len(records))
	for _, q := range records {
		out = append(out, q.Receipt)
	}
	return out, nil
}

type Candidate struct {
	VersionID, Reason string
	Size              int64
}
type RetentionPlan struct {
	Receipts         []Receipt
	Candidates       []Candidate
	KeepLatest       int
	AtAdmissionLimit bool
}

// RetentionDryRun is informational only, with at least KeepLatest protected.
// All versions for this exact file must still have trusted proof; unknown
// old state or unavailable objects produce no eligibility recommendation.
func (i *Index) RetentionDryRun(ctx context.Context, owner, file string) (RetentionPlan, error) {
	if e := i.lock(); e != nil {
		return RetentionPlan{}, e
	}
	defer i.mu.Unlock()
	records, e := i.scoped(ctx, OpRetention, owner, file)
	if e != nil {
		return RetentionPlan{}, e
	}
	out := RetentionPlan{Receipts: []Receipt{}, Candidates: []Candidate{}, KeepLatest: i.opts.Limits.KeepLatest, AtAdmissionLimit: len(records) >= i.opts.Limits.MaxPerFile}
	now := i.opts.Now()
	for n, q := range records {
		r := q.Receipt
		if e = i.verifyObject(ctx, r); e != nil {
			return RetentionPlan{}, e
		}
		if e = i.guard(ctx, r.access(OpRetention, "")); e != nil {
			return RetentionPlan{}, e
		}
		out.Receipts = append(out.Receipts, r)
		if n >= out.KeepLatest {
			why := "over_keep_limit"
			if !now.Before(r.CreatedAt.Add(i.opts.Limits.MaxAge)) {
				why = "older_than_retention"
			}
			out.Candidates = append(out.Candidates, Candidate{r.ID, why, r.Size})
		}
	}
	return out, nil
}

type RestorePlan struct {
	Receipt           Receipt
	Target            string
	RequiresNoReplace bool
}

// PrepareRestore verifies the exact source proof and destination absence, plus
// current ACL on both paths. It never writes a target or issues a bearer
// grant. A future executor must revalidate all proofs and acquire the stable
// current mutation grant and exclusive feature lease at actual publication.
func (i *Index) PrepareRestore(ctx context.Context, owner, id, target string) (RestorePlan, error) {
	if !textOK(owner, 128) || !validHex(id, 16) || (target != "" && !safePath(target)) {
		return RestorePlan{}, ErrInvalid
	}
	if e := i.lock(); e != nil {
		return RestorePlan{}, e
	}
	defer i.mu.Unlock()
	if e := i.guard(ctx, Access{Operation: OpRestorePlan, Owner: owner, VersionID: id}); e != nil {
		return RestorePlan{}, e
	}
	ds, e := i.load()
	if e != nil {
		return RestorePlan{}, e
	}
	for _, q := range ds.Records {
		r := q.Receipt
		if r.ID != id {
			continue
		}
		if r.Owner != owner {
			return RestorePlan{}, ErrNotFound
		}
		if target == "" {
			target = r.Path
		}
		a := r.access(OpRestorePlan, target)
		if e = i.guard(ctx, a); e != nil {
			return RestorePlan{}, e
		}
		if e = i.verifyObject(ctx, r); e != nil {
			return RestorePlan{}, e
		}
		if e = i.destination(target); e != nil {
			return RestorePlan{}, e
		}
		if e = i.guard(ctx, a); e != nil {
			return RestorePlan{}, e
		}
		return RestorePlan{Receipt: r, Target: target, RequiresNoReplace: true}, nil
	}
	return RestorePlan{}, ErrNotFound
}
