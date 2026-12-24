package peertransfer

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"sync"

	"github.com/tommilevs/Mounvix/server/internal/peerpair"
)

// Destination supplies two owned, distinct pinned roots on the SAME local
// volume. Staging is issuer-owned private storage on that volume, outside all
// user/guest writable directory chains; mode 0700 and ownership alone are
// necessary but not sufficient. Final is the authenticated recipient's
// currently authorized directory, protected against mount replacement.
// Caller must never reopen an ambient pathname or trust an absent mount.
type Destination struct{ Staging, Final *os.Root }

// Policy must authenticate the recipient's selected destination and current
// write ACL; verify the private staging parent and exact mounted identities;
// and revalidate them inside WithWriteGrant while holding the grant through
// one synchronous atomic rename callback. Lock order: destination grant, then
// peerpair trusted registry, then pair state. These locks must be distinct or
// integrated to avoid recursive lock acquisition. Never execute the callback
// asynchronously/reentrantly. No path supplied by sender selects Final.
type Policy interface {
	OpenDestination(context.Context, peerpair.Permit, string) (Destination, error)
	WithWriteGrant(context.Context, peerpair.Permit, Destination, string, func() error) error
}

// Source is the future direct authenticated framing layer. It MUST bind the
// actual connection to the exact sender endpoint and pinned key in the permit,
// provide one bounded reader of the agreed file frame, honor cancellation and
// deadlines (including blocked Read), and Finish only at exact transcript end.
// No implementation here dials a peer or opens any ambient user file.
type Source interface {
	Open(context.Context, peerpair.Permit, int, FileSpec) (io.ReadCloser, error)
	Finish(context.Context, peerpair.Permit) error
}

type Options struct {
	Limits        Limits
	ReserveBytes  uint64
	MaxConcurrent int
}
type Receipt struct {
	Files               int64
	Bytes               int64
	ManifestSHA256      [32]byte
	Published           bool
	DurabilityConfirmed bool
}
type Receiver struct {
	manager     *peerpair.Manager
	policy      Policy
	limits      Limits
	reserve     uint64
	slots       chan struct{}
	mu          sync.Mutex
	activeBytes uint64
	space       func(*os.File) (uint64, error)
}

func New(manager *peerpair.Manager, policy Policy, opt Options) (*Receiver, error) {
	if manager == nil || policy == nil {
		return nil, ErrInvalid
	}
	limit, e := normalizeLimits(opt.Limits)
	if e != nil {
		return nil, e
	}
	if opt.MaxConcurrent == 0 {
		opt.MaxConcurrent = 1
	}
	if opt.MaxConcurrent < 1 || opt.MaxConcurrent > 4 {
		return nil, ErrInvalid
	}
	if opt.ReserveBytes < 64<<20 {
		opt.ReserveBytes = 64 << 20
	}
	if opt.ReserveBytes > uint64(hardBytes) {
		return nil, ErrInvalid
	}
	return &Receiver{manager: manager, policy: policy, limits: limit, reserve: opt.ReserveBytes,
		slots: make(chan struct{}, opt.MaxConcurrent), space: freeBytes}, nil
}

func (r *Receiver) hasSpace(dir *os.File, needed uint64) bool {
	free, e := r.space(dir)
	return e == nil && free >= r.reserve && free-r.reserve >= needed
}
func (r *Receiver) reserveSpace(dir *os.File, bytes uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasSpace(dir, r.activeBytes+bytes) {
		return false
	}
	r.activeBytes += bytes
	return true
}
func (r *Receiver) releaseSpace(bytes uint64) {
	r.mu.Lock()
	r.activeBytes -= bytes
	r.mu.Unlock()
}
func (r *Receiver) checkSpace(dir *os.File, total, remaining uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Other active batches counted conservatively, even if on another volume
	// or already partly written; this batch counts only still-unwritten bytes.
	return r.hasSpace(dir, r.activeBytes-total+remaining)
}

func closeDestination(d Destination) {
	if d.Staging != nil {
		_ = d.Staging.Close()
	}
	if d.Final != nil && d.Final != d.Staging {
		_ = d.Final.Close()
	}
}
func absent(root *os.Root, name string) error {
	_, e := root.Lstat(name)
	if errors.Is(e, os.ErrNotExist) {
		return nil
	}
	if e == nil {
		return ErrCollision
	}
	return ErrUnavailable
}
func randomStage() (string, error) {
	var b [16]byte
	if _, e := rand.Read(b[:]); e != nil {
		return "", ErrUnavailable
	}
	return ".mounvix-peer-stage-" + hex.EncodeToString(b[:]), nil
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (c contextReader) Read(b []byte) (int, error) {
	if e := c.ctx.Err(); e != nil {
		return 0, e
	}
	return c.r.Read(b)
}

// stageFile streams exact declared bytes into a fresh private file while
// hashing. EOF, size and digest must all match before fsync. No path supplied
// by the source is used; only prevalidated manifest name and pinned stage.
func stageFile(ctx context.Context, stage *os.Root, source Source, permit peerpair.Permit, index int, spec FileSpec) error {
	in, e := source.Open(ctx, permit, index, spec)
	if e != nil || in == nil {
		if in != nil {
			_ = in.Close()
		}
		return ErrUnavailable
	}
	defer in.Close()
	f, e := stage.OpenFile(spec.Name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if e != nil {
		return ErrUnavailable
	}
	defer f.Close()
	h := sha256.New()
	reader := contextReader{ctx, in}
	n, e := io.CopyN(io.MultiWriter(f, h), reader, spec.Size)
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if errors.Is(e, io.EOF) || errors.Is(e, io.ErrUnexpectedEOF) {
		return ErrIntegrity
	}
	if e != nil || n != spec.Size {
		return ErrUnavailable
	}
	var extra [1]byte
	n2, e2 := io.ReadFull(reader, extra[:])
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if n2 != 0 {
		return ErrIntegrity
	}
	if !errors.Is(e2, io.EOF) {
		return ErrUnavailable
	}
	var digest [32]byte
	copy(digest[:], h.Sum(nil))
	if digest != spec.SHA256 {
		return ErrIntegrity
	}
	if e = f.Sync(); e != nil {
		return ErrUnavailable
	}
	if e = f.Close(); e != nil {
		return ErrUnavailable
	}
	return nil
}

// Receive binds the actual immutable manifest to the one-use recipient grant
// BEFORE any staging, and consumes the grant itself rather than accepting an
// arbitrary caller-constructed Permit. No directory is published until every
// bounded file, exact transcript end and fsync succeed. Publication is one
// non-replacing rename of a new batch directory. No automatic retry/resume.
func (r *Receiver) Receive(ctx context.Context, actor, grant string, sender peerpair.Peer, batchName string, files []FileSpec, source Source) (Receipt, error) {
	return r.receive(ctx, "", actor, grant, sender, batchName, files, source)
}

// ReceiveFor is the explicit approved-pair integration entrypoint; it never
// consumes a capability belonging to another pairing.
func (r *Receiver) ReceiveFor(ctx context.Context, id, actor, grant string, sender peerpair.Peer, batchName string, files []FileSpec, source Source) (Receipt, error) {
	if id == "" {
		return Receipt{}, ErrInvalid
	}
	return r.receive(ctx, id, actor, grant, sender, batchName, files, source)
}
func (r *Receiver) receive(ctx context.Context, expectedID, actor, grant string, sender peerpair.Peer, batchName string, files []FileSpec, source Source) (receipt Receipt, err error) {
	if source == nil || !safeLeaf(batchName) || len(files) < 1 || len(files) > r.limits.MaxFiles {
		return receipt, ErrInvalid
	}
	if ctx.Err() != nil {
		return receipt, ctx.Err()
	}
	specs := append([]FileSpec(nil), files...)
	meta, e := metadata(specs, r.limits)
	if e != nil {
		return receipt, e
	}
	select {
	case r.slots <- struct{}{}:
	default:
		return receipt, ErrBusy
	}
	defer func() { <-r.slots }()
	var permit peerpair.Permit
	if expectedID == "" {
		permit, e = r.manager.ConsumeGrant(ctx, actor, grant, sender, meta)
	} else {
		permit, e = r.manager.ConsumeGrantFor(ctx, expectedID, actor, grant, sender, meta)
	}
	if e != nil {
		return receipt, e
	}
	defer r.manager.AbortPermit(permit)
	d, e := r.policy.OpenDestination(ctx, permit, batchName)
	if e != nil {
		closeDestination(d)
		return receipt, ErrUnavailable
	}
	defer closeDestination(d)
	if d.Staging == nil || d.Final == nil || d.Staging == d.Final {
		return receipt, ErrUnavailable
	}
	st, e := d.Staging.Open(".")
	if e != nil {
		return receipt, ErrUnavailable
	}
	defer st.Close()
	final, e := d.Final.Open(".")
	if e != nil {
		return receipt, ErrUnavailable
	}
	defer final.Close()
	if e = verifyDirectories(st, final); e != nil {
		return receipt, ErrUnavailable
	}
	if e = absent(d.Final, batchName); e != nil {
		return receipt, e
	}
	total := uint64(meta.Bytes)
	if !r.reserveSpace(st, total) {
		return receipt, ErrSpace
	}
	defer r.releaseSpace(total)
	stageName, e := randomStage()
	if e != nil {
		return receipt, e
	}
	if e = d.Staging.Mkdir(stageName, 0700); e != nil {
		return receipt, ErrUnavailable
	}
	published := false
	// Cleanup only this unpredictable task-owned private directory. No broad
	// deletion, final directory removal or fallback. A crash may leave an orphan
	// for future explicit safe startup reconciliation; never visible as final.
	defer func() {
		if !published {
			if e := d.Staging.RemoveAll(stageName); e != nil {
				err = errors.Join(err, ErrCleanup)
			}
		}
	}()
	stage, e := d.Staging.OpenRoot(stageName)
	if e != nil {
		return receipt, ErrUnavailable
	}
	defer stage.Close()
	stagedDir, e := stage.Open(".")
	if e != nil {
		return receipt, ErrUnavailable
	}
	defer stagedDir.Close()
	if e = verifyDirectories(stagedDir, final); e != nil {
		return receipt, ErrUnavailable
	}
	remaining := total
	for i, spec := range specs {
		if e = r.manager.CheckPermit(ctx, permit); e != nil {
			return receipt, e
		}
		if !r.checkSpace(st, total, remaining) {
			return receipt, ErrSpace
		}
		if e = stageFile(ctx, stage, source, permit, i, spec); e != nil {
			return receipt, e
		}
		remaining -= uint64(spec.Size)
	}
	if e = source.Finish(ctx, permit); e != nil {
		return receipt, ErrIntegrity
	}
	if ctx.Err() != nil {
		return receipt, ctx.Err()
	}
	if remaining != 0 {
		return receipt, ErrIntegrity
	}
	// Every data file was fsynced. Directory fsync completes staged metadata.
	if e = stagedDir.Sync(); e != nil {
		return receipt, ErrUnavailable
	}
	if e = st.Sync(); e != nil {
		return receipt, ErrUnavailable
	}
	if !r.checkSpace(st, total, 0) {
		return receipt, ErrSpace
	}
	// Only exact current local peer permit plus current destination write grant
	// can publish. Revoke/expiry/ACL failure before rename leaves no final name.
	var gate sync.Mutex
	accepting, called, multiple := true, false, false
	var coreErr error
	commitErr := r.policy.WithWriteGrant(ctx, permit, d, batchName, func() error {
		gate.Lock()
		defer gate.Unlock()
		if !accepting {
			return ErrUnavailable
		}
		if called {
			multiple = true
			return ErrUnavailable
		}
		called = true
		published, coreErr = r.manager.PublishPermit(ctx, permit, func() (bool, error) {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			if !r.checkSpace(st, total, 0) {
				return false, ErrSpace
			}
			if e := renameNoReplace(st, stageName, final, batchName); e != nil {
				return false, e
			}
			return true, nil
		})
		return coreErr
	})
	gate.Lock()
	accepting = false
	gate.Unlock()
	if published {
		receipt = Receipt{Files: meta.Files, Bytes: meta.Bytes, ManifestSHA256: meta.ManifestSHA256, Published: true}
		// Once final name exists never delete it or retry. Confirm both parent
		// directory fsyncs outside peer/destination locks. Any ambiguous error
		// leaves published receipt, not a false assertion of safe retry.
		durableErr := errors.Join(st.Sync(), final.Sync())
		if durableErr != nil || commitErr != nil || coreErr != nil || multiple {
			return receipt, ErrCommitUncertain
		}
		receipt.DurabilityConfirmed = true
		return receipt, nil
	}
	if ctx.Err() != nil {
		return receipt, ctx.Err()
	}
	for _, known := range []error{ErrCollision, ErrSpace, peerpair.ErrUnavailable, ErrUnavailable, context.Canceled, context.DeadlineExceeded} {
		if errors.Is(coreErr, known) {
			return receipt, known
		}
	}
	return receipt, ErrUnavailable
}
