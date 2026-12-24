//go:build linux

package volumewriter

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/sys/unix"
)

type EpochPhase string

const (
	EpochIdle      EpochPhase = "idle"
	EpochReserved  EpochPhase = "reserved"
	EpochHeld      EpochPhase = "held"
	EpochReleasing EpochPhase = "releasing"
)

// PriorEpoch is only an ownership receipt, not proof that data publication
// completed. The trusted external reconciler must resolve crashed ownership,
// not blindly clear it because flock was dropped at process exit.
type PriorEpoch struct {
	Identity   volumeguard.Identity
	Generation uint64
	Phase      EpochPhase
	Feature    Feature
	Instance   MountInstance
}
type IsolationRequest struct {
	Identity                       volumeguard.Identity
	Feature                        Feature
	Instance                       MountInstance
	PreviousGeneration, Generation uint64
}
type IsolationProof struct {
	Request                                                                                     IsolationRequest
	ObservedAt                                                                                  time.Time
	Dedicated, LegacyWritersFenced, ExternalWritersFenced, StateProtected, DurableEpochVerified bool
}

// IsolationLease must actually exclude all normal App and other host writers
// for the dedicated volume; it must protect the private state path from
// replacement and maintain an independent durable monotonic epoch authority
// (so an older valid local receipt cannot be replayed after rollback).
type IsolationLease interface {
	Proof() (IsolationProof, error)
	Release() error
}

// No default implementation. Existing SHARE, Samba/FTP or process-list checks
// cannot satisfy this contract. ReconcilePrevious is invoked on EVERY prior
// receipt (even idle/genesis): verify exact epoch continuity independently,
// and resolve crashed ownership (old owners fenced/drained) if non-idle.
// A rolled-back but checksummed idle receipt must be denied before reserve.
// AcquireIsolation must reject stale/conflicting epochs independently of this
// local file receipt. Nil lease on error means no external ownership acquired.
type IsolationAuthority interface {
	ReconcilePrevious(context.Context, PriorEpoch) error
	AcquireIsolation(context.Context, IsolationRequest) (IsolationLease, error)
}

type FileAuthorityConfig struct {
	DedicatedIsolated bool
	StateDir          string
	Identity          volumeguard.Identity
	Now               func() time.Time
	MaxProofAge       time.Duration
}
type mountPin interface {
	Instance() MountInstance
	Verify(volumeguard.Identity, os.FileInfo) error
	Close() error
}
type mountOpener func(volumeguard.Identity, os.FileInfo) (mountPin, error)
type FileAuthority struct {
	cfg       FileAuthorityConfig
	isolation IsolationAuthority
	openMount mountOpener
}

var _ Authority = (*FileAuthority)(nil)

func NewFileAuthority(c FileAuthorityConfig, external IsolationAuthority) (*FileAuthority, error) {
	return newFileAuthority(c, external, openRealMount)
}
func newFileAuthority(c FileAuthorityConfig, external IsolationAuthority, open mountOpener) (*FileAuthority, error) {
	if !c.DedicatedIsolated || c.Identity.Validate() != nil || external == nil || open == nil || c.Now == nil || c.MaxProofAge <= 0 || c.MaxProofAge > 5*time.Second || !filepath.IsAbs(c.StateDir) || filepath.Clean(c.StateDir) != c.StateDir || c.StateDir == "/" || len(c.StateDir) > 4096 {
		return nil, ErrUnavailable
	}
	return &FileAuthority{c, external, open}, nil
}

type epochReceipt struct {
	Version        int
	IdentityDigest string
	Generation     uint64
	Phase          EpochPhase
	Feature        Feature
	Instance       MountInstance
}
type epochEnvelope struct {
	Receipt epochReceipt
	Digest  string
}

func epochDigest(v any) string {
	b, _ := json.Marshal(v)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (a *FileAuthority) identityDigest() string { return epochDigest(a.cfg.Identity) }
func (a *FileAuthority) lockName() string       { return a.cfg.Identity.UUID + ".lock" }
func (a *FileAuthority) receiptName() string    { return a.cfg.Identity.UUID + ".epoch" }
func (a *FileAuthority) tempName() string       { return a.cfg.Identity.UUID + ".epoch.tmp" }
func (a *FileAuthority) validReceipt(r epochReceipt) bool {
	if r.Version != 1 || r.IdentityDigest != a.identityDigest() {
		return false
	}
	if r.Generation == 0 {
		return r.Phase == EpochIdle && r.Feature == 0 && r.Instance == (MountInstance{})
	}
	return (r.Phase == EpochIdle || r.Phase == EpochReserved || r.Phase == EpochHeld || r.Phase == EpochReleasing) && r.Feature.valid() && r.Instance.valid()
}
func ownerOnly(f *os.File, dir bool) bool {
	st, e := f.Stat()
	if e != nil {
		return false
	}
	return privateOwner(st, dir)
}
func privateOpenAt(dir *os.File, name string, flags int) (*os.File, error) {
	fd, e := unix.Openat(int(dir.Fd()), name, flags|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), name)
	st, e := f.Stat()
	if e != nil || !privateOwner(st, false) {
		f.Close()
		return nil, ErrUnavailable
	}
	return f, nil
}
func (a *FileAuthority) openDir() (*os.File, error) {
	resolved, e := filepath.EvalSymlinks(a.cfg.StateDir)
	if e != nil || resolved != a.cfg.StateDir {
		return nil, ErrUnavailable
	}
	fd, e := unix.Open(a.cfg.StateDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, ErrUnavailable
	}
	f := os.NewFile(uintptr(fd), "volume-writer-state")
	var fs unix.Statfs_t
	if !ownerOnly(f, true) || unix.Fstatfs(fd, &fs) != nil || !durableLocalFS(uint64(fs.Type)) {
		f.Close()
		return nil, ErrUnavailable
	}
	if e = a.checkDir(f); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func (a *FileAuthority) checkDir(dir *os.File) error {
	resolved, e := filepath.EvalSymlinks(a.cfg.StateDir)
	if e != nil || resolved != a.cfg.StateDir {
		return ErrUnavailable
	}
	live, e := os.Lstat(a.cfg.StateDir)
	if e != nil || !privateOwner(live, true) {
		return ErrUnavailable
	}
	held, e := dir.Stat()
	if e != nil || !privateOwner(held, true) || !os.SameFile(live, held) {
		return ErrUnavailable
	}
	return nil
}
func (a *FileAuthority) checkLock(dir, lock *os.File) error {
	if a.checkDir(dir) != nil {
		return ErrUnavailable
	}
	live, e := privateOpenAt(dir, a.lockName(), unix.O_RDONLY)
	if e != nil {
		return ErrUnavailable
	}
	defer live.Close()
	i, e := live.Stat()
	if e != nil {
		return ErrUnavailable
	}
	j, e := lock.Stat()
	if e != nil || !os.SameFile(i, j) || !privateOwner(j, false) {
		return ErrUnavailable
	}
	return nil
}
func (a *FileAuthority) readReceipt(dir *os.File) (epochReceipt, error) {
	f, e := privateOpenAt(dir, a.receiptName(), unix.O_RDONLY)
	if e != nil {
		return epochReceipt{}, ErrUnavailable
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || len(b) > 4096 {
		return epochReceipt{}, ErrUnavailable
	}
	var v epochEnvelope
	if json.Unmarshal(b, &v) != nil || !a.validReceipt(v.Receipt) || v.Digest != epochDigest(v.Receipt) {
		return epochReceipt{}, ErrUnavailable
	}
	expect, _ := json.Marshal(v)
	if !bytes.Equal(b, expect) {
		return epochReceipt{}, ErrUnavailable
	}
	return v.Receipt, nil
}

// Atomic latest receipt replacement. renamed distinguishes an uncertain
// directory-sync result from a failure before publication.
func (a *FileAuthority) writeReceipt(dir *os.File, r epochReceipt) (renamed bool, err error) {
	if !a.validReceipt(r) {
		return false, ErrUnavailable
	}
	b, e := json.Marshal(epochEnvelope{r, epochDigest(r)})
	if e != nil || len(b) > 4096 {
		return false, ErrUnavailable
	}
	if e = unix.Unlinkat(int(dir.Fd()), a.tempName(), 0); e != nil && !errors.Is(e, unix.ENOENT) {
		return false, ErrUnavailable
	}
	f, e := privateOpenAt(dir, a.tempName(), unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
	if e != nil {
		return false, ErrUnavailable
	}
	defer unix.Unlinkat(int(dir.Fd()), a.tempName(), 0)
	n, e := f.Write(b)
	if e == nil && n != len(b) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil {
		return false, ErrUnavailable
	}
	if e = unix.Renameat(int(dir.Fd()), a.tempName(), int(dir.Fd()), a.receiptName()); e != nil {
		return false, ErrUnavailable
	}
	if e = dir.Sync(); e != nil {
		return true, ErrCleanupUncertain
	}
	return true, nil
}

// Provision is explicit, never invoked on acquisition or recovery. It
// refuses existing lock/receipt files, including partial initialization. The
// caller must protect the state directory from deletion/rollback; independent
// external epoch verification is still mandatory on every acquisition.
func (a *FileAuthority) Provision(ctx context.Context) error {
	if a == nil || ctx == nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	dir, e := a.openDir()
	if e != nil {
		return e
	}
	defer dir.Close()
	st, e := dir.Stat()
	if e != nil {
		return ErrUnavailable
	}
	pin, e := a.openMount(a.cfg.Identity, st)
	if e != nil || pin == nil {
		return ErrUnavailable
	}
	defer pin.Close()
	if pin.Verify(a.cfg.Identity, st) != nil || ctx.Err() != nil {
		return ErrUnavailable
	}
	// Any receipt already present, even malformed/symlink, forbids genesis.
	var stat unix.Stat_t
	if e = unix.Fstatat(int(dir.Fd()), a.receiptName(), &stat, unix.AT_SYMLINK_NOFOLLOW); !errors.Is(e, unix.ENOENT) {
		return ErrUnavailable
	}
	lock, e := privateOpenAt(dir, a.lockName(), unix.O_RDWR|unix.O_CREAT|unix.O_EXCL)
	if e != nil {
		return ErrUnavailable
	}
	defer lock.Close()
	if unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB) != nil || lock.Sync() != nil || dir.Sync() != nil {
		return ErrCleanupUncertain
	}
	if a.checkLock(dir, lock) != nil {
		return ErrCleanupUncertain
	}
	// Genesis must never overwrite an existing receipt, even if a file
	// appeared after the initial check. Partial creation is fail-closed.
	genesis := epochReceipt{Version: 1, IdentityDigest: a.identityDigest(), Phase: EpochIdle}
	b, e := json.Marshal(epochEnvelope{genesis, epochDigest(genesis)})
	if e != nil {
		return ErrUnavailable
	}
	f, e := privateOpenAt(dir, a.receiptName(), unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL)
	if e != nil {
		return ErrCleanupUncertain
	}
	n, e := f.Write(b)
	if e == nil && n != len(b) {
		e = io.ErrShortWrite
	}
	if e == nil {
		e = f.Sync()
	}
	e = errors.Join(e, f.Close())
	if e != nil || dir.Sync() != nil {
		return ErrCleanupUncertain
	}
	return nil
}

type fileFence struct {
	mu                                sync.Mutex
	authority                         *FileAuthority
	dir, lock                         *os.File
	pin                               mountPin
	state                             epochReceipt
	pending                           *epochReceipt
	ownedEpoch                        uint64
	request                           IsolationRequest
	external                          IsolationLease
	externalReleased, revoked, closed bool
	lastNow, lastProof                time.Time
}

func (f *fileFence) persist(next epochReceipt) error {
	renamed, e := f.authority.writeReceipt(f.dir, next)
	if e != nil {
		if renamed {
			f.pending = &next
		}
		return e
	}
	f.state = next
	f.pending = nil
	return nil
}
func (f *fileFence) checkState() error {
	if f.authority.checkLock(f.dir, f.lock) != nil {
		return ErrUnavailable
	}
	r, e := f.authority.readReceipt(f.dir)
	if e != nil {
		return e
	}
	if f.pending != nil {
		if r != f.state && r != *f.pending {
			return ErrUnavailable
		}
		if f.dir.Sync() != nil {
			return ErrCleanupUncertain
		}
		f.state = r
		f.pending = nil
	} else if r != f.state {
		return ErrUnavailable
	}
	return nil
}
func (f *fileFence) closeHandles() error {
	// Explicit unlock success is the proof of definite release. Descriptor
	// close errors cannot leave an already unlocked kernel flock held.
	if unix.Flock(int(f.lock.Fd()), unix.LOCK_UN) != nil {
		return ErrCleanupUncertain
	}
	f.closed = true
	if f.pin != nil {
		_ = f.pin.Close()
	}
	_ = f.lock.Close()
	_ = f.dir.Close()
	return nil
}
func (f *fileFence) verifyMount() error {
	st, e := f.dir.Stat()
	if e != nil || f.pin == nil {
		return ErrUnavailable
	}
	if f.pin.Verify(f.authority.cfg.Identity, st) != nil || f.pin.Instance() != f.request.Instance {
		return ErrUnavailable
	}
	return nil
}
func (f *fileFence) validateExternal(p IsolationProof, now time.Time) bool {
	return p.Request == f.request && p.Dedicated && p.LegacyWritersFenced && p.ExternalWritersFenced && p.StateProtected && p.DurableEpochVerified && !now.IsZero() && !p.ObservedAt.IsZero() && !p.ObservedAt.After(now) && now.Sub(p.ObservedAt) <= f.authority.cfg.MaxProofAge && !now.Before(f.lastNow) && !p.ObservedAt.Before(f.lastProof)
}
func (a *FileAuthority) AcquireExclusive(ctx context.Context, id volumeguard.Identity, feature Feature) (ExternalFence, error) {
	if a == nil || ctx == nil || ctx.Err() != nil || id != a.cfg.Identity || !feature.valid() {
		return nil, ErrUnavailable
	}
	dir, e := a.openDir()
	if e != nil {
		return nil, e
	}
	lock, e := privateOpenAt(dir, a.lockName(), unix.O_RDWR)
	if e != nil {
		dir.Close()
		return nil, ErrUnavailable
	}
	if e = unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); e != nil {
		lock.Close()
		dir.Close()
		return nil, ErrBusy
	}
	f := &fileFence{authority: a, dir: dir, lock: lock}
	// Before an owned epoch is reserved, clean up a definite non-owner.
	abort := func(why error) (ExternalFence, error) {
		if e := f.closeHandles(); e != nil {
			return f, ErrCleanupUncertain
		}
		return nil, why
	}
	if a.checkLock(dir, lock) != nil {
		return abort(ErrUnavailable)
	}
	r, e := a.readReceipt(dir)
	if e != nil {
		return abort(e)
	}
	f.state = r
	st, e := dir.Stat()
	if e != nil {
		return abort(ErrUnavailable)
	}
	pin, e := a.openMount(id, st)
	if e != nil || pin == nil {
		return abort(ErrUnavailable)
	}
	f.pin = pin
	instance := pin.Instance()
	if !instance.valid() {
		return abort(ErrUnavailable)
	}
	if e = a.isolation.ReconcilePrevious(ctx, PriorEpoch{id, r.Generation, r.Phase, r.Feature, r.Instance}); e != nil {
		return abort(ErrUnavailable)
	}
	if ctx.Err() != nil || pin.Verify(id, st) != nil || f.checkState() != nil || r.Generation == ^uint64(0) {
		return abort(ErrUnavailable)
	}
	f.ownedEpoch = r.Generation + 1
	f.request = IsolationRequest{id, feature, instance, r.Generation, f.ownedEpoch}
	next := epochReceipt{1, a.identityDigest(), f.ownedEpoch, EpochReserved, feature, instance}
	// Reserve durably before requesting external ownership, so crashes cannot
	// silently reuse a previously offered epoch. No new reserve before prior
	// unresolved epoch is authoritatively reconciled.
	if e = f.persist(next); e != nil {
		return f, e
	}
	external, e := a.isolation.AcquireIsolation(ctx, f.request)
	f.external = external
	if e != nil || external == nil {
		return f, ErrUnavailable
	}
	p, e := external.Proof()
	if e != nil || ctx.Err() != nil || f.verifyMount() != nil || f.checkState() != nil {
		return f, ErrUnavailable
	}
	now := a.cfg.Now()
	if !f.validateExternal(p, now) {
		return f, ErrUnavailable
	}
	next.Phase = EpochHeld
	if e = f.persist(next); e != nil {
		return f, e
	}
	f.lastNow = now
	f.lastProof = p.ObservedAt
	return f, nil
}
func (f *fileFence) Proof() (FenceProof, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed || f.revoked || f.external == nil || f.externalReleased || f.state.Phase != EpochHeld || f.pending != nil {
		return FenceProof{}, ErrUnavailable
	}
	if f.checkState() != nil {
		f.revoked = true
		return FenceProof{}, ErrUnavailable
	}
	p, e := f.external.Proof()
	if e != nil || f.verifyMount() != nil || f.checkState() != nil {
		f.revoked = true
		return FenceProof{}, ErrUnavailable
	}
	now := f.authority.cfg.Now()
	if !f.validateExternal(p, now) {
		f.revoked = true
		return FenceProof{}, ErrUnavailable
	}
	f.lastNow = now
	f.lastProof = p.ObservedAt
	return FenceProof{Identity: f.request.Identity, Feature: f.request.Feature, Instance: f.request.Instance, Generation: f.request.Generation, ObservedAt: p.ObservedAt, VolumeVerified: true, LegacyWritersFenced: true, ExternalWritersFenced: true, DurableFenceHeld: true}, nil
}

// Release writes releasing receipt before touching the external fence, and
// idle receipt only after definite external release. Keep flock on any
// uncertain outcome; retry does not repeat a known successful external release.
func (f *fileFence) Release() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return nil
	}
	f.revoked = true
	if f.ownedEpoch == 0 {
		return f.closeHandles()
	}
	if f.checkState() != nil {
		return ErrCleanupUncertain
	}
	if f.state.Generation != f.ownedEpoch {
		if f.external != nil {
			return ErrCleanupUncertain
		}
		return f.closeHandles() // reservation never committed
	}
	if f.state.Phase != EpochIdle && f.state.Phase != EpochReleasing {
		next := f.state
		next.Phase = EpochReleasing
		if e := f.persist(next); e != nil {
			return ErrCleanupUncertain
		}
	}
	if f.external != nil && !f.externalReleased {
		if e := f.external.Release(); e != nil {
			return ErrCleanupUncertain
		}
		f.externalReleased = true
	}
	if f.state.Phase != EpochIdle {
		next := f.state
		next.Phase = EpochIdle
		if e := f.persist(next); e != nil {
			return ErrCleanupUncertain
		}
	}
	return f.closeHandles()
}

var _ ExternalFence = (*fileFence)(nil)
