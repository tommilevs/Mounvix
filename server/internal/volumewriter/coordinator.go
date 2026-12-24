// Package volumewriter coordinates exclusive lifetime writer ownership for
// guarded local volumes. It never mounts a disk, stops services, changes
// routing, opens files or proves exclusivity by itself. A trusted external
// fencing authority is mandatory even if no in-process writer is active.
package volumewriter

import (
	"context"
	"encoding/hex"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

var (
	ErrUnavailable      = errors.New("verified volume writer ownership unavailable")
	ErrBusy             = errors.New("volume writer ownership already held")
	ErrCleanupUncertain = errors.New("volume writer fence release uncertain")
)

const MaxConfiguredVolumes = 32
const MaxRememberedVolumes = 128

type Feature uint8

const (
	DAV Feature = iota + 1
	ResumableUpload
	GuestUpload
	PeerUpload
	Trash
	Background
)

func (f Feature) valid() bool { return f >= DAV && f <= Background }

// MountInstance is a live local mount identity, not a persistent storage UUID.
// Namespace+mount ID distinguish bind aliases; device fields detect a conflict
// even if a different mount ID or namespace reports the same physical FS.
type MountInstance struct {
	BootID               string
	NamespaceID, MountID uint64
	Major, Minor         uint32
}

func (m MountInstance) valid() bool {
	if len(m.BootID) != 36 || m.BootID[8] != '-' || m.BootID[13] != '-' || m.BootID[18] != '-' || m.BootID[23] != '-' || strings.ToLower(m.BootID) != m.BootID || m.NamespaceID == 0 || m.MountID == 0 || m.Major == 0 && m.Minor == 0 {
		return false
	}
	compact := strings.ReplaceAll(m.BootID, "-", "")
	if len(compact) != 32 {
		return false
	}
	_, e := hex.DecodeString(compact)
	return e == nil
}

// FenceProof is an attestation from trusted host authority, never caller-
// supplied route data. Generation must be a nonzero monotonically increasing
// durable fencing epoch for this UUID (also across process crash/remount).
type FenceProof struct {
	Identity                                                                     volumeguard.Identity
	Feature                                                                      Feature
	Instance                                                                     MountInstance
	Generation                                                                   uint64
	ObservedAt                                                                   time.Time
	VolumeVerified, LegacyWritersFenced, ExternalWritersFenced, DurableFenceHeld bool
}

// ExternalFence must be host-wide and lifetime-scoped. Proof checks that
// the actual cross-process fence is still held and legacy App normal writers
// (routes, background processes and services) cannot race publication; it
// must revalidate exact mounted volume and return error on revocation. A
// stale snapshot or "no writers observed" is NOT a fence. Proof must return
// promptly without relying on the writer's goroutine. Release is idempotent;
// nil means the fence is definitely released. Unknown release retains local
// ownership and blocks new acquisition.
type ExternalFence interface {
	Proof() (FenceProof, error)
	Release() error
}

// Authority must acquire durable/crash-safe external exclusion before
// returning. It must not issue a new generation if prior crashed ownership
// is unresolved. A nil fence on error guarantees nothing was acquired;
// a nonnil fence on error is cleaned up by the coordinator. It may not
// automatically resume legacy writers until Release is safe and complete.
// There is deliberately no built-in fake/no-op authority for production.
type Authority interface {
	AcquireExclusive(context.Context, volumeguard.Identity, Feature) (ExternalFence, error)
}
type Options struct {
	MaxProofAge time.Duration
	Now         func() time.Time
}

// A single process registry is shared even if callers construct multiple
// coordinators; durable external fencing is still required across processes.
// Remembered UUID epochs are never evicted to make room for a stale replay;
// bounded exhaustion fails closed until an authorized process lifecycle reset.
type registry struct {
	mu        sync.Mutex
	entries   map[string]*entry
	uncertain int
}
type entry struct {
	highest uint64
	active  *reservation
}
type reservation struct {
	owner                       *Coordinator
	id                          volumeguard.Identity
	feature                     Feature
	instance                    MountInstance
	external                    ExternalFence
	failed, cleaning, uncertain bool
}

var processRegistry = registry{entries: make(map[string]*entry)}

type Coordinator struct {
	registry  *registry
	allowed   map[string]volumeguard.Identity
	authority Authority
	opts      Options
	// sealed is protected by registry.mu. Seal does not revoke or release live
	// writers: their route/store owner must first drain and explicitly release.
	sealed bool
}

func New(allowed []volumeguard.Identity, a Authority, opts Options) (*Coordinator, error) {
	return newCoordinator(&processRegistry, allowed, a, opts)
}
func newCoordinator(reg *registry, allowed []volumeguard.Identity, a Authority, opts Options) (*Coordinator, error) {
	if reg == nil || a == nil || opts.Now == nil || opts.MaxProofAge <= 0 || opts.MaxProofAge > 5*time.Second || len(allowed) == 0 || len(allowed) > MaxConfiguredVolumes {
		return nil, ErrUnavailable
	}
	ids := make(map[string]volumeguard.Identity, len(allowed))
	paths := map[string]bool{}
	for _, id := range allowed {
		if id.Validate() != nil || len(id.MountPoint) > 4096 || paths[id.MountPoint] {
			return nil, ErrUnavailable
		}
		if _, ok := ids[id.UUID]; ok {
			return nil, ErrUnavailable
		}
		ids[id.UUID] = id
		paths[id.MountPoint] = true
	}
	return &Coordinator{registry: reg, allowed: ids, authority: a, opts: opts}, nil
}

func (c *Coordinator) validProof(p FenceProof, id volumeguard.Identity, f Feature, now time.Time) bool {
	return p.Identity == id && p.Feature == f && p.Instance.valid() && p.Generation > 0 && p.VolumeVerified && p.LegacyWritersFenced && p.ExternalWritersFenced && p.DurableFenceHeld && !now.IsZero() && !p.ObservedAt.IsZero() && !p.ObservedAt.After(now) && now.Sub(p.ObservedAt) <= c.opts.MaxProofAge
}
func (c *Coordinator) reserve(id volumeguard.Identity, f Feature) (*reservation, error) {
	if c == nil || c.registry == nil || !f.valid() || c.allowed[id.UUID] != id || id.Validate() != nil {
		return nil, ErrUnavailable
	}
	r := c.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	if c.sealed {
		return nil, ErrUnavailable
	}
	if r.uncertain > 0 {
		return nil, ErrCleanupUncertain
	}
	e := r.entries[id.UUID]
	if e != nil && e.active != nil {
		return nil, ErrBusy
	}
	for _, other := range r.entries {
		if other.active != nil && other.active.id.MountPoint == id.MountPoint {
			return nil, ErrBusy
		}
	}
	if e == nil {
		if len(r.entries) >= MaxRememberedVolumes {
			return nil, ErrUnavailable
		}
		e = &entry{}
		r.entries[id.UUID] = e
	}
	s := &reservation{owner: c, id: id, feature: f}
	e.active = s
	return s, nil
}
func (r *registry) markUncertain(s *reservation) {
	if !s.uncertain {
		s.uncertain = true
		r.uncertain++
	}
}
func (r *registry) clear(s *reservation) {
	if s.uncertain {
		s.uncertain = false
		r.uncertain--
	}
	e := r.entries[s.id.UUID]
	if e != nil && e.active == s {
		e.active = nil
		// No valid generation was ever granted: don't accumulate transient
		// failed reservations. Highest accepted epochs remain until process exit.
		if e.highest == 0 {
			delete(r.entries, s.id.UUID)
		}
	}
}
func (c *Coordinator) failedAcquire(s *reservation, f ExternalFence, why error) error {
	var releaseErr error
	r := c.registry
	if f != nil {
		// Until this rejected acquisition's fence is definitely released, do
		// not grant unrelated UUIDs whose physical identity may be ambiguous.
		r.mu.Lock()
		r.markUncertain(s)
		r.mu.Unlock()
		releaseErr = f.Release()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if releaseErr != nil {
		s.external = f
		s.failed = true
		r.markUncertain(s)
		return ErrCleanupUncertain
	}
	r.clear(s)
	return why
}

// Acquire reserves the UUID before asking the external authority. Multiple
// features may not share the same lease or volume concurrently. No implicit
// ownership transfer on remount, revocation, lease expiry or process restart.
func (c *Coordinator) Acquire(ctx context.Context, id volumeguard.Identity, f Feature) (*Lease, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	s, e := c.reserve(id, f)
	if e != nil {
		return nil, e
	}
	external, e := c.authority.AcquireExclusive(ctx, id, f)
	if e != nil || external == nil {
		return nil, c.failedAcquire(s, external, ErrUnavailable)
	}
	proof, e := external.Proof()
	now := c.opts.Now()
	if e != nil || ctx.Err() != nil || !c.validProof(proof, id, f, now) {
		return nil, c.failedAcquire(s, external, ErrUnavailable)
	}
	r := c.registry
	r.mu.Lock()
	ent := r.entries[id.UUID]
	if c.sealed || r.uncertain > 0 || ent == nil || ent.active != s || proof.Generation <= ent.highest || ctx.Err() != nil {
		r.mu.Unlock()
		return nil, c.failedAcquire(s, external, ErrUnavailable)
	}
	for _, other := range r.entries {
		o := other.active
		if o == nil || o == s || o.instance.MountID == 0 {
			continue
		}
		m, n := o.instance, proof.Instance
		// All live local instances must describe the same boot. No duplicate
		// physical device or exact mount identity across distinct UUID claims.
		if m.BootID != n.BootID || m.Major == n.Major && m.Minor == n.Minor || m.NamespaceID == n.NamespaceID && m.MountID == n.MountID {
			r.mu.Unlock()
			return nil, c.failedAcquire(s, external, ErrBusy)
		}
	}
	s.instance = proof.Instance
	s.external = external
	ent.highest = proof.Generation
	lease := &Lease{state: &leaseState{owner: c, reservation: s, proof: proof, lastNow: now}}
	r.mu.Unlock()
	return lease, nil
}

// Lease implements both existing R3 and R4 structural contracts:
// VerifyExclusive(volumeguard.Identity) error and Verify(volumeguard.Identity)
// error. It is not a request lock. Hold it until every writer/store/handler
// has drained and closed, including pending publication gaps across requests.
type Lease struct{ state *leaseState }
type leaseState struct {
	mu                sync.Mutex
	owner             *Coordinator
	reservation       *reservation
	proof             FenceProof
	lastNow           time.Time
	revoked, released bool
	claim             featureClaimState
}

// Deprecated: identity-only compatibility check for old fixtures. A writer
// constructor must ClaimFeature; this check cannot establish feature ownership.
func (l *Lease) VerifyExclusive(id volumeguard.Identity) error { return l.Verify(id) }
func (handle *Lease) Verify(id volumeguard.Identity) error {
	if handle == nil || handle.state == nil {
		return ErrUnavailable
	}
	l := handle.state
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.claim != claimUnbound {
		return ErrUnavailable
	}
	return l.verifyLocked(id)
}
func (l *leaseState) verifyLocked(id volumeguard.Identity) error {
	if l.owner == nil || l.reservation == nil || l.revoked || l.released || id != l.proof.Identity {
		return ErrUnavailable
	}
	p, e := l.reservation.external.Proof()
	now := l.owner.opts.Now()
	if e != nil || now.Before(l.lastNow) || !l.owner.validProof(p, id, l.proof.Feature, now) || p.Generation != l.proof.Generation || p.Instance != l.proof.Instance || p.ObservedAt.Before(l.proof.ObservedAt) {
		// Never recover this lifetime lease after revocation/remount/uncertainty.
		// Keep the reservation until the owning route drains and releases safely.
		l.revoked = true
		return ErrUnavailable
	}
	r := l.owner.registry
	r.mu.Lock()
	en := r.entries[id.UUID]
	active := en != nil && en.active == l.reservation && en.highest == l.proof.Generation
	r.mu.Unlock()
	if !active {
		l.revoked = true
		return ErrUnavailable
	}
	l.proof = p
	l.lastNow = now
	return nil
}

// Release is explicit and idempotent. Caller MUST first drain all feature
// handlers/operations and close pinned stores. Revocation does not release
// the external fence or make another feature eligible while work unwinds.
// On failure the same owner may retry this idempotent cleanup; the process
// registry remains fenced until definite success.
func (handle *Lease) Release() error {
	if handle == nil || handle.state == nil {
		return ErrUnavailable
	}
	l := handle.state
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.owner == nil || l.reservation == nil {
		return ErrUnavailable
	}
	if l.released {
		return nil
	}
	if l.claim == claimActive {
		return ErrBusy
	}
	if l.claim == claimUncertain {
		return ErrCleanupUncertain
	}
	l.revoked = true
	e := l.reservation.external.Release()
	r := l.owner.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	if e != nil {
		r.markUncertain(l.reservation)
		return ErrCleanupUncertain
	}
	r.clear(l.reservation)
	l.released = true
	return nil
}

// RetryFailedAcquisitionCleanup only releases a fence never handed to a
// feature. A live or revoked feature lease can only be released by its owner.
// An unresolved failure blocks all new in-process writer acquisition.
func (c *Coordinator) RetryFailedAcquisitionCleanup() error {
	if c == nil || c.registry == nil {
		return ErrUnavailable
	}
	r := c.registry
	r.mu.Lock()
	slots := make([]*reservation, 0, MaxConfiguredVolumes)
	for _, en := range r.entries {
		s := en.active
		if s != nil && s.owner == c && s.failed && !s.cleaning {
			s.cleaning = true
			slots = append(slots, s)
		}
	}
	r.mu.Unlock()
	var failed bool
	for _, s := range slots {
		e := s.external.Release()
		r.mu.Lock()
		if e != nil {
			s.cleaning = false
			failed = true
		} else {
			r.clear(s)
		}
		r.mu.Unlock()
	}
	r.mu.Lock()
	for _, en := range r.entries {
		if en.active != nil && en.active.owner == c && en.active.failed {
			failed = true
		}
	}
	r.mu.Unlock()
	if failed {
		return ErrCleanupUncertain
	}
	return nil
}

// Seal prevents future acquisition but never revokes/releases active or
// pending ownership; returns Busy until every feature has released safely.
func (c *Coordinator) Seal() error {
	if c == nil || c.registry == nil {
		return ErrUnavailable
	}
	r := c.registry
	r.mu.Lock()
	defer r.mu.Unlock()
	c.sealed = true
	for _, en := range r.entries {
		if en.active != nil && en.active.owner == c {
			return ErrBusy
		}
	}
	return nil
}
