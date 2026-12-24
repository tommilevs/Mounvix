package trash

import (
	"context"
	"errors"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"os"
	"sync"
	"time"
)

// ExclusiveLease must prove root-wide writer exclusion for the entire trash
// lifetime, including interrupted moves/restores. The coordinator must fence
// DAV, other upload/trash stores and external writers; a per-request mutex
// cannot provide that guarantee. Caller owns the lease until Close drains.
type ExclusiveLease interface {
	VerifyExclusive(volumeguard.Identity) error
}
type GuardedOptions struct {
	Limits       Limits
	Now          func() time.Time
	ReserveBytes uint64
	Lease        ExclusiveLease
	// Current state/config isolation, must reject app/data alias or reconfig.
	Isolated func(*volumeguard.PinnedRoot) bool
	// Exact current principal/owner + original/destination ACL; required on
	// initialization and every request, plus immediately before mutations.
	Authorize func(context.Context, Access) error
}
type GuardedStore struct {
	mu       sync.RWMutex
	volume   *volumeguard.PinnedRoot
	stage    *volumeguard.TrashRoot
	store    *Store
	closed   bool
	identity volumeguard.Identity
}

var trashOwners = struct {
	sync.Mutex
	roots map[string]bool
}{roots: map[string]bool{}}

func claimTrash(id volumeguard.Identity) bool {
	trashOwners.Lock()
	defer trashOwners.Unlock()
	if trashOwners.roots[id.UUID] {
		return false
	}
	trashOwners.roots[id.UUID] = true
	return true
}
func releaseTrash(id volumeguard.Identity) {
	trashOwners.Lock()
	delete(trashOwners.roots, id.UUID)
	trashOwners.Unlock()
}

// OpenGuarded verifies the actual enrolled ext4 UUID, marker and current
// mount ID, with descriptor-only private staging. It never falls back to
// os.Root. No HTTP routes or purge implementation are registered.
func OpenGuarded(ctx context.Context, id volumeguard.Identity, o GuardedOptions) (*GuardedStore, error) {
	if ctx == nil || !platformSupported() || o.Lease == nil || o.Isolated == nil || o.Authorize == nil || o.ReserveBytes == 0 || !validLimits(o.Limits) {
		return nil, ErrInvalid
	}
	if ctx.Err() != nil || o.Lease.VerifyExclusive(id) != nil {
		return nil, ErrUnavailable
	}
	p, e := volumeguard.Open(id)
	if e != nil {
		return nil, ErrUnavailable
	}
	g, e := openGuardedPinned(ctx, p, id, func() error { return p.VerifyTrashAttached(id) }, o)
	if e != nil {
		p.Close()
		return nil, e
	}
	return g, nil
}
func openGuardedPinned(ctx context.Context, p *volumeguard.PinnedRoot, id volumeguard.Identity, check func() error, o GuardedOptions) (*GuardedStore, error) {
	if ctx == nil || p == nil || check == nil || o.Lease == nil || o.Isolated == nil || o.Authorize == nil || o.ReserveBytes == 0 || !validLimits(o.Limits) {
		return nil, ErrInvalid
	}
	verify := func() error {
		if check() != nil || o.Lease.VerifyExclusive(id) != nil || !o.Isolated(p) {
			return ErrUnavailable
		}
		return nil
	}
	if ctx.Err() != nil || verify() != nil || id.Validate() != nil {
		return nil, ErrUnavailable
	}
	if !claimTrash(id) {
		return nil, ErrBusy
	}
	admitted := false
	defer func() {
		if !admitted {
			releaseTrash(id)
		}
	}()
	if e := o.Authorize(ctx, Access{Operation: OpInitialize}); e != nil {
		return nil, ErrForbidden
	}
	stage, e := volumeguard.OpenTrashRoot(p, verify)
	if e != nil {
		return nil, ErrUnavailable
	}
	reserve := func() error {
		const metadataBudget = uint64(64 << 10)
		if o.ReserveBytes > ^uint64(0)-metadataBudget {
			return ErrQuota
		}
		e := stage.FreeAtLeast(o.ReserveBytes + metadataBudget)
		if errors.Is(e, os.ErrPermission) {
			return ErrQuota
		}
		if e != nil {
			return ErrUnavailable
		}
		return nil
	}
	if e = reserve(); e != nil {
		stage.Close()
		return nil, e
	}
	s, e := openFS(ctx, stage, Options{Limits: o.Limits, Now: o.Now, Authorize: o.Authorize}, func(c context.Context) error {
		if c == nil || c.Err() != nil {
			return ErrUnavailable
		}
		return stage.Verify()
	}, reserve)
	if e != nil {
		stage.Close()
		return nil, e
	}
	admitted = true
	return &GuardedStore{volume: p, stage: stage, store: s, identity: id}, nil
}

func (g *GuardedStore) Move(ctx context.Context, owner, name string) (Record, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.closed {
		return Record{}, ErrUnavailable
	}
	return g.store.Move(ctx, owner, name)
}
func (g *GuardedStore) Restore(ctx context.Context, owner, id, target string) (Record, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.closed {
		return Record{}, ErrUnavailable
	}
	return g.store.Restore(ctx, owner, id, target)
}
func (g *GuardedStore) Resume(ctx context.Context, owner, id string) (Record, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.closed {
		return Record{}, ErrUnavailable
	}
	return g.store.Resume(ctx, owner, id)
}
func (g *GuardedStore) DryRun(ctx context.Context, owner string) (Plan, error) {
	g.mu.RLock()
	defer g.mu.RUnlock()
	if g.closed {
		return Plan{}, ErrUnavailable
	}
	return g.store.DryRun(ctx, owner)
}
func (g *GuardedStore) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		return nil
	}
	g.closed = true
	e := errors.Join(g.stage.Close(), g.volume.Close())
	releaseTrash(g.identity)
	return e
}
