package trash

import (
	"context"
	"errors"
	"os"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

type GuardedOptions struct {
	Limits       Limits
	Now          func() time.Time
	ReserveBytes uint64
	Lease        volumewriter.FeatureLeaseSource
	// Current state/config isolation, must reject app/data alias or reconfig.
	// Under a stable mutation grant this check must remain nonblocking or fail
	// closed; do not recursively acquire the current account/config writer lock.
	Isolated  func(*volumeguard.PinnedRoot) bool
	Authorize func(context.Context, Access) error
	// Mandatory stable exact current owner/ACL grant; hold through intent,
	// no-replace user rename, directory fsync and durable receipt. No caller
	// may implement it as a bare earlier ACL check or an untrusted callback.
	MutationGrant func(context.Context, Access) (func(), error)
}
type GuardedStore struct {
	mu       sync.RWMutex
	volume   *volumeguard.PinnedRoot
	stage    *volumeguard.TrashRoot
	store    *Store
	closed   bool
	closeErr error
	identity volumeguard.Identity
	claim    volumewriter.FeatureClaim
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

func guardedTrashOptionsValid(o GuardedOptions) bool {
	return o.Lease != nil && o.Isolated != nil && o.Authorize != nil && o.MutationGrant != nil && o.ReserveBytes > 0 && validLimits(o.Limits) && platformSupported()
}

// OpenGuarded verifies actual enrolled ext4 UUID, marker and current mount
// ID read-only, before claiming the exact Trash feature lifetime and opening
// private descriptor-backed staging. Never fallback to ambient os.Root.
// No route or purge is registered. Caller releases external lease only after
// successful Close; unknown cleanup permanently retains the fence.
func OpenGuarded(ctx context.Context, id volumeguard.Identity, o GuardedOptions) (*GuardedStore, error) {
	if ctx == nil || !guardedTrashOptionsValid(o) || id.Validate() != nil {
		return nil, ErrInvalid
	}
	if ctx.Err() != nil {
		return nil, ErrUnavailable
	}
	p, e := volumeguard.Open(id)
	if e != nil {
		return nil, ErrUnavailable
	}
	return openGuardedPinned(ctx, p, id, func() error { return p.VerifyTrashAttached(id) }, o)
}

// Owns a fresh p (including failure); never a root owned by a live store.
func openGuardedPinned(ctx context.Context, p *volumeguard.PinnedRoot, id volumeguard.Identity, check func() error, o GuardedOptions) (g *GuardedStore, err error) {
	if p == nil {
		return nil, ErrInvalid
	}
	var stage *volumeguard.TrashRoot
	var claim volumewriter.FeatureClaim
	localClaim, uncertain := false, false
	defer func() {
		if g != nil {
			return
		}
		var cleanup error
		if stage != nil {
			cleanup = stage.Close()
		}
		cleanup = errors.Join(cleanup, p.Close())
		if uncertain {
			cleanup = errors.Join(cleanup, volumewriter.ErrCleanupUncertain)
		}
		if claim != nil {
			cleanup = errors.Join(cleanup, claim.CloseAfterDrain(cleanup))
		}
		if cleanup != nil {
			err = errors.Join(err, volumewriter.ErrCleanupUncertain)
		} else if localClaim {
			releaseTrash(id)
		}
	}()
	if ctx == nil || check == nil || !guardedTrashOptionsValid(o) || id.Validate() != nil {
		return nil, ErrInvalid
	}
	if ctx.Err() != nil || check() != nil || !o.Isolated(p) {
		return nil, ErrUnavailable
	}
	if e := o.Authorize(ctx, Access{Operation: OpInitialize}); e != nil {
		return nil, ErrForbidden
	}
	if !claimTrash(id) {
		return nil, ErrBusy
	}
	localClaim = true
	claim, err = o.Lease.ClaimFeature(id, volumewriter.Trash)
	if err != nil || claim == nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	verify := func() error {
		if check() != nil || claim.VerifyFeature(id, volumewriter.Trash) != nil || !o.Isolated(p) {
			return ErrUnavailable
		}
		return nil
	}
	if e := verify(); e != nil {
		return nil, e
	}
	stage, err = volumeguard.OpenTrashRoot(p, verify)
	if err != nil {
		uncertain = errors.Is(err, volumeguard.ErrTrashStageCleanupUncertain)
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
	if e := reserve(); e != nil {
		return nil, e
	}
	s, e := openFS(ctx, stage, Options{Limits: o.Limits, Now: o.Now, Authorize: o.Authorize, MutationGrant: o.MutationGrant}, func(c context.Context) error {
		if c == nil || c.Err() != nil {
			return ErrUnavailable
		}
		return stage.Verify()
	}, reserve)
	if e != nil {
		return nil, e
	}
	return &GuardedStore{volume: p, stage: stage, store: s, identity: id, claim: claim}, nil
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
		return g.closeErr
	}
	g.closed = true
	cleanup := errors.Join(g.stage.Close(), g.volume.Close())
	drain := g.claim.CloseAfterDrain(cleanup)
	g.closeErr = errors.Join(cleanup, drain)
	if g.closeErr != nil {
		g.closeErr = errors.Join(g.closeErr, volumewriter.ErrCleanupUncertain)
	} else {
		releaseTrash(g.identity)
	}
	return g.closeErr
}
