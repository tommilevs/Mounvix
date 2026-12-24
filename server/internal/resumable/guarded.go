package resumable

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

// GuardedOptions requires a trusted feature-specific lifetime writer claim,
// current ACL publication grant, and pinned-state isolation. ReserveBytes is
// retained on the actual volume; statfs is admission, not a reservation API.
type GuardedOptions struct {
	Limits       Limits
	ReserveBytes uint64
	Now          func() time.Time
	Lease        volumewriter.FeatureLeaseSource
	Isolated     func(*volumeguard.PinnedRoot) bool
	HTTP         HTTPOptions
}
type GuardedHandler struct {
	mu             sync.RWMutex
	handler        http.Handler
	store          *Store
	completionGate func() error
	volume         *volumeguard.PinnedRoot
	stage          *volumeguard.UploadRoot
	id             volumeguard.Identity
	claim          volumewriter.FeatureClaim
	closed         bool
	closeErr       error
}

func guardedOptionsValid(o GuardedOptions) bool {
	return o.Lease != nil && o.Isolated != nil && o.HTTP.Owner != nil && o.HTTP.Authorize != nil && o.HTTP.PublishGrant != nil && o.ReserveBytes > 0
}

// OpenGuarded validates the actual enrolled ext4 UUID/marker read-only, before
// claiming one exclusive ResumableUpload lifetime and mutating private stage.
// No route is enabled automatically. A lease is not transferable between
// constructors or features, and caller releases it only after successful Close.
func OpenGuarded(id volumeguard.Identity, o GuardedOptions) (*GuardedHandler, error) {
	if !guardedOptionsValid(o) || id.Validate() != nil {
		return nil, ErrInvalid
	}
	p, e := volumeguard.Open(id)
	if e != nil {
		return nil, ErrUnavailable
	}
	return openGuardedPinned(p, id, func() error { return p.VerifyAttached(id) }, o)
}

// Owns p on entry, including failures. A synthetic fixture supplies a fresh
// independently pinned descriptor; it may never reuse an active handler root.
func openGuardedPinned(p *volumeguard.PinnedRoot, id volumeguard.Identity, check func() error, o GuardedOptions) (h *GuardedHandler, err error) {
	if p == nil {
		return nil, ErrInvalid
	}
	var stage *volumeguard.UploadRoot
	var claim volumewriter.FeatureClaim
	cleanupUncertain := false
	defer func() {
		if h != nil {
			return
		}
		var cleanup error
		if stage != nil {
			cleanup = stage.Close()
		}
		cleanup = errors.Join(cleanup, p.Close())
		if cleanupUncertain {
			cleanup = errors.Join(cleanup, volumewriter.ErrCleanupUncertain)
		}
		if claim != nil {
			cleanup = errors.Join(cleanup, claim.CloseAfterDrain(cleanup))
		}
		if cleanup != nil {
			err = errors.Join(err, volumewriter.ErrCleanupUncertain)
		}
	}()
	if check == nil || !guardedOptionsValid(o) || id.Validate() != nil {
		return nil, ErrInvalid
	}
	if check() != nil || !o.Isolated(p) {
		return nil, ErrUnavailable
	}
	claim, err = o.Lease.ClaimFeature(id, volumewriter.ResumableUpload)
	if err != nil || claim == nil {
		return nil, errors.Join(ErrUnavailable, err)
	}
	gate := func() error {
		if check() != nil || claim.VerifyFeature(id, volumewriter.ResumableUpload) != nil || !o.Isolated(p) {
			return ErrUnavailable
		}
		return nil
	}
	if e := gate(); e != nil {
		return nil, e
	}
	stage, err = volumeguard.OpenUploadRoot(p, gate)
	if err != nil {
		cleanupUncertain = errors.Is(err, volumeguard.ErrUploadStageCleanupUncertain)
		return nil, ErrUnavailable
	}
	reserve := func(n int64) error {
		const overhead = uint64(64 << 10)
		if n < 0 || o.ReserveBytes > ^uint64(0)-overhead-uint64(n) {
			return ErrQuota
		}
		if e := stage.FreeAtLeast(o.ReserveBytes + overhead + uint64(n)); e != nil {
			return ErrQuota
		}
		return nil
	}
	if e := reserve(0); e != nil {
		return nil, e
	}
	s, e := openFS(stage, o.Limits, o.Now, reserve)
	if e != nil {
		return nil, e
	}
	opts := o.HTTP
	acl := opts.Authorize
	opts.Authorize = func(r *http.Request, a Access) error {
		if e := gate(); e != nil {
			return e
		}
		return acl(r, a)
	}
	grant := opts.PublishGrant
	opts.PublishGrant = func(r *http.Request, a Access) (func(), error) {
		if e := gate(); e != nil {
			return nil, e
		}
		return grant(r, a)
	}
	inner, e := NewHTTPHandler(s, opts)
	if e != nil {
		return nil, e
	}
	var completionGate func() error
	if opts.CompletionScope != nil {
		completionGate = gate
	}
	return &GuardedHandler{handler: inner, store: s, completionGate: completionGate, volume: p, stage: stage, id: id, claim: claim}, nil
}

func (h *GuardedHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed || h.claim.VerifyFeature(h.id, volumewriter.ResumableUpload) != nil {
		w.Header().Set("Tus-Resumable", TusVersion)
		w.Header().Set("Cache-Control", "no-store")
		writeStoreError(w, r, ErrUnavailable)
		return
	}
	h.handler.ServeHTTP(w, r)
}

// AcquireCompletion holds both route lifetime and exclusive store read lease.
// No HEAD recovery, no mutation or dispatch. Legacy or disabled receipts fail closed.
func (h *GuardedHandler) AcquireCompletion(ctx context.Context, id string) (*CompletionLease, error) {
	if h == nil || !h.mu.TryRLock() {
		return nil, ErrUnavailable
	}
	if h.closed || h.store == nil || h.completionGate == nil || h.completionGate() != nil {
		h.mu.RUnlock()
		return nil, ErrUnavailable
	}
	l, e := h.store.acquireCompletion(ctx, id)
	if e != nil {
		h.mu.RUnlock()
		return nil, e
	}
	return &CompletionLease{proof: l.Proof(), once: &sync.Once{}, release: func() { l.Release(); h.mu.RUnlock() }}, nil
}

func (h *GuardedHandler) Close() error {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return h.closeErr
	}
	h.closed = true
	cleanup := errors.Join(h.stage.Close(), h.volume.Close())
	drain := h.claim.CloseAfterDrain(cleanup)
	h.closeErr = errors.Join(cleanup, drain)
	if h.closeErr != nil {
		h.closeErr = errors.Join(volumewriter.ErrCleanupUncertain, h.closeErr)
	}
	return h.closeErr
}
