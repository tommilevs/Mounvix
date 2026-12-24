package resumable

import (
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"net/http"
	"time"
)

// GuardedOptions deliberately requires operator/integration verification that
// the volume is exclusively managed and app state/other routes are isolated.
// ReserveBytes is retained on the actual pinned filesystem, not the ambient
// mount path. Hard quotas are additional checks, not filesystem reservations.
type GuardedOptions struct {
	Limits       Limits
	ReserveBytes uint64
	Now          func() time.Time
	// Isolated must check current app state, root/ACL configuration, and exclude
	// any simultaneous ambient writers. It must not be a constant in production.
	Isolated func(*volumeguard.PinnedRoot) bool
	HTTP     HTTPOptions
}
type GuardedHandler struct {
	http.Handler
	volume *volumeguard.PinnedRoot
	stage  *volumeguard.UploadRoot
}

// OpenGuarded verifies the actual enrolled ext4 UUID/marker before ever creating
// staging. No path-based fallback. Must be retained as a single handler per root
// and closed only after all HTTP calls drain. No route is enabled automatically.
func OpenGuarded(id volumeguard.Identity, o GuardedOptions) (*GuardedHandler, error) {
	if o.Isolated == nil || o.HTTP.Owner == nil || o.HTTP.Authorize == nil || o.HTTP.PublishGrant == nil || o.ReserveBytes == 0 {
		return nil, ErrInvalid
	}
	p, e := volumeguard.Open(id)
	if e != nil {
		return nil, ErrUnavailable
	}
	h, e := openGuardedPinned(p, func() error { return p.VerifyAttached(id) }, o)
	if e != nil {
		p.Close()
		return nil, e
	}
	return h, nil
}
func openGuardedPinned(p *volumeguard.PinnedRoot, check func() error, o GuardedOptions) (*GuardedHandler, error) {
	if p == nil || check == nil || o.Isolated == nil || o.ReserveBytes == 0 || o.HTTP.Owner == nil || o.HTTP.Authorize == nil || o.HTTP.PublishGrant == nil {
		return nil, ErrInvalid
	}
	gate := func() error {
		if check() != nil || !o.Isolated(p) {
			return ErrUnavailable
		}
		return nil
	}
	if e := gate(); e != nil {
		return nil, e
	}
	stage, e := volumeguard.OpenUploadRoot(p, gate)
	if e != nil {
		return nil, ErrUnavailable
	}
	reserve := func(n int64) error {
		// budget a bounded metadata overhead per write in addition to the payload
		const overhead = uint64(64 << 10)
		if n < 0 || o.ReserveBytes > ^uint64(0)-overhead-uint64(n) {
			return ErrQuota
		}
		if e := stage.FreeAtLeast(o.ReserveBytes + overhead + uint64(n)); e != nil {
			return ErrQuota
		}
		return nil
	}
	if e = reserve(0); e != nil {
		stage.Close()
		return nil, e
	}
	s, e := openFS(stage, o.Limits, o.Now, reserve)
	if e != nil {
		stage.Close()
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
	h, e := NewHTTPHandler(s, opts)
	if e != nil {
		stage.Close()
		return nil, e
	}
	return &GuardedHandler{h, p, stage}, nil
}
func (h *GuardedHandler) Close() error {
	if h == nil {
		return nil
	}
	e := h.stage.Close()
	if ce := h.volume.Close(); e == nil {
		e = ce
	}
	return e
}
