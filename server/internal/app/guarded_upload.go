package app

import (
	"crypto/hmac"
	"errors"
	"net/http"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/resumable"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

var errUploadWriterIsolation = errors.New("exclusive upload root not available")

// An external admission manager must hold a root-wide lease for the whole
// handler lifetime: no DAV, other upload API, SMB/FTP, task/plugin, or ambient
// writer can mutate staged data or a published-but-unreceipted object.
// A per-request lock alone is insufficient. VerifyExclusive must fail closed
// after revocation, on unknown state, or if any conflicting writer is admitted.
// The operator/integration owns the lease until Close drains all requests.
// No current App.New caller implements this contract or registers this route.
type exclusiveUploadLease interface {
	VerifyExclusive(volumeguard.Identity) error
}

type appUploadPolicy struct {
	app           *App
	root          string
	identity      volumeguard.Identity
	base, logical string
	publicBase    string
}

func validUploadRootName(name string) bool {
	if len(name) == 0 || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
			return false
		}
	}
	return true
}

func authStoreMatchesUploadConfig(a *App, cfg Config) bool {
	if a == nil || a.store == nil || strings.TrimSpace(a.store.Dir) == "" {
		return false
	}
	aDir, e := filepath.Abs(a.store.Dir)
	if e != nil {
		return false
	}
	cDir, e := filepath.Abs(cfg.DataDir)
	if e != nil || aDir != cDir {
		return false
	}
	ar, e := resolvedPath(aDir)
	if e != nil {
		return false
	}
	cr, e := resolvedPath(cDir)
	return e == nil && ar == cr
}

func (a *App) uploadPolicy(name string) (*appUploadPolicy, error) {
	if a == nil || a.store == nil || !validUploadRootName(name) {
		return nil, resumable.ErrInvalid
	}
	cfg := a.configSnapshot()
	if !authStoreMatchesUploadConfig(a, cfg) {
		return nil, resumable.ErrUnavailable
	}
	if err := validateVolumeGuardConfig(cfg, a.cfgPath); err != nil {
		return nil, resumable.ErrUnavailable
	}
	if err := validatePublicBasePath(cfg.PublicBasePath); err != nil {
		return nil, resumable.ErrUnavailable
	}
	if err := validatePublicScheme(cfg.PublicScheme); err != nil {
		return nil, resumable.ErrUnavailable
	}
	// Conservative dedicated root only. No aliases or reassignment.
	if len(cfg.Roots) != 1 {
		return nil, errUploadWriterIsolation
	}
	root := cfg.Roots[0]
	if root.Name != name || root.ReadOnly || root.VolumeGuard == nil || root.Path != root.VolumeGuard.MountPoint || root.VolumeGuard.Validate() != nil {
		return nil, resumable.ErrUnavailable
	}
	logical := "/api/v1/uploads/" + name
	return &appUploadPolicy{app: a, root: name, identity: *root.VolumeGuard, base: cfg.PublicBasePath + logical, logical: logical, publicBase: cfg.PublicBasePath}, nil
}

func (p *appUploadPolicy) currentRoot() (Root, error) {
	cfg := p.app.configSnapshot()
	if !authStoreMatchesUploadConfig(p.app, cfg) {
		return Root{}, resumable.ErrUnavailable
	}
	if cfg.PublicBasePath != p.publicBase || len(cfg.Roots) != 1 || validateVolumeGuardConfig(cfg, p.app.cfgPath) != nil {
		return Root{}, resumable.ErrUnavailable
	}
	r := cfg.Roots[0]
	if r.Name != p.root || r.VolumeGuard == nil || *r.VolumeGuard != p.identity || r.Path != p.identity.MountPoint || r.ReadOnly {
		return Root{}, resumable.ErrUnavailable
	}
	return r, nil
}

// tus method override is limited to POST transport. Validate this before
// evaluating any browser method-based guard or touching the store.
func uploadEffectiveMethod(r *http.Request) (string, error) {
	m := r.Method
	v := r.Header.Values("X-HTTP-Method-Override")
	if len(v) > 0 {
		if len(v) != 1 || m != http.MethodPost {
			return "", resumable.ErrInvalid
		}
		switch v[0] {
		case http.MethodPatch, http.MethodDelete, http.MethodHead:
			m = v[0]
		default:
			return "", resumable.ErrInvalid
		}
	}
	switch m {
	case http.MethodOptions, http.MethodPost, http.MethodHead, http.MethodPatch, http.MethodDelete:
		return m, nil
	}
	return "", resumable.ErrInvalid
}

func (p *appUploadPolicy) session(r *http.Request) (*User, error) {
	// This route uses the existing JSON/native and browser session cookie.
	// No BasicAuth fallback or user/owner supplied via a URL/header.
	count := 0
	for _, c := range r.Cookies() {
		if c.Name == cookieName {
			count++
		}
	}
	if count != 1 {
		return nil, resumable.ErrUnauthenticated
	}
	u, ok := p.app.cookieUser(r)
	if !ok {
		return nil, resumable.ErrUnauthenticated
	}
	return u, nil
}
func (p *appUploadPolicy) permit(r *http.Request, op resumable.Operation) (*User, error) {
	u, e := p.session(r)
	if e != nil {
		return nil, e
	}
	root, e := p.currentRoot()
	if e != nil {
		return nil, e
	}
	perm := p.app.userPerm(u, root.Name)
	if perm == "" {
		return nil, resumable.ErrForbidden
	}
	m, e := uploadEffectiveMethod(r)
	if e != nil {
		return nil, e
	}
	// Publication and cancellation are mutating even if a future adapter changes
	// its raw HTTP method. Revalidate the live principal/ACL on each operation.
	if op == resumable.OpPublish {
		m = http.MethodPatch
	}
	write := m != http.MethodHead && m != http.MethodOptions
	if op == resumable.OpCreate || op == resumable.OpPatch || op == resumable.OpCancel || op == resumable.OpPublish {
		write = true
	}
	if write && (perm != "rw" || root.ReadOnly) {
		return nil, resumable.ErrForbidden
	}
	effective := r.Clone(r.Context())
	effective.Method = m
	if !p.app.originRequestAllowed(effective, p.logical) {
		return nil, resumable.ErrForbidden
	}
	// Browser cookie sessions get the exact same domain-separated current token
	// and header-only JSON/API rule. Do not ParseForm or consume the tus body.
	// Native session behavior is preserved only through current origin guards.
	if write {
		if !p.app.browserMutationContextAllowed(effective) {
			return nil, resumable.ErrForbidden
		}
		if want := p.app.browserCSRFToken(r); want != "" {
			v := r.Header.Values("X-CSRF-Token")
			if len(v) != 1 || !hmac.Equal([]byte(v[0]), []byte(want)) {
				return nil, resumable.ErrForbidden
			}
		}
	}
	return u, nil
}
func (p *appUploadPolicy) options(body, publish time.Duration) resumable.HTTPOptions {
	return resumable.HTTPOptions{BasePath: p.base, BodyTimeout: body, PublishTimeout: publish,
		Owner: func(r *http.Request) (string, error) {
			u, e := p.permit(r, "")
			if e != nil {
				return "", e
			}
			return u.Name, nil
		},
		Authorize: func(r *http.Request, ac resumable.Access) error {
			switch ac.Operation {
			case resumable.OpCreate, resumable.OpHead, resumable.OpPatch, resumable.OpPublish, resumable.OpCancel:
			default:
				return resumable.ErrForbidden
			}
			u, e := p.permit(r, ac.Operation)
			if e != nil {
				return e
			}
			if ac.Owner != u.Name {
				return resumable.ErrForbidden
			}
			return nil
		}}
}

// This is an opt-in registration contract, not an ordinary App route. App.New
// starts ambient-capable managers and registers /dav/, so it is intentionally
// refused. A future dedicated upload-only App lifecycle must be coordinated
// with all writers and reuse a single current auth store without other routes.
// A lease callback cannot override these concrete refusal conditions.
func (a *App) uploadOnlyLifecycle() bool {
	return a != nil && a.store != nil && a.mux == nil && a.ctx == nil && a.cancel == nil &&
		a.locks == nil && a.shares == nil && a.backups == nil && a.feeds == nil && a.pluginReg == nil &&
		a.jobStore == nil && a.jobManager == nil && a.runtime == nil && a.hookStore == nil &&
		a.packageInstaller == nil && a.packageInstallExecutor == nil
}

var uploadRegistry = struct {
	sync.Mutex
	roots map[string]bool
}{roots: map[string]bool{}}

func claimUploadVolume(id volumeguard.Identity) bool {
	uploadRegistry.Lock()
	defer uploadRegistry.Unlock()
	if uploadRegistry.roots[id.UUID] {
		return false
	}
	uploadRegistry.roots[id.UUID] = true
	return true
}
func releaseUploadVolume(id volumeguard.Identity) {
	uploadRegistry.Lock()
	delete(uploadRegistry.roots, id.UUID)
	uploadRegistry.Unlock()
}

type appGuardedUploadRoute struct {
	mu      sync.RWMutex
	policy  *appUploadPolicy
	handler *resumable.GuardedHandler
	lease   exclusiveUploadLease
	closed  bool
}

// newGuardedUploadRoute does not register with App.mux. The caller must serve
// only this returned route on a separately scoped listener/dispatcher. Actual
// production startup is deliberately absent until the writer lease is real.
func (a *App) newGuardedUploadRoute(name string, limits resumable.Limits, reserve uint64, body, publish time.Duration, lease exclusiveUploadLease) (*appGuardedUploadRoute, error) {
	if !a.uploadOnlyLifecycle() || lease == nil {
		return nil, errUploadWriterIsolation
	}
	p, e := a.uploadPolicy(name)
	if e != nil {
		return nil, e
	}
	if lease.VerifyExclusive(p.identity) != nil || !claimUploadVolume(p.identity) {
		return nil, errUploadWriterIsolation
	}
	admitted := false
	defer func() {
		if !admitted {
			releaseUploadVolume(p.identity)
		}
	}()
	h, e := resumable.OpenGuarded(p.identity, resumable.GuardedOptions{Limits: limits, ReserveBytes: reserve, HTTP: p.options(body, publish),
		Isolated: func(pin *volumeguard.PinnedRoot) bool {
			_, e := p.currentRoot()
			return e == nil && a.uploadOnlyLifecycle() && lease.VerifyExclusive(p.identity) == nil && guardedStateIsolated(a.configSnapshot(), a.cfgPath, pin)
		}})
	if e != nil {
		return nil, e
	}
	admitted = true
	return &appGuardedUploadRoute{policy: p, handler: h, lease: lease}, nil
}

func uploadRouteFailure(w http.ResponseWriter, e error) {
	code, msg := 503, "upload unavailable"
	switch {
	case errors.Is(e, resumable.ErrUnauthenticated):
		code, msg = 401, "authentication required"
	case errors.Is(e, resumable.ErrForbidden):
		code, msg = 403, "upload forbidden"
	case errors.Is(e, resumable.ErrInvalid):
		code, msg = 400, "invalid upload request"
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Tus-Resumable", resumable.TusVersion)
	if code == 503 {
		w.Header().Set("Retry-After", "30")
	}
	http.Error(w, msg, code)
}
func (p *appUploadPolicy) preflight(w http.ResponseWriter, r *http.Request) bool {
	if r.URL.EscapedPath() != r.URL.Path || path.Clean(r.URL.Path) != r.URL.Path ||
		(r.URL.Path != p.base && !strings.HasPrefix(r.URL.Path, p.base+"/")) {
		http.NotFound(w, r)
		return false
	}
	if _, e := p.permit(r, ""); e != nil {
		uploadRouteFailure(w, e)
		return false
	}
	return true
}
func (h *appGuardedUploadRoute) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.closed || h.lease.VerifyExclusive(h.policy.identity) != nil || !h.policy.app.uploadOnlyLifecycle() {
		uploadRouteFailure(w, resumable.ErrUnavailable)
		return
	}
	if !h.policy.preflight(w, r) {
		return
	}
	h.handler.ServeHTTP(w, r)
}
func (h *appGuardedUploadRoute) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return nil
	}
	h.closed = true
	e := h.handler.Close()
	releaseUploadVolume(h.policy.identity)
	return e
}
