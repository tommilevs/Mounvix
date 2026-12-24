package app

import (
	"context"
	"errors"
	"net/http"
	"os"
	"strings"
	"sync"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

const maxGuardedDAVPutBytes = 8 << 20

type guardedDAVWriterContextKey struct{}
type guardedDAVWriterRequest struct{ writer *guardedDAVWriter }

// A single explicit DAV writer lifetime bound to one configured root and
// one typed feature claim. Never registered by normal App.New. Request tokens
// cannot be supplied by HTTP clients, reused after drain or used on a
// different root/App. Ordinary guarded /dav remains read-only.
type guardedDAVWriter struct {
	app             *App
	rootName        string
	identity        volumeguard.Identity
	claim           volumewriter.FeatureClaim
	mu              sync.Mutex
	active          *guardedDAVWriterRequest
	closing, closed bool
	closeErr        error
}

func (a *App) newGuardedDAVWriter(rootName string, source volumewriter.FeatureLeaseSource) (*guardedDAVWriter, error) {
	if a == nil || source == nil || !proofLeaf(rootName) {
		return nil, volumewriter.ErrUnavailable
	}
	root, ok := a.findRoot(rootName)
	if !ok || root.ReadOnly || root.VolumeGuard == nil || root.Path != root.VolumeGuard.MountPoint || root.VolumeGuard.Validate() != nil {
		return nil, volumewriter.ErrUnavailable
	}
	id := *root.VolumeGuard
	claim, e := source.ClaimFeature(id, volumewriter.DAV)
	if e != nil {
		return nil, e
	}
	if claim == nil {
		return nil, volumewriter.ErrUnavailable
	}
	if e := claim.VerifyFeature(id, volumewriter.DAV); e != nil {
		return nil, errors.Join(e, claim.CloseAfterDrain(nil))
	}
	return &guardedDAVWriter{app: a, rootName: rootName, identity: id, claim: claim}, nil
}

func (w *guardedDAVWriter) ServeHTTP(out http.ResponseWriter, r *http.Request) {
	out.Header().Set("Cache-Control", "no-store")
	if w == nil || w.app == nil || r.URL == nil {
		http.Error(out, "guarded DAV writer unavailable", 503)
		return
	}
	prefix := w.app.routePath("/dav/" + w.rootName)
	if r.URL.Path != prefix && !strings.HasPrefix(r.URL.Path, prefix+"/") {
		http.NotFound(out, r)
		return
	}
	// No unbounded/chunked PUT, COPY, dead-property or lock mutations on this
	// dedicated lightweight route. Larger uploads use the separate resumable
	// capability. A checked write is not a transactional whole-file replacement.
	if r.Method == http.MethodPut {
		if r.ContentLength < 0 {
			http.Error(out, "known upload length required", http.StatusLengthRequired)
			return
		}
		if r.ContentLength > maxGuardedDAVPutBytes || r.Body == nil {
			http.Error(out, "guarded upload limit exceeded", http.StatusRequestEntityTooLarge)
			return
		}
		r = r.Clone(r.Context())
		r.Body = http.MaxBytesReader(out, r.Body, maxGuardedDAVPutBytes)
	}
	w.mu.Lock()
	if w.closing || w.closed {
		w.mu.Unlock()
		http.Error(out, "guarded DAV writer unavailable", 503)
		return
	}
	if w.active != nil {
		w.mu.Unlock()
		out.Header().Set("Retry-After", "2")
		http.Error(out, "guarded DAV writer busy", http.StatusTooManyRequests)
		return
	}
	if w.claim.VerifyFeature(w.identity, volumewriter.DAV) != nil {
		w.mu.Unlock()
		http.Error(out, "guarded DAV writer unavailable", 503)
		return
	}
	token := &guardedDAVWriterRequest{writer: w}
	w.active = token
	w.mu.Unlock()
	defer func() { w.mu.Lock(); w.active = nil; w.mu.Unlock() }()
	w.app.ServeHTTP(out, r.WithContext(context.WithValue(r.Context(), guardedDAVWriterContextKey{}, token)))
}

// Close never releases a feature claim while a handler is active. Busy
// closes admission immediately; caller retries after drain. A real drained
// close error remains sticky, never converted into successful cleanup.
func (w *guardedDAVWriter) Close() error {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return w.closeErr
	}
	w.closing = true
	if w.active != nil {
		return volumewriter.ErrBusy
	}
	w.closeErr = errors.Join(w.closeErr, w.claim.CloseAfterDrain(w.closeErr))
	w.closed = true
	return w.closeErr
}

// Record descriptor close failures conservatively. They poison this writer
// lifetime and are passed to CloseAfterDrain, never erased by a later close.
func (w *guardedDAVWriter) noteCloseError(e error) {
	if e == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closing = true
	if w.closeErr == nil {
		w.closeErr = errors.New("guarded DAV descriptor close uncertain")
	}
}
func (a *App) guardedDAVWriterToken(r *http.Request, root Root) (*guardedDAVWriterRequest, error) {
	token, ok := r.Context().Value(guardedDAVWriterContextKey{}).(*guardedDAVWriterRequest)
	if !ok || token == nil || token.writer == nil {
		return nil, volumewriter.ErrUnavailable
	}
	w := token.writer
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.app != a || w.closed || w.closeErr != nil || w.active != token || root.ReadOnly || root.VolumeGuard == nil || w.rootName != root.Name || w.identity != *root.VolumeGuard || root.Path != w.identity.MountPoint {
		return nil, volumewriter.ErrUnavailable
	}
	if e := w.claim.VerifyFeature(w.identity, volumewriter.DAV); e != nil {
		return nil, e
	}
	return token, nil
}

func (a *App) guardedDAVWriteCheck(r *http.Request, userName string, root Root, p *volumeguard.PinnedRoot) func(context.Context) error {
	return func(ctx context.Context) error {
		if e := ctx.Err(); e != nil {
			return e
		}
		if _, e := a.guardedDAVWriterToken(r, root); e != nil {
			return volumeguard.ErrUnavailable
		}
		// Recheck the current config/ACL without repeating the expensive password
		// hash for each bounded write. The original request was Basic-authenticated.
		current, ok := a.findRoot(root.Name)
		u := a.store.Find(userName)
		if !ok || current.ReadOnly || current.VolumeGuard == nil || root.VolumeGuard == nil || *current.VolumeGuard != *root.VolumeGuard || current.Path != root.Path || u == nil || u.Disabled || a.userPerm(u, root.Name) != "rw" {
			return os.ErrPermission
		}
		if p.VerifyCurrentMount(*root.VolumeGuard) != nil || !guardedStateIsolated(a.configSnapshot(), a.cfgPath, p) {
			return volumeguard.ErrUnavailable
		}
		return nil
	}
}
