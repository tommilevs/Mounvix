package app

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/tommilevs/Mounvix/server/internal/streamzip"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"io"
	"mime"
	"net/http"
	"os"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

const guardedZIPBodyCap = 32 * 1024
const guardedZIPRequestLimit = 3 * time.Minute
const guardedZIPBodyDeadline = 10 * time.Second
const guardedZIPWriteIdle = 15 * time.Second
const guardedZIPTrailer = "X-Mounvix-Archive-Status"

var guardedZIPGate sync.Mutex

func guardedZIPLimits() streamzip.Limits {
	return streamzip.Limits{MaxSelections: 32, MaxEntries: 32, MaxDepth: 12, MaxNameBytes: 512, MaxMetadataBytes: 256 << 10, MaxPayloadBytes: 1 << 30}
}

type guardedZIPRequest struct {
	root  string
	paths []string
}

func decodeGuardedZIP(w http.ResponseWriter, r *http.Request) (guardedZIPRequest, error) {
	var q guardedZIPRequest
	if r.ContentLength > guardedZIPBodyCap {
		return q, &http.MaxBytesError{Limit: guardedZIPBodyCap}
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, guardedZIPBodyCap))
	token, e := d.Token()
	if e != nil {
		return q, e
	}
	if token != json.Delim('{') {
		return q, streamzip.ErrInvalid
	}
	seenRoot, seenPaths := false, false
	for d.More() {
		token, e = d.Token()
		if e != nil {
			return q, e
		}
		switch token {
		case "root":
			if seenRoot {
				return q, streamzip.ErrInvalid
			}
			seenRoot = true
			e = d.Decode(&q.root)
		case "paths":
			if seenPaths {
				return q, streamzip.ErrInvalid
			}
			seenPaths = true
			token, e = d.Token()
			if e != nil {
				return q, e
			}
			if token != json.Delim('[') {
				return q, streamzip.ErrInvalid
			}
			q.paths = make([]string, 0, guardedZIPLimits().MaxSelections)
			for d.More() {
				if len(q.paths) >= guardedZIPLimits().MaxSelections {
					return q, streamzip.ErrInvalid
				}
				var name string
				if e = d.Decode(&name); e != nil {
					return q, e
				}
				q.paths = append(q.paths, name)
			}
			token, e = d.Token()
			if e != nil {
				return q, e
			}
			if token != json.Delim(']') {
				return q, streamzip.ErrInvalid
			}
		default:
			return q, streamzip.ErrInvalid
		}
		if e != nil {
			return q, e
		}
	}
	if token, e = d.Token(); e != nil {
		return q, e
	} else if token != json.Delim('}') {
		return q, streamzip.ErrInvalid
	}
	var extra any
	if e = d.Decode(&extra); e != io.EOF {
		if e == nil {
			e = streamzip.ErrInvalid
		}
		return q, e
	}
	if !seenRoot || !seenPaths || q.root == "" || len(q.root) > 128 || !utf8.ValidString(q.root) {
		return q, streamzip.ErrInvalid
	}
	for _, r := range q.root {
		if unicode.IsControl(r) {
			return q, streamzip.ErrInvalid
		}
	}
	for _, p := range q.paths {
		if p == "." {
			return q, streamzip.ErrInvalid
		}
	}
	return q, streamzip.ValidateSelections(q.paths, guardedZIPLimits())
}

// Read the actual current session and grant under the Store mutex; do not
// retain mutable User/ACL pointers returned by Store.Find.
func (a *App) guardedZIPPermission(r *http.Request, root string) int {
	c, e := r.Cookie(cookieName)
	if e != nil || a.store == nil {
		return http.StatusUnauthorized
	}
	s := a.store
	s.mu.Lock()
	defer s.mu.Unlock()
	session, ok := s.sessions[c.Value]
	if !ok || !time.Now().Before(session.Exp) {
		return http.StatusUnauthorized
	}
	for _, u := range s.users {
		if u.Name == session.User && !u.Disabled {
			if a.userPerm(u, root) != "" {
				return http.StatusOK
			}
			return http.StatusForbidden
		}
	}
	return http.StatusUnauthorized
}
func (a *App) guardedZIPRoot(name string) (Root, bool) {
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	if !a.cfg.GuardedZIPEnabled {
		return Root{}, false
	}
	for _, rt := range a.cfg.Roots {
		if rt.Name == name {
			if rt.VolumeGuard != nil {
				id := *rt.VolumeGuard
				rt.VolumeGuard = &id
			}
			return rt, true
		}
	}
	return Root{}, false
}
func sameZIPRoot(a, b Root) bool {
	return a.Name == b.Name && a.Path == b.Path && a.VolumeGuard != nil && b.VolumeGuard != nil && a.Path == a.VolumeGuard.MountPoint && *a.VolumeGuard == *b.VolumeGuard
}

type guardedZIPPolicy struct {
	a         *App
	r         *http.Request
	root      Root
	pin       *volumeguard.PinnedRoot
	mount     uint64
	open      func(volumeguard.Identity) (*volumeguard.PinnedRoot, error)
	paths     []string
	selected  map[string]bool
	witnessed map[string]os.FileInfo
	failure   error
}

func (p *guardedZIPPolicy) check() error {
	if e := p.r.Context().Err(); e != nil {
		return e
	}
	current, ok := p.a.guardedZIPRoot(p.root.Name)
	if !ok || !sameZIPRoot(p.root, current) || p.pin.VerifyMarker() != nil {
		return streamzip.ErrSource
	}
	if p.a.guardedZIPPermission(p.r, p.root.Name) != http.StatusOK {
		return streamzip.ErrDenied
	}
	return nil
}
func (p *guardedZIPPolicy) authorize(rel string, info os.FileInfo) error {
	if e := p.check(); e != nil {
		p.failure = e
		return e
	}
	// Reject state aliases before every traversed entry, not only at final
	// publication. This is bounded metadata inspection, not a directory scan.
	if !guardedStateIsolated(p.a.configSnapshot(), p.a.cfgPath, p.pin) {
		p.failure = streamzip.ErrSource
		return p.failure
	}
	selected := p.selected[rel]
	// Explicit regular-file selections only. Implicit ancestors must be
	// directories; the core must never traverse an explicitly selected tree.
	if selected && !info.Mode().IsRegular() || !selected && !info.IsDir() {
		p.failure = streamzip.ErrDenied
		return p.failure
	}
	current, e := p.pin.Stat(rel)
	if e != nil {
		if errors.Is(e, os.ErrPermission) {
			p.failure = streamzip.ErrDenied
		} else {
			p.failure = streamzip.ErrSource
		}
		return p.failure
	}
	if !volumeguard.SameProofMetadata(info, current) {
		p.failure = streamzip.ErrChanged
		return p.failure
	}
	if selected {
		p.witnessed[rel] = info
	}
	return nil
}
func (p *guardedZIPPolicy) verifyFinal() error {
	if e := p.check(); e != nil {
		return e
	}
	if len(p.witnessed) != len(p.paths) {
		return streamzip.ErrChanged
	}
	current, ok := p.a.guardedZIPRoot(p.root.Name)
	if !ok || !sameZIPRoot(p.root, current) {
		return streamzip.ErrSource
	}
	fresh, e := p.open(*current.VolumeGuard)
	if e != nil || fresh == nil {
		return streamzip.ErrSource
	}
	defer fresh.Close()
	mount, e := fresh.VerifiedMountInstance()
	if e != nil || mount != p.mount || !guardedStateIsolated(p.a.configSnapshot(), p.a.cfgPath, fresh) {
		return streamzip.ErrSource
	}
	// Metadata only: never reopen file payloads via a replacement/published
	// path. Bound this final pass by the explicit selection cap.
	for _, name := range p.paths {
		if e := p.r.Context().Err(); e != nil {
			return e
		}
		before := p.witnessed[name]
		after, e := fresh.Stat(name)
		if e != nil {
			if errors.Is(e, volumeguard.ErrUnavailable) {
				return streamzip.ErrSource
			}
			return streamzip.ErrChanged
		}
		if !volumeguard.SameProofMetadata(before, after) {
			return streamzip.ErrChanged
		}
	}
	if fresh.VerifyMarker() != nil {
		return streamzip.ErrSource
	}
	return p.check()
}

type guardedZIPWriter struct {
	w       http.ResponseWriter
	ctx     context.Context
	control *http.ResponseController
	started bool
}

func zipWriteDeadline(ctx context.Context) time.Time {
	idle := time.Now().Add(guardedZIPWriteIdle)
	if end, ok := ctx.Deadline(); ok && end.Before(idle) {
		return end
	}
	return idle
}
func (z *guardedZIPWriter) Write(p []byte) (int, error) {
	if e := z.ctx.Err(); e != nil {
		return 0, e
	}
	if len(p) == 0 {
		return 0, nil
	}
	// Fail closed on a writer that cannot enforce backpressure timeout.
	if e := z.control.SetWriteDeadline(zipWriteDeadline(z.ctx)); e != nil {
		return 0, e
	}
	if !z.started {
		z.w.Header().Set("Content-Type", "application/zip")
		z.w.Header().Set("Content-Disposition", "attachment; filename=mounvix-selection.zip")
		z.w.Header().Set("Trailer", guardedZIPTrailer)
		z.started = true
	}
	return z.w.Write(p)
}
func guardedZIPError(w http.ResponseWriter, e error) {
	switch {
	case errors.Is(e, streamzip.ErrInvalid) || errors.Is(e, streamzip.ErrUnsafe):
		http.Error(w, "invalid archive selection", http.StatusBadRequest)
	case errors.Is(e, streamzip.ErrDenied):
		http.Error(w, "forbidden", http.StatusForbidden)
	case errors.Is(e, streamzip.ErrLimit):
		http.Error(w, "archive limit exceeded", http.StatusRequestEntityTooLarge)
	case errors.Is(e, streamzip.ErrChanged):
		http.Error(w, "archive source changed", http.StatusConflict)
	default:
		w.Header().Set("Retry-After", "30")
		http.Error(w, "archive unavailable", http.StatusServiceUnavailable)
	}
}
func (a *App) handleGuardedZIP(w http.ResponseWriter, r *http.Request) {
	a.serveGuardedZIP(w, r, volumeguard.Open)
}
func (a *App) serveGuardedZIP(w http.ResponseWriter, r *http.Request, open func(volumeguard.Identity) (*volumeguard.PinnedRoot, error)) {
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if !a.configSnapshot().GuardedZIPEnabled {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	typ, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || typ != "application/json" {
		http.Error(w, "JSON required", http.StatusUnsupportedMediaType)
		return
	}
	if r.URL.RawQuery != "" {
		guardedZIPError(w, streamzip.ErrInvalid)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), guardedZIPRequestLimit)
	defer cancel()
	r = r.WithContext(ctx)
	control := http.NewResponseController(w)
	deadline := time.Now().Add(guardedZIPBodyDeadline)
	if end, ok := ctx.Deadline(); ok && end.Before(deadline) {
		deadline = end
	}
	if e = control.SetReadDeadline(deadline); e != nil {
		guardedZIPError(w, streamzip.ErrSource)
		return
	}
	q, e := decodeGuardedZIP(w, r)
	if e != nil {
		var limit *http.MaxBytesError
		if errors.As(e, &limit) {
			guardedZIPError(w, streamzip.ErrLimit)
		} else {
			guardedZIPError(w, streamzip.ErrInvalid)
		}
		return
	}
	if ctx.Err() != nil {
		return
	}
	if status := a.guardedZIPPermission(r, q.root); status != http.StatusOK {
		if status == http.StatusUnauthorized {
			http.Error(w, "unauthorized", status)
		} else {
			guardedZIPError(w, streamzip.ErrDenied)
		}
		return
	}
	root, ok := a.guardedZIPRoot(q.root)
	if !ok || root.VolumeGuard == nil || root.Path != root.VolumeGuard.MountPoint || root.VolumeGuard.Validate() != nil {
		guardedZIPError(w, streamzip.ErrSource)
		return
	}
	// One archive per process. No job/file staging, no detached producer.
	if !guardedZIPGate.TryLock() {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "archive busy", http.StatusTooManyRequests)
		return
	}
	defer guardedZIPGate.Unlock()
	if e = control.SetWriteDeadline(zipWriteDeadline(ctx)); e != nil {
		guardedZIPError(w, streamzip.ErrSource)
		return
	}
	pin, e := open(*root.VolumeGuard)
	if e != nil || pin == nil {
		guardedZIPError(w, streamzip.ErrSource)
		return
	}
	defer pin.Close()
	if !guardedStateIsolated(a.configSnapshot(), a.cfgPath, pin) {
		guardedZIPError(w, streamzip.ErrSource)
		return
	}
	mount, e := pin.VerifiedMountInstance()
	if e != nil {
		guardedZIPError(w, streamzip.ErrSource)
		return
	}
	source, e := pin.OpenArchiveRoot()
	if e != nil {
		guardedZIPError(w, streamzip.ErrSource)
		return
	}
	defer source.Close()
	p := &guardedZIPPolicy{a: a, r: r, root: root, pin: pin, mount: mount, open: open, paths: q.paths, selected: make(map[string]bool, len(q.paths)), witnessed: make(map[string]os.FileInfo, len(q.paths))}
	for _, name := range q.paths {
		p.selected[name] = true
	}
	out := &guardedZIPWriter{w: w, ctx: ctx, control: control}
	_, e = streamzip.StreamChecked(ctx, out, source, q.paths, guardedZIPLimits(), p.authorize, streamzip.Checks{DuringCopy: p.check, BeforeFinalize: p.verifyFinal})
	if e == nil {
		e = p.verifyFinal()
	}
	if e == nil {
		e = ctx.Err()
	}
	if e != nil {
		if out.started {
			// Do not append a JSON/HTML error or certify a partial archive.
			// net/http aborts the HTTP/1 connection or HTTP/2 stream; success
			// trailer is absent, including a failure after central directory output.
			panic(http.ErrAbortHandler)
		}
		if ctx.Err() != nil {
			return
		}
		if p.failure != nil {
			e = p.failure
		}
		guardedZIPError(w, e)
		return
	}
	if !out.started {
		guardedZIPError(w, streamzip.ErrSource)
		return
	}
	w.Header().Set(guardedZIPTrailer, "complete")
}
