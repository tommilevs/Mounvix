package app

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// DedicatedRuntimeAuthority is an explicit trusted provisioning boundary,
// not an authority implemented by Mounvix. A real provisioner must guarantee
// a stable exclusive private state/mount namespace for the acquired lifetime,
// exclude ambient/external state writers, bind exact state/content identities,
// and fail verification on expiry/replacement/revocation. No real provider
// is registered by this package. A bool or one-time check is insufficient.
type DedicatedRuntimeAuthority interface {
	AcquireDedicatedRuntime(volumeguard.Identity, []volumeguard.Identity) (DedicatedRuntimeLease, error)
}
type DedicatedRuntimeLease interface {
	VerifyDedicatedRuntime(volumeguard.Identity, []volumeguard.Identity) error
	CloseAfterDrain(error) error
}

type dedicatedRuntimeGate struct {
	state   volumeguard.Identity
	content []volumeguard.Identity
	lease   DedicatedRuntimeLease
	failed  atomic.Bool
}

func (g *dedicatedRuntimeGate) verify() error {
	if g == nil || g.lease == nil || g.failed.Load() {
		return ErrDedicatedState
	}
	if e := g.lease.VerifyDedicatedRuntime(g.state, append([]volumeguard.Identity(nil), g.content...)); e != nil {
		g.failed.Store(true)
		return ErrDedicatedState
	}
	if g.failed.Load() {
		return ErrDedicatedState
	}
	return nil
}

// Runtime state is read-only. Even if an existing adapter exposes mutation
// methods, it cannot write persisted bytes through this capability.
type runtimeReadOnlyState struct {
	physical dedicatedStateIO
	gate     *dedicatedRuntimeGate
}

func (s *runtimeReadOnlyState) Verify() error {
	if s == nil || s.physical == nil || s.gate.verify() != nil {
		return ErrDedicatedState
	}
	if s.physical.Verify() != nil || s.gate.verify() != nil {
		s.gate.failed.Store(true)
		return ErrDedicatedState
	}
	return nil
}
func (s *runtimeReadOnlyState) MatchesContent(ids []volumeguard.Identity) bool {
	if s.Verify() != nil || !s.physical.MatchesContent(ids) || s.gate.verify() != nil {
		return false
	}
	return true
}
func (s *runtimeReadOnlyState) Read(name string) ([]byte, error) {
	if s.Verify() != nil {
		return nil, ErrDedicatedState
	}
	b, e := s.physical.Read(name)
	if e != nil || s.gate.verify() != nil {
		return nil, ErrDedicatedState
	}
	return b, nil
}
func (*runtimeReadOnlyState) Replace(string, []byte) error { return ErrDedicatedState }
func (*runtimeReadOnlyState) Create(string, []byte) error  { return ErrDedicatedState }

// DedicatedRuntime is an unregistered read-only HTTP handler. It owns a
// concrete pinned state namespace and lifetime provider lease, but starts no
// listener/workers/feeds/plugins/legacy Store. Ordinary App.New remains denied.
type DedicatedRuntime struct {
	mu         sync.RWMutex
	closed     bool
	closeErr   error
	gate       *dedicatedRuntimeGate
	state      *runtimeReadOnlyState
	auth       *DedicatedCookieAuth
	shares     http.Handler
	slots      chan struct{}
	closeState func() error
}

func OpenDedicatedRuntime(authority DedicatedRuntimeAuthority, stateID volumeguard.Identity, content []volumeguard.Identity) (*DedicatedRuntime, error) {
	if authority == nil || stateID.Validate() != nil || len(content) == 0 || len(content) > 32 {
		return nil, ErrDedicatedState
	}
	seenUUID := map[string]bool{stateID.UUID: true}
	seenMount := map[string]bool{stateID.MountPoint: true}
	for _, id := range content {
		if id.Validate() != nil || seenUUID[id.UUID] || seenMount[id.MountPoint] {
			return nil, ErrDedicatedState
		}
		seenUUID[id.UUID] = true
		seenMount[id.MountPoint] = true
	}
	ids := append([]volumeguard.Identity(nil), content...)
	lease, e := authority.AcquireDedicatedRuntime(stateID, append([]volumeguard.Identity(nil), ids...))
	if e != nil || lease == nil {
		return nil, ErrDedicatedState
	}
	gate := &dedicatedRuntimeGate{state: stateID, content: ids, lease: lease}
	if gate.verify() != nil {
		_ = lease.CloseAfterDrain(nil)
		return nil, ErrDedicatedState
	}
	ns, e := volumeguard.OpenStateNamespace(stateID, ids)
	if e != nil {
		_ = lease.CloseAfterDrain(nil)
		return nil, ErrDedicatedState
	}
	runtime, e := composeDedicatedRuntime(ns, gate, ns.Close, NewDedicatedShareHTTP)
	if e != nil {
		ce := ns.Close()
		_ = lease.CloseAfterDrain(ce)
		return nil, ErrDedicatedState
	}
	return runtime, nil
}

// Unexported composition seam for synthetic tests only; production above
// always opens concrete verified state and content volume capabilities.
func composeDedicatedRuntime(physical dedicatedStateIO, gate *dedicatedRuntimeGate, closeState func() error, makeShare func(*DedicatedCookieAuth) (http.Handler, error)) (*DedicatedRuntime, error) {
	ro := &runtimeReadOnlyState{physical: physical, gate: gate}
	if ro.Verify() != nil || !ro.MatchesContent(gate.content) {
		return nil, ErrDedicatedState
	}
	state := &DedicatedState{io: ro}
	if _, e := state.LoadConfig(); e != nil {
		return nil, ErrDedicatedState
	}
	users, e := NewDedicatedIdentityStore(state)
	if e != nil {
		return nil, ErrDedicatedState
	}
	auth, e := NewDedicatedCookieAuth(users)
	if e != nil {
		return nil, ErrDedicatedState
	}
	shares, e := makeShare(auth)
	if e != nil || shares == nil || ro.Verify() != nil {
		return nil, ErrDedicatedState
	}
	return &DedicatedRuntime{gate: gate, state: ro, auth: auth, shares: shares, slots: make(chan struct{}, 2), closeState: closeState}, nil
}

// Close bars new requests, waits for admitted requests to finish, closes the
// pinned state, then returns close uncertainty to the external provider.
// The server embedding this handler must impose finite request/write timeouts.
func (r *DedicatedRuntime) Close() error { return r.CloseWithUncertainty(nil) }

// CloseWithUncertainty preserves a caller-observed server drain failure in
// the external release receipt; repeating close can never erase uncertainty.
func (r *DedicatedRuntime) CloseWithUncertainty(uncertain error) error {
	if r == nil {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return r.closeErr
	}
	r.closed = true
	r.gate.failed.Store(true)
	var e error
	if r.closeState != nil {
		e = r.closeState()
	}
	e = errors.Join(uncertain, e)
	r.closeErr = errors.Join(e, r.gate.lease.CloseAfterDrain(e))
	return r.closeErr
}

// All response data is withheld until a final verified authority check.
// The inner share reader is already bounded to 1 MiB; this gate adds a
// second bounded buffer (two concurrent requests total).
type runtimeResponse struct {
	header   http.Header
	body     bytes.Buffer
	code     int
	overflow bool
}

func (w *runtimeResponse) Header() http.Header { return w.header }
func (w *runtimeResponse) WriteHeader(code int) {
	if w.code == 0 {
		w.code = code
	}
}
func (w *runtimeResponse) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	if len(b) > 1<<20-w.body.Len() {
		w.overflow = true
		return 0, ErrDedicatedState
	}
	return w.body.Write(b)
}
func runtimeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func (r *DedicatedRuntime) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if r == nil || !secureDedicatedRequest(q, false) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	select {
	case r.slots <- struct{}{}:
		defer func() { <-r.slots }()
	default:
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.closed || r.state.Verify() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	staged := &runtimeResponse{header: make(http.Header)}
	r.dispatch(staged, q)
	if staged.overflow || r.state.Verify() != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	for name, values := range staged.header {
		for _, value := range values {
			w.Header().Add(name, value)
		}
	}
	if staged.code == 0 {
		staged.code = http.StatusOK
	}
	w.WriteHeader(staged.code)
	if q.Method != http.MethodHead {
		_, _ = w.Write(staged.body.Bytes())
	}
}

func decodeRuntimeBody[T any](q *http.Request) (T, error) {
	var zero T
	if q.Body == nil {
		return zero, ErrDedicatedState
	}
	mt, _, e := mime.ParseMediaType(q.Header.Get("Content-Type"))
	if e != nil || mt != "application/json" {
		return zero, ErrDedicatedState
	}
	b, e := io.ReadAll(io.LimitReader(q.Body, 4097))
	if e != nil || len(b) > 4096 {
		return zero, ErrDedicatedState
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var v T
	if e = dec.Decode(&v); e != nil {
		return zero, ErrDedicatedState
	}
	if e = dec.Decode(new(any)); e != io.EOF {
		return zero, ErrDedicatedState
	}
	return v, nil
}
func (r *DedicatedRuntime) dispatch(w http.ResponseWriter, q *http.Request) {
	if q.URL.RawPath != "" {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if strings.HasPrefix(q.URL.Path, "/s/") {
		r.shares.ServeHTTP(w, q)
		return
	}
	switch q.URL.Path {
	case "/health":
		if q.Method != http.MethodGet && q.Method != http.MethodHead || q.URL.RawQuery != "" {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		runtimeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
	case "/session/login":
		if q.Method != http.MethodPost || q.URL.RawQuery != "" || !secureDedicatedRequest(q, true) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		in, e := decodeRuntimeBody[struct {
			Name     string
			Password string
		}](q)
		if e != nil || len(in.Name) > 128 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		cookie, e := r.auth.LoginCookie(q, in.Name, in.Password)
		if e != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, cookie)
		w.WriteHeader(http.StatusNoContent)
	case "/session/logout":
		if q.Method != http.MethodPost || q.URL.RawQuery != "" || !secureDedicatedRequest(q, true) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		cookie, e := r.auth.LogoutCookie(q)
		if e != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, cookie)
		w.WriteHeader(http.StatusNoContent)
	case "/session":
		query := q.URL.Query()
		roots := query["root"]
		if q.Method != http.MethodGet || len(query) != 1 || len(roots) != 1 || len(roots[0]) > 128 {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		p, e := r.auth.AuthorizeRequest(q, roots[0], false)
		if e != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		runtimeJSON(w, http.StatusOK, p)
	case "/share/unlock":
		if q.Method != http.MethodPost || q.URL.RawQuery != "" || !secureDedicatedRequest(q, true) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		in, e := decodeRuntimeBody[struct {
			Token    string
			Password string
		}](q)
		if e != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		cookie, e := r.auth.UnlockShareCookie(q, in.Token, in.Password)
		if e != nil {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		http.SetCookie(w, cookie)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}
