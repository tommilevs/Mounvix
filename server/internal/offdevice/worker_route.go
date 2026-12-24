package offdevice

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/peerpair"
	"github.com/tommilevs/Mounvix/server/internal/peerprotocol"
	"github.com/tommilevs/Mounvix/server/internal/peertransport"
)

// WorkerEnrollment pins one pre-enrolled local coordinator and dedicated
// worker, with opaque registry IDs and an explicit typed capability set.
// Enrollment itself must already prove control of both advertised endpoints
// and private keys. No network address is ever accepted from a job request.
type WorkerEnrollment struct {
	Identity      WorkerIdentity
	Local, Worker peerpair.Peer
	Capabilities  []Capability
}

func (e WorkerEnrollment) copy() WorkerEnrollment {
	e.Capabilities = append([]Capability(nil), e.Capabilities...)
	return e
}
func (e WorkerEnrollment) allows(c Capability) bool {
	for _, v := range e.Capabilities {
		if c == v {
			return true
		}
	}
	return false
}

// WorkerRoutePolicy is mandatory trusted local app/registry policy. Every
// worker transition rechecks enrollment and current object ACL under queue
// serialization; owner queue operations must authenticate actual local actor
// from ctx. VerifyResult must independently verify immutable result reference,
// SHA256 and exact bounded bytes, side-effect-free, never return payloads.
// WithWorkerGrant/WithOwnerGrant hold current trusted authorization through
// exactly one synchronous transition; callback must not reenter locks, and
// per-access methods consult that granted context rather than reacquire it.
// Callbacks must be prompt and never reenter this route or queue. No actual
// media IO, result publication, compute or external transfer is implemented.
type WorkerRoutePolicy interface {
	WithWorkerGrant(context.Context, WorkerEnrollment, func(context.Context) error) error
	WithOwnerGrant(context.Context, func(context.Context) error) error
	VerifyWorker(context.Context, WorkerEnrollment) error
	AuthorizeWorker(context.Context, Access) error
	AuthorizeOwner(context.Context, Access) error
	VerifyResult(context.Context, Access) error
}
type WorkerRouteOptions struct {
	Enabled           bool
	Enrollment        WorkerEnrollment
	Transport         *peertransport.Pair
	Policy            WorkerRoutePolicy
	Objects           ObjectAuthority
	Limits            Limits
	Now               func() time.Time
	BodyTimeout       time.Duration
	RequestsPerWindow int
	RateWindow        time.Duration
}
type workerContextKey struct{}
type workerContext struct {
	route    *DedicatedWorkerRoute
	identity WorkerIdentity
}

// DedicatedWorkerRoute is the opt-in worker control plane. Caller owns the
// pinned private administrative state root and must keep it until Close
// succeeds. A held nofollow file lock serializes route owners across processes;
// no other Queue writer may bypass this route contract. No automatic route,
// listener, dial, network fallback, owner endpoint, or worker execution.
type DedicatedWorkerRoute struct {
	mu                       sync.Mutex
	closing, closed, busy    bool
	objectActive, cancelBusy bool
	closeErr                 error
	objectCleanupErr         error
	uncertainObject          ObjectStage
	lock                     *os.File
	q                        *Queue
	protocol                 http.Handler
	auth                     peerprotocol.Auth
	enrollment               WorkerEnrollment
	policy                   WorkerRoutePolicy
	objects                  ObjectAuthority
	requests, limit          int
	window                   time.Duration
	bodyTimeout              time.Duration
	since                    time.Time
}

func NewDedicatedWorkerRoute(root *os.Root, o WorkerRouteOptions) (*DedicatedWorkerRoute, error) {
	if o.Transport == nil {
		return nil, ErrUnavailable
	}
	return newDedicatedWorkerRoute(root, o, o.Transport.ServerAuth)
}

// authFactory is private so same-package tests can use actual loopback TLS
// with synthetic LAN addresses without weakening the production socket check.
func newDedicatedWorkerRoute(root *os.Root, o WorkerRouteOptions, authFactory func(peertransport.Selection) peerprotocol.Auth) (*DedicatedWorkerRoute, error) {
	e := o.Enrollment.copy()
	w := e.Identity
	if !o.Enabled || root == nil || o.Transport == nil || o.Policy == nil || authFactory == nil || !validOpaque(w.OwnerID) || !validOpaque(w.WorkerID) || !validOpaque(w.EndpointID) || e.Worker.ID != w.WorkerID || e.Local == e.Worker || len(e.Capabilities) < 1 || len(e.Capabilities) > 4 || o.BodyTimeout <= 0 || o.BodyTimeout > 15*time.Second || !validLimits(o.Limits) {
		return nil, ErrUnavailable
	}
	if o.RequestsPerWindow == 0 {
		o.RequestsPerWindow = 60
	}
	if o.RateWindow == 0 {
		o.RateWindow = time.Minute
	}
	if o.RequestsPerWindow < 1 || o.RequestsPerWindow > 1000 || o.RateWindow < time.Second || o.RateWindow > time.Minute {
		return nil, ErrInvalid
	}
	seen := map[Capability]bool{}
	for _, c := range e.Capabilities {
		if !validCapability(c) || seen[c] {
			return nil, ErrInvalid
		}
		seen[c] = true
	}
	if o.Policy.VerifyWorker(context.Background(), e.copy()) != nil {
		return nil, ErrForbidden
	}
	lock, err := lockWorkerRoute(root)
	if err != nil {
		return nil, err
	}
	if !workerObjectClean(root) {
		_ = lock.Close()
		return nil, ErrObjectCleanupUncertain
	}
	g := &DedicatedWorkerRoute{lock: lock, enrollment: e, policy: o.Policy, objects: o.Objects, limit: o.RequestsPerWindow, window: o.RateWindow, bodyTimeout: o.BodyTimeout}
	q, err := Open(root, Options{Limits: o.Limits, Bindings: []Binding{{OwnerID: w.OwnerID, WorkerID: w.WorkerID, EndpointID: w.EndpointID, Capabilities: e.Capabilities}}, Now: o.Now, Authorize: g.authorize})
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	g.q = q
	g.auth = authFactory(func(ctx context.Context, sender, local peerpair.Peer) (string, string, error) {
		if sender != e.Worker || local != e.Local || ctx.Err() != nil || g.policy.VerifyWorker(ctx, e.copy()) != nil {
			return "", "", ErrForbidden
		}
		return w.WorkerID, w.EndpointID, nil
	})
	if g.auth == nil {
		_ = lock.Close()
		return nil, ErrUnavailable
	}
	g.protocol, err = NewProtocol(q, ProtocolOptions{BodyTimeout: o.BodyTimeout, Authenticate: func(r *http.Request) (WorkerIdentity, error) {
		a, ok := r.Context().Value(workerContextKey{}).(workerContext)
		if !ok || a.route != g || a.identity != w {
			return WorkerIdentity{}, ErrForbidden
		}
		return a.identity, nil
	}, VerifyResult: func(ctx context.Context, a Access) error {
		// Independent immutable object verification, after exact authenticated
		// worker and current input/result ACL check. No payload returned.
		if a.ResultRef == "" || !hexString(a.ResultSHA256, 32) || a.ResultBytes < 0 || a.ResultBytes > maxResultBytes || g.authorize(ctx, a) != nil {
			return ErrForbidden
		}
		if g.objects != nil && g.objects.VerifyCommitted(ctx, a) != nil {
			return ErrForbidden
		}
		return g.policy.VerifyResult(ctx, a)
	}})
	if err != nil {
		_ = lock.Close()
		return nil, err
	}
	return g, nil
}
func (g *DedicatedWorkerRoute) authorize(ctx context.Context, a Access) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrForbidden
	}
	e := g.enrollment
	w := e.Identity
	caller, authenticated := ctx.Value(workerContextKey{}).(workerContext)
	switch a.Operation {
	case OpClaim, OpHeartbeat, OpComplete, OpReadObject, OpWriteObject:
		if !authenticated || caller.route != g || caller.identity != w || a.OwnerID != w.OwnerID || a.WorkerID != w.WorkerID || a.EndpointID != w.EndpointID || !e.allows(a.Capability) || g.policy.VerifyWorker(ctx, e.copy()) != nil {
			return ErrForbidden
		}
		return g.policy.AuthorizeWorker(ctx, a)
	case OpEnqueue, OpInspect, OpCancel, OpSweep:
		if authenticated || a.OwnerID != w.OwnerID {
			return ErrForbidden
		}
		if a.WorkerID != "" && (a.WorkerID != w.WorkerID || a.EndpointID != w.EndpointID || !e.allows(a.Capability)) {
			return ErrForbidden
		}
		return g.policy.AuthorizeOwner(ctx, a)
	default:
		return ErrForbidden
	}
}
func (g *DedicatedWorkerRoute) enter(worker bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing || g.closed {
		return ErrUnavailable
	}
	if g.busy || g.cancelBusy {
		return ErrBusy
	}
	if worker {
		now := time.Now()
		if g.since.IsZero() || !now.Before(g.since.Add(g.window)) {
			g.since = now
			g.requests = 0
		}
		if g.requests >= g.limit {
			return ErrBusy
		}
		g.requests++
	}
	g.busy = true
	return nil
}
func (g *DedicatedWorkerRoute) leave() { g.mu.Lock(); g.busy = false; g.mu.Unlock() }
func (g *DedicatedWorkerRoute) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closing = true
	if g.closed {
		return g.closeErr
	}
	if g.busy || g.cancelBusy {
		return ErrBusy
	}
	if g.objectCleanupErr != nil {
		return g.objectCleanupErr
	}
	g.closeErr = g.lock.Close()
	g.closed = true
	return g.closeErr
}

// Explicit local owner calls only. No HTTP owner routes or worker listing.
func (g *DedicatedWorkerRoute) Enqueue(ctx context.Context, r Request) (Job, error) {
	if err := g.enter(false); err != nil {
		return Job{}, err
	}
	defer g.leave()
	var job Job
	err := g.ownerTransition(ctx, func(granted context.Context) error { var e error; job, e = g.q.Enqueue(granted, r); return e })
	if err != nil {
		return Job{}, err
	}
	return job, nil
}
func (g *DedicatedWorkerRoute) Inspect(ctx context.Context, id string) (Job, error) {
	if err := g.enter(false); err != nil {
		return Job{}, err
	}
	defer g.leave()
	var job Job
	err := g.ownerTransition(ctx, func(granted context.Context) error {
		var e error
		job, e = g.q.Inspect(granted, g.enrollment.Identity.OwnerID, id)
		return e
	})
	if err != nil {
		return Job{}, err
	}
	return job, nil
}
func (g *DedicatedWorkerRoute) Cancel(ctx context.Context, id string) (Job, error) {
	g.mu.Lock()
	special := g.objectActive && !g.cancelBusy && !g.closing && !g.closed
	if special {
		g.cancelBusy = true
	}
	g.mu.Unlock()
	if special {
		defer func() { g.mu.Lock(); g.cancelBusy = false; g.mu.Unlock() }()
	} else {
		if err := g.enter(false); err != nil {
			return Job{}, err
		}
		defer g.leave()
	}
	var job Job
	err := g.ownerTransition(ctx, func(granted context.Context) error {
		var e error
		job, e = g.q.Cancel(granted, g.enrollment.Identity.OwnerID, id)
		return e
	})
	if err != nil {
		return Job{}, err
	}
	return job, nil
}

func (g *DedicatedWorkerRoute) ownerTransition(ctx context.Context, fn func(context.Context) error) error {
	if ctx == nil || ctx.Err() != nil {
		return ErrForbidden
	}
	calls := 0
	var result error
	e := g.policy.WithOwnerGrant(ctx, func(granted context.Context) error {
		calls++
		if calls != 1 || granted == nil || granted.Err() != nil {
			return ErrForbidden
		}
		result = fn(granted)
		return result
	})
	if calls != 1 || e != nil && result == nil {
		return ErrForbidden
	}
	return result
}

// Control messages are bounded small JSON. Read from socket before obtaining
// an ACL grant, then buffer the tiny response and flush only after releasing
// the grant, so slow peer IO cannot hold the trusted policy lock.
type routeReply struct {
	underlying http.ResponseWriter
	headers    http.Header
	body       bytes.Buffer
	code       int
	overflow   bool
}

func (v *routeReply) Header() http.Header { return v.headers }
func (v *routeReply) WriteHeader(n int) {
	if v.code == 0 {
		v.code = n
	}
}
func (v *routeReply) Write(b []byte) (int, error) {
	if v.code == 0 {
		v.code = 200
	}
	if v.body.Len()+len(b) > 8192 {
		v.overflow = true
		return 0, ErrUnavailable
	}
	return v.body.Write(b)
}
func (v *routeReply) Unwrap() http.ResponseWriter { return v.underlying }
func (v *routeReply) flush(w http.ResponseWriter) {
	for _, key := range []string{"Content-Type", "Cache-Control", "X-Content-Type-Options", "Retry-After", "Allow"} {
		if values := v.headers.Values(key); len(values) > 0 {
			w.Header().Del(key)
			for _, value := range values {
				w.Header().Add(key, value)
			}
		}
	}
	w.WriteHeader(v.code)
	_, _ = w.Write(v.body.Bytes())
}
func denyWorker(w http.ResponseWriter, r *http.Request, e error) {
	if r != nil && (r.Method == http.MethodPost || r.ContentLength != 0 || len(r.TransferEncoding) != 0) {
		w.Header().Set("Connection", "close")
		r.Close = true
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Second))
	}
	safeError(w, e)
}
func (g *DedicatedWorkerRoute) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	w.Header().Set("Content-Type", "application/json")
	// The only credential exchange is the encrypted protocol lease response.
	// No cookie, Basic token, forwarding headers, query or alternate path.
	if g == nil || r == nil || r.URL == nil || r.TLS == nil || !r.TLS.HandshakeComplete || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		denyWorker(w, r, ErrForbidden)
		return
	}
	if r.URL.Path == "/input" || r.URL.Path == "/output" {
		g.serveObject(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			w.Header().Set("Connection", "close")
			r.Close = true
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Second))
		}
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	if r.URL.Path != "/claim" && r.URL.Path != "/heartbeat" && r.URL.Path != "/result" {
		denyWorker(w, r, ErrNotFound)
		return
	}
	for _, h := range []string{"Authorization", "Cookie", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Content-Encoding"} {
		if len(r.Header.Values(h)) != 0 {
			denyWorker(w, r, ErrForbidden)
			return
		}
	}
	if len(r.Header.Values("Content-Type")) != 1 || len(r.TransferEncoding) != 0 || r.ContentLength < 0 || r.ContentLength > maxControlBody || r.Body == nil {
		denyWorker(w, r, ErrInvalid)
		return
	}
	if err := g.enter(true); err != nil {
		denyWorker(w, r, err)
		return
	}
	defer g.leave()
	binding, err := g.auth(r)
	e := g.enrollment
	if err != nil || binding.Remote != e.Worker || binding.Local != e.Local || binding.Actor != e.Identity.WorkerID || binding.Batch != e.Identity.EndpointID {
		denyWorker(w, r, ErrForbidden)
		return
	}
	rc := http.NewResponseController(w)
	if err = rc.SetReadDeadline(time.Now().Add(g.bodyTimeout)); err != nil {
		denyWorker(w, r, ErrUnavailable)
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxControlBody+1))
	if err != nil || len(body) > maxControlBody || int64(len(body)) != r.ContentLength {
		denyWorker(w, r, ErrInvalid)
		return
	}
	// Body is already exact and bounded. No socket reads/writes under grant.
	reply := &routeReply{underlying: w, headers: make(http.Header)}
	calls := 0
	err = g.policy.WithWorkerGrant(r.Context(), e.copy(), func(granted context.Context) error {
		calls++
		if calls != 1 || granted == nil || granted.Err() != nil {
			return ErrForbidden
		}
		ctx := context.WithValue(granted, workerContextKey{}, workerContext{route: g, identity: e.Identity})
		clone := r.Clone(ctx)
		clone.Body = io.NopCloser(bytes.NewReader(body))
		g.protocol.ServeHTTP(reply, clone)
		if reply.overflow || reply.code == 0 {
			return ErrUnavailable
		}
		return nil
	})
	if err != nil || calls != 1 || reply.overflow || reply.code == 0 {
		denyWorker(w, r, ErrForbidden)
		return
	}
	_ = rc.SetReadDeadline(time.Time{})
	reply.flush(w)
}
