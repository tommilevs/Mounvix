package app

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	dedicatedHeaderTimeout   = 3 * time.Second
	dedicatedReadTimeout     = 5 * time.Second
	dedicatedWriteTimeout    = 10 * time.Second
	dedicatedIdleTimeout     = 20 * time.Second
	dedicatedAuthDeadline    = 6 * time.Second
	dedicatedMaxHeaders      = 8 << 10
	dedicatedRateWindow      = time.Minute
	dedicatedIPAttempts      = 5
	dedicatedSessionAttempts = 5
	dedicatedGlobalAttempts  = 16
	dedicatedRateEntries     = 256
)

type authRateBucket struct {
	start    time.Time
	attempts int
}
type dedicatedRateLimiter struct {
	mu       sync.Mutex
	ips      map[netip.Addr]authRateBucket
	sessions map[[32]byte]authRateBucket
	global   authRateBucket
}

func newDedicatedRateLimiter() *dedicatedRateLimiter {
	return &dedicatedRateLimiter{ips: make(map[netip.Addr]authRateBucket), sessions: make(map[[32]byte]authRateBucket)}
}
func rateWindow(b authRateBucket, now time.Time) authRateBucket {
	if b.start.IsZero() || !now.Before(b.start.Add(dedicatedRateWindow)) {
		return authRateBucket{start: now}
	}
	return b
}
func (l *dedicatedRateLimiter) allow(ip netip.Addr, session *[32]byte, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.global = rateWindow(l.global, now)
	if l.global.attempts >= dedicatedGlobalAttempts {
		return false
	}
	// Fixed-size state; expired entries are removed before considering a new
	// key. No unbounded allocations or attacker-selected eviction of live keys.
	for k, b := range l.ips {
		if !now.Before(b.start.Add(dedicatedRateWindow)) {
			delete(l.ips, k)
		}
	}
	for k, b := range l.sessions {
		if !now.Before(b.start.Add(dedicatedRateWindow)) {
			delete(l.sessions, k)
		}
	}
	ib, exists := l.ips[ip]
	if !exists && len(l.ips) >= dedicatedRateEntries {
		return false
	}
	ib = rateWindow(ib, now)
	if ib.attempts >= dedicatedIPAttempts {
		return false
	}
	var sb authRateBucket
	if session != nil {
		var exists bool
		sb, exists = l.sessions[*session]
		if !exists && len(l.sessions) >= dedicatedRateEntries {
			return false
		}
		sb = rateWindow(sb, now)
		if sb.attempts >= dedicatedSessionAttempts {
			return false
		}
	}
	ib.attempts++
	l.ips[ip] = ib
	if session != nil {
		sb.attempts++
		l.sessions[*session] = sb
	}
	l.global.attempts++
	return true
}
func dedicatedPeer(q *http.Request) (netip.Addr, bool) {
	// Only the actual socket peer is used. Ignore Forwarded/X-Forwarded-For,
	// X-Real-IP, proxy headers and claimed request identities.
	p, e := netip.ParseAddrPort(q.RemoteAddr)
	if e != nil || !p.Addr().IsValid() || p.Addr().Zone() != "" {
		return netip.Addr{}, false
	}
	return p.Addr().Unmap(), true
}
func dedicatedSessionRateKey(q *http.Request) *[32]byte {
	v, ok := oneDedicatedCookie(q, dedicatedSessionCookie)
	if !ok || !validToken(v, 24) {
		return nil
	}
	k := sha256.Sum256([]byte(v))
	return &k
}

type dedicatedServerGate struct {
	runtime   *DedicatedRuntime
	limiter   *dedicatedRateLimiter
	now       func() time.Time
	deadline  time.Duration
	admission chan struct{}
}

func (g *dedicatedServerGate) ServeHTTP(w http.ResponseWriter, q *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	if !secureDedicatedRequest(q, false) || len(q.URL.Path) > 256 || len(q.URL.RawQuery) > 512 || len(q.URL.RawPath) > 768 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	// Bound all requests before the external RPC or runtime lock. This
	// separate gate cannot contend for the runtime's own two slots.
	select {
	case g.admission <- struct{}{}:
		defer func() { <-g.admission }()
	default:
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	// No expensive volume probe before the rate gate. The lifetime lease is
	// checked independently; the runtime checks physical state before access.
	g.runtime.mu.RLock()
	usable := !g.runtime.closed && g.runtime.gate.verify() == nil
	g.runtime.mu.RUnlock()
	if !usable {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	auth := q.URL.Path == "/session/login" || q.URL.Path == "/share/unlock"
	if !auth {
		g.runtime.ServeHTTP(w, q)
		return
	}
	if q.Method != http.MethodPost || !secureDedicatedRequest(q, true) {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if q.ContentLength > 4096 {
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		return
	}
	ip, ok := dedicatedPeer(q)
	if !ok {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	if !g.limiter.allow(ip, dedicatedSessionRateKey(q), g.now()) {
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
		return
	}
	// No goroutine retries: bcrypt/storage calls cannot always be interrupted,
	// but a timed-out request never emits an auth cookie or successful response.
	// Socket ReadTimeout bounds slow-body reads, and the runtime's two slots
	// bound concurrently admitted work.
	ctx, cancel := context.WithTimeout(q.Context(), g.deadline)
	defer cancel()
	staged := &runtimeResponse{header: make(http.Header)}
	g.runtime.ServeHTTP(staged, q.WithContext(ctx))
	g.runtime.mu.RLock()
	defer g.runtime.mu.RUnlock()
	discardCookie := func() {
		// A timed-out login must not retain an undisclosed live session.
		for _, c := range (&http.Response{Header: staged.header}).Cookies() {
			if c.Name == dedicatedSessionCookie {
				g.runtime.auth.store.RevokeSession(c.Value)
			}
		}
	}
	if ctx.Err() != nil {
		discardCookie()
		w.WriteHeader(http.StatusGatewayTimeout)
		return
	}
	if staged.overflow || g.runtime.closed || g.runtime.state.Verify() != nil {
		discardCookie()
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if ctx.Err() != nil {
		discardCookie()
		w.WriteHeader(http.StatusGatewayTimeout)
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
	_, _ = w.Write(staged.body.Bytes())
}

// NewDedicatedServer returns a finite, direct-TLS HTTP server contract.
// It does not listen/start, obtain certificates, register routes or enable
// ordinary App.New. Embedding owner must preserve these limits, use direct
// TLS, and shut down/drain the server before closing its runtime.
func NewDedicatedServer(runtime *DedicatedRuntime) (*http.Server, error) {
	if runtime == nil {
		return nil, ErrDedicatedState
	}
	runtime.mu.RLock()
	defer runtime.mu.RUnlock()
	if runtime.closed || runtime.state == nil || runtime.state.Verify() != nil {
		return nil, ErrDedicatedState
	}
	gate := &dedicatedServerGate{runtime: runtime, limiter: newDedicatedRateLimiter(), now: time.Now, deadline: dedicatedAuthDeadline, admission: make(chan struct{}, 2)}
	return &http.Server{
		Handler:           gate,
		ReadHeaderTimeout: dedicatedHeaderTimeout,
		ReadTimeout:       dedicatedReadTimeout,
		WriteTimeout:      dedicatedWriteTimeout,
		IdleTimeout:       dedicatedIdleTimeout,
		MaxHeaderBytes:    dedicatedMaxHeaders,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		// No HTTP/2 multiplexing until separately verified bounded admission.
		TLSNextProto: make(map[string]func(*http.Server, *tls.Conn, http.Handler)),
		// No request logging or raw panic/provider error data in this adapter.
		ErrorLog: log.New(io.Discard, "", 0),
	}, nil
}
