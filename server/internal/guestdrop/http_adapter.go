package guestdrop

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// This adapter has no automatic app routing. The embedding server must verify
// TLS/public exposure, set connection/header deadlines, enforce the creator
// session/CSRF policy, and redact all authorization/body headers from logs.
const (
	CreatePath     = "/guestdrop/create"
	UploadPath     = "/guestdrop/upload"
	RevokePath     = "/guestdrop/revoke"
	filenameHeader = "X-Drop-Filename"
	maxControlBody = int64(8 << 10)
)

// CreatorAuth MUST authenticate the caller's creator identity and apply the
// existing same-origin/CSRF guard on every creator mutation. It must not read
// the request body or use a creator field supplied by the requester.
type CreatorAuth func(*http.Request) (string, error)

type HTTPOptions struct {
	MaxBodyBytes                    int64
	UploadTimeout                   time.Duration
	ControlTimeout                  time.Duration
	RateWindow                      time.Duration
	IPLimit, LinkLimit, MaxRateKeys int
}

type HTTPAdapter struct {
	manager *Manager
	creator CreatorAuth
	opt     HTTPOptions
	rates   *admissionLimiter
}

func NewHTTP(manager *Manager, creator CreatorAuth, opt HTTPOptions) (*HTTPAdapter, error) {
	if manager == nil || creator == nil {
		return nil, ErrInvalid
	}
	if opt.MaxBodyBytes == 0 {
		opt.MaxBodyBytes = 1 << 30
	}
	if opt.UploadTimeout == 0 {
		opt.UploadTimeout = 10 * time.Minute
	}
	if opt.ControlTimeout == 0 {
		opt.ControlTimeout = 10 * time.Second
	}
	if opt.RateWindow == 0 {
		opt.RateWindow = time.Minute
	}
	if opt.IPLimit == 0 {
		opt.IPLimit = 24
	}
	if opt.LinkLimit == 0 {
		opt.LinkLimit = 12
	}
	if opt.MaxRateKeys == 0 {
		opt.MaxRateKeys = 512
	}
	if opt.MaxBodyBytes < 1 || opt.MaxBodyBytes > maxBytes ||
		opt.UploadTimeout < time.Second || opt.UploadTimeout > time.Hour ||
		opt.ControlTimeout < time.Second || opt.ControlTimeout > time.Minute ||
		opt.RateWindow < time.Second || opt.RateWindow > time.Hour ||
		opt.IPLimit < 1 || opt.IPLimit > 1000 || opt.LinkLimit < 1 || opt.LinkLimit > 1000 ||
		opt.MaxRateKeys < 1 || opt.MaxRateKeys > 2048 {
		return nil, ErrInvalid
	}
	return &HTTPAdapter{manager: manager, creator: creator, opt: opt, rates: &admissionLimiter{
		ips: make(map[string]rateEntry), links: make(map[string]rateEntry), window: opt.RateWindow,
		ipLimit: opt.IPLimit, linkLimit: opt.LinkLimit, maxKeys: opt.MaxRateKeys, now: time.Now}}, nil
}

type rateEntry struct {
	started time.Time
	count   int
}
type admissionLimiter struct {
	mu                          sync.Mutex
	ips, links                  map[string]rateEntry
	window                      time.Duration
	ipLimit, linkLimit, maxKeys int
	now                         func() time.Time
}

// Rate tables contain only normalized socket-peer addresses and token digests.
// No arbitrary eviction of fresh entries: capacity exhaustion fails closed.
// The bounded scan is done only when the table is full.
func (l *admissionLimiter) take(table map[string]rateEntry, key string, limit int, now time.Time) bool {
	e, ok := table[key]
	expired := ok && !now.Before(e.started.Add(l.window))
	if !ok || expired {
		if !ok && len(table) >= l.maxKeys {
			for k, v := range table {
				if !now.Before(v.started.Add(l.window)) {
					delete(table, k)
				}
			}
			if len(table) >= l.maxKeys {
				return false
			}
		}
		e = rateEntry{started: now}
	}
	if e.count >= limit {
		return false
	}
	e.count++
	table[key] = e
	return true
}
func (l *admissionLimiter) allow(peer, digest string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !l.take(l.ips, peer, l.ipLimit, now) {
		return false
	}
	if digest == "" {
		return true
	}
	return l.take(l.links, digest, l.linkLimit, now)
}
func socketPeer(r *http.Request) (string, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "", false
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return "", false
	}
	return ip.String(), true
}
func secureHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store, max-age=0")
	h.Set("Pragma", "no-cache")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("X-Frame-Options", "DENY")
}
func response(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if data != nil {
		_ = json.NewEncoder(w).Encode(data)
	}
}
func refused(w http.ResponseWriter, status int) {
	// Do not encourage keep-alive when a rejected POST body may be unread.
	// No raw errors, token, password, path, filename, existence, or root info.
	w.Header().Set("Connection", "close")
	response(w, status, struct {
		Error string `json:"error"`
	}{map[int]string{
		http.StatusForbidden:             "request refused",
		http.StatusBadRequest:            "invalid request",
		http.StatusNotFound:              "not found",
		http.StatusMethodNotAllowed:      "method not allowed",
		http.StatusTooManyRequests:       "request limited",
		http.StatusLengthRequired:        "length required",
		http.StatusRequestEntityTooLarge: "request too large",
		http.StatusRequestTimeout:        "request timeout",
		http.StatusServiceUnavailable:    "service unavailable",
	}[status]})
}
func singleHeader(r *http.Request, key string, max int) (string, bool) {
	values := r.Header.Values(key)
	if len(values) != 1 || len(values[0]) == 0 || len(values[0]) > max {
		return "", false
	}
	return values[0], true
}

// Basic Authorization carries the opaque token in username and optional
// password in password. The adapter never challenges a browser, accepts no
// ambient cookie auth for guests, and does not implement CORS/preflight.
func credentials(r *http.Request) (token, password, digest string, ok bool) {
	if _, one := singleHeader(r, "Authorization", 256); !one {
		return "", "", "", false
	}
	token, password, ok = r.BasicAuth()
	if !ok || len(password) > 72 {
		return "", "", "", false
	}
	digest, ok = tokenID(token)
	if !ok {
		return "", "", "", false
	}
	return
}
func requestFilename(r *http.Request) (string, bool) {
	encoded, ok := singleHeader(r, filenameHeader, 340)
	if !ok {
		return "", false
	}
	b, e := base64.RawURLEncoding.DecodeString(encoded)
	if e != nil || base64.RawURLEncoding.EncodeToString(b) != encoded || !leaf(string(b)) {
		return "", false
	}
	return string(b), true
}
func mediaType(r *http.Request, want string) bool {
	v, ok := singleHeader(r, "Content-Type", 128)
	if !ok {
		return false
	}
	got, p, e := mime.ParseMediaType(v)
	return e == nil && got == want && len(p) == 0
}

// beginBody sets a genuine connection/stream read deadline (not merely a
// context checked between Reads). If a middleware wrapper cannot forward this
// via ResponseController.Unwrap, refuse the operation. Context cancellation
// also closes the request body. Embedding servers still need header timeout.
func beginBody(w http.ResponseWriter, r *http.Request, limit int64, timeout time.Duration) (context.Context, func(bool), error) {
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	controller := http.NewResponseController(w)
	until, _ := ctx.Deadline()
	if e := controller.SetReadDeadline(until); e != nil {
		cancel()
		return nil, nil, ErrUnavailable
	}
	if r.Body == nil {
		r.Body = http.NoBody
	}
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	body := r.Body
	stop := context.AfterFunc(ctx, func() { _ = body.Close() })
	cleanup := func(consumed bool) {
		stop()
		if consumed && ctx.Err() == nil {
			_ = controller.SetReadDeadline(time.Time{})
		}
		cancel()
	}
	return ctx, cleanup, nil
}
func decodeControl(body io.Reader, dest any) bool {
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if e := dec.Decode(dest); e != nil {
		return false
	}
	var extra any
	return errors.Is(dec.Decode(&extra), io.EOF)
}
func (a *HTTPAdapter) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	secureHeaders(w)
	// The bearer token is NEVER part of a URL accepted by this adapter: reject
	// query strings and encoded path aliases. The browser link uses a fragment.
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
		refused(w, http.StatusNotFound)
		return
	}
	route := r.URL.Path
	if route != CreatePath && route != UploadPath && route != RevokePath {
		refused(w, http.StatusNotFound)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		refused(w, http.StatusMethodNotAllowed)
		return
	}
	peer, ok := socketPeer(r)
	if !ok {
		refused(w, http.StatusForbidden)
		return
	}
	limit, deadline := maxControlBody, a.opt.ControlTimeout
	token, password, digest, authOK := "", "", "", false
	if route == UploadPath {
		token, password, digest, authOK = credentials(r)
		limit, deadline = a.opt.MaxBodyBytes, a.opt.UploadTimeout
	}
	// Establish deadline even for a rejected/rate-limited POST, so an unread body
	// cannot leave an unbounded drain. No trust in X-Forwarded-* / Forwarded.
	ctx, cleanup, e := beginBody(w, r, limit, deadline)
	if e != nil {
		refused(w, http.StatusServiceUnavailable)
		return
	}
	consumed := false
	defer func() { cleanup(consumed) }()
	r = r.WithContext(ctx)
	if !a.rates.allow(peer, digest) {
		seconds := (a.opt.RateWindow + time.Second - 1) / time.Second
		w.Header().Set("Retry-After", strconv.FormatInt(int64(seconds), 10))
		refused(w, http.StatusTooManyRequests)
		return
	}
	if route == UploadPath && !authOK {
		refused(w, http.StatusForbidden)
		return
	}
	if r.ContentLength < 0 || len(r.TransferEncoding) != 0 {
		refused(w, http.StatusLengthRequired)
		return
	}
	if r.ContentLength > limit {
		refused(w, http.StatusRequestEntityTooLarge)
		return
	}
	if route == UploadPath {
		if !mediaType(r, "application/octet-stream") {
			refused(w, http.StatusBadRequest)
			return
		}
		name, ok := requestFilename(r)
		if !ok {
			refused(w, http.StatusBadRequest)
			return
		}
		// The core enforces exact size and EOF, quotas, live creator ACL/volume
		// revalidation and non-overwriting fd-relative atomic publication.
		receipt, e := a.manager.Upload(ctx, token, password, name, r.ContentLength, r.Body)
		if receipt.Published {
			consumed = true
			// Distinct from retryable refusal: tell the sender publication occurred,
			// even if fsync/reporting after the atomic link had an uncertain result.
			status := http.StatusCreated
			if e != nil {
				status = http.StatusAccepted
			}
			response(w, status, struct {
				Uploaded            bool  `json:"uploaded"`
				Bytes               int64 `json:"bytes"`
				DurabilityConfirmed bool  `json:"durability_confirmed"`
			}{true, receipt.Bytes, e == nil})
			return
		}
		if ctx.Err() != nil {
			refused(w, http.StatusRequestTimeout)
			return
		}
		// No guest-facing distinction between invalid/expired/revoked/password,
		// creator ACL/volume failure, collision, quota, partial body or disk reserve.
		refused(w, http.StatusForbidden)
		return
	}
	// Creator endpoints are entirely policy-injected; a guest bearer token
	// cannot be converted into a management identity by the adapter.
	creator, e := a.creator(r)
	if e != nil || ctx.Err() != nil || !identity(creator) {
		refused(w, http.StatusForbidden)
		return
	}
	if !mediaType(r, "application/json") {
		refused(w, http.StatusBadRequest)
		return
	}
	if route == CreatePath {
		var in struct {
			Root       string `json:"root"`
			Directory  string `json:"directory"`
			TTLSeconds int64  `json:"ttl_seconds"`
			Password   string `json:"password"`
			MaxBytes   int64  `json:"max_bytes"`
			MaxFiles   int64  `json:"max_files"`
		}
		if !decodeControl(r.Body, &in) {
			refused(w, http.StatusBadRequest)
			return
		}
		consumed = true
		if in.TTLSeconds < 1 || in.TTLSeconds > int64(maxTTL/time.Second) {
			refused(w, http.StatusBadRequest)
			return
		}
		c, e := a.manager.Create(ctx, Target{Root: in.Root, Directory: in.Directory, Creator: creator},
			time.Duration(in.TTLSeconds)*time.Second, in.Password, Limits{Bytes: in.MaxBytes, Files: in.MaxFiles})
		if e != nil {
			refused(w, http.StatusForbidden)
			return
		}
		response(w, http.StatusCreated, struct {
			ID        string    `json:"id"`
			Token     string    `json:"token"`
			ExpiresAt time.Time `json:"expires_at"`
		}{c.ID, c.Token, c.ExpiresAt})
		return
	}
	var in struct {
		ID string `json:"id"`
	}
	if !decodeControl(r.Body, &in) || !validID(in.ID) {
		refused(w, http.StatusBadRequest)
		return
	}
	consumed = true
	if ctx.Err() != nil {
		refused(w, http.StatusRequestTimeout)
		return
	}
	ok, e = a.manager.Revoke(in.ID, creator)
	if e != nil || !ok {
		refused(w, http.StatusForbidden)
		return
	}
	response(w, http.StatusNoContent, nil)
}
