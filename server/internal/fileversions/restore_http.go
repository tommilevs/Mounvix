package fileversions

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

// This transport is deliberately package-private and never registered by App.
// A future production constructor must supply a real dual-volume external
// fence and exact current auth/ACL ConfirmGrant, not the test fixtures.
const restoreHTTPPath = "/api/v1/versions/restore"
const maxRestoreControl = 2048

var errRestoreHTTPAuth = errors.New("restore authentication required")

type restoreHTTPCommand struct {
	VersionID, Original, Target, RequestKey string
	Confirm                                 bool
}
type restoreHTTPScope struct {
	owner   string
	command restoreHTTPCommand
}
type restoreHTTPKey struct{}
type restoreHTTPOptions struct {
	BodyTimeout, ControlTimeout time.Duration
	// Authenticate and Authorize must cooperate with the bounded request
	// context. No detached callback goroutine or late approval is accepted.
	// Authenticate must verify current session, origin and CSRF as applicable;
	// it never trusts owner/body or a caller-supplied identity header.
	Authenticate func(*http.Request) (string, error)
	// Exact current admission; not a substitute for stable executor ConfirmGrant
	// holding the actual current READ version/path and WRITE target ACL.
	Authorize func(*http.Request, restoreHTTPScope) error
}
type restoreHTTP struct {
	requests sync.Mutex
	mu       sync.RWMutex
	index    *Index
	executor *restoreExecutor
	opts     restoreHTTPOptions
	closed   bool
	closeErr error
}

// Accept only an actual trusted index and actual already-claimed executor for
// the same exact root. No interchangeable backend interface or ambient path.
// One HTTP lifecycle per executor; never claim a second lease or re-enable
// after close. Constructor is used only by isolated fixture tests.
func newRestoreHTTP(i *Index, e *restoreExecutor, o restoreHTTPOptions) (*restoreHTTP, error) {
	if i == nil || e == nil || i.identity != e.targetID || o.Authenticate == nil || o.Authorize == nil || o.BodyTimeout <= 0 || o.BodyTimeout > 15*time.Second || o.ControlTimeout <= 0 || o.ControlTimeout > 15*time.Second {
		return nil, ErrInvalid
	}
	if !i.mu.TryLock() {
		return nil, ErrBusy
	}
	valid := !i.closed && i.verify() == nil
	i.mu.Unlock()
	if !valid {
		return nil, ErrUnavailable
	}
	if !e.mu.TryLock() {
		return nil, ErrBusy
	}
	defer e.mu.Unlock()
	if e.closed || e.uncertain || e.httpBound || e.check(context.Background()) != nil {
		return nil, ErrUnavailable
	}
	e.httpBound = true
	return &restoreHTTP{index: i, executor: e, opts: o}, nil
}

func (h *restoreHTTP) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return h.closeErr
	}
	h.closed = true
	// If index drain is uncertain don't report the external restore fence
	// released safely. Executor Close propagates sticky uncertainty.
	ie := h.index.Close()
	if ie != nil {
		h.executor.mu.Lock()
		h.executor.uncertain = true
		h.executor.mu.Unlock()
	}
	h.closeErr = errors.Join(ie, h.executor.Close())
	return h.closeErr
}

func readRestoreHTTPCommand(w http.ResponseWriter, r *http.Request, timeout time.Duration) (restoreHTTPCommand, error) {
	var q restoreHTTPCommand
	ct := r.Header.Values("Content-Type")
	if len(ct) != 1 || len(r.Header.Values("Content-Encoding")) != 0 || len(r.TransferEncoding) != 0 || r.ContentLength < 1 || r.ContentLength > maxRestoreControl || r.Body == nil {
		return q, ErrInvalid
	}
	media, params, e := mime.ParseMediaType(ct[0])
	if e != nil || media != "application/json" || len(params) != 0 {
		return q, ErrInvalid
	}
	rc := http.NewResponseController(w)
	deadline := time.Now().Add(timeout)
	if d, ok := r.Context().Deadline(); ok && d.Before(deadline) {
		deadline = d
	}
	if e = rc.SetReadDeadline(deadline); e != nil {
		return q, ErrUnavailable
	}
	defer rc.SetReadDeadline(time.Time{})
	b, e := io.ReadAll(io.LimitReader(r.Body, maxRestoreControl+1))
	if e != nil || int64(len(b)) != r.ContentLength || len(b) > maxRestoreControl || !utf8.Valid(b) {
		return q, ErrInvalid
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	tok, e := d.Token()
	if e != nil || tok != json.Delim('{') {
		return q, ErrInvalid
	}
	seen := map[string]bool{}
	for d.More() {
		tok, e = d.Token()
		key, ok := tok.(string)
		if e != nil || !ok || seen[key] {
			return q, ErrInvalid
		}
		seen[key] = true
		var raw json.RawMessage
		if e = d.Decode(&raw); e != nil || string(raw) == "null" {
			return q, ErrInvalid
		}
		switch key {
		case "version_id":
			e = json.Unmarshal(raw, &q.VersionID)
		case "original":
			e = json.Unmarshal(raw, &q.Original)
		case "target":
			e = json.Unmarshal(raw, &q.Target)
		case "request_key":
			e = json.Unmarshal(raw, &q.RequestKey)
		case "confirm":
			e = json.Unmarshal(raw, &q.Confirm)
		default:
			return q, ErrInvalid
		}
		if e != nil {
			return q, ErrInvalid
		}
	}
	tok, e = d.Token()
	if e != nil || tok != json.Delim('}') || len(seen) != 5 {
		return q, ErrInvalid
	}
	if _, e = d.Token(); !errors.Is(e, io.EOF) {
		return q, ErrInvalid
	}
	if strings.ContainsRune(q.Original, utf8.RuneError) || strings.ContainsRune(q.Target, utf8.RuneError) || !q.Confirm || !validHex(q.VersionID, 16) || !safePath(q.Original) || !safePath(q.Target) || !opaque(q.RequestKey, 64) {
		return q, ErrInvalid
	}
	return q, nil
}

// Metadata lookup only: the exact server-owned receipt, not client JSON and
// not an assertion that object/target still exists. Executor re-verifies
// immutable bytes and current target state while holding the stable grant.
// Index.PrepareRestore's absent-target preflight cannot be repeated on a
// successful idempotent retry, nor while the old snapshot lease is drained.
func lookupRestoreHTTPReceipt(ctx context.Context, i *Index, s restoreHTTPScope) (Receipt, error) {
	receipts, e := i.Receipts(ctx, s.owner, s.command.Original)
	if e != nil {
		return Receipt{}, e
	}
	for _, r := range receipts {
		if r.ID == s.command.VersionID && r.Owner == s.owner && r.Path == s.command.Original {
			return r, nil
		}
	}
	return Receipt{}, ErrNotFound
}

func writeRestoreHTTPError(w http.ResponseWriter, e error) {
	code, msg := 503, "restore unavailable"
	switch {
	case errors.Is(e, ErrProviderCleanupUncertain) || errors.Is(e, ErrCorrupt):
		// Unknown/uncertain state is not a transient admission wait.
	case errors.Is(e, errRestoreHTTPAuth):
		code, msg = 401, "authentication required"
	case errors.Is(e, ErrForbidden):
		code, msg = 403, "restore forbidden"
	case errors.Is(e, ErrInvalid):
		code, msg = 400, "invalid restore request"
	case errors.Is(e, ErrNotFound):
		code, msg = 404, "version not found"
	case errors.Is(e, ErrCollision) || errors.Is(e, ErrConflict):
		code, msg = 409, "restore conflict"
	case errors.Is(e, ErrQuota):
		code, msg = 507, "restore quota"
	}
	// Only the explicitly denied request gate can advertise Retry-After.
	// Generic busy/unavailable/unknown completion must not invite retries.
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
func (h *restoreHTTP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	// One admitted request before lifecycle lock, auth, body allocation or
	// storage. A busy response means THIS request did not reach any callback.
	if !h.requests.TryLock() {
		w.Header().Set("Retry-After", "1")
		writeRestoreHTTPError(w, ErrBusy)
		return
	}
	defer h.requests.Unlock()
	if !h.mu.TryRLock() {
		writeRestoreHTTPError(w, ErrUnavailable)
		return
	}
	defer h.mu.RUnlock()
	if h.closed {
		writeRestoreHTTPError(w, ErrUnavailable)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(405)
		return
	}
	if r.URL.Path != restoreHTTPPath || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.Header.Values("X-HTTP-Method-Override")) != 0 {
		writeRestoreHTTPError(w, ErrInvalid)
		return
	}
	control, cancel := context.WithTimeout(r.Context(), h.opts.ControlTimeout)
	defer cancel()
	owner, e := h.opts.Authenticate(r.WithContext(control))
	if control.Err() != nil {
		writeRestoreHTTPError(w, ErrUnavailable)
		return
	}
	if e != nil || !textOK(owner, 128) {
		writeRestoreHTTPError(w, errRestoreHTTPAuth)
		return
	}
	q, e := readRestoreHTTPCommand(w, r.WithContext(control), h.opts.BodyTimeout)
	if control.Err() != nil {
		writeRestoreHTTPError(w, ErrUnavailable)
		return
	}
	if e != nil {
		writeRestoreHTTPError(w, e)
		return
	}
	s := restoreHTTPScope{owner: owner, command: q}
	controlScope := context.WithValue(control, restoreHTTPKey{}, s)
	e = h.opts.Authorize(r.WithContext(controlScope), s)
	if control.Err() != nil {
		writeRestoreHTTPError(w, ErrUnavailable)
		return
	}
	if e != nil {
		writeRestoreHTTPError(w, ErrForbidden)
		return
	}
	receipt, e := lookupRestoreHTTPReceipt(controlScope, h.index, s)
	if control.Err() != nil {
		writeRestoreHTTPError(w, ErrUnavailable)
		return
	}
	if e != nil {
		writeRestoreHTTPError(w, e)
		return
	}
	// End short control budget; executor applies its own bounded operation
	// context to the late stable grant and actual restore work.
	cancel()
	ctx := context.WithValue(r.Context(), restoreHTTPKey{}, s)
	out, e := h.executor.Restore(ctx, RestoreRequest{Owner: owner, RequestKey: q.RequestKey, Target: q.Target, Confirmed: receipt})
	if e != nil {
		writeRestoreHTTPError(w, e)
		return
	}
	// No identity, raw idempotency key, ambient path or backend error details.
	w.WriteHeader(200)
	_ = json.NewEncoder(w).Encode(struct {
		ID        string       `json:"id"`
		VersionID string       `json:"version_id"`
		Target    string       `json:"target"`
		SHA256    string       `json:"sha256"`
		Size      int64        `json:"size"`
		Metadata  FileMetadata `json:"metadata,omitzero"`
	}{out.ID, out.VersionID, out.Target, out.SHA256, out.Size, out.Metadata})
}
