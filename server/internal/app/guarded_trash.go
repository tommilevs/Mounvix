package app

import (
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tommilevs/Mounvix/server/internal/trash"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

var errTrashAuthentication = errors.New("trash authentication required")
var errTrashWriterIsolation = errors.New("exclusive trash root unavailable")

const maxTrashControlBytes = 1024
const trashHistoryLimit = 128

type appTrashPolicy struct {
	app                                     *App
	root                                    string
	id                                      volumeguard.Identity
	base, logical, publicBase, publicScheme string
}

func validTrashRootName(name string) bool {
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
func validTrashLeaf(s string) bool {
	if s == "" || len(s) > 255 || !utf8.ValidString(s) || s == "." || s == ".." || strings.HasPrefix(s, ".mounvix-") || strings.ContainsAny(s, "/\\:\x00") || path.Base(s) != s {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
func validTrashRecordID(s string) bool {
	if len(s) != 32 || strings.ToLower(s) != s {
		return false
	}
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == 16
}
func trashAuthStoreMatchesConfig(a *App, cfg Config) bool {
	if a == nil || a.store == nil || strings.TrimSpace(a.store.Dir) == "" {
		return false
	}
	ad, e := filepath.Abs(a.store.Dir)
	if e != nil {
		return false
	}
	cd, e := filepath.Abs(cfg.DataDir)
	if e != nil || ad != cd {
		return false
	}
	ar, e := resolvedPath(ad)
	if e != nil {
		return false
	}
	cr, e := resolvedPath(cd)
	return e == nil && ar == cr
}
func (a *App) trashPolicy(name string) (*appTrashPolicy, error) {
	if a == nil || a.store == nil || !validTrashRootName(name) {
		return nil, trash.ErrInvalid
	}
	cfg := a.configSnapshot()
	if !trashAuthStoreMatchesConfig(a, cfg) || validateVolumeGuardConfig(cfg, a.cfgPath) != nil || validatePublicBasePath(cfg.PublicBasePath) != nil || validatePublicScheme(cfg.PublicScheme) != nil {
		return nil, trash.ErrUnavailable
	}
	if len(cfg.Roots) != 1 {
		return nil, errTrashWriterIsolation
	}
	root := cfg.Roots[0]
	if root.Name != name || root.ReadOnly || root.VolumeGuard == nil || root.Path != root.VolumeGuard.MountPoint || root.VolumeGuard.Validate() != nil {
		return nil, trash.ErrUnavailable
	}
	logical := "/api/v1/trash/" + name
	return &appTrashPolicy{app: a, root: name, id: *root.VolumeGuard, base: cfg.PublicBasePath + logical, logical: logical, publicBase: cfg.PublicBasePath, publicScheme: cfg.PublicScheme}, nil
}

func (p *appTrashPolicy) currentRoot(cfg Config) (Root, error) {
	if !trashAuthStoreMatchesConfig(p.app, cfg) || cfg.PublicBasePath != p.publicBase || cfg.PublicScheme != p.publicScheme || len(cfg.Roots) != 1 || validateVolumeGuardConfig(cfg, p.app.cfgPath) != nil {
		return Root{}, trash.ErrUnavailable
	}
	r := cfg.Roots[0]
	if r.Name != p.root || r.ReadOnly || r.VolumeGuard == nil || *r.VolumeGuard != p.id || r.Path != p.id.MountPoint {
		return Root{}, trash.ErrUnavailable
	}
	return r, nil
}

// Existing Mounvix cookie sessions only; no supplied owner/header identity,
// Basic Auth fallback or method override. Native cookies use existing origin
// checks; browser cookies must use the session-bound CSRF header for every POST.
func (p *appTrashPolicy) permit(r *http.Request) (*User, error) {
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == cookieName {
			count++
		}
	}
	if count != 1 {
		return nil, errTrashAuthentication
	}
	u, ok := p.app.cookieUser(r)
	if !ok {
		return nil, errTrashAuthentication
	}
	root, e := p.currentRoot(p.app.configSnapshot())
	if e != nil {
		return nil, e
	}
	perm := p.app.userPerm(u, root.Name)
	if perm == "" || (r.Method == http.MethodPost && perm != "rw") {
		return nil, trash.ErrForbidden
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		return nil, trash.ErrInvalid
	}
	if len(r.Header.Values("X-HTTP-Method-Override")) != 0 {
		return nil, trash.ErrInvalid
	}
	if !p.app.originRequestAllowed(r, p.logical) {
		return nil, trash.ErrForbidden
	}
	if r.Method == http.MethodPost {
		if !p.app.browserMutationContextAllowed(r) {
			return nil, trash.ErrForbidden
		}
		if want := p.app.browserCSRFToken(r); want != "" {
			v := r.Header.Values("X-CSRF-Token")
			if len(v) != 1 || !hmac.Equal([]byte(v[0]), []byte(want)) {
				return nil, trash.ErrForbidden
			}
		}
	}
	return u, nil
}

type trashRequestScope struct {
	request                         *http.Request
	owner, action, id, name, target string
}
type appTrashScopeKey struct{}
type appTrashInitKey struct{}

func (p *appTrashPolicy) initializeContext(ctx context.Context) context.Context {
	return context.WithValue(ctx, appTrashInitKey{}, p)
}
func (p *appTrashPolicy) scope(ctx context.Context, a trash.Access) (*trashRequestScope, error) {
	if ctx == nil || ctx.Err() != nil {
		return nil, trash.ErrUnavailable
	}
	s, ok := ctx.Value(appTrashScopeKey{}).(*trashRequestScope)
	if !ok || s == nil || s.request == nil || a.Owner == "" || a.Owner != s.owner || a.Size < 0 {
		return nil, trash.ErrForbidden
	}
	// Access is checked against the exact authenticated command, not merely
	// root-level ACL. The core store resolves record ownership before restore.
	if a.ID != "" && !validTrashRecordID(a.ID) || a.Original != "" && !validTrashLeaf(a.Original) || a.Destination != "" && !validTrashLeaf(a.Destination) {
		return nil, trash.ErrForbidden
	}
	switch s.action {
	case "move":
		if s.request.Method != http.MethodPost || a.Operation != trash.OpMove || a.Original != s.name || a.Destination != "" {
			return nil, trash.ErrForbidden
		}
	case "restore":
		if s.request.Method != http.MethodPost {
			return nil, trash.ErrForbidden
		}
		switch a.Operation {
		case trash.OpInspect:
			if a.ID != "" && a.ID != s.id {
				return nil, trash.ErrForbidden
			}
		case trash.OpRestore:
			if a.ID != s.id || a.Original == "" || a.Destination == "" || (s.target != "" && a.Destination != s.target) {
				return nil, trash.ErrForbidden
			}
		default:
			return nil, trash.ErrForbidden
		}
	case "resume":
		if s.request.Method != http.MethodPost {
			return nil, trash.ErrForbidden
		}
		switch a.Operation {
		case trash.OpInspect:
			if a.ID != "" && a.ID != s.id {
				return nil, trash.ErrForbidden
			}
		case trash.OpMove:
			if a.ID != s.id || a.Original == "" || a.Destination != "" {
				return nil, trash.ErrForbidden
			}
		case trash.OpRestore:
			if a.ID != s.id || a.Original == "" || a.Destination == "" {
				return nil, trash.ErrForbidden
			}
		default:
			return nil, trash.ErrForbidden
		}
	case "history":
		if s.request.Method != http.MethodGet || a.Operation != trash.OpPlan {
			return nil, trash.ErrForbidden
		}
	default:
		return nil, trash.ErrForbidden
	}
	return s, nil
}
func (p *appTrashPolicy) authorize(ctx context.Context, a trash.Access) error {
	if a.Operation == trash.OpInitialize {
		if ctx == nil || ctx.Err() != nil || ctx.Value(appTrashInitKey{}) != p || a.Owner != "" || a.ID != "" || a.Original != "" || a.Destination != "" || a.Size != 0 {
			return trash.ErrForbidden
		}
		_, e := p.currentRoot(p.app.configSnapshot())
		return e
	}
	s, e := p.scope(ctx, a)
	if e != nil {
		return e
	}
	u, e := p.permit(s.request)
	if e != nil {
		return e
	}
	if u.Name != a.Owner {
		return trash.ErrForbidden
	}
	return nil
}

// Late grant obtains both stable config/account locks AFTER prechecks and
// before any durable mutation intent. Holds through rename/fsync/receipt;
// the trash core reuses only this exact Access, never recursive ACL lookup.
// Stage isolation uses TryRLock, fails closed if a config writer is queued.
func (p *appTrashPolicy) mutationGrant(ctx context.Context, ac trash.Access) (func(), error) {
	if (ac.Operation != trash.OpMove && ac.Operation != trash.OpRestore) || !validTrashRecordID(ac.ID) || !validTrashLeaf(ac.Original) || ac.Size < 0 {
		return nil, trash.ErrForbidden
	}
	s, e := p.scope(ctx, ac)
	if e != nil {
		return nil, e
	}
	if e = p.authorize(ctx, ac); e != nil {
		return nil, e
	}
	c, e := s.request.Cookie(cookieName)
	if e != nil {
		return nil, errTrashAuthentication
	}
	a := p.app
	if !a.cfgMu.TryRLock() {
		return nil, trash.ErrBusy
	}
	if !a.store.mu.TryLock() {
		a.cfgMu.RUnlock()
		return nil, trash.ErrBusy
	}
	release := func() { a.store.mu.Unlock(); a.cfgMu.RUnlock() }
	ok := false
	defer func() {
		if !ok {
			release()
		}
	}()
	root, e := p.currentRoot(a.cfg)
	if e != nil {
		return nil, e
	}
	sess, found := a.store.sessions[c.Value]
	if !found || !time.Now().Before(sess.Exp) || sess.User != ac.Owner {
		return nil, errTrashAuthentication
	}
	var user *User
	for _, candidate := range a.store.users {
		if candidate.Name == sess.User {
			user = candidate
			break
		}
	}
	if user == nil || user.Disabled {
		return nil, errTrashAuthentication
	}
	if a.userPerm(user, root.Name) != "rw" || root.ReadOnly {
		return nil, trash.ErrForbidden
	}
	if sess.Browser {
		v := s.request.Header.Values("X-CSRF-Token")
		if len(v) != 1 || !hmac.Equal([]byte(v[0]), []byte(sessionCSRFToken(c.Value))) {
			return nil, trash.ErrForbidden
		}
	}
	if ctx.Err() != nil {
		return nil, trash.ErrUnavailable
	}
	ok = true
	return release, nil
}

// Deliberately separate registration contract. Ordinary App.New has DAV,
// background workers, plugins, and other ambient-capable routes; never mount
// this handler into that lifecycle. The external claim covers every writer.
func (a *App) trashOnlyLifecycle() bool {
	return a != nil && a.store != nil && a.mux == nil && a.ctx == nil && a.cancel == nil && a.locks == nil && a.shares == nil && a.backups == nil && a.feeds == nil && a.pluginReg == nil && a.jobStore == nil && a.jobManager == nil && a.runtime == nil && a.hookStore == nil && a.packageInstaller == nil && a.packageInstallExecutor == nil
}

type appTrashBackend interface {
	Move(context.Context, string, string) (trash.Record, error)
	Restore(context.Context, string, string, string) (trash.Record, error)
	Resume(context.Context, string, string) (trash.Record, error)
	DryRun(context.Context, string) (trash.Plan, error)
	Close() error
}
type appGuardedTrashRoute struct {
	requests    sync.Mutex
	mu          sync.RWMutex
	policy      *appTrashPolicy
	backend     appTrashBackend
	bodyTimeout time.Duration
	production  bool
	closed      bool
	closeErr    error
}

// newGuardedTrashRoute returns only the isolated handler, does not alter
// App.mux. Caller owns the acquired external lease until successful Close.
func (a *App) newGuardedTrashRoute(ctx context.Context, name string, limits trash.Limits, reserve uint64, bodyTimeout time.Duration, lease volumewriter.FeatureLeaseSource) (*appGuardedTrashRoute, error) {
	if !a.trashOnlyLifecycle() || lease == nil {
		return nil, errTrashWriterIsolation
	}
	if ctx == nil || bodyTimeout <= 0 || bodyTimeout > 15*time.Second {
		return nil, trash.ErrInvalid
	}
	p, e := a.trashPolicy(name)
	if e != nil {
		return nil, e
	}
	g, e := trash.OpenGuarded(p.initializeContext(ctx), p.id, trash.GuardedOptions{
		Limits: limits, ReserveBytes: reserve, Lease: lease, Authorize: p.authorize, MutationGrant: p.mutationGrant,
		Isolated: func(pin *volumeguard.PinnedRoot) bool {
			if !a.cfgMu.TryRLock() {
				return false
			}
			defer a.cfgMu.RUnlock()
			cfg := a.cfg
			_, e := p.currentRoot(cfg)
			return e == nil && a.trashOnlyLifecycle() && guardedStateIsolated(cfg, a.cfgPath, pin)
		}})
	if e != nil {
		return nil, e
	}
	return &appGuardedTrashRoute{policy: p, backend: g, bodyTimeout: bodyTimeout, production: true}, nil
}
func (h *appGuardedTrashRoute) Close() error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return h.closeErr
	}
	h.closed = true
	h.closeErr = h.backend.Close()
	return h.closeErr
}

func trashRouteError(w http.ResponseWriter, e error) {
	code, msg := 503, "trash unavailable"
	switch {
	case errors.Is(e, errTrashAuthentication):
		code, msg = 401, "authentication required"
	case errors.Is(e, trash.ErrForbidden):
		code, msg = 403, "trash forbidden"
	case errors.Is(e, trash.ErrInvalid):
		code, msg = 400, "invalid trash request"
	case errors.Is(e, trash.ErrNotFound):
		code, msg = 404, "record not found"
	case errors.Is(e, trash.ErrCollision) || errors.Is(e, trash.ErrPending):
		code, msg = 409, "trash conflict"
	case errors.Is(e, trash.ErrUnsupportedFile):
		code, msg = 422, "unsupported file"
	case errors.Is(e, trash.ErrQuota):
		code, msg = 507, "trash limit exceeded"
	}
	// Only the explicit pre-admission gate may advertise a retry. Once a
	// request reaches callbacks or the backend, its outcome may be uncertain.
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}
func trashRouteJSON(w http.ResponseWriter, code int, v any) {
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

type trashReceiptView struct {
	ID          string      `json:"id"`
	Original    string      `json:"original"`
	Destination string      `json:"destination,omitempty"`
	Phase       trash.Phase `json:"phase"`
	Size        int64       `json:"size"`
	CreatedAt   time.Time   `json:"created_at"`
	ExpiresAt   time.Time   `json:"expires_at"`
	RestoredAt  *time.Time  `json:"restored_at,omitempty"`
}

func receiptView(r trash.Record) trashReceiptView {
	v := trashReceiptView{ID: r.ID, Original: r.Original, Destination: r.Destination, Phase: r.Phase, Size: r.Size, CreatedAt: r.CreatedAt, ExpiresAt: r.ExpiresAt}
	if !r.RestoredAt.IsZero() {
		v.RestoredAt = &r.RestoredAt
	}
	return v
}

// Strict single JSON object with exact keys and no duplicate/null fields.
// Payload is bounded even when a client lies about Content-Length.
func readTrashControl(w http.ResponseWriter, r *http.Request, timeout time.Duration, key string) (string, error) {
	media, params, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if e != nil || media != "application/json" || len(params) != 0 || r.Header.Get("Content-Encoding") != "" || r.ContentLength < 0 || r.ContentLength > maxTrashControlBytes {
		return "", trash.ErrInvalid
	}
	rc := http.NewResponseController(w)
	if e = rc.SetReadDeadline(time.Now().Add(timeout)); e != nil {
		return "", trash.ErrUnavailable
	}
	defer rc.SetReadDeadline(time.Time{})
	b, e := io.ReadAll(io.LimitReader(r.Body, maxTrashControlBytes+1))
	if e != nil || len(b) > maxTrashControlBytes || int64(len(b)) != r.ContentLength {
		return "", trash.ErrInvalid
	}
	d := json.NewDecoder(strings.NewReader(string(b)))
	t, e := d.Token()
	if e != nil || t != json.Delim('{') {
		return "", trash.ErrInvalid
	}
	seen := false
	value := ""
	for d.More() {
		token, e := d.Token()
		if e != nil || key == "" || token != key || seen {
			return "", trash.ErrInvalid
		}
		seen = true
		var raw json.RawMessage
		if e = d.Decode(&raw); e != nil || string(raw) == "null" || json.Unmarshal(raw, &value) != nil {
			return "", trash.ErrInvalid
		}
	}
	if t, e = d.Token(); e != nil || t != json.Delim('}') {
		return "", trash.ErrInvalid
	}
	if _, e = d.Token(); !errors.Is(e, io.EOF) {
		return "", trash.ErrInvalid
	}
	return value, nil
}

func (h *appGuardedTrashRoute) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// Admit at most one request before lifecycle locking, auth, body read or
	// backend work. Only this known unadmitted request may receive a retry hint.
	if !h.requests.TryLock() {
		w.Header().Set("Retry-After", "1")
		trashRouteError(w, trash.ErrBusy)
		return
	}
	defer h.requests.Unlock()
	if !h.mu.TryRLock() {
		trashRouteError(w, trash.ErrUnavailable)
		return
	}
	defer h.mu.RUnlock()
	if h.closed || (h.production && !h.policy.app.trashOnlyLifecycle()) {
		trashRouteError(w, trash.ErrUnavailable)
		return
	}
	// No implicit methods/redirect or encoded path/query selection.
	if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Path != path.Clean(r.URL.Path) || !strings.HasPrefix(r.URL.Path, h.policy.base+"/") {
		trashRouteError(w, trash.ErrNotFound)
		return
	}
	suffix := strings.TrimPrefix(r.URL.Path, h.policy.base+"/")
	parts := strings.Split(suffix, "/")
	action, id := "", ""
	switch {
	case suffix == "move":
		action = "move"
	case suffix == "history":
		action = "history"
	case len(parts) == 3 && parts[0] == "records" && validTrashRecordID(parts[1]) && (parts[2] == "restore" || parts[2] == "resume"):
		action, id = parts[2], parts[1]
	default:
		trashRouteError(w, trash.ErrNotFound)
		return
	}
	expected := http.MethodPost
	if action == "history" {
		expected = http.MethodGet
	}
	if len(r.Header.Values("X-HTTP-Method-Override")) != 0 {
		trashRouteError(w, trash.ErrInvalid)
		return
	}
	if r.Method != expected {
		w.Header().Set("Allow", expected)
		trashRouteJSON(w, 405, map[string]string{"error": "method"})
		return
	}
	u, e := h.policy.permit(r)
	if e != nil {
		trashRouteError(w, e)
		return
	}
	scope := &trashRequestScope{request: r, owner: u.Name, action: action, id: id}
	if action == "history" {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			trashRouteError(w, trash.ErrInvalid)
			return
		}
	} else {
		key := ""
		if action == "move" {
			key = "name"
		} else if action == "restore" {
			key = "target"
		}
		v, e := readTrashControl(w, r, h.bodyTimeout, key)
		if e != nil {
			trashRouteError(w, e)
			return
		}
		if action == "move" {
			if !validTrashLeaf(v) {
				trashRouteError(w, trash.ErrInvalid)
				return
			}
			scope.name = v
		}
		if action == "restore" {
			if v != "" && !validTrashLeaf(v) {
				trashRouteError(w, trash.ErrInvalid)
				return
			}
			scope.target = v
		}
	}
	ctx := context.WithValue(r.Context(), appTrashScopeKey{}, scope)
	var rec trash.Record
	switch action {
	case "move":
		rec, e = h.backend.Move(ctx, u.Name, scope.name)
	case "restore":
		rec, e = h.backend.Restore(ctx, u.Name, id, scope.target)
	case "resume":
		rec, e = h.backend.Resume(ctx, u.Name, id)
	case "history":
		plan, e := h.backend.DryRun(ctx, u.Name)
		if e != nil {
			trashRouteError(w, e)
			return
		}
		records := plan.Records
		truncated := len(records) > trashHistoryLimit
		if truncated {
			records = records[len(records)-trashHistoryLimit:]
		}
		views := make([]trashReceiptView, 0, len(records))
		for _, record := range records {
			if record.Owner != u.Name {
				trashRouteError(w, trash.ErrUnavailable)
				return
			}
			views = append(views, receiptView(record))
		}
		// Informational history only. No purge/retention execution or deletion link.
		trashRouteJSON(w, 200, struct {
			Records   []trashReceiptView `json:"records"`
			Truncated bool               `json:"truncated"`
		}{views, truncated})
		return
	}
	if e != nil {
		trashRouteError(w, e)
		return
	}
	if rec.Owner != u.Name {
		trashRouteError(w, trash.ErrUnavailable)
		return
	}
	status := 200
	if action == "move" {
		status = 201
	}
	trashRouteJSON(w, status, receiptView(rec))
}
