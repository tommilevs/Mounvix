package app

import (
	"crypto/hmac"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/guestdrop"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

var errGuestRouteDisabled = errors.New("guest upload route unavailable")

const guestLanding = "/guestdrop/"
const guestModule = "/guestdrop/browser.mjs"

// GuestWriterLease is a trusted host-wide, lifetime exclusive writer grant
// covering every guarded volume and all competing writers (DAV, SMB, R3,
// external processes, background jobs). Verify is nonblocking and must not
// reenter App or Manager; it checks the still-held grant and exact identity.
// Caller retains it until handler Close. A callback which only checks a flag
// or locks a single guest request does not meet the contract.
type GuestWriterLease interface {
	Verify(volumeguard.Identity) error
}
type GuestDropRouteOptions struct {
	Enabled bool
	Origin  string // exact canonical HTTPS origin; no path, query or proxy trust
	Lease   GuestWriterLease
	HTTP    guestdrop.HTTPOptions
}
type GuestDropRoutes struct {
	app          *App
	base, origin string
	adapter      *guestdrop.HTTPAdapter
	manager      *guestdrop.Manager
}

func (g *GuestDropRoutes) Close() error {
	if g == nil || g.manager == nil {
		return nil
	}
	return g.manager.Close()
}

// NewGuestDropRoutes creates an isolated direct-HTTPS handler, never installs
// it into the normal app mux. No normal App.New instance is accepted because
// its other writers do not yet share the exclusive writer lease. An explicit
// integration may later coordinate all writers, authenticate direct TLS and
// register this exact prefix before any URL normalization. No default route.
func (a *App) NewGuestDropRoutes(opt GuestDropRouteOptions) (*GuestDropRoutes, error) {
	if a == nil {
		return nil, errGuestRouteDisabled
	}
	return a.newGuestDropRoutes(opt, a.newGuardedGuestPolicy())
}
func (a *App) newGuestDropRoutes(opt GuestDropRouteOptions, p *guardedGuestPolicy) (*GuestDropRoutes, error) {
	if a == nil || a.store == nil || p == nil || p.app != a || p.open == nil || !opt.Enabled || opt.Lease == nil {
		return nil, errGuestRouteDisabled
	}
	// Normal App.New starts a mux and background facilities; fail closed rather
	// than let R4 claim writer coordination which does not yet exist.
	if a.mux != nil || a.ctx != nil || a.backups != nil || a.feeds != nil || a.jobManager != nil || a.runtime != nil {
		return nil, errGuestRouteDisabled
	}
	u, e := url.Parse(opt.Origin)
	if e != nil || u == nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errGuestRouteDisabled
	}
	origin, ok := canonicalOrigin("https", u.Host)
	if !ok || origin != opt.Origin {
		return nil, errGuestRouteDisabled
	}
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	cfg := a.cfg
	if cfg.PublicScheme != "" && cfg.PublicScheme != "https" || validatePublicBasePath(cfg.PublicBasePath) != nil || !guardedRootsPresent(cfg.Roots) || validateVolumeGuardConfig(cfg, a.cfgPath) != nil {
		return nil, errGuestRouteDisabled
	}
	stateRoot, e := filepath.Abs(cfg.DataDir)
	if e != nil || cfg.DataDir == "" {
		return nil, errGuestRouteDisabled
	}
	actual, e := filepath.EvalSymlinks(stateRoot)
	if e != nil || actual != stateRoot {
		return nil, errGuestRouteDisabled
	}
	info, e := os.Stat(stateRoot)
	if e != nil || !info.IsDir() {
		return nil, errGuestRouteDisabled
	}
	state := filepath.Join(stateRoot, "guestdrop")
	if fi, e := os.Lstat(state); e == nil {
		if !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
			return nil, errGuestRouteDisabled
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return nil, errGuestRouteDisabled
	}
	anyWritable := false
	for _, root := range cfg.Roots {
		if root.VolumeGuard == nil || opt.Lease.Verify(*root.VolumeGuard) != nil {
			return nil, errGuestRouteDisabled
		}
		pin, e := p.open(*root.VolumeGuard)
		if e != nil || pin == nil {
			return nil, errGuestRouteDisabled
		}
		isolated := guardedStateIsolated(cfg, a.cfgPath, pin)
		pin.Close()
		if !isolated {
			return nil, errGuestRouteDisabled
		}
		anyWritable = anyWritable || !root.ReadOnly
	}
	if !anyWritable {
		return nil, errGuestRouteDisabled
	}
	policy := *p
	policy.lease = opt.Lease.Verify
	manager, e := guestdrop.New(state, guestdrop.Options{MaxConcurrent: 1}, &policy)
	if e != nil {
		return nil, errGuestRouteDisabled
	}
	adapter, e := guestdrop.NewHTTP(manager, a.guestOwnerAuth, opt.HTTP)
	if e != nil {
		manager.Close()
		return nil, errGuestRouteDisabled
	}
	return &GuestDropRoutes{app: a, base: cfg.PublicBasePath, origin: origin, adapter: adapter, manager: manager}, nil
}

func (a *App) guestOwnerAuth(r *http.Request) (string, error) {
	// Reuse actual browser session token derivation and same-origin rules,
	// deliberately no legacy native/Basic/guest auth for creator mutations.
	if !a.browserMutationContextAllowed(r) || !a.sameOriginOrBrowserMutation(r) {
		return "", errGuestRouteDisabled
	}
	c, e := r.Cookie(cookieName)
	if e != nil {
		return "", errGuestRouteDisabled
	}
	want := a.browserCSRFToken(r)
	values := r.Header.Values("X-CSRF-Token")
	if want == "" || len(values) != 1 || !hmac.Equal([]byte(values[0]), []byte(want)) {
		return "", errGuestRouteDisabled
	}
	// Revalidate session/owner under current store lock, preserving scope of
	// browser session auth. Manager revalidates owner's current volume ACL.
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	sess, ok := a.store.sessions[c.Value]
	if !ok || !sess.Browser || !time.Now().Before(sess.Exp) {
		return "", errGuestRouteDisabled
	}
	for _, u := range a.store.users {
		if u != nil && u.Name == sess.User && !u.Disabled {
			return u.Name, nil
		}
	}
	return "", errGuestRouteDisabled
}

func guestHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store, max-age=0")
	h.Set("Pragma", "no-cache")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cross-Origin-Resource-Policy", "same-origin")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'")
}
func guestRouteReject(w http.ResponseWriter, r *http.Request, status int) {
	// Invalid requests rejected before the adapter must not leave a server
	// draining an unbounded body. Valid uploads get their full adapter deadline.
	if r != nil && (r.ContentLength != 0 || len(r.TransferEncoding) != 0 || r.Method == http.MethodPost) {
		w.Header().Set("Connection", "close")
		r.Close = true
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(2 * time.Second))
	}
	w.WriteHeader(status)
}
func (g *GuestDropRoutes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	guestHeaders(w)
	if g == nil || g.adapter == nil || r == nil || r.URL == nil || r.TLS == nil || !r.TLS.HandshakeComplete || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		guestRouteReject(w, r, http.StatusNotFound)
		return
	}
	origin, ok := canonicalOrigin("https", r.Host)
	if !ok || origin != g.origin || g.app.configSnapshot().PublicBasePath != g.base {
		guestRouteReject(w, r, http.StatusNotFound)
		return
	}
	// Exact paths only; no redirect/normalization, list/download/URL token,
	// public directory access, native session or legacy share integration.
	if g.base != "" && !strings.HasPrefix(r.URL.Path, g.base+"/") {
		guestRouteReject(w, r, http.StatusNotFound)
		return
	}
	path := strings.TrimPrefix(r.URL.Path, g.base)
	switch path {
	case guestLanding, guestModule:
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", "GET")
			guestRouteReject(w, r, http.StatusMethodNotAllowed)
			return
		}
		if path == guestLanding {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(guestLandingHTML))
			return
		}
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		_, _ = w.Write([]byte(guestdrop.BrowserModule() + guestLandingJS))
	case guestdrop.CreatePath, guestdrop.UploadPath, guestdrop.RevokePath:
		// Browser guests use explicit token without ambient cookies. Reject cross
		// origin indications and encoded content before invoking the adapter.
		if !g.app.browserMutationContextAllowed(r) || len(r.Header.Values("Content-Encoding")) != 0 || path == guestdrop.UploadPath && len(r.Header.Values("Cookie")) != 0 {
			guestRouteReject(w, r, http.StatusForbidden)
			return
		}
		request := r.Clone(r.Context())
		requestURL := *r.URL
		requestURL.Path = path
		request.URL = &requestURL
		g.adapter.ServeHTTP(w, request)
	default:
		guestRouteReject(w, r, http.StatusNotFound)
	}
}

const guestLandingHTML = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>File upload</title><h1>Upload a file</h1><p>This link allows uploads only. Existing files are never replaced.</p><label>File <input type="file" id="drop-file"></label><label>Optional password <input type="password" id="drop-password" autocomplete="off"></label><button type="button" id="drop-send" disabled>Upload</button><p id="drop-status" role="status">Checking link...</p><script type="module" src="browser.mjs"></script></html>`
const guestLandingJS = `
const uiUploader = createGuestUploader({uploadPath: location.pathname.replace(/\/$/, "") + "/upload"});
const fileInput = document.getElementById("drop-file");
const passwordInput = document.getElementById("drop-password");
const sendButton = document.getElementById("drop-send");
const statusText = document.getElementById("drop-status");
statusText.textContent = uiUploader.ready() ? "Select a file." : "This link is invalid.";
sendButton.disabled = !uiUploader.ready();
sendButton.addEventListener("click", async () => {
  const file = fileInput.files?.[0];
  if (!file || !uiUploader.ready() || sendButton.disabled) return;
  sendButton.disabled = true;
  statusText.textContent = "Uploading...";
  const password = passwordInput.value;
  passwordInput.value = "";
  const result = await uiUploader.upload(file, password);
  if (result.status === "uploaded") {
    statusText.textContent = "Upload complete.";
    fileInput.value = "";
    sendButton.disabled = false;
  } else if (result.status === "published-unconfirmed" || result.status === "unknown") {
    statusText.textContent = "The result is uncertain. Contact the link owner before trying again.";
    uiUploader.forget();
  } else {
    statusText.textContent = result.status === "limited" ? "Request limited." : "Upload refused.";
    sendButton.disabled = false;
  }
});
`
