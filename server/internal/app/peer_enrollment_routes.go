package app

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/peertransport"
)

var errPeerEnrollmentRoute = errors.New("peer enrollment route unavailable")

const peerEnrollLanding = "/peer-enrollment/"
const peerEnrollScript = "/peer-enrollment/browser.js"
const peerEnrollMaxBody = 1024

// PeerEnrollmentCandidateSource resolves only independently provisioned local
// device identifiers. It must verify exact endpoint/key possession outside
// browser input, and return no ambient path, DNS or network-derived fallback.
// Callback executes under current admin ACL; no reentry into App store/config.
type PeerEnrollmentCandidateSource interface {
	ResolveEnrollmentCandidate(context.Context, string, string) (peertransport.Enrollment, error)
}
type PeerEnrollmentRouteOptions struct {
	Enabled    bool
	Origin     string
	Registry   peertransport.EnrollmentOptions
	Candidates PeerEnrollmentCandidateSource
}
type PeerEnrollmentRoutes struct {
	app                 *App
	registry            *peertransport.EnrollmentRegistry
	candidates          PeerEnrollmentCandidateSource
	base, origin        string
	local               netip.AddrPort
	prefixes            []netip.Prefix
	mu                  sync.Mutex
	busy, closing, done bool
}

// NewPeerEnrollmentRoutes is deliberately isolated and unwired. Normal App.New
// mux is refused; no listener, route registration, endpoint proof via browser,
// local key generation, network request, or production switch.
func (a *App) NewPeerEnrollmentRoutes(o PeerEnrollmentRouteOptions) (*PeerEnrollmentRoutes, error) {
	if a == nil || a.store == nil || !o.Enabled || !o.Registry.Enabled || o.Candidates == nil || o.Registry.Authority == nil || a.mux != nil || a.ctx != nil {
		return nil, errPeerEnrollmentRoute
	}
	u, e := url.Parse(o.Origin)
	if e != nil || u == nil || u.Scheme != "https" || u.User != nil || u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errPeerEnrollmentRoute
	}
	origin, ok := canonicalOrigin("https", u.Host)
	if !ok || origin != o.Origin {
		return nil, errPeerEnrollmentRoute
	}
	host, e := netip.ParseAddr(u.Hostname())
	if e != nil || host.Zone() != "" || host.Is4In6() {
		return nil, errPeerEnrollmentRoute
	}
	port := uint64(443)
	if u.Port() != "" {
		port, e = strconv.ParseUint(u.Port(), 10, 16)
		if e != nil || port == 0 {
			return nil, errPeerEnrollmentRoute
		}
	}
	prefixes := append([]netip.Prefix(nil), o.Registry.Prefixes...)
	if !host.IsLoopback() {
		allowed := false
		for _, p := range prefixes {
			if p.Contains(host) {
				allowed = true
			}
		}
		if !allowed {
			return nil, errPeerEnrollmentRoute
		}
	}
	cfg := a.configSnapshot()
	if cfg.PublicScheme != "" && cfg.PublicScheme != "https" || validatePublicBasePath(cfg.PublicBasePath) != nil {
		return nil, errPeerEnrollmentRoute
	}
	r, e := peertransport.NewEnrollmentRegistry(o.Registry)
	if e != nil {
		return nil, errPeerEnrollmentRoute
	}
	return &PeerEnrollmentRoutes{app: a, registry: r, candidates: o.Candidates, base: cfg.PublicBasePath, origin: origin, local: netip.AddrPortFrom(host, uint16(port)), prefixes: prefixes}, nil
}
func (g *PeerEnrollmentRoutes) Close() error {
	if g == nil {
		return nil
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closing = true
	if g.busy {
		return errPeerEnrollmentRoute
	}
	if !g.done {
		g.registry.Close()
		g.done = true
	}
	return nil
}
func (g *PeerEnrollmentRoutes) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closing || g.done || g.busy {
		return false
	}
	g.busy = true
	return true
}
func (g *PeerEnrollmentRoutes) leave() { g.mu.Lock(); g.busy = false; g.mu.Unlock() }
func validEnrollID(v string) bool {
	if len(v) < 1 || len(v) > 64 {
		return false
	}
	for i := range v {
		c := v[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// Hold actual current browser session and admin role through exactly one local
// registry operation. Read body and write bounded response outside these locks.
func (g *PeerEnrollmentRoutes) withAdmin(r *http.Request, mutation bool, fn func(string, string) error) error {
	if !g.app.browserMutationContextAllowed(r) || !g.app.sameOriginOrBrowserMutation(r) {
		return errPeerEnrollmentRoute
	}
	c, e := r.Cookie(cookieName)
	if e != nil {
		return errPeerEnrollmentRoute
	}
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == cookieName {
			count++
		}
	}
	if count != 1 {
		return errPeerEnrollmentRoute
	}
	token := sessionCSRFToken(c.Value)
	if mutation {
		v := r.Header.Values("X-CSRF-Token")
		origins := r.Header.Values("Origin")
		if len(v) != 1 || !hmac.Equal([]byte(v[0]), []byte(token)) || len(origins) != 1 || origins[0] != g.origin {
			return errPeerEnrollmentRoute
		}
	}
	a := g.app
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	if a.cfg.PublicBasePath != g.base || a.cfg.PublicScheme != "" && a.cfg.PublicScheme != "https" {
		return errPeerEnrollmentRoute
	}
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	s, ok := a.store.sessions[c.Value]
	if !ok || !s.Browser || !time.Now().Before(s.Exp) || r.Context().Err() != nil {
		return errPeerEnrollmentRoute
	}
	for _, u := range a.store.users {
		if u != nil && u.Name == s.User && !u.Disabled && u.IsAdmin() {
			return fn(u.Name, token)
		}
	}
	return errPeerEnrollmentRoute
}

type enrollmentRequest struct {
	Peer, Code string
	Approve    bool
}

// Strict JSON one object, unique allowed keys, exact types and no null.
func decodeEnrollmentRequest(raw []byte) (enrollmentRequest, error) {
	var v enrollmentRequest
	d := json.NewDecoder(bytes.NewReader(raw))
	start, e := d.Token()
	if e != nil || start != json.Delim('{') {
		return v, errPeerEnrollmentRoute
	}
	seen := map[string]bool{}
	for d.More() {
		t, e := d.Token()
		k, ok := t.(string)
		if e != nil || !ok || seen[k] {
			return v, errPeerEnrollmentRoute
		}
		seen[k] = true
		var value json.RawMessage
		if e = d.Decode(&value); e != nil || string(value) == "null" {
			return v, errPeerEnrollmentRoute
		}
		switch k {
		case "peer":
			e = json.Unmarshal(value, &v.Peer)
		case "code":
			e = json.Unmarshal(value, &v.Code)
		case "approve":
			e = json.Unmarshal(value, &v.Approve)
		default:
			return v, errPeerEnrollmentRoute
		}
		if e != nil {
			return v, errPeerEnrollmentRoute
		}
	}
	end, e := d.Token()
	if e != nil || end != json.Delim('}') {
		return v, errPeerEnrollmentRoute
	}
	if _, e = d.Token(); !errors.Is(e, io.EOF) {
		return v, errPeerEnrollmentRoute
	}
	return v, nil
}

type enrollmentRow struct {
	Peer, Endpoint, Fingerprint, LocalPeer, LocalEndpoint, LocalFingerprint string
	ExpiresAt, ScanExpiresAt                                                time.Time
	Pending                                                                 bool
}

func enrollmentView(r peertransport.EnrollmentRecord, scan time.Time, pending bool) enrollmentRow {
	return enrollmentRow{r.Remote.ID, r.Remote.Endpoint.String(), hex.EncodeToString(r.Remote.Fingerprint[:]), r.Local.ID, r.Local.Endpoint.String(), hex.EncodeToString(r.Local.Fingerprint[:]), r.ExpiresAt, scan, pending}
}
func (g *PeerEnrollmentRoutes) directAdmin(r *http.Request) bool {
	local, ok := r.Context().Value(http.LocalAddrContextKey).(net.Addr)
	if !ok {
		return false
	}
	at, e := netip.ParseAddrPort(local.String())
	if e != nil || at != g.local {
		return false
	}
	remote, e := netip.ParseAddrPort(r.RemoteAddr)
	if e != nil || remote.Addr().Zone() != "" || remote.Addr().Is4In6() {
		return false
	}
	if at.Addr().IsLoopback() {
		return remote.Addr().IsLoopback() && remote.Addr().Is4() == at.Addr().Is4()
	}
	for _, p := range g.prefixes {
		if p.Contains(at.Addr()) && p.Contains(remote.Addr()) {
			return true
		}
	}
	return false
}
func (g *PeerEnrollmentRoutes) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	guestHeaders(w)
	if g == nil || r == nil || r.URL == nil || r.TLS == nil || !r.TLS.HandshakeComplete || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || r.URL.Fragment != "" {
		guestRouteReject(w, r, 404)
		return
	}
	origin, ok := canonicalOrigin("https", r.Host)
	if !ok || origin != g.origin || !g.directAdmin(r) {
		guestRouteReject(w, r, 404)
		return
	}
	for _, h := range []string{"Authorization", "Forwarded", "X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto", "Content-Encoding"} {
		if len(r.Header.Values(h)) != 0 {
			guestRouteReject(w, r, 403)
			return
		}
	}
	if !g.enter() {
		guestRouteReject(w, r, 503)
		return
	}
	defer g.leave()
	path := r.URL.Path
	if path == g.base+peerEnrollLanding || path == g.base+peerEnrollScript {
		if r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			guestRouteReject(w, r, 405)
			return
		}
		var html string
		e := g.withAdmin(r, false, func(_, token string) error {
			if path == g.base+peerEnrollLanding {
				html = fmt.Sprintf(peerEnrollHTML, token)
			} else {
				html = peerEnrollJS
			}
			return nil
		})
		if e != nil {
			guestRouteReject(w, r, 403)
			return
		}
		if path == g.base+peerEnrollLanding {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
		} else {
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		}
		_, _ = io.WriteString(w, html)
		return
	}
	action := strings.TrimPrefix(path, g.base+peerEnrollLanding)
	if !strings.HasPrefix(path, g.base+peerEnrollLanding) || (action != "create" && action != "confirm" && action != "revoke" && action != "list") {
		guestRouteReject(w, r, 404)
		return
	}
	if r.Method != "POST" {
		guestRouteReject(w, r, 405)
		return
	}
	ct := r.Header.Values("Content-Type")
	if len(ct) != 1 || len(r.TransferEncoding) != 0 || r.ContentLength < 2 || r.ContentLength > peerEnrollMaxBody || r.Body == nil {
		guestRouteReject(w, r, 400)
		return
	}
	typ, params, e := mime.ParseMediaType(ct[0])
	if e != nil || typ != "application/json" || len(params) != 0 {
		guestRouteReject(w, r, 400)
		return
	}
	if e = g.withAdmin(r, true, func(string, string) error { return nil }); e != nil {
		guestRouteReject(w, r, 403)
		return
	}
	rc := http.NewResponseController(w)
	if e = rc.SetReadDeadline(time.Now().Add(3 * time.Second)); e != nil {
		guestRouteReject(w, r, 503)
		return
	}
	raw, e := io.ReadAll(io.LimitReader(r.Body, peerEnrollMaxBody+1))
	_ = rc.SetReadDeadline(time.Time{})
	if e != nil || int64(len(raw)) != r.ContentLength || len(raw) > peerEnrollMaxBody {
		guestRouteReject(w, r, 400)
		return
	}
	req, e := decodeEnrollmentRequest(raw)
	if e != nil {
		guestRouteReject(w, r, 400)
		return
	}
	if action == "list" {
		if req.Peer != "" || req.Code != "" || req.Approve {
			guestRouteReject(w, r, 400)
			return
		}
	} else if !validEnrollID(req.Peer) || !req.Approve || (action != "confirm" && req.Code != "") || (action == "confirm" && (len(req.Code) < 1 || len(req.Code) > 64)) {
		guestRouteReject(w, r, 400)
		return
	}
	var out any
	e = g.withAdmin(r, true, func(actor, _ string) error {
		switch action {
		case "list":
			views, e := g.registry.List(r.Context(), actor)
			if e != nil {
				return errPeerEnrollmentRoute
			}
			rows := make([]enrollmentRow, 0, len(views))
			for _, v := range views {
				rows = append(rows, enrollmentView(v.Record, v.ScanExpiresAt, v.Pending))
			}
			out = rows
		case "revoke":
			if e := g.registry.RevokeID(r.Context(), actor, req.Peer); e != nil {
				return errPeerEnrollmentRoute
			}
			out = struct{ Revoked bool }{true}
		default:
			candidate, e := g.candidates.ResolveEnrollmentCandidate(r.Context(), actor, req.Peer)
			if e != nil || candidate.Peer.ID != req.Peer {
				return errPeerEnrollmentRoute
			}
			if action == "create" {
				p, e := g.registry.Issue(r.Context(), actor, candidate, 2*time.Minute, 30*time.Minute)
				if e != nil {
					return errPeerEnrollmentRoute
				}
				out = struct {
					Details     enrollmentRow
					DisplayCode string
				}{enrollmentView(p.Record, p.ScanExpiresAt, true), p.DisplayPayload()}
			} else {
				v, e := g.registry.Accept(r.Context(), actor, req.Code, candidate)
				if e != nil {
					return errPeerEnrollmentRoute
				}
				out = enrollmentView(v, time.Time{}, false)
			}
		}
		return nil
	})
	if e != nil {
		guestRouteReject(w, r, 403)
		return
	}
	b, e := json.Marshal(out)
	if e != nil || len(b) > 65536 {
		guestRouteReject(w, r, 503)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

const peerEnrollHTML = "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"mounvix-csrf\" content=\"%s\"><title>Local peer enrollment</title></head><body><h1>Local peer enrollment</h1><p>Only independently verified devices can be enrolled. Compare the peer certificate fingerprint and endpoint outside this page before approving. No discovery or remote connection starts here.</p><label>Provisioned peer ID <input id=\"peer\" maxlength=\"64\" autocomplete=\"off\"></label><label><input id=\"approved\" type=\"checkbox\"> I independently verified the device and explicitly approve this action.</label><button id=\"create\" type=\"button\">Create invite</button><button id=\"list\" type=\"button\">Refresh records</button><button id=\"revoke\" type=\"button\">Revoke selected peer</button><label>One-time local display code <textarea id=\"display\" readonly autocomplete=\"off\"></textarea></label><button id=\"copy\" type=\"button\">Copy display code</button><label>Confirm pasted code <textarea id=\"code\" maxlength=\"64\" autocomplete=\"off\" spellcheck=\"false\"></textarea></label><button id=\"confirm\" type=\"button\">Confirm enrollment</button><pre id=\"status\" aria-live=\"polite\"></pre><script src=\"browser.js\" defer></script></body></html>"
const peerEnrollJS = "\"use strict\";(()=>{const $=id=>document.getElementById(id);let timer;const clear=()=>{$(\"display\").value=\"\";$(\"code\").value=\"\";clearTimeout(timer);};document.addEventListener(\"visibilitychange\",()=>{if(document.hidden)clear();});window.addEventListener(\"pagehide\",clear);const csrf=document.querySelector('meta[name=\"mounvix-csrf\"]').content;async function act(action){const approved=$(\"approved\").checked;const peer=$(\"peer\").value;const code=$(\"code\").value;clear();$(\"approved\").checked=false;$(\"status\").textContent=\"\";try{const body=action===\"list\"?{}:action===\"confirm\"?{peer,code,approve:approved}:{peer,approve:approved};const response=await fetch(action,{method:\"POST\",credentials:\"same-origin\",cache:\"no-store\",headers:{\"Content-Type\":\"application/json\",\"X-CSRF-Token\":csrf},body:JSON.stringify(body)});if(!response.ok)throw Error();const v=await response.json();if(action===\"create\"){if(typeof v.DisplayCode!==\"string\")throw Error();if(!document.hidden){$(\"display\").value=v.DisplayCode;timer=setTimeout(clear,120000);}$(\"status\").textContent=JSON.stringify(v.Details,null,2);}else{$(\"status\").textContent=JSON.stringify(v,null,2);}}catch{$(\"status\").textContent=\"Enrollment action denied or unavailable.\";}}for(const action of [\"create\",\"confirm\",\"revoke\",\"list\"]){$(action).addEventListener(\"click\",()=>act(action));}$(\"copy\").addEventListener(\"click\",async()=>{if($(\"display\").value)try{await navigator.clipboard.writeText($(\"display\").value);clear();}catch{$(\"status\").textContent=\"Copy unavailable; select the displayed code manually.\";}});})();"
