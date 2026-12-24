//go:build linux

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/peertransport"
)

type enrollmentAdminFixture struct {
	a                           *App
	local, remote               peertransport.Enrollment
	sourceDenied, consentDenied atomic.Bool
}

func (p *enrollmentAdminFixture) locked() bool {
	if p.a.store.mu.TryLock() {
		p.a.store.mu.Unlock()
		return false
	}
	return true
}
func (p *enrollmentAdminFixture) ResolveEnrollmentCandidate(ctx context.Context, actor, id string) (peertransport.Enrollment, error) {
	if !p.locked() || p.sourceDenied.Load() || ctx.Err() != nil || actor != "admin" || id != p.remote.Peer.ID {
		return peertransport.Enrollment{}, errPeerEnrollmentRoute
	}
	return p.remote, nil
}
func (p *enrollmentAdminFixture) WithConsent(ctx context.Context, r peertransport.ConsentRequest, fn func() error) error {
	if !p.locked() || ctx.Err() != nil || r.Actor != "admin" || r.Local.Peer != p.local.Peer || r.Remote.Peer != p.remote.Peer || !bytes.Equal(r.Local.CertificateDER, p.local.CertificateDER) || !bytes.Equal(r.Remote.CertificateDER, p.remote.CertificateDER) {
		return errPeerEnrollmentRoute
	}
	if p.consentDenied.Load() && (r.Action == peertransport.EnrollmentIssue || r.Action == peertransport.EnrollmentAccept) {
		return errPeerEnrollmentRoute
	}
	return fn()
}
func TestPeerEnrollmentAdminTLSFixture(t *testing.T) {
	a := &App{cfg: Config{PublicBasePath: "/mounvix", PublicScheme: "https"}, store: &Store{sessions: map[string]session{}, users: []*User{{Name: "admin", Role: "admin"}, {Name: "user", Role: "user"}}}}
	srv := httptest.NewUnstartedServer(nil)
	defer srv.Close()
	local, _ := peerCert(t, "local", "192.168.3.2:50100")
	remote, _ := peerCert(t, "remote", "192.168.3.3:50101")
	p := &enrollmentAdminFixture{a: a, local: local, remote: remote}
	var delta atomic.Int64
	start := time.Now()
	opt := PeerEnrollmentRouteOptions{Enabled: true, Origin: "https://" + srv.Listener.Addr().String(), Candidates: p, Registry: peertransport.EnrollmentOptions{Enabled: true, Local: local, Prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.3.0/24")}, MaxRecords: 2, MaxPending: 2, RequestsPerMinute: 60, Authority: p, Now: func() time.Time { return start.Add(time.Duration(delta.Load())) }}}
	for _, change := range []func(*PeerEnrollmentRouteOptions){func(o *PeerEnrollmentRouteOptions) { o.Enabled = false }, func(o *PeerEnrollmentRouteOptions) { o.Registry.Enabled = false }, func(o *PeerEnrollmentRouteOptions) { o.Registry.Authority = nil }, func(o *PeerEnrollmentRouteOptions) { o.Candidates = nil }, func(o *PeerEnrollmentRouteOptions) { o.Origin = "http://example.test" }} {
		x := opt
		change(&x)
		if _, e := a.NewPeerEnrollmentRoutes(x); e == nil {
			t.Fatal("unsafe config")
		}
	}
	a.mux = http.NewServeMux()
	if _, e := a.NewPeerEnrollmentRoutes(opt); e == nil {
		t.Fatal("default mux")
	}
	a.mux = nil
	route, e := a.NewPeerEnrollmentRoutes(opt)
	if e != nil {
		t.Fatal(e)
	}
	defer route.Close()
	srv.Config.Handler = route
	srv.StartTLS()
	admin := a.store.CreateBrowserSession("admin")
	user := a.store.CreateBrowserSession("user")
	native := a.store.CreateSession("admin")
	call := func(method, path, body, cookie, csrf, origin string, want int) string {
		t.Helper()
		r, e := http.NewRequest(method, srv.URL+"/mounvix/peer-enrollment/"+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if method == "POST" {
			r.Header.Set("Content-Type", "application/json")
		}
		res, e := srv.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		data, e := io.ReadAll(io.LimitReader(res.Body, 65537))
		if e != nil || res.StatusCode != want {
			t.Fatalf("status %d expected %d err=%v", res.StatusCode, want, e)
		}
		if res.Header.Get("Cache-Control") != "no-store, max-age=0" || res.Header.Get("Referrer-Policy") != "no-referrer" || strings.Contains(string(data), admin) {
			t.Fatal("unsafe response")
		}
		return string(data)
	}
	csrf := sessionCSRFToken(admin)
	get := call("GET", "", "", "", "", "", 403)
	if get != "" {
		t.Fatal("anonymous landing")
	}
	call("GET", "", "", user, "", "", 403)
	call("GET", "", "", native, "", "", 403)
	page := call("GET", "", "", admin, "", "", 200)
	if !strings.Contains(page, csrf) || !strings.Contains(page, "browser.js") {
		t.Fatal("missing actual csrf")
	}
	js := call("GET", "browser.js", "", admin, "", "", 200)
	if strings.Contains(js, "localStorage") || strings.Contains(js, "innerHTML") || strings.Contains(js, "http://") {
		t.Fatal("unsafe browser module")
	}
	create := "{\"peer\":\"remote\",\"approve\":true}"
	call("POST", "create", create, admin, "", srv.URL, 403)
	call("POST", "create", create, user, sessionCSRFToken(user), srv.URL, 403)
	call("POST", "create", create, native, sessionCSRFToken(native), srv.URL, 403)
	call("POST", "create", create, admin, csrf, "https://other.invalid", 403)
	call("POST", "create", create, admin, csrf, "", 403)
	call("POST", "create?code=anything", create, admin, csrf, srv.URL, 404)
	call("POST", "create", "{\"peer\":\"remote\",\"peer\":\"remote\",\"approve\":true}", admin, csrf, srv.URL, 400)
	call("POST", "create", "{\"peer\":\"remote\",\"approve\":false}", admin, csrf, srv.URL, 400)
	p.sourceDenied.Store(true)
	call("POST", "create", create, admin, csrf, srv.URL, 403)
	p.sourceDenied.Store(false)
	p.consentDenied.Store(true)
	call("POST", "create", create, admin, csrf, srv.URL, 403)
	p.consentDenied.Store(false)
	a.store.mu.Lock()
	a.store.users[0].Role = "user"
	a.store.mu.Unlock()
	call("POST", "create", create, admin, csrf, srv.URL, 403)
	a.store.mu.Lock()
	a.store.users[0].Role = "admin"
	a.store.mu.Unlock()
	getCode := func() string {
		t.Helper()
		body := call("POST", "create", create, admin, csrf, srv.URL, 200)
		var r struct {
			DisplayCode string
			Details     enrollmentRow
		}
		if e = json.Unmarshal([]byte(body), &r); e != nil || r.DisplayCode == "" || r.Details.Peer != "remote" || !r.Details.Pending {
			t.Fatal("create preview")
		}
		return r.DisplayCode
	}
	code := getCode()
	list := call("POST", "list", "{}", admin, csrf, srv.URL, 200)
	if strings.Contains(list, code) || !strings.Contains(list, "remote") || strings.Contains(list, "DisplayCode") || strings.Contains(list, "CertificateDER") {
		t.Fatal("token in list")
	}
	confirm := func(code string, status int) {
		t.Helper()
		b := fmt.Sprintf("{\"peer\":\"remote\",\"code\":%q,\"approve\":true}", code)
		data := call("POST", "confirm", b, admin, csrf, srv.URL, status)
		if strings.Contains(data, code) {
			t.Fatal("token in confirmation")
		}
	}
	delta.Store(int64(2 * time.Minute))
	confirm(code, 403)
	code = getCode()
	p.consentDenied.Store(true)
	confirm(code, 403)
	p.consentDenied.Store(false)
	confirm(code, 403)
	code = getCode()
	confirm(code, 200)
	confirm(code, 403)
	p.sourceDenied.Store(true)
	call("POST", "revoke", create, admin, csrf, srv.URL, 200)
	if list = call("POST", "list", "{}", admin, csrf, srv.URL, 200); list != "[]" {
		t.Fatal("revoked visible")
	}
	p.sourceDenied.Store(false)
	code = getCode()
	call("POST", "revoke", create, admin, csrf, srv.URL, 200)
	confirm(code, 403)
	a.store.mu.Lock()
	a.store.users[0].Disabled = true
	a.store.mu.Unlock()
	call("POST", "list", "{}", admin, csrf, srv.URL, 403)
	a.store.mu.Lock()
	a.store.users[0].Disabled = false
	a.store.mu.Unlock()
	a.store.DropSession(admin)
	call("GET", "", "", admin, "", "", 403)
	if e = route.Close(); e != nil {
		t.Fatal(e)
	}
	call("GET", "", "", admin, "", "", 503)
}
func TestPeerEnrollmentDirectAdminSocket(t *testing.T) {
	g := &PeerEnrollmentRoutes{local: netip.MustParseAddrPort("192.168.3.2:50100"), prefixes: []netip.Prefix{netip.MustParsePrefix("192.168.3.0/24")}}
	for _, tc := range []struct {
		local, remote string
		want          bool
	}{
		{"192.168.3.2:50100", "192.168.3.3:40000", true},
		{"192.168.3.2:50101", "192.168.3.3:40000", false},
		{"192.168.3.2:50100", "8.8.8.8:40000", false},
		{"192.168.3.2:50100", "192.168.4.3:40000", false},
		{"192.168.3.2:50100", "[::ffff:192.168.3.3]:40000", false},
	} {
		r := httptest.NewRequest("GET", "https://192.168.3.2:50100/", nil)
		addr, e := net.ResolveTCPAddr("tcp", tc.local)
		if e != nil {
			t.Fatal(e)
		}
		r = r.WithContext(context.WithValue(r.Context(), http.LocalAddrContextKey, addr))
		r.RemoteAddr = tc.remote
		if got := g.directAdmin(r); got != tc.want {
			t.Fatal("socket policy mismatch")
		}
	}
}
