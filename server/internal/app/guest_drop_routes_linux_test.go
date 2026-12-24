//go:build linux

package app

import (
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/guestdrop"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

type guestFixtureLease struct{ valid atomic.Bool }

func (l *guestFixtureLease) Verify(volumeguard.Identity) error {
	if !l.valid.Load() {
		return errGuestRouteDisabled
	}
	return nil
}

func TestGuestDropRoutesOptInFixture(t *testing.T) {
	mount := t.TempDir()
	state, e := os.MkdirTemp("/dev/shm", "mounvix-guest-route-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(state)
	marker := strings.Repeat("a", 32)
	id := volumeguard.Identity{MountPoint: mount, UUID: "11111111-2222-3333-4444-555555555555", Marker: marker}
	if e = os.WriteFile(filepath.Join(mount, volumeguard.MarkerName), []byte(marker), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(mount, "drop"), 0700); e != nil {
		t.Fatal(e)
	}
	a := &App{cfg: Config{DataDir: state, PluginDir: filepath.Join(state, "plugins"), PublicBasePath: "/mounvix", PublicScheme: "https", Roots: []Root{{Name: "share", Path: mount, VolumeGuard: &id}}}, cfgPath: filepath.Join(state, "config.json"), store: &Store{sessions: map[string]session{}, users: []*User{{Name: "owner", Role: "user", ACL: map[string]string{"share": "rw"}}, {Name: "other", Role: "user", ACL: map[string]string{"share": "r"}}}}}
	srv := httptest.NewUnstartedServer(nil)
	defer srv.Close()
	lease := &guestFixtureLease{}
	lease.valid.Store(true)
	opt := GuestDropRouteOptions{Enabled: true, Origin: "https://" + srv.Listener.Addr().String(), Lease: lease, HTTP: guestdrop.HTTPOptions{IPLimit: 100, LinkLimit: 5, MaxBodyBytes: 16}}
	if _, e = a.NewGuestDropRoutes(opt); e == nil {
		t.Fatal("ordinary directory established as production mount")
	}
	p := a.newGuardedGuestPolicy()
	p.open = func(got volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		if got != id {
			return nil, volumeguard.ErrUnavailable
		}
		d, e := os.Open(mount)
		if e != nil {
			return nil, e
		}
		pin, e := volumeguard.PinDirectory(d, marker)
		if e != nil {
			d.Close()
		}
		return pin, e
	}
	disabled := opt
	disabled.Enabled = false
	if _, e = a.newGuestDropRoutes(disabled, p); e == nil {
		t.Fatal("default enabled")
	}
	absent := opt
	absent.Lease = nil
	if _, e = a.newGuestDropRoutes(absent, p); e == nil {
		t.Fatal("no writer grant")
	}
	a.mux = http.NewServeMux()
	if _, e = a.newGuestDropRoutes(opt, p); e == nil {
		t.Fatal("normal app mux accepted")
	}
	a.mux = nil
	route, e := a.newGuestDropRoutes(opt, p)
	if e != nil {
		t.Fatal(e)
	}
	defer route.Close()
	srv.Config.Handler = route
	srv.StartTLS()
	plain := httptest.NewRequest("GET", opt.Origin+"/mounvix/guestdrop/", nil)
	plain.TLS = nil
	plain.Header.Set("X-Forwarded-Proto", "https")
	rec := httptest.NewRecorder()
	route.ServeHTTP(rec, plain)
	if rec.Code != 404 {
		t.Fatal("forwarded TLS spoof")
	}
	wrongHost, e := http.NewRequest("GET", srv.URL+"/mounvix/guestdrop/", nil)
	if e != nil {
		t.Fatal(e)
	}
	wrongHost.Host = "other.invalid"
	wrongResp, e := srv.Client().Do(wrongHost)
	if e != nil {
		t.Fatal(e)
	}
	wrongResp.Body.Close()
	if wrongResp.StatusCode != 404 {
		t.Fatal("wrong authority")
	}
	cookie := a.store.CreateBrowserSession("owner")
	other := a.store.CreateBrowserSession("other")
	native := a.store.CreateSession("owner")
	call := func(method, path, body, cookieValue, csrf, origin, auth, filename string) (int, string, http.Header) {
		t.Helper()
		r, e := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		if cookieValue != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: cookieValue})
		}
		if csrf != "" {
			r.Header.Set("X-CSRF-Token", csrf)
		}
		if origin != "" {
			r.Header.Set("Origin", origin)
		}
		if auth != "" {
			r.Header.Set("Authorization", auth)
		}
		if filename != "" {
			r.Header.Set("X-Drop-Filename", base64.RawURLEncoding.EncodeToString([]byte(filename)))
			r.Header.Set("Content-Type", "application/octet-stream")
		} else {
			r.Header.Set("Content-Type", "application/json")
		}
		resp, e := srv.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		data, e := io.ReadAll(io.LimitReader(resp.Body, 65536))
		if e != nil {
			t.Fatal(e)
		}
		return resp.StatusCode, string(data), resp.Header
	}
	base := "/mounvix"
	create := base + guestdrop.CreatePath
	upload := base + guestdrop.UploadPath
	revoke := base + guestdrop.RevokePath
	control := "{\"root\":\"share\",\"directory\":\"drop\",\"ttl_seconds\":60,\"max_bytes\":100,\"max_files\":4}"
	for _, v := range []struct{ c, csrf, origin string }{{cookie, "", opt.Origin}, {cookie, sessionCSRFToken(other), opt.Origin}, {cookie, sessionCSRFToken(cookie), "https://foreign.invalid"}, {native, sessionCSRFToken(native), opt.Origin}, {other, sessionCSRFToken(other), opt.Origin}} {
		if status, _, _ := call("POST", create, control, v.c, v.csrf, v.origin, "", ""); status != 403 {
			t.Fatalf("invalid owner status %d", status)
		}
	}
	status, body, headers := call("GET", base+guestLanding, "", "", "", "", "", "")
	if status != 200 || !strings.Contains(body, "Upload a file") || !strings.Contains(headers.Get("Content-Security-Policy"), "form-action 'none'") || headers.Get("Referrer-Policy") != "no-referrer" {
		t.Fatal("landing")
	}
	status, body, _ = call("GET", base+guestModule, "", "", "", "", "", "")
	if status != 200 || !strings.Contains(body, "createGuestUploader") || !strings.Contains(body, "Contact the link owner") {
		t.Fatal("module")
	}
	for _, path := range []string{base + "/guestdrop/list", base + "/guestdrop/download", base + "/guestdrop/upload?token=bad", base + "/guestdrop/%75pload"} {
		if status, _, _ := call("GET", path, "", "", "", "", "", ""); status != 404 {
			t.Fatalf("path %d", status)
		}
	}
	status, body, _ = call("POST", create, control, cookie, sessionCSRFToken(cookie), opt.Origin, "", "")
	if status != 201 {
		t.Fatalf("create %d", status)
	}
	var created struct{ ID, Token string }
	if e = json.Unmarshal([]byte(body), &created); e != nil || created.Token == "" || created.ID == "" {
		t.Fatal("receipt")
	}
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte(created.Token+":"))
	if status, _, _ := call("GET", upload, "", "", "", "", auth, ""); status != 405 {
		t.Fatal("read")
	}
	if status, _, _ := call("POST", upload, "abc", cookie, "", opt.Origin, auth, "a.txt"); status != 403 {
		t.Fatal("ambient cookie")
	}
	if status, _, _ := call("POST", upload, "abc", "", "", opt.Origin, auth, "a.txt"); status != 201 {
		t.Fatalf("upload %d", status)
	}
	if status, _, _ := call("POST", upload, "overwrite", "", "", opt.Origin, auth, "a.txt"); status != 403 {
		t.Fatal("collision")
	}
	a.store.mu.Lock()
	a.store.users[0].ACL["share"] = "r"
	a.store.mu.Unlock()
	if status, _, _ := call("POST", upload, "abc", "", "", opt.Origin, auth, "b.txt"); status != 403 {
		t.Fatal("ACL revoked")
	}
	a.store.mu.Lock()
	a.store.users[0].ACL["share"] = "rw"
	a.store.mu.Unlock()
	// Lease check is before body and publish; simulate loss in sequential fixture.
	lease.valid.Store(false)
	if status, _, _ := call("POST", upload, "abc", "", "", opt.Origin, auth, "c.txt"); status != 403 {
		t.Fatal("lease lost")
	}
	lease.valid.Store(true)
	if status, _, _ := call("POST", revoke, "{\"id\":\""+created.ID+"\"}", other, sessionCSRFToken(other), opt.Origin, "", ""); status != 403 {
		t.Fatal("other revoke")
	}
	if status, _, _ := call("POST", revoke, "{\"id\":\""+created.ID+"\"}", cookie, sessionCSRFToken(cookie), opt.Origin, "", ""); status != 204 {
		t.Fatalf("revoke %d", status)
	}
	if status, _, _ := call("POST", upload, "abc", "", "", opt.Origin, auth, "d.txt"); status != 403 {
		t.Fatal("revoked")
	}
	files, e := os.ReadDir(filepath.Join(mount, "drop"))
	if e != nil || len(files) != 1 || files[0].Name() != "a.txt" {
		t.Fatal("unintended files")
	}
	data, e := os.ReadFile(filepath.Join(mount, "drop", "a.txt"))
	if e != nil || string(data) != "abc" {
		t.Fatal("overwrite")
	}
}
