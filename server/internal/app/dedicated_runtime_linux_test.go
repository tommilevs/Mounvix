//go:build linux

package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/share"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/crypto/bcrypt"
)

// Synthetic authority seam only. It is not a real namespace provisioner.
type runtimeFixtureLease struct {
	state   volumeguard.Identity
	content volumeguard.Identity
	denied  atomic.Bool
	closed  atomic.Int32
}

func (l *runtimeFixtureLease) VerifyDedicatedRuntime(state volumeguard.Identity, content []volumeguard.Identity) error {
	if l.denied.Load() || state != l.state || len(content) != 1 || content[0] != l.content {
		return ErrDedicatedState
	}
	return nil
}
func (l *runtimeFixtureLease) CloseAfterDrain(e error) error { l.closed.Add(1); return e }
func TestDedicatedRuntimeFixture(t *testing.T) {
	dir := t.TempDir()
	id := volumeguard.Identity{MountPoint: dir, UUID: "11111111-1111-1111-1111-111111111111", Marker: "0123456789abcdef0123456789abcdef"}
	sid := volumeguard.Identity{MountPoint: "/private-state-fixture", UUID: "22222222-2222-2222-2222-222222222222", Marker: id.Marker}
	if _, e := OpenDedicatedRuntime(nil, sid, []volumeguard.Identity{id}); e == nil {
		t.Fatal("missing external provider")
	}
	if e := os.WriteFile(filepath.Join(dir, volumeguard.MarkerName), []byte(id.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "file"), []byte("fixture content"), 0600); e != nil {
		t.Fatal(e)
	}
	f := &receiptFixture{files: map[string][]byte{}, ids: []volumeguard.Identity{id}}
	state := &DedicatedState{io: f}
	cfg := DefaultConfig()
	cfg.Roots = []Root{{Name: "content", Path: dir, VolumeGuard: &id}}
	cfg.Feeds.Enabled = false
	cfg.DataDir = "/private"
	if e := state.SaveConfig(cfg); e != nil {
		t.Fatal(e)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("fixture-password"), bcrypt.MinCost)
	f.files["users.json"], _ = json.Marshal([]User{{Name: "admin", Role: "admin", PassHash: string(hash)}})
	tok := strings.Repeat("a", 32)
	now := time.Now()
	f.files["shares.json"], _ = json.Marshal([]share.Share{{Token: tok, Root: "content", Path: "file", CreatedBy: "admin", CreatedAt: now, ExpiresAt: now.Add(time.Hour), PasswordHash: string(hash)}})
	lease := &runtimeFixtureLease{state: sid, content: id}
	gate := &dedicatedRuntimeGate{state: sid, content: []volumeguard.Identity{id}, lease: lease}
	var revokeAtRead bool
	// Genuine disposable descriptor for content read; no block UUID assertion.
	makeShare := func(auth *DedicatedCookieAuth) (http.Handler, error) {
		h, e := NewDedicatedShareHTTP(auth)
		if e != nil {
			return nil, e
		}
		s := h.(*DedicatedShareHTTP)
		s.open = func(i volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
			d, e := os.Open(i.MountPoint)
			if e != nil {
				return nil, e
			}
			p, e := volumeguard.PinDirectory(d, i.Marker)
			if e != nil {
				d.Close()
			}
			return p, e
		}
		s.current = func(p *volumeguard.PinnedRoot, i volumeguard.Identity) error {
			if revokeAtRead {
				lease.denied.Store(true)
			}
			return p.VerifyMarker()
		}
		return s, nil
	}
	// Fake state fixture and external authority are confined to this constructor
	// seam. Concrete state namespace's separate-device tests cover physical I/O.
	lease.denied.Store(true)
	if _, e := composeDedicatedRuntime(f, gate, nil, makeShare); e == nil {
		t.Fatal("revoked authority admitted")
	}
	lease.denied.Store(false)
	gate = &dedicatedRuntimeGate{state: sid, content: []volumeguard.Identity{id}, lease: lease}
	closed := false
	r, e := composeDedicatedRuntime(f, gate, func() error { closed = true; return nil }, makeShare)
	if e != nil {
		t.Fatal(e)
	}
	if e = r.state.Replace("users.json", []byte("bad")); e == nil {
		t.Fatal("runtime write capability")
	}
	call := func(method, path, body string, c *http.Cookie) *httptest.ResponseRecorder {
		q := httptest.NewRequest(method, "https://fixture.invalid"+path, strings.NewReader(body))
		q.Header.Set("Origin", "https://fixture.invalid")
		q.Header.Set("Content-Type", "application/json")
		if c != nil {
			q.AddCookie(c)
		}
		w := httptest.NewRecorder()
		r.ServeHTTP(w, q)
		return w
	}
	if w := call("GET", "/health", "", nil); w.Code != 200 {
		t.Fatal("health failed")
	}
	w := call("POST", "/session/login", `{"Name":"admin","Password":"fixture-password"}`, nil)
	if w.Code != 204 || len(w.Result().Cookies()) != 1 {
		t.Fatalf("login failed %d", w.Code)
	}
	cookie := w.Result().Cookies()[0]
	if w = call("GET", "/session?root=content", "", cookie); w.Code != 200 || strings.Contains(w.Body.String(), string(hash)) {
		t.Fatal("auth projection")
	}
	if w = call("POST", "/share/create", "{}", cookie); w.Code != 404 {
		t.Fatal("share write registered")
	}
	if w = call("POST", "/plugins/install", "{}", cookie); w.Code != 404 {
		t.Fatal("ambient plugin registered")
	}
	w = call("POST", "/share/unlock", `{"Token":"`+tok+`","Password":"fixture-password"}`, nil)
	if w.Code != 204 || len(w.Result().Cookies()) != 1 {
		t.Fatal("share unlock failed")
	}
	sc := w.Result().Cookies()[0]
	if w = call("GET", "/s/"+tok, "", sc); w.Code != 200 || w.Body.String() != "fixture content" {
		t.Fatalf("descriptor share failed %d", w.Code)
	}
	revokeAtRead = true
	if w = call("GET", "/s/"+tok, "", sc); w.Code != 503 || w.Body.Len() != 0 || len(w.Result().Cookies()) != 0 {
		t.Fatal("mid-read revoke leaked response")
	}
	lease.denied.Store(false)
	if w = call("GET", "/health", "", nil); w.Code != 503 {
		t.Fatal("revoked authority recovered automatically")
	}
	if e = r.Close(); e != nil || !closed || lease.closed.Load() != 1 {
		t.Fatal("drain/release failed")
	}
	if e = r.Close(); e != nil || lease.closed.Load() != 1 {
		t.Fatal("double release")
	}
}
