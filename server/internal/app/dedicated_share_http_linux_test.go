//go:build linux

package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/share"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/crypto/bcrypt"
)

func TestDedicatedShareHTTPFixture(t *testing.T) {
	dir := t.TempDir()
	id := volumeguard.Identity{MountPoint: dir, UUID: "11111111-1111-1111-1111-111111111111", Marker: "0123456789abcdef0123456789abcdef"}
	if e := os.WriteFile(filepath.Join(dir, volumeguard.MarkerName), []byte(id.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "file.html"), []byte("<script>alert(1)</script>"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(dir, "folder"), 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "folder", "one"), []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(dir, "large"), make([]byte, dedicatedRangeMax+10), 0600); e != nil {
		t.Fatal(e)
	}
	f := &receiptFixture{files: map[string][]byte{}, ids: []volumeguard.Identity{id}}
	state := &DedicatedState{io: f}
	c := DefaultConfig()
	c.Roots = []Root{{Name: "content", Path: dir, VolumeGuard: &id}}
	c.Feeds.Enabled = false
	c.DataDir = "/private"
	if e := state.SaveConfig(c); e != nil {
		t.Fatal(e)
	}
	hash, _ := bcrypt.GenerateFromPassword([]byte("fixture-password"), bcrypt.MinCost)
	admin := User{Name: "admin", Role: "admin", PassHash: string(hash)}
	reader := User{Name: "reader", Role: "user", PassHash: string(hash), ACL: map[string]string{"content": "r"}}
	f.files["users.json"], _ = json.Marshal([]User{admin, reader})
	now := time.Now()
	token := strings.Repeat("a", 32)
	dirToken := strings.Repeat("b", 32)
	largeToken := strings.Repeat("c", 32)
	entries := []share.Share{
		{Token: token, Root: "content", Path: "file.html", CreatedBy: "reader", CreatedAt: now, ExpiresAt: now.Add(time.Hour), PasswordHash: string(hash)},
		{Token: dirToken, Root: "content", Path: "folder", CreatedBy: "reader", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
		{Token: largeToken, Root: "content", Path: "large", CreatedBy: "reader", CreatedAt: now, ExpiresAt: now.Add(time.Hour)},
	}
	f.files["shares.json"], _ = json.Marshal(entries)
	store, e := NewDedicatedIdentityStore(state)
	if e != nil {
		t.Fatal(e)
	}
	auth, e := NewDedicatedCookieAuth(store)
	if e != nil {
		t.Fatal(e)
	}
	handler, e := NewDedicatedShareHTTP(auth)
	if e != nil {
		t.Fatal(e)
	}
	h := handler.(*DedicatedShareHTTP)
	// Real nonprivileged pinned filesystem descriptor fixture, no block UUID
	// assertion. Actual production uses Open and VerifyCurrentMount.
	h.open = func(i volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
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
	failCurrent := false
	h.current = func(p *volumeguard.PinnedRoot, i volumeguard.Identity) error {
		if failCurrent {
			return ErrDedicatedState
		}
		return p.VerifyMarker()
	}
	unlock := func(tok, pass string) *http.Cookie {
		r := httptest.NewRequest("POST", "https://fixture.invalid/unlock", nil)
		r.Header.Set("Origin", "https://fixture.invalid")
		cookie, e := auth.UnlockShareCookie(r, tok, pass)
		if e != nil {
			t.Fatal(e)
		}
		return cookie
	}
	cookie := unlock(token, "fixture-password")
	dc := unlock(dirToken, "")
	lc := unlock(largeToken, "")
	do := func(method, tok, rg string, c *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://fixture.invalid/s/"+tok, nil)
		if c != nil {
			r.AddCookie(c)
		}
		if rg != "" {
			r.Header.Set("Range", rg)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w
	}
	if w := do("GET", token, "", nil); w.Code != 404 {
		t.Fatal("missing cookie accepted")
	}
	if w := do("GET", token, "", dc); w.Code != 404 {
		t.Fatal("wrong record cookie accepted")
	}
	if w := do("POST", token, "", cookie); w.Code != 405 {
		t.Fatal("mutation accepted")
	}
	if w := do("GET", token, "", cookie); w.Code != 200 || w.Header().Get("Content-Type") != "application/octet-stream" || !strings.HasPrefix(w.Header().Get("Content-Disposition"), "attachment") || w.Body.String() != "<script>alert(1)</script>" {
		t.Fatalf("attachment failed %d", w.Code)
	}
	if w := do("HEAD", token, "", cookie); w.Code != 200 || w.Body.Len() != 0 {
		t.Fatal("HEAD delivered body")
	}
	if w := do("GET", largeToken, "", lc); w.Code != 416 {
		t.Fatal("unbounded body accepted")
	}
	if w := do("GET", largeToken, "bytes=0-9", lc); w.Code != 206 || w.Body.Len() != 10 {
		t.Fatal("range failed")
	}
	if w := do("GET", token, "bytes=0-1,3-4", cookie); w.Code != 416 {
		t.Fatal("multi-range accepted")
	}
	if w := do("GET", dirToken, "", dc); w.Code != 200 || !strings.Contains(w.Body.String(), "one") {
		t.Fatalf("listing failed %d", w.Code)
	}
	if e = os.Symlink(filepath.Join(dir, "file.html"), filepath.Join(dir, "folder", "alias")); e != nil {
		t.Fatal(e)
	}
	if w := do("GET", dirToken, "", dc); w.Code != 507 || w.Body.Len() != 0 {
		t.Fatal("partial listing accepted")
	}
	if e = os.Remove(filepath.Join(dir, "folder", "alias")); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(filepath.Join(dir, "file.html"), filepath.Join(dir, "hard")); e != nil {
		t.Fatal(e)
	}
	if w := do("GET", token, "", cookie); w.Code != 404 {
		t.Fatal("hardlink alias accepted")
	}
	if e = os.Remove(filepath.Join(dir, "hard")); e != nil {
		t.Fatal(e)
	}
	failCurrent = true
	if w := do("GET", token, "", cookie); w.Code != 503 || w.Body.Len() != 0 {
		t.Fatal("mount loss returned data")
	}
	failCurrent = false
	if e = os.Rename(filepath.Join(dir, "file.html"), filepath.Join(dir, "old")); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink(filepath.Join(dir, "old"), filepath.Join(dir, "file.html")); e != nil {
		t.Fatal(e)
	}
	if w := do("GET", token, "", cookie); w.Code != 404 {
		t.Fatal("symlink accepted")
	}
	if e = os.Remove(filepath.Join(dir, "file.html")); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(dir, "old"), filepath.Join(dir, "file.html")); e != nil {
		t.Fatal(e)
	}
	at, e := store.Login("admin", "fixture-password", true)
	if e != nil {
		t.Fatal(e)
	}
	if e = store.RevokeShare(at, token); e != nil {
		t.Fatal(e)
	}
	if w := do("GET", token, "", cookie); w.Code != 404 {
		t.Fatal("revoked share accepted")
	}
	reader.ACL = map[string]string{}
	if e = store.SaveUser(at, reader, true); e != nil {
		t.Fatal(e)
	}
	if w := do("GET", dirToken, "", dc); w.Code != 404 {
		t.Fatal("owner ACL revoke ignored")
	}
}
