package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/crypto/bcrypt"
)

func TestDedicatedCookieContract(t *testing.T) {
	id := volumeguard.Identity{MountPoint: "/content", UUID: "11111111-1111-1111-1111-111111111111", Marker: "0123456789abcdef0123456789abcdef"}
	f := &receiptFixture{files: map[string][]byte{}, ids: []volumeguard.Identity{id}}
	state := &DedicatedState{io: f}
	c := DefaultConfig()
	c.Roots = []Root{{Name: "content", Path: id.MountPoint, VolumeGuard: &id}}
	c.Feeds.Enabled = false
	c.DataDir = "/private"
	if e := state.SaveConfig(c); e != nil {
		t.Fatal(e)
	}
	h, _ := bcrypt.GenerateFromPassword([]byte("fixture-password"), bcrypt.MinCost)
	admin := User{Name: "admin", Role: "admin", PassHash: string(h)}
	reader := User{Name: "reader", Role: "user", PassHash: string(h), ACL: map[string]string{"content": "rw"}}
	f.files["users.json"], _ = json.Marshal([]User{admin, reader})
	f.files["shares.json"] = []byte("[]")
	store, e := NewDedicatedIdentityStore(state)
	if e != nil {
		t.Fatal(e)
	}
	a, e := NewDedicatedCookieAuth(store)
	if e != nil {
		t.Fatal(e)
	}
	// Only synthetic fixture replaces the real pinned volume opener.
	pinOK := true
	verifyCalls := 0
	a.pin = func(r Root, p string) (func() error, func() error, error) {
		if !pinOK || r.Name != "content" || p != "file.txt" {
			return nil, nil, ErrDedicatedState
		}
		return func() error { verifyCalls++; return nil }, func() error { return nil }, nil
	}
	req := func(method string, c *http.Cookie) *http.Request {
		r := httptest.NewRequest(method, "https://fixture.invalid/test", nil)
		r.Header.Set("Origin", "https://fixture.invalid")
		if c != nil {
			r.AddCookie(c)
		}
		return r
	}
	wrong := req("POST", nil)
	wrong.Header.Set("Origin", "https://other.invalid")
	if _, e = a.LoginCookie(wrong, "reader", "fixture-password"); e == nil {
		t.Fatal("cross-origin login")
	}
	if _, e = a.LoginCookie(httptest.NewRequest("POST", "http://fixture.invalid/test", nil), "reader", "fixture-password"); e == nil {
		t.Fatal("plain HTTP")
	}
	rc, e := a.LoginCookie(req("POST", nil), "reader", "fixture-password")
	if e != nil || !rc.Secure || !rc.HttpOnly || rc.SameSite != http.SameSiteStrictMode || rc.Path != "/" {
		t.Fatal("cookie security")
	}
	ac, e := a.LoginCookie(req("POST", nil), "admin", "fixture-password")
	if e != nil {
		t.Fatal(e)
	}
	duplicate := req("GET", rc)
	duplicate.AddCookie(rc)
	if _, e = a.AuthorizeRequest(duplicate, "content", false); e == nil {
		t.Fatal("duplicate cookie")
	}
	if _, e = a.AuthorizeRequest(req("GET", rc), "content", false); e != nil {
		t.Fatal(e)
	}
	in := DedicatedShareCreate{Root: "content", Path: "file.txt", TTL: time.Hour, Password: "fixture-share-password"}
	in.AllowUpload = true
	if _, e = a.CreateShare(req("POST", rc), in); e == nil {
		t.Fatal("upload share allowed")
	}
	in.AllowUpload = false
	pinOK = false
	if _, e = a.CreateShare(req("POST", rc), in); e == nil || string(f.files["shares.json"]) != "[]" {
		t.Fatal("unverified path written")
	}
	pinOK = true
	v, e := a.CreateShare(req("POST", rc), in)
	if e != nil || len(v.Token) != 32 || v.PasswordHash != "" || verifyCalls < 2 {
		t.Fatal("share creation failed")
	}
	if _, e = a.UnlockShareCookie(req("POST", nil), v.Token, "bad"); e == nil {
		t.Fatal("bad password unlocked")
	}
	sc, e := a.UnlockShareCookie(req("POST", nil), v.Token, "fixture-share-password")
	if e != nil || strings.Contains(sc.Value, v.Token) {
		t.Fatal("share cookie exposes token")
	}
	got, e := a.AuthorizeShareRequest(req("GET", sc), v.Token)
	if e != nil || got.Token != "" || got.PasswordHash != "" {
		t.Fatal("share cookie auth/redaction")
	}
	if _, e = a.AuthorizeShareRequest(req("POST", sc), v.Token); e == nil {
		t.Fatal("write allowed")
	}
	pinOK = false
	if _, e = a.AuthorizeShareRequest(req("GET", sc), v.Token); e == nil {
		t.Fatal("unmounted path accepted")
	}
	pinOK = true
	reader.ACL = map[string]string{}
	if e = store.SaveUser(ac.Value, reader, true); e != nil {
		t.Fatal(e)
	}
	if _, e = a.AuthorizeRequest(req("GET", rc), "content", false); e == nil {
		t.Fatal("stale session")
	}
	if _, e = a.AuthorizeShareRequest(req("GET", sc), v.Token); e == nil {
		t.Fatal("stale share cookie")
	}
	if _, e = a.LogoutCookie(req("POST", ac)); e != nil {
		t.Fatal(e)
	}
	if _, e = a.AuthorizeRequest(req("GET", ac), "content", false); e == nil {
		t.Fatal("logout failed")
	}
}
