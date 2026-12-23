package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestShareACLAndOwnership(t *testing.T) {
	a, root := newTestApp(t)
	if err := os.Mkdir(filepath.Join(root, "shared"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{"shared/inside.txt": "inside", "outside.txt": "outside"} {
		if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(name)), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"qa-share-reader", "qa-share-other", "qa-share-denied"} {
		if err := a.store.AddUser(name, "qa-fixture-only-password", "user"); err != nil {
			t.Fatal(err)
		}
	}
	a.store.SetACL("qa-share-reader", map[string]string{"share": "r"})
	a.store.SetACL("qa-share-other", map[string]string{"share": "rw"})
	reader := a.store.CreateSession("qa-share-reader")
	other := a.store.CreateSession("qa-share-other")
	denied := a.store.CreateSession("qa-share-denied")
	admin := a.store.CreateSession("admin")
	request := func(method, path, session string, form url.Values) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://example.test"+path, strings.NewReader(form.Encode()))
		req.Header.Set("Origin", "http://example.test")
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if session != "" {
			req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		return w
	}
	create := func(session, path, password string, upload bool) *httptest.ResponseRecorder {
		t.Helper()
		form := url.Values{"root": {"share"}, "path": {path}, "password": {password}}
		if upload {
			form.Set("allow_upload", "1")
		}
		return request(http.MethodPost, "/api/v1/shares", session, form)
	}
	tokenOf := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		var result struct {
			Token string `json:"token"`
		}
		if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &result) != nil || result.Token == "" {
			t.Fatalf("create share status=%d", w.Code)
		}
		return result.Token
	}
	if w := create(denied, "shared", "", false); w.Code != http.StatusForbidden {
		t.Errorf("missing ACL status=%d, want 403", w.Code)
	}
	if w := create(reader, "shared", "", true); w.Code != http.StatusForbidden {
		t.Errorf("read-only upload status=%d, want 403", w.Code)
	}
	w := request(http.MethodPost, "/shares", denied, url.Values{"action": {"create"}, "root": {"share"}, "path": {"shared"}})
	if w.Code != http.StatusForbidden || len(a.shares.List()) != 0 {
		t.Fatal("denied panel/API creation changed shares")
	}
	first := tokenOf(create(reader, "shared", "", false))
	second := tokenOf(create(other, "outside.txt", "qa-fixture-share-password", false))
	w = request(http.MethodGet, "/api/v1/shares", reader, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), first) || strings.Contains(w.Body.String(), second) {
		t.Fatal("reader share list violates ownership")
	}
	w = request(http.MethodGet, "/shares", reader, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), first) || strings.Contains(w.Body.String(), second) {
		t.Fatal("reader panel list violates ownership")
	}
	w = request(http.MethodGet, "/api/v1/shares", admin, nil)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), first) || !strings.Contains(w.Body.String(), second) ||
		strings.Contains(w.Body.String(), "password_hash") || !strings.Contains(w.Body.String(), "\"password_protected\":true") {
		t.Fatal("admin list exposes hash or loses metadata")
	}
	w = request(http.MethodDelete, "/api/v1/shares/"+second, reader, nil)
	if w.Code != http.StatusNotFound || a.shares.Get(second) == nil {
		t.Fatal("reader revoked another user's share")
	}
	w = request(http.MethodPost, "/shares", reader, url.Values{"action": {"revoke"}, "token": {second}})
	if w.Code != http.StatusNotFound || a.shares.Get(second) == nil {
		t.Fatal("reader revoked another user's share through panel")
	}
	w = request(http.MethodGet, "/s/"+first+"?path=inside.txt", "", nil)
	if w.Code != http.StatusOK || w.Body.String() != "inside" {
		t.Errorf("authorized shared file status=%d", w.Code)
	}
	w = request(http.MethodGet, "/s/"+first+"?path="+url.QueryEscape("../outside.txt"), "", nil)
	if w.Code < 400 {
		t.Fatal("public link escaped shared directory")
	}
	if err := os.Symlink(filepath.Join(root, "outside.txt"), filepath.Join(root, "shared", "outside-link")); err == nil {
		w = request(http.MethodGet, "/s/"+first+"?path=outside-link", "", nil)
		if w.Code < 400 {
			t.Fatal("public link followed symlink outside shared directory")
		}
	}
	a.store.SetACL("qa-share-reader", map[string]string{})
	w = request(http.MethodGet, "/s/"+first+"?path=inside.txt", "", nil)
	if w.Code != http.StatusNotFound {
		t.Errorf("revoked ACL still permits public access: %d", w.Code)
	}
	w = request(http.MethodDelete, "/api/v1/shares/"+first, reader, nil)
	if w.Code != http.StatusNoContent || a.shares.Get(first) != nil {
		t.Fatal("owner cannot revoke own share after ACL removal")
	}
	w = request(http.MethodDelete, "/api/v1/shares/"+second, admin, nil)
	if w.Code != http.StatusNoContent || a.shares.Get(second) != nil {
		t.Fatal("admin cannot revoke share")
	}
}
