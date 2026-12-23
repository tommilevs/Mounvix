package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

// Existing HTTP integration clients simulate authenticated browser writes.
type csrfTestTransport struct{}

func (csrfTestTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if !isSafeMethod(req.Method) {
		if c, err := req.Cookie(cookieName); err == nil {
			req = req.Clone(req.Context())
			req.Header.Set("X-CSRF-Token", sessionCSRFToken(c.Value))
		}
	}
	return http.DefaultTransport.RoundTrip(req)
}

func TestBrowserSessionCSRF(t *testing.T) {
	a, _ := newTestApp(t)
	login := httptest.NewRequest(http.MethodPost, "http://example.test/login", strings.NewReader(url.Values{"username": {"admin"}, "password": {testAdminPassword}}.Encode()))
	login.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	a.ServeHTTP(w, login)
	if w.Code != http.StatusSeeOther {
		t.Fatalf("login status=%d", w.Code)
	}
	var cookie *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == cookieName {
			cookie = c
		}
	}
	if cookie == nil || !cookie.HttpOnly || !a.store.IsBrowserSession(cookie.Value) {
		t.Fatal("login did not create an HttpOnly browser session")
	}
	get := httptest.NewRequest(http.MethodGet, "http://example.test/settings", nil)
	get.AddCookie(cookie)
	w = httptest.NewRecorder()
	a.ServeHTTP(w, get)
	token := sessionCSRFToken(cookie.Value)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(w.Body.String(), "name=\"mounvix-csrf\" content=\""+token+"\"") ||
		!strings.Contains(w.Body.String(), "name=\"_csrf\" value=\""+token+"\"") || strings.Contains(w.Body.String(), cookie.Value) {
		t.Fatal("session-bound token not safely rendered in meta and form")
	}
	post := func(path, body, header string, c *http.Cookie) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, "http://example.test"+path, strings.NewReader(body))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.AddCookie(c)
		if header != "" {
			req.Header.Set("X-CSRF-Token", header)
		}
		rec := httptest.NewRecorder()
		a.ServeHTTP(rec, req)
		return rec
	}
	form := "action=lang&lang=en"
	otherSession := a.store.CreateBrowserSession("admin")
	for _, tc := range []struct {
		path   string
		form   string
		header string
	}{
		{"/settings", form, ""},
		{"/settings", form + "&_csrf=bad", ""},
		{"/settings?_csrf=" + token, form, ""},
		{"/settings", form + "&_csrf=" + token + "&_csrf=" + token, ""},
		{"/settings", form, sessionCSRFToken(otherSession)},
		{"/api/v1/backup/run", "", ""},
	} {
		if w := post(tc.path, tc.form, tc.header, cookie); w.Code != http.StatusForbidden {
			t.Errorf("missing/invalid browser token accepted for %s: %d", strings.Split(tc.path, "?")[0], w.Code)
		}
	}
	if a.configSnapshot().Lang == "en" {
		t.Fatal("rejected form changed language")
	}
	w = post("/settings", form+"&_csrf="+token, "", cookie)
	if w.Code != http.StatusSeeOther || a.configSnapshot().Lang != "en" {
		t.Fatalf("valid hidden token status=%d language=%q", w.Code, a.configSnapshot().Lang)
	}
	w = post("/api/v1/backup/run", "", token, cookie)
	if w.Code != http.StatusBadRequest {
		t.Errorf("valid API token did not reach backup handler: %d", w.Code)
	}
	native := &http.Cookie{Name: cookieName, Value: a.store.CreateSession("admin")}
	w = post("/api/v1/backup/run", "", "", native)
	if w.Code != http.StatusBadRequest {
		t.Errorf("legacy native JSON session compatibility status=%d", w.Code)
	}
	w = post("/logout", "", token, cookie)
	if w.Code != http.StatusSeeOther {
		t.Errorf("valid logout status=%d", w.Code)
	}
	if _, ok := a.store.SessionUser(cookie.Value); ok {
		t.Fatal("logout did not remove browser session")
	}
}
