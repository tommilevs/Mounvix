package app

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPanelBrowserMutationContext(t *testing.T) {
	a := &App{cfg: Config{PublicScheme: "https"}}
	for _, route := range []struct {
		method string
		path   string
	}{
		{http.MethodPost, "/login"},
		{http.MethodPost, "/register"},
		{http.MethodPost, "/logout"},
		{http.MethodPost, "/users"},
		{http.MethodPost, "/settings"},
		{http.MethodPost, "/registrations"},
		{http.MethodPost, "/backup"},
		{http.MethodPost, "/shares"},
		{http.MethodPost, "/ai"},
		{http.MethodPost, "/api/v1/shares"},
		{http.MethodDelete, "/api/v1/shares/fixture"},
		{http.MethodPost, "/api/v1/backup/restore"},
		{http.MethodPost, "/api/v1/feeds/fixture/read"},
	} {
		t.Run(route.method+" "+route.path, func(t *testing.T) {
			for _, tc := range []struct {
				name    string
				origin  string
				site    string
				referer string
				want    bool
			}{
				{name: "native without browser metadata", want: true},
				{name: "exact origin", origin: "https://example.test", want: true},
				{name: "proxy stripped origin and referer", site: "same-origin", want: true},
				{name: "foreign origin", origin: "https://other.test"},
				{name: "foreign origin and same-origin fetch", origin: "https://other.test", site: "same-origin"},
				{name: "cross-site", site: "cross-site"},
				{name: "same-site sibling", site: "same-site"},
				{name: "conflicting exact origin", origin: "https://example.test", site: "cross-site"},
				{name: "foreign referer", referer: "https://other.test/page"},
				{name: "exact referer", referer: "https://example.test/page", want: true},
				{name: "null origin", origin: "null"},
			} {
				req := httptest.NewRequest(route.method, "http://example.test"+route.path, nil)
				if tc.origin != "" {
					req.Header.Set("Origin", tc.origin)
				}
				if tc.site != "" {
					req.Header.Set("Sec-Fetch-Site", tc.site)
				}
				if tc.referer != "" {
					req.Header.Set("Referer", tc.referer)
				}
				if got := a.originRequestAllowed(req, route.path); got != tc.want {
					t.Errorf("%s: allowed=%t want=%t", tc.name, got, tc.want)
				}
			}
			req := httptest.NewRequest(route.method, "http://example.test"+route.path, nil)
			req.Header.Add("Sec-Fetch-Site", "same-origin")
			req.Header.Add("Sec-Fetch-Site", "same-origin")
			if a.originRequestAllowed(req, route.path) {
				t.Error("duplicate Fetch Metadata accepted")
			}
		})
	}
}

func TestLogoutRequiresPostAndRejectsCrossSite(t *testing.T) {
	a, _ := newTestApp(t)
	session := a.store.CreateSession("admin")
	call := func(method, site string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "http://example.test/logout", nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		if site != "" {
			req.Header.Set("Sec-Fetch-Site", site)
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		return w
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		if w := call(method, ""); w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") != http.MethodPost {
			t.Errorf("%s logout status=%d", method, w.Code)
		}
		if _, ok := a.store.SessionUser(session); !ok {
			t.Fatal("safe request invalidated session")
		}
	}
	if w := call(http.MethodPost, "cross-site"); w.Code != http.StatusForbidden {
		t.Errorf("cross-site logout status=%d", w.Code)
	}
	if _, ok := a.store.SessionUser(session); !ok {
		t.Fatal("cross-site request invalidated session")
	}
	if w := call(http.MethodPost, "same-origin"); w.Code != http.StatusSeeOther {
		t.Errorf("legitimate logout status=%d", w.Code)
	}
	if _, ok := a.store.SessionUser(session); ok {
		t.Fatal("legitimate logout did not invalidate session")
	}
}
