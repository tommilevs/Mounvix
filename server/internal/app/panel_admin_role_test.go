package app

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestPanelAdminRoutesRequireAdminRole(t *testing.T) {
	a, _ := newTestApp(t)
	if err := a.store.AddUser("qa-reader", "qa-fixture-only-password", "user"); err != nil {
		t.Fatal(err)
	}
	ordinary := a.store.CreateSession("qa-reader")
	admin := a.store.CreateSession("admin")
	for _, path := range []string{"/users", "/logs", "/stats"} {
		t.Run(path, func(t *testing.T) {
			for _, tc := range []struct {
				session string
				want    int
			}{{ordinary, http.StatusForbidden}, {admin, http.StatusOK}} {
				req := httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
				req.AddCookie(&http.Cookie{Name: cookieName, Value: tc.session})
				w := httptest.NewRecorder()
				a.ServeHTTP(w, req)
				if w.Code != tc.want {
					t.Errorf("%s role boundary status=%d want %d", path, w.Code, tc.want)
				}
			}
		})
	}
	t.Run("ordinary user cannot mutate accounts", func(t *testing.T) {
		form := url.Values{"action": {"create"}, "username": {"qa-denied-account"}, "password": {"qa-fixture-only-password"}, "role": {"user"}}
		req := httptest.NewRequest(http.MethodPost, "http://example.test/users", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", "http://example.test")
		req.AddCookie(&http.Cookie{Name: cookieName, Value: ordinary})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != http.StatusForbidden {
			t.Errorf("status=%d, want 403", w.Code)
		}
		if a.store.Find("qa-denied-account") != nil {
			t.Error("account mutation occurred")
		}
	})
	t.Run("ordinary settings exposes language only", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://example.test/settings", nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: ordinary})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d", w.Code)
		}
		body := w.Body.String()
		if !strings.Contains(body, `name="lang"`) {
			t.Error("language control is missing")
		}
		for _, marker := range []string{"feeds_enabled", a.cfgPath, a.cfg.Roots[0].Path} {
			if strings.Contains(body, marker) {
				t.Errorf("ordinary settings exposes restricted configuration")
			}
		}
	})
	t.Run("ordinary dashboard does not show global audit or admin links", func(t *testing.T) {
		a.store.Audit("admin", "qa-private-audit", "qa-private-audit-marker")
		req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: ordinary})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("status=%d", w.Code)
		}
		body := w.Body.String()
		for _, marker := range []string{"qa-private-audit-marker", `href="/users"`, `href="/logs"`, `href="/stats"`} {
			if strings.Contains(body, marker) {
				t.Errorf("ordinary dashboard exposes admin-only content %q", marker)
			}
		}
	})
}
