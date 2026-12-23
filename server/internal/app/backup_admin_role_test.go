package app

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBackupRoutesRequireAdmin(t *testing.T) {
	a, _ := newTestApp(t)
	if err := a.store.AddUser("qa-backup-reader", "qa-fixture-only-password", "user"); err != nil {
		t.Fatal(err)
	}
	session := a.store.CreateSession("qa-backup-reader")
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/backup"},
		{http.MethodPost, "/backup"},
		{http.MethodGet, "/api/v1/backup/jobs"},
		{http.MethodPost, "/api/v1/backup/jobs"},
		{http.MethodPost, "/api/v1/backup/run"},
		{http.MethodGet, "/api/v1/backup/report"},
		{http.MethodPost, "/api/v1/backup/restore"},
	} {
		t.Run(tc.method+" "+tc.path, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, "http://example.test"+tc.path, nil)
			req.Header.Set("Origin", "http://example.test")
			req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
			w := httptest.NewRecorder()
			a.ServeHTTP(w, req)
			if w.Code != http.StatusForbidden {
				t.Errorf("status=%d, want 403", w.Code)
			}
		})
	}
	req := httptest.NewRequest(http.MethodGet, "http://example.test/", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "href=\"/backup\"") {
		t.Errorf("ordinary dashboard exposes backup navigation, status=%d", w.Code)
	}
	admin := a.store.CreateSession("admin")
	req = httptest.NewRequest(http.MethodGet, "http://example.test/api/v1/backup/jobs", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: admin})
	w = httptest.NewRecorder()
	a.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Errorf("admin backup status=%d, want 200", w.Code)
	}
}
