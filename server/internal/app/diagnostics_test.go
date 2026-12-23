package app

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDiagnosticRingBoundedAndFiltered(t *testing.T) {
	var d requestDiagnostics
	now := time.Now()
	for i := 0; i < diagnosticCapacity+5; i++ {
		d.record(now, d.newID(now), "webdav", "PUT", 500, time.Millisecond, 1, 0)
	}
	d.record(now, d.newID(now), "panel", "GET", 200, time.Millisecond, 0, 1)
	filter, err := parseDiagnosticFilter(url.Values{"level": {"error"}, "subsystem": {"webdav"}, "limit": {"10"}})
	if err != nil {
		t.Fatal(err)
	}
	v := d.snapshot(filter)
	if len(v.Entries) != 10 || v.Retained != diagnosticCapacity || v.Overwritten != 5 {
		t.Fatalf("bad ring bounds: retained=%d overwritten=%d count=%d", v.Retained, v.Overwritten, len(v.Entries))
	}
	for _, q := range []url.Values{{"limit": {"99999"}}, {"level": {"raw-secret"}}, {"request_id": {"https://fixture.invalid/path"}}} {
		if _, err := parseDiagnosticFilter(q); err == nil {
			t.Error("invalid filter accepted")
		}
	}
	id := v.Entries[0].RequestID
	one, err := parseDiagnosticFilter(url.Values{"request_id": {id}})
	if err != nil {
		t.Fatal(err)
	}
	entries := d.snapshot(one).Entries
	if len(entries) != 1 || entries[0].RequestID != id {
		t.Fatal("request ID filter mismatch")
	}
}

func TestDiagnosticExportAdminOnlyAndRedacted(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	if err := a.store.AddUser("qa-diagnostic-user", "qa-fixture-only-password", "user"); err != nil {
		t.Fatal(err)
	}
	reader := a.store.CreateSession("qa-diagnostic-user")
	admin := a.store.CreateSession("admin")
	call := func(path, session string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
		if session != "" {
			req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		req.Header.Set("X-Untrusted", "fixture-private-header")
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		return w
	}
	w := call("/s/fixture-private-token?query=fixture-private-query", "")
	if w.Code != http.StatusNotFound {
		t.Fatalf("fixture status=%d", w.Code)
	}
	id := w.Header().Get("X-Mounvix-Request-ID")
	if id == "" {
		t.Fatal("no server-generated request ID")
	}
	if w := call("/api/v1/diagnostics/http", ""); w.Code != http.StatusUnauthorized {
		t.Fatal("anonymous export accepted")
	}
	if w := call("/api/v1/diagnostics/http", reader); w.Code != http.StatusForbidden {
		t.Fatal("ordinary export accepted")
	}
	w = call("/api/v1/diagnostics/http?request_id="+url.QueryEscape(id), admin)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("admin export status=%d", w.Code)
	}
	for _, secret := range []string{"fixture-private-token", "fixture-private-query", "fixture-private-header", reader, admin} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("raw private request data leaked")
		}
	}
	var v diagnosticView
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil || len(v.Entries) != 1 || v.Entries[0].RequestID != id || v.Entries[0].Subsystem != "shares" || v.Entries[0].Status != 404 {
		t.Fatal("diagnostic export does not correlate fixture error")
	}
	w = call("/logs?request_id="+url.QueryEscape(id), admin)
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), id) || !strings.Contains(w.Body.String(), `id="http-diagnostics"`) {
		t.Fatal("admin diagnostic UI missing")
	}
	if w := call("/logs", reader); w.Code != http.StatusForbidden {
		t.Fatal("ordinary admin logs accepted")
	}
}

func TestShareRevocationAuditRedactsToken(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	a.store.Audit("admin", "share_revoke", "fixture-private-token")
	entries := a.store.AuditTail(1)
	if len(entries) != 1 || strings.Contains(entries[0].Info, "fixture-private-token") {
		t.Fatal("share token retained in audit")
	}
}
