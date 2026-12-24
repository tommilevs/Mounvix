package app

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// Decode the additive export fields independently to keep this a runtime
// behavioral regression test even before the fields exist.
type diagnosticMatchResult struct {
	Entries         []diagnosticEntry `json:"entries"`
	Retained        int               `json:"retained"`
	Overwritten     uint64            `json:"overwritten"`
	MatchedRetained int               `json:"matched_retained"`
	Shown           int               `json:"shown"`
	Truncated       bool              `json:"truncated"`
}

func TestDiagnosticCodeFilterAndMatchingRetainedLimit(t *testing.T) {
	var d requestDiagnostics
	now := time.Now()
	for i := 0; i < diagnosticCapacity+4; i++ {
		switch i % 4 {
		case 0:
			d.record(now, d.newID(now), "webdav", "GET", 500, time.Millisecond, 1, 0)
		case 1:
			d.record(now, d.newID(now), "webdav", "PUT", 200, time.Millisecond, 1, 0)
		case 2:
			d.record(now, d.newID(now), "webdav", "GET", 200, 2*time.Second, 1, 0)
		case 3:
			d.record(now, d.newID(now), "webdav", "GET", 404, time.Millisecond, 1, 0)
		}
	}
	query := url.Values{"level": {"warn"}, "subsystem": {"webdav"}, "code": {"slow_request"}, "limit": {"3"}}
	f, err := parseDiagnosticFilter(query)
	if err != nil {
		t.Fatal(err)
	}
	v := d.snapshot(f)
	if len(v.Entries) != 3 {
		t.Fatalf("shown=%d", len(v.Entries))
	}
	for _, row := range v.Entries {
		if row.Code != "slow_request" {
			t.Fatalf("code filter included %q", row.Code)
		}
	}
	raw, err := json.Marshal(v)
	var got diagnosticMatchResult
	if err != nil || json.Unmarshal(raw, &got) != nil {
		t.Fatal("diagnostic export decode")
	}
	if got.Retained != diagnosticCapacity || got.Overwritten != 4 || got.MatchedRetained != 64 || got.Shown != 3 || !got.Truncated {
		t.Fatalf("bad matched-retained count: %+v", got)
	}
	query.Set("code", "mutation")
	f, err = parseDiagnosticFilter(query)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(d.snapshot(f))
	if err != nil || json.Unmarshal(raw, &got) != nil || got.MatchedRetained != 0 || got.Shown != 0 || got.Truncated || len(got.Entries) != 0 {
		t.Fatalf("empty filter not exact: %+v, %v", got, err)
	}
	// A code and request ID compose rather than overriding one another.
	query.Set("request_id", v.Entries[0].RequestID)
	query.Set("code", "slow_request")
	f, err = parseDiagnosticFilter(query)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(d.snapshot(f))
	if err != nil || json.Unmarshal(raw, &got) != nil || got.MatchedRetained != 1 || got.Shown != 1 || got.Truncated || len(got.Entries) != 1 || got.Entries[0].RequestID != v.Entries[0].RequestID {
		t.Fatalf("specific retained event mismatch: %+v, %v", got, err)
	}
	for _, q := range []url.Values{{"code": {"raw-private-fixture"}}, {"code": {"SLOW_REQUEST"}}, {"code": {"slow_request", "http_4xx"}}} {
		if _, err := parseDiagnosticFilter(q); err == nil {
			t.Fatal("invalid or ambiguous code accepted")
		}
	}
}

func TestDiagnosticCodeFilterRenderedAndExported(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	if err := a.store.AddUser("qa-code-reader", "qa-fixture-only-password", "user"); err != nil {
		t.Fatal(err)
	}
	reader, admin := a.store.CreateSession("qa-code-reader"), a.store.CreateSession("admin")
	now := time.Now()
	for i := 0; i < 2; i++ {
		a.diagnostics.record(now, a.diagnostics.newID(now), "webdav", "GET", 200, 2*time.Second, 1, 0)
	}
	a.diagnostics.record(now, a.diagnostics.newID(now), "webdav", "GET", 404, time.Millisecond, 1, 0)
	call := func(path, session string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodGet, "http://example.test"+path, nil)
		if session != "" {
			req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		return w
	}
	q := "?level=warn&subsystem=webdav&code=slow_request&limit=1"
	w := call("/logs"+q, admin)
	body := w.Body.String()
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(body, `<option value="slow_request" selected>slow_request</option>`) ||
		!strings.Contains(body, fmt.Sprintf(`id="diag-match-summary">%s: 1 / 2`, a.T("diag_shown_matched"))) ||
		!strings.Contains(body, a.T("diag_truncated")) ||
		!strings.Contains(body, "code=slow_request") {
		t.Fatal("admin logs filter selection, retained match count or exact export link missing")
	}
	w = call("/api/v1/diagnostics/http"+q, admin)
	var got diagnosticMatchResult
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &got) != nil ||
		got.MatchedRetained != 2 || got.Shown != 1 || !got.Truncated || len(got.Entries) != 1 || got.Entries[0].Code != "slow_request" {
		t.Fatal("filtered export disagrees with admin panel")
	}
	for _, p := range []string{"/logs", "/api/v1/diagnostics/http"} {
		if w := call(p+q, reader); w.Code != http.StatusForbidden {
			t.Fatal("ordinary user filter accepted")
		}
		if w := call(p+"?code=private-raw-fixture", admin); w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "private-raw-fixture") {
			t.Fatal("untrusted filter accepted or echoed")
		}
	}
}
