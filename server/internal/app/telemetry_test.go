package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTelemetryWindowAndPercentiles(t *testing.T) {
	var m serverTelemetry
	started := time.Unix(3600,0)
	now := started.Add(2*time.Minute)
	for _, tc := range []struct{ status int; in, out uint64; elapsed time.Duration }{
		{200, 2, 10, time.Millisecond},
		{403, 0, 3, 10*time.Millisecond},
		{500, 1, 7, 80*time.Millisecond},
	} {
		m.begin()
		m.finish(now, tc.status, tc.in, tc.out, tc.elapsed)
	}
	v := m.snapshot(now, started)
	if v.Total.Requests != 3 || v.Active != 0 || v.Total.ClientErrors != 1 || v.Total.ServerErrors != 1 || v.Total.InBytes != 3 || v.Total.OutBytes != 20 {
		t.Fatalf("unexpected counts: %+v", v.Total)
	}
	if v.P50 != "≤ 10 ms" || v.P95 != "≤ 100 ms" || v.P99 != "≤ 100 ms" || v.PeakRequests != 3 || v.ObservedMinutes != 3 {
		t.Errorf("unexpected histogram/window: %+v", v)
	}
	later := now.Add(61*time.Minute)
	m.begin()
	m.finish(later, 200, 0, 1, time.Millisecond)
	v = m.snapshot(later, started)
	if v.Total.Requests != 4 || v.PeakRequests != 1 || v.ObservedMinutes != telemetryMinutes {
		t.Errorf("bounded history exceeded window: %+v", v)
	}
}

func TestTelemetryWriterPreservesStatusAndBody(t *testing.T) {
	a := &App{started: time.Now()}
	req := httptest.NewRequest(http.MethodPost, "http://example.test/fixture", strings.NewReader("abc"))
	w := httptest.NewRecorder()
	a.observeHTTP(w, req, func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil || string(body) != "abc" { t.Fatal("input body changed") }
		w.Header().Set("X-Fixture","yes")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.Copy(w, strings.NewReader("defg"))
	})
	v := a.telemetry.snapshot(time.Now(), a.started)
	if w.Code != http.StatusAccepted || w.Header().Get("X-Fixture") != "yes" || w.Body.String() != "defg" || v.Total.Requests != 1 || v.Total.InBytes != 3 || v.Total.OutBytes != 4 {
		t.Fatalf("response/accounting mismatch: code=%d totals=%+v",w.Code,v.Total)
	}
}

func TestTelemetryStatsAdminOnly(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	if err := a.store.AddUser("qa-telemetry-reader","qa-fixture-only-password","user"); err != nil { t.Fatal(err) }
	reader := a.store.CreateSession("qa-telemetry-reader")
	admin := a.store.CreateSession("admin")
	for _, tc := range []struct{ session string; want int }{{reader,http.StatusForbidden},{admin,http.StatusOK}} {
		req := httptest.NewRequest(http.MethodGet,"http://example.test/stats",nil)
		req.AddCookie(&http.Cookie{Name:cookieName,Value:tc.session})
		w := httptest.NewRecorder()
		a.ServeHTTP(w,req)
		if w.Code != tc.want { t.Fatalf("stats status=%d want=%d",w.Code,tc.want) }
		hasGraph := strings.Contains(w.Body.String(),`id="http-telemetry"`)
		if hasGraph != (tc.want == http.StatusOK) || strings.Contains(w.Body.String(),"ZgotmplZ") { t.Fatal("telemetry graph access/render mismatch") }
	}
}
