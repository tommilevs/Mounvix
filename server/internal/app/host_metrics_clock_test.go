package app

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/diagnosticbundle"
)

func TestHostMetricsClockRollbackDoesNotAdvertiseCurrent(t *testing.T) {
	now := time.Unix(720000, 0).Add(15 * time.Second)
	for _, tc := range []struct {
		name       string
		future     time.Time
		err        error
		after      diagnosticbundle.State
		afterPanel string
	}{
		{"same minute", now.Add(10 * time.Second), nil, diagnosticbundle.Available, "host_available"},
		{"next minute", now.Add(time.Minute), nil, diagnosticbundle.Available, "host_available"},
		{"future failure", now.Add(time.Minute), errors.New("fixture failure"), diagnosticbundle.Unavailable, "host_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var m hostMetrics
			m.record(now.Add(-time.Minute), hostFixture(), nil)
			m.record(tc.future, hostFixture(), tc.err)
			v := m.snapshot(now)
			if v.State != "host_stale" || v.CPU != "\u2014" || v.Memory != "\u2014" || v.Load != "\u2014" || v.At != "\u2014" {
				t.Fatalf("future sample advertised or older gauge reused: %+v", v)
			}
			if v.Observed != 1 || len(v.CPUPoints) != 1 || len(v.MemoryPoints) != 1 {
				t.Fatalf("future point shown or observed history lost: %+v", v)
			}
			if b := m.supportHost(now); b.State != diagnosticbundle.Stale || b.Current != nil {
				t.Fatalf("support bundle current gauge disagrees during rollback: %+v", b)
			}
			// This is a read-only view decision. When wall time reaches the
			// actual sample again, it remains recorded as valid or failed.
			if v = m.snapshot(tc.future); v.State != tc.afterPanel {
				t.Fatalf("recorded sample lost after wall clock recovered: %+v", v)
			}
			if b := m.supportHost(tc.future); b.State != tc.after {
				t.Fatalf("support bundle recovery disagrees: %+v", b)
			}
		})
	}
}

func TestHostMetricsStatsRendersStaleForFutureObservation(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	now := time.Now()
	a.hostMetrics.record(now.Add(-time.Minute), hostFixture(), nil)
	a.hostMetrics.record(now.Add(2*time.Minute), hostFixture(), nil)
	req := httptest.NewRequest(http.MethodGet, "http://example.test/stats", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: a.store.CreateSession("admin")})
	w := httptest.NewRecorder()
	a.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("stats response status/cache: %d %q", w.Code, w.Header().Get("Cache-Control"))
	}
	body := w.Body.String()
	start := strings.Index(body, `id="host-metrics"`)
	if start < 0 {
		t.Fatal("missing host metrics section")
	}
	section := body[start:]
	end := strings.Index(section, "</section>")
	if end < 0 {
		t.Fatal("unterminated host metrics section")
	}
	section = section[:end]
	if !strings.Contains(section, a.T("host_stale")) || strings.Count(section, "<div class=\"big\">\u2014</div>") != 3 {
		t.Fatal("future observation not rendered as stale with all current gauges unavailable")
	}
}
