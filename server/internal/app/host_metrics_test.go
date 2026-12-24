package app

import (
	"errors"
	"github.com/tommilevs/Mounvix/server/internal/sysmetrics"
	"math"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func hostFixture() sysmetrics.Snapshot {
	return sysmetrics.Snapshot{CPUPercent: 25, LoadAverage: [3]float64{0.25, 0.5, 0.75}, Memory: sysmetrics.MemorySnapshot{TotalBytes: 1 << 30, AvailableBytes: 1 << 29, UsedBytes: 1 << 29, UsedPercent: 50}}
}

func TestHostMetricsHistoryBounded(t *testing.T) {
	var m hostMetrics
	now := time.Unix(720000, 0)
	for i := 0; i < 200; i++ {
		m.record(now.Add(time.Duration(i)*time.Minute), hostFixture(), nil)
	}
	last := now.Add(199 * time.Minute)
	v := m.snapshot(last)
	if v.Observed != 60 || len(v.CPUPoints) != 60 || len(v.MemoryPoints) != 60 || len(v.CPULines) != 1 || v.State != "host_available" || v.CPU != "25.0%" || v.Memory != "50.0% · 512.0 / 1024.0 MiB" || v.Load != "0.25 / 0.50 / 0.75" {
		t.Fatalf("unexpected view: %+v", v)
	}
	// A stale value must not masquerade as an instantaneous zero.
	v = m.snapshot(last.Add(2 * time.Minute))
	if v.State != "host_stale" || v.CPU != "—" || v.Observed != 58 {
		t.Fatalf("unexpected stale view: %+v", v)
	}
	v = m.snapshot(last.Add(61 * time.Minute))
	if v.Observed != 0 || v.State != "host_waiting" {
		t.Fatalf("expired history: %+v", v)
	}
}

func TestHostMetricsGapsAndInvalidSamples(t *testing.T) {
	var m hostMetrics
	now := time.Unix(720000, 0)
	for _, i := range []int{0, 1, 3, 4} {
		m.record(now.Add(time.Duration(i)*time.Minute), hostFixture(), nil)
	}
	bad := hostFixture()
	bad.CPUPercent = math.NaN()
	m.record(now.Add(5*time.Minute), bad, nil)
	v := m.snapshot(now.Add(5 * time.Minute))
	if v.Observed != 4 || len(v.CPULines) != 2 || len(v.MemoryLines) != 2 || v.State != "host_unavailable" || v.CPU != "—" {
		t.Fatalf("invalid sample or gap rendered: %+v", v)
	}
	m.record(now.Add(6*time.Minute), hostFixture(), errors.New("private fixture not exposed"))
	v = m.snapshot(now.Add(6 * time.Minute))
	if v.State != "host_unavailable" || strings.Contains(v.At, "private fixture") {
		t.Fatalf("failure was exposed: %+v", v)
	}
	// A newer valid point after an error is not joined across the gap.
	m.record(now.Add(7*time.Minute), hostFixture(), nil)
	v = m.snapshot(now.Add(7 * time.Minute))
	if v.State != "host_available" || v.Observed != 5 || len(v.CPULines) != 2 {
		t.Fatalf("bad recovery/gap: %+v", v)
	}
}

func TestHostMetricsAdminOnly(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	if err := a.store.AddUser("qa-host-reader", "qa-fixture-only-password", "user"); err != nil {
		t.Fatal(err)
	}
	admin := a.store.CreateSession("admin")
	reader := a.store.CreateSession("qa-host-reader")
	now := time.Now()
	a.hostMetrics.record(now.Add(-time.Minute), hostFixture(), nil)
	a.hostMetrics.record(now, hostFixture(), nil)
	for _, tc := range []struct {
		session string
		want    int
	}{{reader, http.StatusForbidden}, {admin, http.StatusOK}} {
		req := httptest.NewRequest(http.MethodGet, "http://example.test/stats", nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: tc.session})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != tc.want || strings.Contains(w.Body.String(), `id="host-metrics"`) != (tc.want == http.StatusOK) || strings.Contains(w.Body.String(), "ZgotmplZ") {
			t.Fatalf("host metrics access/render mismatch: status %d want %d", w.Code, tc.want)
		}
		if tc.want == http.StatusOK && w.Header().Get("Cache-Control") != "no-store" {
			t.Fatal("stats missing no-store")
		}
	}
}
