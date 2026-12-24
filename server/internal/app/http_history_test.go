package app

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestHTTPHistoryCompleteMinutesZeroAndRestart(t *testing.T) {
	start := time.Unix(720015, 0)
	now := time.Unix(720180, 0)
	var m serverTelemetry
	m.begin()
	m.finish(time.Unix(720025, 0), 200, 0, 9, time.Millisecond) // partial startup excluded
	m.begin()
	m.finish(time.Unix(720070, 0), 500, 1, 2, time.Millisecond)
	m.collectHistory(start, now)
	v := m.history.snapshot(now)
	if v.Day.Minutes != 2 || v.Day.Requests != 1 || v.Day.Errors != 1 {
		t.Fatalf("history %+v", v.Day)
	}
	m.collectHistory(start, now)
	if m.history.snapshot(now).Day.Minutes != 2 {
		t.Fatal("duplicate observation")
	}
	p := filepath.Join(t.TempDir(), "history.json")
	m.history.persist(p, now, true)
	var next serverTelemetry
	next.history.load(p, now.Add(time.Minute))
	next.collectHistory(now.Add(time.Minute), now.Add(4*time.Minute))
	v = next.history.snapshot(now.Add(4 * time.Minute))
	if v.Day.Requests != 1 || v.Day.Minutes != 4 {
		t.Fatalf("restart incorrectly counted gap: %+v", v.Day)
	}
	if v.State != "host_rollup_saved" {
		t.Fatal("valid checkpoint not loaded")
	}
}

func TestHTTPHistoryPreservesCorruptOrExternallyReplacedFile(t *testing.T) {
	now := time.Unix(720180, 0)
	start := time.Unix(720015, 0)
	p := filepath.Join(t.TempDir(), "history.json")
	if err := os.WriteFile(p, []byte("corrupt"), 0600); err != nil {
		t.Fatal(err)
	}
	var m serverTelemetry
	m.history.load(p, now)
	m.collectHistory(start, now)
	m.history.persist(p, now, true)
	if b, err := os.ReadFile(p); err != nil || string(b) != "corrupt" || m.history.snapshot(now).State != "host_rollup_blocked" {
		t.Fatal("corrupt file overwritten")
	}
	var fresh serverTelemetry
	other := filepath.Join(t.TempDir(), "history.json")
	fresh.history.load(other, now)
	fresh.collectHistory(start, now)
	fresh.history.persist(other, now, true)
	if err := os.WriteFile(other, []byte("replacement"), 0600); err != nil {
		t.Fatal(err)
	}
	fresh.collectHistory(start, now.Add(time.Minute))
	fresh.history.persist(other, now.Add(time.Minute), true)
	if b, err := os.ReadFile(other); err != nil || string(b) != "replacement" {
		t.Fatal("external checkpoint overwritten")
	}
}
func TestHTTPHistoryAdminOnly(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	if err := a.store.AddUser("http-history-reader", "fixture-only-password", "user"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		status int
	}{{"admin", 200}, {"http-history-reader", 403}} {
		req := httptest.NewRequest(http.MethodGet, "/stats", nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: a.store.CreateSession(tc.name)})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != tc.status || strings.Contains(w.Body.String(), "id=\"http-long-history\"") != (tc.status == 200) {
			t.Fatalf("role %s %d", tc.name, w.Code)
		}
	}
}

func TestHTTPHistoryPlotDoesNotLoseCountsToByteOverflow(t *testing.T) {
	now := time.Unix(720000, 0)
	slots := make([]httpHistoryBucket, hostDaySlots)
	last := now.Unix() / 60 / 15
	for _, slot := range []int64{last - 1, last} {
		c := telemetryCounts{Requests: 1, OutBytes: ^uint64(0)}
		c.Latency[0] = 1
		slots[rollupIndex(slot, len(slots))] = httpHistoryBucket{Slot: slot, N: 1, C: c}
	}
	if v := plotHTTPHistory(slots, 15, now); v.Requests != 2 || v.Minutes != 2 {
		t.Fatalf("history lost counts: %+v", v)
	}
}
