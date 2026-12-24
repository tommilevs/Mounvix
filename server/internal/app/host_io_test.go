package app

import (
	"github.com/tommilevs/Mounvix/server/internal/sysio"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func ioFixture(in, out uint64, identity string) sysio.IOSnapshot {
	s := sysio.IOCounterSet{Available: true, Counters: map[string]sysio.IOCounter{"fixture": {Identity: identity, InBytes: in, OutBytes: out}}}
	return sysio.IOSnapshot{Disk: s, Network: s}
}
func TestHostIORealElapsedAndUnits(t *testing.T) {
	var h hostIOHistory
	now := time.Unix(720000, 0)
	h.record(now, ioFixture(0, 0, "8:0"))
	if v := h.snapshot(now, "fixture", "fixture"); v.Disk.State != "host_waiting" || len(v.Disk.Rows) != 0 {
		t.Fatalf("first sample: %+v", v)
	}
	h.record(now.Add(60*time.Second), ioFixture(60*(1<<20), 60*125000, "8:0"))
	v := h.snapshot(now.Add(60*time.Second), "fixture", "fixture")
	if len(v.Disk.Rows) != 1 || v.Disk.Rows[0].In != "1.00" || v.Network.Rows[0].Out != "1.00" || v.Disk.Observed != 1 {
		t.Fatalf("rate units: %+v", v)
	}
	h.record(now.Add(90*time.Second), ioFixture(90*(1<<20), 90*125000, "8:0"))
	v = h.snapshot(now.Add(90*time.Second), "fixture", "fixture")
	if v.Disk.Rows[0].In != "1.00" {
		t.Fatalf("elapsed interval mismatch: %+v", v)
	}
}
func TestHostIOMissingResetAndBoundedHistory(t *testing.T) {
	var h hostIOHistory
	now := time.Unix(720000, 0)
	for i := 0; i < 70; i++ {
		h.record(now.Add(time.Duration(i)*time.Minute), ioFixture(uint64(i)*1000, uint64(i)*1000, "same"))
	}
	end := now.Add(69 * time.Minute)
	v := h.snapshot(end, "<script>", "fixture")
	if v.Disk.Observed != 60 || v.Disk.Selected != "fixture" || len(v.Disk.InPoints) != 60 || len(v.Disk.InLines) != 1 {
		t.Fatalf("bad ring/selection: %+v", v)
	}
	h.record(end.Add(time.Minute), ioFixture(0, 0, "same"))
	v = h.snapshot(end.Add(time.Minute), "fixture", "fixture")
	if v.Disk.State != "host_waiting" || v.Disk.Rows[0].In != "—" || v.Disk.Observed != 59 {
		t.Fatalf("reset treated as data: %+v", v)
	}
	h.record(end.Add(2*time.Minute), sysio.IOSnapshot{})
	v = h.snapshot(end.Add(2*time.Minute), "fixture", "fixture")
	if v.Disk.State != "host_unavailable" || v.Disk.Rows[0].In != "—" {
		t.Fatalf("missing source: %+v", v)
	}
	h.record(end.Add(3*time.Minute), ioFixture(1000, 1000, "new"))
	v = h.snapshot(end.Add(3*time.Minute), "fixture", "fixture")
	if v.Disk.State != "host_waiting" {
		t.Fatalf("reappearance requires baseline: %+v", v)
	}
	h.record(end.Add(4*time.Minute), ioFixture(2000, 2000, "new"))
	v = h.snapshot(end.Add(4*time.Minute), "fixture", "fixture")
	if v.Disk.State != "host_available" || len(v.Disk.InLines) != 1 || len(v.Disk.InPoints) != 57 {
		t.Fatalf("recovery history gap: %+v", v)
	}
	v = h.snapshot(end.Add(6*time.Minute), "fixture", "fixture")
	if v.Disk.State != "host_stale" || v.Disk.Rows[0].In != "—" {
		t.Fatalf("stale displayed live: %+v", v)
	}
}
func TestHostIOAdminStats(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	if err := a.store.AddUser("qa-io-reader", "qa-fixture-only-password", "user"); err != nil {
		t.Fatal(err)
	}
	admin := a.store.CreateSession("admin")
	reader := a.store.CreateSession("qa-io-reader")
	for _, tc := range []struct {
		session string
		want    int
	}{{reader, http.StatusForbidden}, {admin, http.StatusOK}} {
		req := httptest.NewRequest(http.MethodGet, "http://example.test/stats?disk=%3Cscript%3E", nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: tc.session})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		if w.Code != tc.want || strings.Contains(w.Body.String(), `id="host-io"`) != (tc.want == http.StatusOK) || strings.Contains(w.Body.String(), `id="host-rollups"`) != (tc.want == http.StatusOK) || strings.Contains(w.Body.String(), "ZgotmplZ") {
			t.Fatalf("host io access/render: %d want %d", w.Code, tc.want)
		}
	}
}
