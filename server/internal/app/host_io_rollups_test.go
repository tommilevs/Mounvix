package app

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/iorollup"
	"github.com/tommilevs/Mounvix/server/internal/sysio"
)

const ioLongBootFixture = "12345678-1234-1234-1234-123456789abc"

func TestHostIOLongSingleBackgroundReadAndBracket(t *testing.T) {
	var order []string
	at := time.Unix(720000, 0)
	idsCalls := 0
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got, ok := readHostIOSample(ctx,
		func() sysio.IOSnapshot { order = append(order, "read"); return ioFixture(100, 200, "8:0") },
		func() map[string]string {
			idsCalls++
			order = append(order, "ifindex")
			if idsCalls == 1 {
				return map[string]string{"same": "ifindex:1", "changed": "ifindex:2"}
			}
			return map[string]string{"same": "ifindex:1", "changed": "ifindex:3"}
		},
		func() string { order = append(order, "boot"); return ioLongBootFixture },
		func() time.Time { order = append(order, "clock"); return at })
	if !ok || strings.Join(order, ",") != "ifindex,read,clock,ifindex,boot" || got.at != at || got.boot != ioLongBootFixture ||
		len(got.networkIDs) != 1 || got.networkIDs["same"] != "ifindex:1" || got.snapshot.Disk.Counters["fixture"].InBytes != 100 {
		t.Fatalf("background sample admission: order=%v got=%+v", order, got)
	}
	reads, lookups := 0, 0
	_, ok = readHostIOSample(ctx,
		func() sysio.IOSnapshot { reads++; cancel(); return sysio.IOSnapshot{} },
		func() map[string]string { lookups++; return nil }, func() string { return "" }, func() time.Time { return at })
	if ok || reads != 1 || lookups != 1 {
		t.Fatal("canceled sample dispatched extra work")
	}
}
func TestHostIOLongPlotUnitsIdleAndGaps(t *testing.T) {
	points := make([]iorollup.Point, iorollup.DaySlots)
	row := iorollup.Point{Available: true, Samples: 1, ObservedSeconds: 60, InBytesPerSec: 2 * (1 << 20), OutBytesPerSec: 1 << 20}
	points[90], points[91], points[93], points[94] = row, row, row, row
	points[94].InBytesPerSec = 0
	points[94].OutBytesPerSec = 0
	got := ioLongChart(iorollup.Disk, iorollup.Day, points)
	if got.Max != "2.00" || got.Observed != 4 || got.Samples != 4 || got.Seconds != "240" ||
		len(got.InLines) != 2 || len(got.OutLines) != 2 || len(got.InPoints) != 4 || got.InPoints[3].Y != "100.0" {
		t.Fatalf("gap/zero/units: %+v", got)
	}
	week := make([]iorollup.Point, iorollup.WeekSlots)
	week[len(week)-1] = iorollup.Point{Available: true, Samples: 2, ObservedSeconds: 120, InBytesPerSec: 125000, OutBytesPerSec: 250000}
	n := ioLongChart(iorollup.Network, iorollup.Week, week)
	if n.Max != "2.00" || n.Observed != 1 || len(n.InLines) != 0 || len(n.InPoints) != 1 || n.Slots != 168 {
		t.Fatalf("network unit: %+v", n)
	}
	empty := ioLongChart(iorollup.Disk, iorollup.Day, nil)
	if empty.Max != "—" || empty.Observed != 0 || len(empty.InPoints) != 0 || empty.Slots != 96 {
		t.Fatal("unknown plotted as zero")
	}
}

func makeIOLongFixture(h *iorollup.History, now time.Time) {
	t := now.Truncate(time.Minute).Add(-4 * time.Minute)
	ids := map[string]string{"fixture": "ifindex:2"}
	h.Record(t, ioLongBootFixture, ioFixture(0, 0, "8:0"), ids)
	h.Record(t.Add(time.Minute), ioLongBootFixture, ioFixture(60*(1<<20), 60*125000, "8:0"), ids)
	h.Record(t.Add(2*time.Minute), ioLongBootFixture, sysio.IOSnapshot{}, nil)
	h.Record(t.Add(3*time.Minute), ioLongBootFixture, ioFixture(0, 0, "8:0"), ids)
	h.Record(t.Add(4*time.Minute), ioLongBootFixture, ioFixture(120*(1<<20), 120*125000, "8:0"), ids)
}
func TestHostIOLongSelectionDoesNotMixGenerations(t *testing.T) {
	now := time.Unix(720000, 0).Add(4 * time.Minute)
	p := filepath.Join(t.TempDir(), "history.json")
	h := iorollup.Open(p, now)
	makeIOLongFixture(h, now)
	if err := h.Persist(now, true); err != nil {
		t.Fatal(err)
	}
	// An external change after checkpointing must not be read or written on
	// a view request. The in-memory view remains available.
	if err := os.WriteFile(p, []byte("external change"), 0600); err != nil {
		t.Fatal(err)
	}
	current := hostIOLongSnapshot(h, now, "fixture", "fixture", "<script>", "<script>")
	if current.Disk.State != "host_io_rollup_current" || current.Network.State != "host_io_rollup_current" ||
		len(current.Disk.Options) != 2 || len(current.Network.Options) != 2 || current.Disk.Day.Max != "2.00" ||
		current.Disk.Day.Samples != 1 || current.Disk.Week.Samples != 1 {
		t.Fatalf("current generation selection: %+v", current)
	}
	old := current.Disk.Options[0].Value
	if current.Disk.Options[0].Selected {
		old = current.Disk.Options[1].Value
	}
	historical := hostIOLongSnapshot(h, now, "fixture", "fixture", old, old)
	if historical.Disk.State != "host_io_rollup_past" || historical.Disk.Selected != old || historical.Disk.Day.Max != "1.00" ||
		historical.Disk.Week.Samples != 1 || historical.Network.Selected != current.Network.Selected {
		t.Fatalf("historical/cross-kind selection: %+v", historical)
	}
	b, _ := os.ReadFile(p)
	if string(b) != "external change" {
		t.Fatal("stats view touched checkpoint")
	}
	later := hostIOLongSnapshot(h, now.Add(8*24*time.Hour), "fixture", "fixture", old, "")
	if len(later.Disk.Options) != 0 || later.Disk.State != "host_waiting" || later.Disk.Day.Observed != 0 {
		t.Fatal("expired generation selected")
	}
}
func TestHostIOLongAdminStatsAndSelectedSVG(t *testing.T) {
	a, _ := newTestApp(t)
	// Stop schedulers before installing deterministic fixture history.
	if err := a.Close(); err != nil {
		t.Fatal(err)
	}
	if err := a.store.AddUser("io-long-reader", "fixture-only-password", "user"); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	h := &iorollup.History{}
	makeIOLongFixture(h, now)
	a.hostMetrics.ioLong.Store(h)
	v := hostIOLongSnapshot(h, now, "fixture", "fixture", "", "")
	old := v.Disk.Options[0].Value
	if v.Disk.Options[0].Selected {
		old = v.Disk.Options[1].Value
	}
	for _, tc := range []struct {
		name string
		want int
	}{{"admin", http.StatusOK}, {"io-long-reader", http.StatusForbidden}} {
		req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("http://example.test/stats?disk_history=%s&network_history=%%3Cscript%%3E", old), nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: a.store.CreateSession(tc.name)})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		body := w.Body.String()
		if w.Code != tc.want || strings.Contains(body, `id="host-io-rollups"`) != (tc.want == http.StatusOK) || strings.Contains(body, "ZgotmplZ") || strings.Contains(body, "<script>") {
			t.Fatalf("stats access/render: %s %d", tc.name, w.Code)
		}
		if tc.want == http.StatusOK {
			selected := fmt.Sprintf(`<option value="%s" selected>`, old)
			if !strings.Contains(body, selected) || !strings.Contains(body, `id="host-io-rollups-disk"`) || !strings.Contains(body, `id="host-io-rollups-network"`) ||
				!strings.Contains(body, `name="disk_history"`) || !strings.Contains(body, `name="network_history"`) ||
				!strings.Contains(body, `<circle fill="#0d9488"`) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("long history selected charts missing")
			}
		}
	}
}
