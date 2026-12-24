package app

import (
	"context"
	"github.com/tommilevs/Mounvix/server/internal/capacityrollup"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func capacityLongFixture() (*capacityrollup.History, time.Time) {
	h := &capacityrollup.History{}
	at := time.Now().Truncate(15 * time.Minute)
	boot := "12345678-1234-1234-1234-123456789abc"
	s := syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountID: 7, Device: "8:2", MountPoint: "/mnt/<fixture>", FileSystem: "ext4", TotalBytes: 100, UsedBytes: 60, FreeBytes: 40, AvailableBytes: 30}}}
	h.Record(at.Add(-time.Hour), boot, s)
	h.Record(at.Add(-time.Hour+time.Minute), boot, s)
	h.Record(at.Add(-2*time.Minute), boot, syscapacity.Snapshot{})
	h.Record(at.Add(-time.Minute), boot, s)
	return h, at
}
func TestHostCapacityLongSelectionAndUnknown(t *testing.T) {
	h, now := capacityLongFixture()
	v := hostCapacityLongSnapshot(h, now, "<script>")
	if len(v.Options) != 2 || v.State != "host_io_rollup_current" || v.Day.Observed != 1 || v.Day.Samples != 1 || len(v.Day.Points) != 1 {
		t.Fatalf("bad default %+v", v)
	}
	for _, o := range v.Options {
		if !o.Selected {
			old := hostCapacityLongSnapshot(h, now, o.Value)
			if old.State != "host_io_rollup_past" || old.Day.Samples != 2 || old.Day.Points[0].Avail != 30 {
				t.Fatalf("historical generation %+v", old)
			}
		}
	}
}
func TestHostCapacityLongChartMinAndGap(t *testing.T) {
	ps := make([]capacityrollup.Point, capacityrollup.DaySlots)
	ps[0] = capacityrollup.Point{Available: true, Samples: 2, TotalBytes: 100, FreeBytes: 40, AvailableBytes: 20, MinAvailableBytes: 0}
	ps[2] = capacityrollup.Point{Available: true, Samples: 1, TotalBytes: 100, FreeBytes: 0, AvailableBytes: 0, MinAvailableBytes: 0}
	v := capacityLongChart(capacityrollup.Day, ps)
	if v.Observed != 2 || v.Samples != 3 || len(v.FreeLines) != 0 || len(v.Points) != 2 || v.Points[0].Min != 0 || v.Points[1].Avail != 0 || v.Points[0].MinPoint.Y != v.Points[1].AvailPoint.Y {
		t.Fatalf("incorrect gap/zero %+v", v)
	}
}
func TestHostCapacityLongAdminOnly(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	if e := a.store.AddUser("capacity-history-reader", "fixture-only-password", "user"); e != nil {
		t.Fatal(e)
	}
	h, _ := capacityLongFixture()
	// Startup publishes its own empty history asynchronously; wait for its publication first.
	deadline := time.Now().Add(time.Second)
	for a.hostMetrics.capacity.history.Load() == nil && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
	}
	a.hostMetrics.capacity.history.Store(h)
	for _, tc := range []struct {
		name   string
		status int
	}{{"admin", 200}, {"capacity-history-reader", 403}} {
		req := httptest.NewRequest(http.MethodGet, "/stats?capacity_history=%3Cscript%3E", nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: a.store.CreateSession(tc.name)})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		body := w.Body.String()
		if w.Code != tc.status || strings.Contains(body, "id=\"host-capacity-rollups\"") != (tc.status == 200) || strings.Contains(body, "/mnt/<fixture>") {
			t.Fatalf("access/escaping %s %d", tc.name, w.Code)
		}
		if tc.status == 200 && (!strings.Contains(body, "/mnt/&lt;fixture&gt;") || !strings.Contains(body, "name=\"capacity_history\"")) {
			t.Fatal("missing history panel")
		}
	}
}

func TestHostCapacityLongSamplerObservesExistingProbe(t *testing.T) {
	var h hostCapacityState
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	calls, observed := 0, 0
	sample := syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountID: 7, Device: "8:2", MountPoint: "/mnt/test", FileSystem: "ext4", TotalBytes: 100, UsedBytes: 60, FreeBytes: 40, AvailableBytes: 30}}}
	history := &capacityrollup.History{}
	h.runSamplerObserved(ctx, time.Millisecond, func(context.Context) syscapacity.Snapshot { calls++; return sample }, func(at time.Time, s syscapacity.Snapshot) {
		observed++
		history.Record(at, "12345678-1234-1234-1234-123456789abc", s)
		cancel()
	})
	if calls != 1 || observed != 1 || len(history.Series()) != 1 || h.snapshot(time.Now()).State != "host_available" {
		t.Fatal("one shared probe must populate live and history")
	}
}
