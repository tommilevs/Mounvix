package app

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
)

func TestHostCapacityViewMissingStaleAndReserved(t *testing.T) {
	var h hostCapacityState
	now := time.Unix(10000, 0)
	if h.snapshot(now).State != "host_waiting" {
		t.Fatal("missing not waiting")
	}
	s := syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountPoint: "/mnt/data", FileSystem: "ext4", TotalBytes: 10 << 30, UsedBytes: 5 << 30, FreeBytes: 5 << 30, AvailableBytes: 4 << 30}, {MountPoint: "/bad", FileSystem: "ext4", TotalBytes: 1, FreeBytes: 2}}}
	h.record(now, s)
	s.Filesystems[0].TotalBytes = 0
	v := h.snapshot(now)
	if v.State != "host_available" || !v.Partial || len(v.Rows) != 1 || v.Rows[0].Total != "10.00" || v.Rows[0].Available != "4.00" {
		t.Fatalf("bad capacity view: %+v", v)
	}
	if v = h.snapshot(now.Add(3 * time.Minute)); v.State != "host_stale" || len(v.Rows) != 0 {
		t.Fatal("stale capacity presented as current")
	}
	h.record(now.Add(time.Minute), syscapacity.Snapshot{Available: true})
	if v = h.snapshot(now.Add(time.Minute)); v.State != "host_unavailable" || len(v.Rows) != 0 {
		t.Fatal("empty treated as zero capacity")
	}
}
func TestHostCapacitySamplerCancellationDoesNotWaitForOneBlockedProbe(t *testing.T) {
	var h hostCapacityState
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, release, done, probeDone := make(chan struct{}), make(chan struct{}), make(chan struct{}), make(chan struct{})
	var calls atomic.Int32
	go func() {
		h.runSampler(ctx, time.Millisecond, func(context.Context) syscapacity.Snapshot {
			calls.Add(1)
			close(started)
			<-release
			close(probeDone)
			return syscapacity.Snapshot{}
		})
		close(done)
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("sample not started")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		close(release)
		t.Fatal("blocked probe delayed shutdown")
	}
	if calls.Load() != 1 {
		close(release)
		t.Fatal("duplicate blocked probes")
	}
	close(release)
	select {
	case <-probeDone:
	case <-time.After(time.Second):
		t.Fatal("probe fixture did not finish")
	}
}
func TestHostCapacityAdminOnly(t *testing.T) {
	a, _ := newTestApp(t)
	defer a.Close()
	if err := a.store.AddUser("capacity-reader", "fixture-only-password", "user"); err != nil {
		t.Fatal(err)
	}
	a.hostMetrics.capacity.record(time.Now(), syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountPoint: "/mnt/<fixture>", FileSystem: "ext4", TotalBytes: 8 << 30, UsedBytes: 4 << 30, FreeBytes: 4 << 30, AvailableBytes: 3 << 30}}})
	for _, tc := range []struct {
		name string
		want int
	}{{"admin", 200}, {"capacity-reader", 403}} {
		req := httptest.NewRequest(http.MethodGet, "/stats", nil)
		req.AddCookie(&http.Cookie{Name: cookieName, Value: a.store.CreateSession(tc.name)})
		w := httptest.NewRecorder()
		a.ServeHTTP(w, req)
		body := w.Body.String()
		if w.Code != tc.want || strings.Contains(body, "id=\"host-capacity\"") != (tc.want == 200) || strings.Contains(body, "/mnt/<fixture>") {
			t.Fatalf("access/escape: %s %d", tc.name, w.Code)
		}
		if tc.want == 200 && !strings.Contains(body, "/mnt/&lt;fixture&gt;") {
			t.Fatal("escaped row absent")
		}
	}
}
