package app

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/capacityrollup"
	"github.com/tommilevs/Mounvix/server/internal/diagnosticbundle"
	"github.com/tommilevs/Mounvix/server/internal/iorollup"
	"github.com/tommilevs/Mounvix/server/internal/promsnapshot"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
	"github.com/tommilevs/Mounvix/server/internal/sysmetrics"
)

// Run from server: GOMAXPROCS=2 go test -run '^$' -bench '^BenchmarkObservability'
// -benchtime=100x -count=3 -benchmem ./internal/app
//
// These are serial wall-clock ns/op and Go allocator measurements, not
// process CPU percentages, RSS or device throughput. Test only fixed
// in-memory inputs; no App.New, auth/store, network, disk, sysfs or statfs.
// The stats view includes runtime/metrics already used by the real panel.
//
// Later physical acceptance (separate approved maintenance/test window):
// on same firmware, binary build/flags, USB layout and network topology,
// record idle and repeatable read-only HTTP traffic baseline first. Compare
// identical traffic with old/new builds or experimental feature toggle,
// 1/5/15-minute CPU deltas of actual process and system, RSS/peak RSS
// (not Go allocated bytes), disk read/write bytes and IO ticks (separate
// devices, no sums over overlapping counters), checkpoint bytes/write
// frequency, connection latency/errors and throughput. Warm up and use
// at least three identical bounded intervals; note concurrent work,
// temperature and pressure, restore baseline if errors/thermal limits or
// material regressions. Do not extrapolate these WSL fixtures to Keenetic.
const observationMinutes = 7 * 24 * 60
const fixtureBoot = "12345678-1234-1234-1234-123456789abc"

var observabilityBytesSink int
var observabilityViewSink *view

type benchHTTPWriter struct {
	header    http.Header
	n, status int
}

func (w *benchHTTPWriter) Header() http.Header         { return w.header }
func (w *benchHTTPWriter) WriteHeader(s int)           { w.status = s }
func (w *benchHTTPWriter) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }
func (w *benchHTTPWriter) reset()                      { clear(w.header); w.n = 0; w.status = 0 }

func BenchmarkObservabilityHTTP(b *testing.B) {
	payload := make([]byte, 128)
	for _, tc := range []struct {
		name         string
		status       int
		instrumented bool
	}{
		{"Bare200", 200, false}, {"Observed200", 200, true}, {"Bare503", 503, false}, {"Observed503", 503, true},
	} {
		b.Run(tc.name, func(b *testing.B) {
			a := &App{cfg: DefaultConfig(), started: time.Unix(1800000000, 0)}
			w := &benchHTTPWriter{header: make(http.Header)}
			req := httptest.NewRequest(http.MethodGet, "/bench-fixture", nil)
			handler := func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(tc.status); _, _ = w.Write(payload) }
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				w.reset()
				if tc.instrumented {
					a.observeHTTP(w, req, handler)
				} else {
					handler(w, req)
				}
				observabilityBytesSink = w.n
			}
			b.StopTimer()
			if w.n != len(payload) || w.status != tc.status {
				b.Fatal("response mismatch")
			}
			if tc.instrumented && (a.telemetry.total.Requests != uint64(b.N) || a.telemetry.active != 0) {
				b.Fatal("instrumentation fixture missed a request")
			}
			b.ReportMetric(float64(w.n), "response-B/op")
		})
	}
}

func observabilityFixture() (*App, time.Time) {
	now := time.Unix(1800003540, 0).UTC()
	start := now.Add(-time.Duration(observationMinutes-1) * time.Minute)
	a := &App{cfg: DefaultConfig(), started: start.Add(-time.Minute)}
	a.cfg.Lang = "en"
	ih := &iorollup.History{}
	ch := &capacityrollup.History{}
	a.hostMetrics.ioLong.Store(ih)
	a.hostMetrics.capacity.history.Store(ch)
	ids := map[string]string{"fixture": "ifindex:2"}
	capSample := syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountID: 7, Device: "8:0", MountPoint: "/fixture", FileSystem: "ext4", TotalBytes: 100 << 30, UsedBytes: 50 << 30, FreeBytes: 50 << 30, AvailableBytes: 40 << 30}}}
	for i := 0; i < observationMinutes; i++ {
		at := start.Add(time.Duration(i) * time.Minute)
		host := sysmetrics.Snapshot{CPUPercent: float64(i % 100), LoadAverage: [3]float64{1, 2, 3}, Memory: sysmetrics.MemorySnapshot{TotalBytes: 1 << 30, AvailableBytes: 1 << 29, UsedBytes: 1 << 29, UsedPercent: 50}}
		a.hostMetrics.record(at, host, nil)
		a.hostMetrics.rollups.record(at, host)
		s := ioFixture(uint64(i)*60*(1<<20), uint64(i)*60*125000, "8:0")
		a.hostMetrics.io.record(at, s)
		ih.Record(at, fixtureBoot, s, ids)
		a.hostMetrics.capacity.record(at, capSample)
		ch.Record(at, fixtureBoot, capSample)
		status := 200
		if i%10 == 0 {
			status = 503
		}
		a.telemetry.begin()
		a.telemetry.finish(at, status, 256, 1024, 5*time.Millisecond)
		// Simulate the background rollover in memory only, no checkpoints.
		a.telemetry.collectHistory(a.started, at)
	}
	for i := 0; i < diagnosticCapacity; i++ {
		a.diagnostics.record(now.Add(-time.Duration(diagnosticCapacity-i)*time.Second), "fixture", "panel", http.MethodGet, 503, 5*time.Millisecond, 0, 128)
	}
	a.tmpl = mustTemplates(a)
	return a, now
}

// Mirrors the cached graph construction in handleStats; other view fields
// are fixed fixture metadata. Session authentication/persistence deliberately
// omitted so comparisons isolate the observability work.
func observabilityStatsView(a *App, now time.Time) *view {
	v := &view{Title: a.T("stats"), User: &User{Name: "fixture", Role: "admin"}, Cfg: a.cfg, Lang: "en", Version: "fixture", Uptime: "168h", RootsCount: 1, UsersCount: 1, Sessions: 1}
	v.Telemetry = a.telemetry.snapshot(now, a.started)
	v.HTTPLong = a.telemetry.history.snapshot(now)
	v.HostMetrics = a.hostMetrics.snapshot(now)
	v.HostRollups = a.hostMetrics.rollups.snapshot(now)
	v.HostIO = a.hostMetrics.io.snapshot(now, "", "")
	v.HostIOLong = hostIOLongSnapshot(a.hostMetrics.ioLong.Load(), now, v.HostIO.Disk.Selected, v.HostIO.Network.Selected, "", "")
	v.HostCapacity = a.hostMetrics.capacity.snapshot(now)
	v.HostCapacityLong = hostCapacityLongSnapshot(a.hostMetrics.capacity.history.Load(), now, "")
	return v
}

type benchCountWriter struct{ n int }

func (w *benchCountWriter) Write(p []byte) (int, error) { w.n += len(p); return len(p), nil }

func TestObservabilityBenchmarkFixture(t *testing.T) {
	a, now := observabilityFixture()
	v := observabilityStatsView(a, now)
	if v.Telemetry.Total.Requests != observationMinutes || v.HostMetrics.Observed != 60 || v.HTTPLong.Week.Observed != 168 || v.HostRollups.Week.Observed != 168 || v.HostIOLong.Disk.Week.Observed != 168 || v.HostIOLong.Network.Week.Observed != 168 || v.HostCapacityLong.Week.Observed != 168 {
		t.Fatalf("fixture not dense: HTTP=%d host=%d httpWeek=%d hostWeek=%d diskWeek=%d netWeek=%d capWeek=%d", v.Telemetry.Total.Requests, v.HostMetrics.Observed, v.HTTPLong.Week.Observed, v.HostRollups.Week.Observed, v.HostIOLong.Disk.Week.Observed, v.HostIOLong.Network.Week.Observed, v.HostCapacityLong.Week.Observed)
	}
	var b bytes.Buffer
	if e := a.tmpl.ExecuteTemplate(&b, "stats.html", v); e != nil || !strings.Contains(b.String(), "host-capacity-rollups") {
		t.Fatalf("template fixture: %v", e)
	}
	if b, e := diagnosticbundle.Encode(a.supportBundle(now)); e != nil || len(b) > diagnosticbundle.MaxBytes {
		t.Fatal("bundle fixture")
	}
	if b, e := promsnapshot.Render(a.prometheusSnapshot(now)); e != nil || len(b) > promsnapshot.MaxBytes {
		t.Fatal("metrics fixture")
	}
}
func BenchmarkObservabilityCached(b *testing.B) {
	a, now := observabilityFixture()
	v := observabilityStatsView(a, now)
	// First template execution performs lazy escape analysis. Warm outside
	// timed operations, as on repeated visits to an existing process.
	if e := a.tmpl.ExecuteTemplate(io.Discard, "stats.html", v); e != nil {
		b.Fatal(e)
	}
	b.Run("StatsSnapshot", func(b *testing.B) {
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			observabilityViewSink = observabilityStatsView(a, now)
		}
	})
	b.Run("StatsTemplate", func(b *testing.B) {
		w := &benchCountWriter{}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			w.n = 0
			if e := a.tmpl.ExecuteTemplate(w, "stats.html", v); e != nil {
				b.Fatal(e)
			}
			observabilityBytesSink = w.n
		}
		b.StopTimer()
		b.ReportMetric(float64(w.n), "response-B/op")
	})
	b.Run("StatsSnapshotAndTemplate", func(b *testing.B) {
		w := &benchCountWriter{}
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			w.n = 0
			if e := a.tmpl.ExecuteTemplate(w, "stats.html", observabilityStatsView(a, now)); e != nil {
				b.Fatal(e)
			}
			observabilityBytesSink = w.n
		}
		b.StopTimer()
		b.ReportMetric(float64(w.n), "response-B/op")
	})
	b.Run("DiagnosticSnapshotAndJSON", func(b *testing.B) {
		n := 0
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			buf, e := diagnosticbundle.Encode(a.supportBundle(now))
			if e != nil {
				b.Fatal(e)
			}
			n = len(buf)
			observabilityBytesSink = n
		}
		b.StopTimer()
		b.ReportMetric(float64(n), "response-B/op")
	})
	b.Run("PrometheusSnapshotAndText", func(b *testing.B) {
		n := 0
		b.ReportAllocs()
		b.ResetTimer()
		for i := 0; i < b.N; i++ {
			buf, e := promsnapshot.Render(a.prometheusSnapshot(now))
			if e != nil {
				b.Fatal(e)
			}
			n = len(buf)
			observabilityBytesSink = n
		}
		b.StopTimer()
		b.ReportMetric(float64(n), "response-B/op")
	})
}
