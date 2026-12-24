package app

import (
	"fmt"
	"io"
	"net/http"
	"runtime/metrics"
	"strings"
	"sync"
	"time"
)

const telemetryMinutes = 60

// Fixed cardinality, no request paths, identities, headers, query strings or
// content. One lock at request start/completion; no background sampling loop.
var latencyBoundsMS = [...]uint64{1, 5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000, 10000, 30000}

type telemetryCounts struct {
	Requests, ClientErrors, ServerErrors, InBytes, OutBytes uint64
	Latency                                                 [14]uint64
}

func (c *telemetryCounts) add(status int, in, out uint64, elapsed time.Duration) {
	c.Requests++
	if status >= 400 && status < 500 {
		c.ClientErrors++
	}
	if status >= 500 {
		c.ServerErrors++
	}
	c.InBytes += in
	c.OutBytes += out
	i := 0
	for i < len(latencyBoundsMS) && elapsed > time.Duration(latencyBoundsMS[i])*time.Millisecond {
		i++
	}
	c.Latency[i]++
}

type telemetryMinute struct {
	Minute int64
	Valid  bool
	Counts telemetryCounts
}

type serverTelemetry struct {
	mu      sync.Mutex
	active  uint64
	total   telemetryCounts
	minutes [telemetryMinutes]telemetryMinute
	history httpHistory
}

func (m *serverTelemetry) begin() {
	m.mu.Lock()
	m.active++
	m.mu.Unlock()
}

func (m *serverTelemetry) finish(now time.Time, status int, in, out uint64, elapsed time.Duration) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.active--
	m.total.add(status, in, out, elapsed)
	minute := now.Unix() / 60
	i := int((minute%telemetryMinutes + telemetryMinutes) % telemetryMinutes)
	if !m.minutes[i].Valid || m.minutes[i].Minute != minute {
		m.minutes[i] = telemetryMinute{Minute: minute, Valid: true}
	}
	m.minutes[i].Counts.add(status, in, out, elapsed)
}

type telemetryView struct {
	Total                      telemetryCounts
	Active                     uint64
	P50, P95, P99              string
	RequestPoints, ErrorPoints string
	PeakRequests               uint64
	ObservedMinutes            int
	RuntimeMiB                 string
	Goroutines                 string
}

func percentileBound(c telemetryCounts, p uint64) string {
	if c.Requests == 0 {
		return "—"
	}
	rank := (c.Requests*p + 99) / 100
	var sum uint64
	for i, n := range c.Latency {
		sum += n
		if sum >= rank {
			if i == len(latencyBoundsMS) {
				return "> 30000 ms"
			}
			return fmt.Sprintf("≤ %d ms", latencyBoundsMS[i])
		}
	}
	return "—"
}

func (m *serverTelemetry) snapshot(now, started time.Time) telemetryView {
	m.mu.Lock()
	total, active, mins := m.total, m.active, m.minutes
	m.mu.Unlock()
	v := telemetryView{Total: total, Active: active, P50: percentileBound(total, 50), P95: percentileBound(total, 95), P99: percentileBound(total, 99), RuntimeMiB: "—", Goroutines: "—"}
	last := now.Unix() / 60
	first := last - telemetryMinutes + 1
	if !started.IsZero() && started.Unix()/60 > first {
		first = started.Unix() / 60
	}
	if first > last {
		first = last
	}
	var counts [telemetryMinutes]telemetryCounts
	for _, b := range mins {
		if b.Valid && b.Minute >= first && b.Minute <= last {
			counts[b.Minute-first] = b.Counts
			if b.Counts.Requests > v.PeakRequests {
				v.PeakRequests = b.Counts.Requests
			}
		}
	}
	v.ObservedMinutes = int(last - first + 1)
	peak := v.PeakRequests
	if peak == 0 {
		peak = 1
	}
	var reqPoints, errPoints strings.Builder
	for i := 0; i < v.ObservedMinutes; i++ {
		x := (telemetryMinutes - v.ObservedMinutes + i) * 10
		fmt.Fprintf(&reqPoints, "%d,%d ", x, 100-int(counts[i].Requests*95/peak))
		fmt.Fprintf(&errPoints, "%d,%d ", x, 100-int(counts[i].ServerErrors*95/peak))
	}
	v.RequestPoints, v.ErrorPoints = strings.TrimSpace(reqPoints.String()), strings.TrimSpace(errPoints.String())
	// Read only when an administrator opens the page, not on every request.
	samples := []metrics.Sample{{Name: "/memory/classes/total:bytes"}, {Name: "/memory/classes/heap/released:bytes"}, {Name: "/sched/goroutines:goroutines"}}
	metrics.Read(samples)
	if samples[0].Value.Kind() == metrics.KindUint64 && samples[1].Value.Kind() == metrics.KindUint64 {
		totalMem, released := samples[0].Value.Uint64(), samples[1].Value.Uint64()
		if totalMem >= released {
			v.RuntimeMiB = fmt.Sprintf("%.1f", float64(totalMem-released)/(1<<20))
		}
	}
	if samples[2].Value.Kind() == metrics.KindUint64 {
		v.Goroutines = fmt.Sprint(samples[2].Value.Uint64())
	}
	return v
}

type telemetryBody struct {
	io.ReadCloser
	n uint64
}

func (b *telemetryBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	b.n += uint64(n)
	return n, err
}

type telemetryWriter struct {
	http.ResponseWriter
	status int
	n      uint64
}

func (w *telemetryWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *telemetryWriter) WriteHeader(code int) {
	if w.status == 0 && code >= 200 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *telemetryWriter) Write(p []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(p)
	w.n += uint64(n)
	return n, err
}

// Keep the underlying net/http transfer fast path when it is available.
func (w *telemetryWriter) ReadFrom(r io.Reader) (int64, error) {
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		if w.status == 0 {
			w.status = http.StatusOK
		}
		n, err := rf.ReadFrom(r)
		w.n += uint64(n)
		return n, err
	}
	return io.Copy(struct{ io.Writer }{w}, r)
}

func (w *telemetryWriter) Flush() {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

func (a *App) observeHTTP(w http.ResponseWriter, r *http.Request, next func(http.ResponseWriter, *http.Request)) {
	// WebSocket upgrades need the original optional writer interfaces;
	// these are intentionally outside these finite HTTP request statistics.
	if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		next(w, r)
		return
	}
	a.telemetry.begin()
	started := time.Now()
	requestID := a.diagnostics.newID(a.started)
	subsystem := diagnosticSubsystem(r.URL.Path, a.configSnapshot().PublicBasePath)
	w.Header().Set("X-Mounvix-Request-ID", requestID)
	tw := &telemetryWriter{ResponseWriter: w}
	var input *telemetryBody
	if r.Body != nil && r.Body != http.NoBody {
		input = &telemetryBody{ReadCloser: r.Body}
		r.Body = input
	}
	defer func() {
		status := tw.status
		if status == 0 {
			status = http.StatusOK
		}
		var in uint64
		if input != nil {
			in = input.n
		}
		out := tw.n
		if r.Method == http.MethodHead {
			out = 0
		}
		now := time.Now()
		duration := now.Sub(started)
		if recovered := recover(); recovered != nil {
			a.telemetry.finish(now, http.StatusInternalServerError, in, out, duration)
			a.diagnostics.record(now, requestID, subsystem, r.Method, http.StatusInternalServerError, duration, in, out)
			panic(recovered)
		}
		a.telemetry.finish(now, status, in, out, duration)
		a.diagnostics.record(now, requestID, subsystem, r.Method, status, duration, in, out)
	}()
	next(tw, r)
}
