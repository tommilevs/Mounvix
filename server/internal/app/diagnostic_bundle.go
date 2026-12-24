package app

import (
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/diagnosticbundle"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
)

type supportBundle = diagnosticbundle.Snapshot

func supportCounts(c telemetryCounts) diagnosticbundle.Counts {
	return diagnosticbundle.Counts{Requests: c.Requests, ClientErrors: c.ClientErrors, ServerErrors: c.ServerErrors, InBytes: c.InBytes, OutBytes: c.OutBytes}
}
func (m *serverTelemetry) supportHTTP(now time.Time) diagnosticbundle.HTTP {
	m.mu.Lock()
	total, active, bins := m.total, m.active, m.minutes
	m.mu.Unlock()
	out := diagnosticbundle.HTTP{Total: supportCounts(total), Active: active, Latency: total.Latency}
	first := now.Unix()/60 - int64(diagnosticbundle.Minutes-1)
	for _, b := range bins {
		i := b.Minute - first
		if b.Valid && i >= 0 && i < int64(len(out.History)) {
			out.History[i] = diagnosticbundle.Minute{Observed: true, Counts: supportCounts(b.Counts)}
		}
	}
	return out
}
func (d *requestDiagnostics) supportCounts() diagnosticbundle.Diagnostics {
	d.mu.Lock()
	defer d.mu.Unlock()
	out := diagnosticbundle.Diagnostics{Retained: uint64(d.count), Overwritten: d.overwritten}
	for i := 0; i < d.count && i < diagnosticCapacity; i++ {
		switch d.entries[(d.next-1-i+diagnosticCapacity)%diagnosticCapacity].Code {
		case "http_4xx":
			out.HTTP4xx++
		case "http_5xx":
			out.HTTP5xx++
		case "slow_request":
			out.Slow++
		case "mutation":
			out.Mutation++
		default:
			out.Other++
		}
	}
	return out
}

// Latest observation is chosen before validity checks, so a failed newer
// sample cannot cause an earlier successful value to appear current.
func (m *hostMetrics) supportHost(now time.Time) diagnosticbundle.Host {
	m.mu.Lock()
	bins := m.minutes
	m.mu.Unlock()
	latest := newestRecordedHostMinute(&bins)
	last := now.Unix() / 60
	if !latest.recorded {
		return diagnosticbundle.Host{State: diagnosticbundle.Waiting}
	}
	if latest.minute > last || last-latest.minute > 1 {
		return diagnosticbundle.Host{State: diagnosticbundle.Stale}
	}
	s := latest.sample
	if !latest.valid || !hostSampleOK(s) {
		return diagnosticbundle.Host{State: diagnosticbundle.Unavailable}
	}
	if now.Before(s.SampledAt) || now.Sub(s.SampledAt) > 2*hostSampleInterval {
		return diagnosticbundle.Host{State: diagnosticbundle.Stale}
	}
	return diagnosticbundle.Host{State: diagnosticbundle.Available, Current: &diagnosticbundle.HostGauge{CPUPercent: s.CPUPercent, MemoryPercent: s.Memory.UsedPercent, MemoryTotalBytes: s.Memory.TotalBytes, MemoryAvailableBytes: s.Memory.AvailableBytes, LoadAverage: s.LoadAverage}}
}
func (h *hostCapacityState) supportCapacity(now time.Time) diagnosticbundle.Capacity {
	if h.disabled {
		return diagnosticbundle.Capacity{State: diagnosticbundle.Unavailable}
	}
	h.mu.Lock()
	at, s := h.at, h.sample
	h.mu.Unlock()
	v := diagnosticbundle.Capacity{State: diagnosticbundle.Waiting, Partial: s.Partial}
	if at.IsZero() {
		return v
	}
	if now.Before(at) || now.Sub(at) > 2*hostCapacityInterval {
		v.State = diagnosticbundle.Stale
		return v
	}
	v.State = diagnosticbundle.Unavailable
	if !s.Available {
		return v
	}
	var n uint64
	min := 100.0
	rows := s.Filesystems
	if len(rows) > syscapacity.MaxFilesystems {
		rows = rows[:syscapacity.MaxFilesystems]
		v.Partial = true
	}
	for _, f := range rows {
		if f.MountPoint == "" || f.FileSystem == "" || f.TotalBytes == 0 || f.FreeBytes > f.TotalBytes || f.AvailableBytes > f.FreeBytes || f.UsedBytes != f.TotalBytes-f.FreeBytes {
			v.Partial = true
			continue
		}
		n++
		min = math.Min(min, 100*float64(f.AvailableBytes)/float64(f.TotalBytes))
	}
	if n > 0 {
		v.State = diagnosticbundle.Available
		v.Current = &diagnosticbundle.CapacityGauge{ObservedFilesystems: n, LowestAvailablePercent: min}
	}
	return v
}
func supportIOSet(s hostIORateSet, fresh bool, present bool) diagnosticbundle.IO {
	v := diagnosticbundle.IO{State: diagnosticbundle.Waiting, Partial: s.Partial}
	if !present {
		return v
	}
	if !fresh {
		v.State = diagnosticbundle.Stale
		return v
	}
	if !s.Available {
		v.State = diagnosticbundle.Unavailable
		return v
	}
	var g diagnosticbundle.IOGauge
	for _, r := range s.Rates {
		if math.IsNaN(r.In) || math.IsNaN(r.Out) || math.IsInf(r.In, 0) || math.IsInf(r.Out, 0) || r.In < 0 || r.Out < 0 {
			v.Partial = true
			continue
		}
		g.ObservedSources++
		g.MaxInBytesPerSecond = math.Max(g.MaxInBytesPerSecond, r.In)
		g.MaxOutBytesPerSecond = math.Max(g.MaxOutBytesPerSecond, r.Out)
	}
	if g.ObservedSources > 0 {
		v.State = diagnosticbundle.Available
		v.Current = &g
	}
	return v
}
func (h *hostIOHistory) supportIO(now time.Time) (diagnosticbundle.IO, diagnosticbundle.IO) {
	h.mu.Lock()
	bins, at := h.minutes, h.previousAt
	h.mu.Unlock()
	var latest hostIOMinute
	last := now.Unix() / 60
	for _, p := range bins {
		if p.recorded && p.minute <= last && (!latest.recorded || p.minute > latest.minute) {
			latest = p
		}
	}
	fresh := latest.recorded && last-latest.minute <= 1 && !now.Before(at) && now.Sub(at) <= 2*hostSampleInterval
	return supportIOSet(latest.disk, fresh, latest.recorded), supportIOSet(latest.network, fresh, latest.recorded)
}
func supportCheckpoint(status string) diagnosticbundle.State {
	switch status {
	case "saved", "host_rollup_saved":
		return diagnosticbundle.Saved
	case "failed", "host_rollup_failed":
		return diagnosticbundle.Failed
	case "blocked", "host_rollup_blocked":
		return diagnosticbundle.Blocked
	default:
		return diagnosticbundle.Waiting
	}
}
func (a *App) supportBundle(now time.Time) supportBundle {
	v := supportBundle{HTTP: a.telemetry.supportHTTP(now), Diagnostics: a.diagnostics.supportCounts(), Host: a.hostMetrics.supportHost(now), Capacity: a.hostMetrics.capacity.supportCapacity(now)}
	v.Disk, v.Network = a.hostMetrics.io.supportIO(now)
	v.Jobs = a.supportJobDiagnostics(now)
	a.hostMetrics.rollups.mu.Lock()
	state := a.hostMetrics.rollups.state
	a.hostMetrics.rollups.mu.Unlock()
	v.Checkpoints.Host = supportCheckpoint(state)
	if h := a.hostMetrics.ioLong.Load(); h != nil {
		v.Checkpoints.IO = supportCheckpoint(string(h.Status()))
	}
	if a.hostMetrics.capacity.disabled {
		v.Checkpoints.Capacity = diagnosticbundle.Unavailable
	} else if h := a.hostMetrics.capacity.history.Load(); h != nil {
		v.Checkpoints.Capacity = supportCheckpoint(string(h.Status()))
	}
	return v
}
func (a *App) handleDiagnosticBundle(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	u, ok := a.cookieUser(r)
	if !ok {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !u.IsAdmin() {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	if r.URL.RawQuery != "" {
		http.Error(w, "unexpected diagnostic bundle query", http.StatusBadRequest)
		return
	}
	b, e := diagnosticbundle.Encode(a.supportBundle(time.Now()))
	if e != nil {
		http.Error(w, "unable to build diagnostic bundle", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename=mounvix-diagnostic-bundle.json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}
