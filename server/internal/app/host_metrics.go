package app

import (
	"context"
	"fmt"
	"math"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/iorollup"
	"github.com/tommilevs/Mounvix/server/internal/sysio"
	"github.com/tommilevs/Mounvix/server/internal/sysmetrics"
)

const hostHistoryMinutes = 60
const hostSampleInterval = time.Minute

type hostMetricMinute struct {
	minute   int64
	recorded bool
	valid    bool
	sample   sysmetrics.Snapshot
}

type hostMetrics struct {
	mu       sync.Mutex
	minutes  [hostHistoryMinutes]hostMetricMinute
	rollups  hostRollups
	io       hostIOHistory
	capacity hostCapacityState
	ioLong   atomic.Pointer[iorollup.History]
}

func hostMinuteIndex(minute int64) int {
	return int((minute%hostHistoryMinutes + hostHistoryMinutes) % hostHistoryMinutes)
}

func hostPercentOK(p float64) bool {
	return !math.IsNaN(p) && !math.IsInf(p, 0) && p >= 0 && p <= 100
}

func hostSampleOK(s sysmetrics.Snapshot) bool {
	if !hostPercentOK(s.CPUPercent) || !hostPercentOK(s.Memory.UsedPercent) || s.Memory.TotalBytes == 0 || s.Memory.AvailableBytes > s.Memory.TotalBytes || s.Memory.UsedBytes != s.Memory.TotalBytes-s.Memory.AvailableBytes {
		return false
	}
	for _, v := range s.LoadAverage {
		if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return false
		}
	}
	return true
}

// Store at most one observation per minute, including explicit failed observations.
func (m *hostMetrics) record(at time.Time, s sysmetrics.Snapshot, err error) {
	minute := at.Unix() / 60
	slot := hostMinuteIndex(minute)
	if err != nil || !hostSampleOK(s) {
		s = sysmetrics.Snapshot{}
	}
	valid := s.Memory.TotalBytes != 0
	if valid {
		s.SampledAt = at.UTC()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	// An older sample must not overwrite a newer slot if wall time goes backwards.
	if m.minutes[slot].recorded && m.minutes[slot].minute > minute {
		return
	}
	m.minutes[slot] = hostMetricMinute{minute: minute, recorded: true, valid: valid, sample: s}
}

// The panel never samples procfs or waits for CPU calculation on a request.
func (m *hostMetrics) run(ctx context.Context, dataDir string) {
	path := filepath.Join(dataDir, "host-metrics-rollup.json")
	m.rollups.load(path, time.Now())
	defer func() { m.rollups.persist(path, time.Now(), true) }()
	history := iorollup.Open(filepath.Join(dataDir, "host-io-rollup.json"), time.Now())
	m.ioLong.Store(history)
	defer func() { _ = history.Persist(time.Now(), true) }()
	ticker := time.NewTicker(hostSampleInterval)
	defer ticker.Stop()
	for {
		if ctx.Err() != nil {
			return
		}
		s, err := sysmetrics.Collect(ctx, "/proc", 250*time.Millisecond)
		if ctx.Err() != nil {
			return
		}
		at := time.Now()
		m.record(at, s, err)
		if err == nil {
			m.rollups.record(at, s)
		}
		m.rollups.persist(path, at, false)
		if ctx.Err() != nil {
			return
		}
		sample, ok := readHostIOSample(ctx,
			func() sysio.IOSnapshot { return sysio.ReadIO("/proc", "/sys") },
			iorollup.NetworkIDs, iorollup.CurrentBootID, time.Now)
		if !ok {
			return
		}
		// Both views consume the same counter observation. Long history also
		// requires verified observed interface identity, never just a name.
		m.io.record(sample.at, sample.snapshot)
		history.Record(sample.at, sample.boot, sample.snapshot, sample.networkIDs)
		_ = history.Persist(sample.at, false)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

type hostPlotPoint struct {
	X, Y string
}

type hostMetricView struct {
	State                   string
	At                      string
	CPU, Memory, Load       string
	CPULines, MemoryLines   []string
	CPUPoints, MemoryPoints []hostPlotPoint
	Observed                int
}

func hostPlot(x int, percent float64) hostPlotPoint {
	return hostPlotPoint{X: fmt.Sprintf("%d", x*10+5), Y: fmt.Sprintf("%.1f", 100-percent*.95)}
}

func hostLine(points []hostPlotPoint) string {
	if len(points) == 0 {
		return ""
	}
	n := len(points) - 1
	for _, p := range points {
		n += len(p.X) + 1 + len(p.Y)
	}
	var line strings.Builder
	line.Grow(n)
	for i, p := range points {
		if i > 0 {
			line.WriteByte(' ')
		}
		line.WriteString(p.X)
		line.WriteByte(',')
		line.WriteString(p.Y)
	}
	return line.String()
}

// Select the newest recorded observation before checking wall-clock freshness.
// A later sample (even an unsuccessful one) must not make an older gauge
// appear current when the clock moves backwards. The ring is never mutated.
func newestRecordedHostMinute(minutes *[hostHistoryMinutes]hostMetricMinute) hostMetricMinute {
	var latest hostMetricMinute
	for _, p := range minutes {
		if p.recorded && (!latest.recorded || p.minute > latest.minute) {
			latest = p
		}
	}
	return latest
}

func (m *hostMetrics) snapshot(now time.Time) hostMetricView {
	m.mu.Lock()
	minutes := m.minutes
	m.mu.Unlock()
	v := hostMetricView{State: "host_waiting", CPU: "—", Memory: "—", Load: "—", At: "—"}
	last := now.Unix() / 60
	first := last - hostHistoryMinutes + 1
	latest := newestRecordedHostMinute(&minutes)
	var cpu, mem []hostPlotPoint
	flush := func() {
		if len(cpu) > 1 {
			v.CPULines = append(v.CPULines, hostLine(cpu))
			v.MemoryLines = append(v.MemoryLines, hostLine(mem))
		}
		cpu = nil
		mem = nil
	}
	for minute := first; minute <= last; minute++ {
		p := minutes[hostMinuteIndex(minute)]
		if !p.recorded || p.minute != minute {
			flush()
			continue
		}
		if !p.valid || p.sample.SampledAt.After(now) {
			flush()
			continue
		}
		v.Observed++
		x := int(minute - first)
		c := hostPlot(x, p.sample.CPUPercent)
		r := hostPlot(x, p.sample.Memory.UsedPercent)
		cpu = append(cpu, c)
		mem = append(mem, r)
		v.CPUPoints = append(v.CPUPoints, c)
		v.MemoryPoints = append(v.MemoryPoints, r)
	}
	flush()
	if !latest.recorded || latest.minute < first {
		return v
	}
	if latest.minute > last || last-latest.minute > 1 {
		v.State = "host_stale"
		return v
	}
	if !latest.valid || !hostSampleOK(latest.sample) {
		v.State = "host_unavailable"
		return v
	}
	s := latest.sample
	if now.Before(s.SampledAt) || now.Sub(s.SampledAt) > 2*hostSampleInterval {
		v.State = "host_stale"
		return v
	}
	v.State = "host_available"
	v.At = s.SampledAt.Format("2006-01-02 15:04:05 UTC")
	v.CPU = fmt.Sprintf("%.1f%%", s.CPUPercent)
	v.Memory = fmt.Sprintf("%.1f%% · %.1f / %.1f MiB", s.Memory.UsedPercent, float64(s.Memory.UsedBytes)/(1<<20), float64(s.Memory.TotalBytes)/(1<<20))
	v.Load = fmt.Sprintf("%.2f / %.2f / %.2f", s.LoadAverage[0], s.LoadAverage[1], s.LoadAverage[2])
	return v
}
