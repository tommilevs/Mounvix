package app

import (
	"fmt"
	"math"
	"sort"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/sysio"
)

type hostIORate struct{ In, Out float64 }
type hostIORateSet struct {
	Rates              map[string]hostIORate
	Available, Partial bool
}
type hostIOMinute struct {
	minute        int64
	recorded      bool
	disk, network hostIORateSet
}
type hostIOHistory struct {
	mu         sync.Mutex
	previous   sysio.IOSnapshot
	previousAt time.Time
	minutes    [hostHistoryMinutes]hostIOMinute
}

// Rates are based on elapsed time between real samples, not the configured tick.
// Missing sources, reset counters, replaced block IDs, and large gaps require a new baseline.
func ioRates(before, after sysio.IOCounterSet, elapsed time.Duration) hostIORateSet {
	v := hostIORateSet{Available: after.Available, Partial: after.Partial}
	if !before.Available || !after.Available || elapsed < time.Second || elapsed > 2*hostSampleInterval {
		return v
	}
	v.Rates = make(map[string]hostIORate, len(after.Counters))
	for name, c := range after.Counters {
		b, ok := before.Counters[name]
		if !ok || b.Identity != c.Identity || c.InBytes < b.InBytes || c.OutBytes < b.OutBytes {
			continue
		}
		v.Rates[name] = hostIORate{In: float64(c.InBytes-b.InBytes) / elapsed.Seconds(), Out: float64(c.OutBytes-b.OutBytes) / elapsed.Seconds()}
	}
	return v
}
func (h *hostIOHistory) record(at time.Time, s sysio.IOSnapshot) {
	h.mu.Lock()
	defer h.mu.Unlock()
	minute := at.Unix() / 60
	index := hostMinuteIndex(minute)
	elapsed := at.Sub(h.previousAt)
	disk := ioRates(h.previous.Disk, s.Disk, elapsed)
	network := ioRates(h.previous.Network, s.Network, elapsed)
	h.previous = s
	h.previousAt = at
	if h.minutes[index].recorded && h.minutes[index].minute > minute {
		return
	}
	h.minutes[index] = hostIOMinute{minute: minute, recorded: true, disk: disk, network: network}
}

type hostIORow struct {
	Name, In, Out string
	Selected      bool
}
type hostIOSetView struct {
	State, Selected, Max string
	Rows                 []hostIORow
	Partial              bool
	Observed             int
	InLines, OutLines    []string
	InPoints, OutPoints  []hostPlotPoint
}
type hostIOView struct{ Disk, Network hostIOSetView }

func ioScale(r hostIORate, network bool) hostIORate {
	if network {
		return hostIORate{r.In * 8 / 1e6, r.Out * 8 / 1e6}
	}
	return hostIORate{r.In / (1 << 20), r.Out / (1 << 20)}
}

func hostIOSetSnapshot(minutes [hostHistoryMinutes]hostIOMinute, now time.Time, network bool, requested string) hostIOSetView {
	v := hostIOSetView{State: "host_waiting", Max: "—"}
	last := now.Unix() / 60
	first := last - hostHistoryMinutes + 1
	latestAt := int64(0)
	hadSample := false
	var latest hostIORateSet
	// Prefer last observed selectable devices; stale current values are never presented as live.
	var selectable map[string]hostIORate
	read := func(p hostIOMinute) hostIORateSet {
		if network {
			return p.network
		}
		return p.disk
	}
	for minute := first; minute <= last; minute++ {
		p := minutes[hostMinuteIndex(minute)]
		if !p.recorded || p.minute != minute {
			continue
		}
		hadSample = true
		latestAt = minute
		latest = read(p)
		if len(latest.Rates) > 0 {
			selectable = latest.Rates
		}
	}
	if hadSample {
		if last-latestAt > 1 {
			v.State = "host_stale"
		} else if !latest.Available {
			v.State = "host_unavailable"
		} else if len(latest.Rates) > 0 {
			v.State = "host_available"
		}
		v.Partial = latest.Partial
	}
	// Prefer present names; after a missing/reset sample allow viewing past history.
	if len(latest.Rates) > 0 && v.State == "host_available" {
		selectable = latest.Rates
	}
	keys := make([]string, 0, len(selectable))
	for name := range selectable {
		keys = append(keys, name)
	}
	sort.Strings(keys)
	if _, ok := selectable[requested]; ok {
		v.Selected = requested
	}
	if v.Selected == "" {
		best := -1.0
		for _, name := range keys {
			r := selectable[name]
			if r.In+r.Out > best {
				best = r.In + r.Out
				v.Selected = name
			}
		}
	}
	for _, name := range keys {
		row := hostIORow{Name: name, In: "—", Out: "—", Selected: name == v.Selected}
		if r, ok := latest.Rates[name]; ok && v.State == "host_available" {
			r = ioScale(r, network)
			row.In = fmt.Sprintf("%.2f", r.In)
			row.Out = fmt.Sprintf("%.2f", r.Out)
		}
		v.Rows = append(v.Rows, row)
	}
	if v.Selected == "" {
		return v
	}
	max := 0.0
	for minute := first; minute <= last; minute++ {
		p := minutes[hostMinuteIndex(minute)]
		if !p.recorded || p.minute != minute {
			continue
		}
		if r, ok := read(p).Rates[v.Selected]; ok {
			r = ioScale(r, network)
			max = math.Max(max, math.Max(r.In, r.Out))
			v.Observed++
		}
	}
	if v.Observed == 0 {
		return v
	}
	v.Max = fmt.Sprintf("%.2f", max)
	if max == 0 {
		max = 1
	}
	v.InPoints = make([]hostPlotPoint, 0, v.Observed)
	v.OutPoints = make([]hostPlotPoint, 0, v.Observed)
	segment := 0
	flush := func() {
		if len(v.InPoints)-segment > 1 {
			v.InLines = append(v.InLines, hostLine(v.InPoints[segment:]))
			v.OutLines = append(v.OutLines, hostLine(v.OutPoints[segment:]))
		}
		segment = len(v.InPoints)
	}
	for minute := first; minute <= last; minute++ {
		p := minutes[hostMinuteIndex(minute)]
		if !p.recorded || p.minute != minute {
			flush()
			continue
		}
		r, ok := read(p).Rates[v.Selected]
		if !ok {
			flush()
			continue
		}
		r = ioScale(r, network)
		x := int(minute - first)
		a := hostPlot(x, 100*r.In/max)
		b := hostPlot(x, 100*r.Out/max)
		v.InPoints = append(v.InPoints, a)
		v.OutPoints = append(v.OutPoints, b)
	}
	flush()
	return v
}
func (h *hostIOHistory) snapshot(now time.Time, disk, network string) hostIOView {
	h.mu.Lock()
	minutes := h.minutes
	h.mu.Unlock()
	return hostIOView{Disk: hostIOSetSnapshot(minutes, now, false, disk), Network: hostIOSetSnapshot(minutes, now, true, network)}
}
