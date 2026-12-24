package app

import (
	"fmt"
	"strconv"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/capacityrollup"
)

type hostCapacityLongPoint struct {
	At                              string
	Total, Free, Avail, Min         uint64
	Samples                         int
	FreePoint, AvailPoint, MinPoint hostPlotPoint
}
type hostCapacityLongChart struct {
	Title, Start, Max               string
	Slots, Observed, Samples        int
	FreeLines, AvailLines, MinLines []string
	Points                          []hostCapacityLongPoint
}
type hostCapacityLongView struct {
	State, Persistence, Selected, Name, Identity, Last string
	Options                                            []hostIOLongOption
	Day, Week                                          hostCapacityLongChart
}

func capacityLongChart(window capacityrollup.Window, points []capacityrollup.Point) hostCapacityLongChart {
	v := hostCapacityLongChart{Title: "host_rollup_day", Start: "-24h", Max: "--", Slots: capacityrollup.DaySlots}
	if window == capacityrollup.Week {
		v.Title = "host_rollup_week"
		v.Start = "-7d"
		v.Slots = capacityrollup.WeekSlots
	}
	if len(points) != v.Slots {
		return v
	}
	usable := func(p capacityrollup.Point) bool {
		return p.Available && p.Samples > 0 && p.TotalBytes > 0 && p.FreeBytes <= p.TotalBytes && p.AvailableBytes <= p.FreeBytes && p.MinAvailableBytes <= p.AvailableBytes
	}
	var max uint64
	for _, p := range points {
		if usable(p) {
			if p.TotalBytes > max {
				max = p.TotalBytes
			}
			v.Observed++
			v.Samples += p.Samples
		}
	}
	if max == 0 {
		return v
	}
	v.Max = capacityGiB(max)
	v.Points = make([]hostCapacityLongPoint, 0, v.Observed)
	// These segment buffers are reused after each gap; hostLine's returned
	// string owns its contents, so reuse cannot mutate previously emitted lines.
	free := make([]hostPlotPoint, 0, v.Observed)
	avail := make([]hostPlotPoint, 0, v.Observed)
	min := make([]hostPlotPoint, 0, v.Observed)
	flush := func() {
		if len(free) > 1 {
			v.FreeLines = append(v.FreeLines, hostLine(free))
			v.AvailLines = append(v.AvailLines, hostLine(avail))
			v.MinLines = append(v.MinLines, hostLine(min))
		}
		free = free[:0]
		avail = avail[:0]
		min = min[:0]
	}
	for i, p := range points {
		if !usable(p) {
			flush()
			continue
		}
		coord := func(n uint64) hostPlotPoint { return longHostPoint(i, v.Slots, 100*float64(n)/float64(max)) }
		f, a, m := coord(p.FreeBytes), coord(p.AvailableBytes), coord(p.MinAvailableBytes)
		free = append(free, f)
		avail = append(avail, a)
		min = append(min, m)
		v.Points = append(v.Points, hostCapacityLongPoint{At: p.ObservedAt.UTC().Format("2006-01-02 15:04 UTC"), Total: p.TotalBytes, Free: p.FreeBytes, Avail: p.AvailableBytes, Min: p.MinAvailableBytes, Samples: p.Samples, FreePoint: f, AvailPoint: a, MinPoint: m})
	}
	flush()
	return v
}
func (h *hostCapacityState) longSnapshot(now time.Time, requested string) hostCapacityLongView {
	if h.disabled {
		v := hostCapacityLongSnapshot(nil, now, "")
		v.State, v.Persistence = "host_capacity_disabled", "host_capacity_disabled"
		return v
	}
	return hostCapacityLongSnapshot(h.history.Load(), now, requested)
}

func hostCapacityLongSnapshot(history *capacityrollup.History, now time.Time, requested string) hostCapacityLongView {
	v := hostCapacityLongView{State: "host_waiting", Persistence: "host_rollup_waiting", Last: "--", Day: capacityLongChart(capacityrollup.Day, nil), Week: capacityLongChart(capacityrollup.Week, nil)}
	if history == nil {
		return v
	}
	switch history.Status() {
	case capacityrollup.Saved:
		v.Persistence = "host_rollup_saved"
	case capacityrollup.Failed:
		v.Persistence = "host_rollup_failed"
	case capacityrollup.Blocked:
		v.Persistence = "host_rollup_blocked"
	}
	last := now.Unix() / 60
	recent := func(s capacityrollup.SeriesInfo) bool {
		return s.Active && last-s.LastMinute <= 1 && last >= s.LastMinute
	}
	var chosen capacityrollup.SeriesInfo
	var exact uint64
	if len(requested) > 0 && len(requested) <= 20 {
		n, e := strconv.ParseUint(requested, 10, 64)
		if e == nil && strconv.FormatUint(n, 10) == requested {
			exact = n
		}
	}
	candidates := make([]capacityrollup.SeriesInfo, 0, capacityrollup.MaxSeries)
	for _, s := range history.Series() {
		if s.LastMinute > last || s.LastMinute/capacityrollup.WeekMinutes < last/capacityrollup.WeekMinutes-capacityrollup.WeekSlots+1 {
			continue
		}
		candidates = append(candidates, s)
		if chosen.Generation == 0 || s.Generation == exact || chosen.Generation != exact && (recent(s) && !recent(chosen) || recent(s) == recent(chosen) && (s.LastMinute > chosen.LastMinute || s.LastMinute == chosen.LastMinute && s.Generation > chosen.Generation)) {
			chosen = s
		}
	}
	if chosen.Generation == 0 {
		return v
	}
	identity := func(s capacityrollup.SeriesInfo) string {
		return fmt.Sprintf("%s / %s / mount %d", s.FileSystem, s.Device, s.MountID)
	}
	v.Selected = strconv.FormatUint(chosen.Generation, 10)
	v.Name = chosen.MountPoint
	v.Identity = identity(chosen)
	v.Last = ioLongTimestamp(chosen.LastMinute)
	v.State = "host_io_rollup_past"
	if recent(chosen) {
		v.State = "host_io_rollup_current"
	}
	for _, s := range candidates {
		v.Options = append(v.Options, hostIOLongOption{Value: strconv.FormatUint(s.Generation, 10), Name: s.MountPoint, Identity: identity(s), Last: ioLongTimestamp(s.LastMinute), Selected: s.Generation == chosen.Generation})
	}
	v.Day = capacityLongChart(capacityrollup.Day, history.Points(chosen.Generation, capacityrollup.Day, now))
	v.Week = capacityLongChart(capacityrollup.Week, history.Points(chosen.Generation, capacityrollup.Week, now))
	if v.Day.Observed == 0 && v.Week.Observed == 0 {
		v.State = "host_unavailable"
	}
	return v
}
