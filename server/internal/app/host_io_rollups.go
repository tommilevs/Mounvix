package app

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/iorollup"
	"github.com/tommilevs/Mounvix/server/internal/sysio"
)

type hostIOSample struct {
	at         time.Time
	boot       string
	snapshot   sysio.IOSnapshot
	networkIDs map[string]string
}

// One background counter read shared by the existing short view and the
// long rollups. Bracket it with bounded kernel interface metadata; failure or
// a changed ifindex is unknown for the long history.
func readHostIOSample(ctx context.Context, read func() sysio.IOSnapshot, ids func() map[string]string, boot func() string, clock func() time.Time) (hostIOSample, bool) {
	if ctx.Err() != nil {
		return hostIOSample{}, false
	}
	before := ids()
	if ctx.Err() != nil {
		return hostIOSample{}, false
	}
	snapshot := read()
	at := clock()
	if ctx.Err() != nil {
		return hostIOSample{}, false
	}
	after := ids()
	epoch := boot()
	if ctx.Err() != nil {
		return hostIOSample{}, false
	}
	return hostIOSample{at: at, boot: epoch, snapshot: snapshot, networkIDs: iorollup.StableNetworkIDs(before, after)}, true
}

type hostIOLongOption struct {
	Value, Name, Identity, Last string
	Selected                    bool
}
type hostIOLongChart struct {
	Title, Unit, Start, InLabel, OutLabel, Max, Seconds string
	Slots, Observed, Samples                            int
	InLines, OutLines                                   []string
	InPoints, OutPoints                                 []hostPlotPoint
}
type hostIOLongSet struct {
	State, Selected, Name, Identity, Last string
	Options                               []hostIOLongOption
	Day, Week                             hostIOLongChart
}
type hostIOLongView struct {
	State         string
	Disk, Network hostIOLongSet
}

func ioLongPersistence(status iorollup.Status) string {
	switch status {
	case iorollup.Saved:
		return "host_rollup_saved"
	case iorollup.Failed:
		return "host_rollup_failed"
	case iorollup.Blocked:
		return "host_rollup_blocked"
	default:
		return "host_rollup_waiting"
	}
}
func ioLongRecent(s iorollup.SeriesInfo, now time.Time) bool {
	age := now.Unix()/60 - s.LastMinute
	return s.Active && age >= 0 && age <= 1
}
func ioLongTimestamp(minute int64) string {
	return time.Unix(minute*60, 0).UTC().Format("2006-01-02 15:04 UTC")
}
func ioLongRetained(s iorollup.SeriesInfo, now time.Time) bool {
	// Match the retained hourly ring window, not a future or expired sample.
	last := now.Unix() / 60
	return s.LastMinute <= last && s.LastMinute/iorollup.WeekMinutes >= last/iorollup.WeekMinutes-iorollup.WeekSlots+1
}
func ioLongSelection(list []iorollup.SeriesInfo, kind iorollup.Kind, preferred, request string, now time.Time) ([]iorollup.SeriesInfo, iorollup.SeriesInfo, bool) {
	candidates := make([]iorollup.SeriesInfo, 0, iorollup.MaxSeriesPerKind)
	for _, s := range list {
		if s.Kind == kind && ioLongRetained(s, now) {
			candidates = append(candidates, s)
		}
	}
	if len(candidates) == 0 {
		return candidates, iorollup.SeriesInfo{}, false
	}
	// A request may only name a retained generation of the requested kind.
	// Never display the raw query string or use it as an identity/path.
	if len(request) > 0 && len(request) <= 20 {
		gen, err := strconv.ParseUint(request, 10, 64)
		if err == nil && strconv.FormatUint(gen, 10) == request {
			for _, s := range candidates {
				if s.Generation == gen {
					return candidates, s, true
				}
			}
		}
	}
	rank := func(s iorollup.SeriesInfo) int {
		n := 0
		if s.Name == preferred {
			n += 2
		}
		if ioLongRecent(s, now) {
			n++
		}
		return n
	}
	best := candidates[0]
	for _, s := range candidates[1:] {
		if rank(s) > rank(best) || rank(s) == rank(best) && (s.LastMinute > best.LastMinute ||
			s.LastMinute == best.LastMinute && s.Generation > best.Generation) {
			best = s
		}
	}
	return candidates, best, true
}

func ioLongChart(kind iorollup.Kind, window iorollup.Window, points []iorollup.Point) hostIOLongChart {
	v := hostIOLongChart{Title: "host_rollup_day", Unit: "host_io_disk", Start: "−24h", InLabel: "host_io_read", OutLabel: "host_io_write", Slots: iorollup.DaySlots, Max: "—", Seconds: "0"}
	if window == iorollup.Week {
		v.Title = "host_rollup_week"
		v.Start = "−7d"
		v.Slots = iorollup.WeekSlots
	}
	network := kind == iorollup.Network
	if network {
		v.Unit = "host_io_network"
		v.InLabel = "host_io_rx"
		v.OutLabel = "host_io_tx"
	}
	if len(points) != v.Slots {
		return v
	}
	usable := func(p iorollup.Point) bool {
		return p.Available && p.Samples > 0 && p.ObservedSeconds > 0 && !math.IsNaN(p.ObservedSeconds) && !math.IsInf(p.ObservedSeconds, 0) &&
			!math.IsNaN(p.InBytesPerSec) && !math.IsInf(p.InBytesPerSec, 0) && p.InBytesPerSec >= 0 && p.InBytesPerSec <= float64(math.MaxUint64) &&
			!math.IsNaN(p.OutBytesPerSec) && !math.IsInf(p.OutBytesPerSec, 0) && p.OutBytesPerSec >= 0 && p.OutBytesPerSec <= float64(math.MaxUint64)
	}
	max, seconds := 0.0, 0.0
	for _, p := range points {
		if !usable(p) {
			continue
		}
		r := ioScale(hostIORate{p.InBytesPerSec, p.OutBytesPerSec}, network)
		max = math.Max(max, math.Max(r.In, r.Out))
		v.Observed++
		v.Samples += p.Samples
		seconds += p.ObservedSeconds
	}
	if v.Observed == 0 {
		return v
	}
	v.Max = fmt.Sprintf("%.2f", max)
	v.Seconds = fmt.Sprintf("%.0f", seconds)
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
	for i, p := range points {
		if !usable(p) {
			flush()
			continue
		}
		r := ioScale(hostIORate{p.InBytesPerSec, p.OutBytesPerSec}, network)
		a := longHostPoint(i, v.Slots, 100*r.In/max)
		b := longHostPoint(i, v.Slots, 100*r.Out/max)
		v.InPoints = append(v.InPoints, a)
		v.OutPoints = append(v.OutPoints, b)
	}
	flush()
	return v
}
func hostIOLongSetSnapshot(history *iorollup.History, list []iorollup.SeriesInfo, kind iorollup.Kind, preferred, requested string, now time.Time) hostIOLongSet {
	v := hostIOLongSet{State: "host_waiting", Last: "—", Day: ioLongChart(kind, iorollup.Day, nil), Week: ioLongChart(kind, iorollup.Week, nil)}
	if history == nil {
		return v
	}
	choices, selected, ok := ioLongSelection(list, kind, preferred, requested, now)
	if !ok {
		return v
	}
	v.Selected = strconv.FormatUint(selected.Generation, 10)
	v.Name = selected.Name
	v.Identity = selected.Identity
	v.Last = ioLongTimestamp(selected.LastMinute)
	v.State = "host_io_rollup_past"
	if ioLongRecent(selected, now) {
		v.State = "host_io_rollup_current"
	}
	for _, s := range choices {
		v.Options = append(v.Options, hostIOLongOption{Value: strconv.FormatUint(s.Generation, 10), Name: s.Name, Identity: s.Identity, Last: ioLongTimestamp(s.LastMinute), Selected: s.Generation == selected.Generation})
	}
	v.Day = ioLongChart(kind, iorollup.Day, history.Points(selected.Generation, iorollup.Day, now))
	v.Week = ioLongChart(kind, iorollup.Week, history.Points(selected.Generation, iorollup.Week, now))
	// A generation can be evicted by the bounded sampler between listing and
	// chart lookup. Never substitute data from another generation.
	if v.Day.Observed == 0 && v.Week.Observed == 0 {
		v.State = "host_unavailable"
	}
	return v
}
func hostIOLongSnapshot(history *iorollup.History, now time.Time, preferredDisk, preferredNetwork, requestedDisk, requestedNetwork string) hostIOLongView {
	state := "host_rollup_waiting"
	var list []iorollup.SeriesInfo
	if history != nil {
		state = ioLongPersistence(history.Status())
		list = history.Series()
	}
	return hostIOLongView{State: state,
		Disk:    hostIOLongSetSnapshot(history, list, iorollup.Disk, preferredDisk, requestedDisk, now),
		Network: hostIOLongSetSnapshot(history, list, iorollup.Network, preferredNetwork, requestedNetwork, now)}
}
