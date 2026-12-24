package app

import (
	"encoding/json"
	"errors"
	"fmt"
	"github.com/tommilevs/Mounvix/server/internal/sysmetrics"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const hostRollupVersion = 1
const maxHostRollupFile = 128 * 1024
const hostDaySlots = 96
const hostWeekSlots = 168
const hostDaySlotMinutes = 15
const hostWeekSlotMinutes = 60

type hostRollupBucket struct {
	Slot   int64   `json:"slot"`
	N      int     `json:"n"`
	CPU    float64 `json:"cpu_sum"`
	Memory float64 `json:"memory_sum"`
}
type hostRollupFile struct {
	Version    int                             `json:"version"`
	LastMinute int64                           `json:"last_minute"`
	Day        [hostDaySlots]hostRollupBucket  `json:"day"`
	Week       [hostWeekSlots]hostRollupBucket `json:"week"`
}
type hostRollups struct {
	mu             sync.Mutex
	data           hostRollupFile
	dirty, blocked bool
	lastAttempt    int64
	attempted      bool
	state          string
}

func rollupIndex(slot int64, size int) int {
	return int((slot%int64(size) + int64(size)) % int64(size))
}
func rollupValid(b hostRollupBucket, index, size, interval int, lastMinute int64) bool {
	if b.N == 0 {
		return b.CPU == 0 && b.Memory == 0
	}
	if b.N < 0 || b.N > interval || b.Slot < 0 || b.Slot > lastMinute/int64(interval) || rollupIndex(b.Slot, size) != index {
		return false
	}
	max := float64(b.N) * 100
	return !math.IsNaN(b.CPU) && !math.IsNaN(b.Memory) && !math.IsInf(b.CPU, 0) && !math.IsInf(b.Memory, 0) && b.CPU >= 0 && b.CPU <= max && b.Memory >= 0 && b.Memory <= max
}
func validRollupFile(f hostRollupFile, now time.Time) bool {
	if f.Version != hostRollupVersion || f.LastMinute < 0 || f.LastMinute > now.Unix()/60 {
		return false
	}
	for i, b := range f.Day {
		if !rollupValid(b, i, hostDaySlots, hostDaySlotMinutes, f.LastMinute) {
			return false
		}
	}
	for i, b := range f.Week {
		if !rollupValid(b, i, hostWeekSlots, hostWeekSlotMinutes, f.LastMinute) {
			return false
		}
	}
	return true
}
func readHostRollup(path string, now time.Time) (hostRollupFile, error) {
	var d hostRollupFile
	fi, err := os.Lstat(path)
	if err != nil {
		return d, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxHostRollupFile {
		return d, errors.New("invalid history file")
	}
	f, err := os.Open(path)
	if err != nil {
		return d, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxHostRollupFile+1))
	if err != nil || len(b) > maxHostRollupFile {
		return d, errors.New("history read exceeds limit")
	}
	if err := json.Unmarshal(b, &d); err != nil || !validRollupFile(d, now) {
		return hostRollupFile{}, errors.New("invalid history data")
	}
	return d, nil
}

func (h *hostRollups) load(path string, now time.Time) {
	d, err := readHostRollup(path, now)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.data = hostRollupFile{Version: hostRollupVersion, LastMinute: -1}
	h.state = "host_rollup_waiting"
	// Do not silently overwrite an invalid/unreadable existing history file.
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			h.blocked = true
			h.state = "host_rollup_blocked"
		}
		return
	}
	h.data = d
	h.state = "host_rollup_saved"
	h.lastAttempt = d.LastMinute / hostDaySlotMinutes
	h.attempted = true
}
func addRollup(b *hostRollupBucket, slot int64, cpu, mem float64) {
	if b.N == 0 || b.Slot != slot {
		*b = hostRollupBucket{Slot: slot}
	}
	b.N++
	b.CPU += cpu
	b.Memory += mem
}
func (h *hostRollups) record(at time.Time, s sysmetrics.Snapshot) {
	if !hostSampleOK(s) {
		return
	}
	minute := at.Unix() / 60
	if minute < 0 {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.data.Version == 0 {
		h.data = hostRollupFile{Version: hostRollupVersion, LastMinute: -1}
	}
	if minute <= h.data.LastMinute {
		return
	}
	h.data.LastMinute = minute
	day := minute / hostDaySlotMinutes
	week := minute / hostWeekSlotMinutes
	addRollup(&h.data.Day[rollupIndex(day, hostDaySlots)], day, s.CPUPercent, s.Memory.UsedPercent)
	addRollup(&h.data.Week[rollupIndex(week, hostWeekSlots)], week, s.CPUPercent, s.Memory.UsedPercent)
	h.dirty = true
}
func writeHostRollup(path string, data hostRollupFile) error {
	b, err := json.Marshal(data)
	if err != nil || len(b) > maxHostRollupFile {
		return errors.New("history encode exceeds limit")
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".host-rollup-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	// A directory sync is best effort on filesystems that do not support it.
	if dir, err := os.Open(filepath.Dir(path)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return nil
}

// One background owner calls persist; at most one ordinary write per 15-minute
// slot, plus graceful shutdown. No file I/O is performed by the stats handler.
func (h *hostRollups) persist(path string, now time.Time, force bool) {
	slot := now.Unix() / 60 / hostDaySlotMinutes
	h.mu.Lock()
	if h.blocked || !h.dirty || (!force && h.attempted && slot <= h.lastAttempt) {
		h.mu.Unlock()
		return
	}
	d := h.data
	h.attempted = true
	h.lastAttempt = slot
	h.mu.Unlock()
	err := writeHostRollup(path, d)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		h.state = "host_rollup_failed"
		return
	}
	h.state = "host_rollup_saved"
	if h.data.LastMinute == d.LastMinute {
		h.dirty = false
	}
}

type hostRollupPlot struct {
	CPUPoints, MemoryPoints  []hostPlotPoint
	CPULines, MemoryLines    []string
	Observed, Slots, Samples int
}
type hostRollupView struct {
	State     string
	Day, Week hostRollupPlot
}

func longHostPoint(index, total int, percent float64) hostPlotPoint {
	x := (float64(index) + 0.5) * 600 / float64(total)
	return hostPlotPoint{X: fmt.Sprintf("%.1f", x), Y: fmt.Sprintf("%.1f", 100-percent*.95)}
}
func plotRollups(buckets []hostRollupBucket, now time.Time, interval int) hostRollupPlot {
	n := len(buckets)
	v := hostRollupPlot{Slots: n}
	last := now.Unix() / 60 / int64(interval)
	first := last - int64(n) + 1
	count := 0
	for slot := first; slot <= last; slot++ {
		b := buckets[rollupIndex(slot, n)]
		if b.N != 0 && b.Slot == slot {
			count++
		}
	}
	if count == 0 {
		return v
	}
	v.CPUPoints = make([]hostPlotPoint, 0, count)
	v.MemoryPoints = make([]hostPlotPoint, 0, count)
	segment := 0
	flush := func() {
		if len(v.CPUPoints)-segment > 1 {
			v.CPULines = append(v.CPULines, hostLine(v.CPUPoints[segment:]))
			v.MemoryLines = append(v.MemoryLines, hostLine(v.MemoryPoints[segment:]))
		}
		segment = len(v.CPUPoints)
	}
	for slot := first; slot <= last; slot++ {
		b := buckets[rollupIndex(slot, n)]
		if b.N == 0 || b.Slot != slot {
			flush()
			continue
		}
		x := int(slot - first)
		c := longHostPoint(x, n, b.CPU/float64(b.N))
		r := longHostPoint(x, n, b.Memory/float64(b.N))
		v.CPUPoints = append(v.CPUPoints, c)
		v.MemoryPoints = append(v.MemoryPoints, r)
		v.Observed++
		v.Samples += b.N
	}
	flush()
	return v
}
func (h *hostRollups) snapshot(now time.Time) hostRollupView {
	h.mu.Lock()
	d, state := h.data, h.state
	h.mu.Unlock()
	if state == "" {
		state = "host_rollup_waiting"
	}
	return hostRollupView{State: state, Day: plotRollups(d.Day[:], now, hostDaySlotMinutes), Week: plotRollups(d.Week[:], now, hostWeekSlotMinutes)}
}
