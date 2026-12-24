package app

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const httpHistoryLimit = 256 << 10

type httpHistoryBucket struct {
	Slot int64
	N    int
	C    telemetryCounts
}
type httpHistoryFile struct {
	Version    int
	LastMinute int64
	Day        [hostDaySlots]httpHistoryBucket
	Week       [hostWeekSlots]httpHistoryBucket
}
type httpHistory struct {
	mu                                 sync.Mutex
	data                               httpHistoryFile
	dirty, blocked, attempted, hasFile bool
	lastAttempt                        int64
	digest                             [32]byte
	state                              string
}

func validHTTPCounts(c telemetryCounts) bool {
	if c.Requests > 1_000_000_000_000 || c.ClientErrors > c.Requests || c.ServerErrors > c.Requests-c.ClientErrors {
		return false
	}
	var n uint64
	for _, v := range c.Latency {
		if v > c.Requests-n {
			return false
		}
		n += v
	}
	return n == c.Requests && (c.Requests > 0 || (c.InBytes == 0 && c.OutBytes == 0))
}
func mergeHTTPCounts(a, b telemetryCounts) (telemetryCounts, bool) {
	vals := []*uint64{&a.Requests, &a.ClientErrors, &a.ServerErrors, &a.InBytes, &a.OutBytes}
	other := []uint64{b.Requests, b.ClientErrors, b.ServerErrors, b.InBytes, b.OutBytes}
	for i, v := range vals {
		if other[i] > math.MaxUint64-*v {
			return telemetryCounts{}, false
		}
		*v += other[i]
	}
	for i, v := range b.Latency {
		if v > math.MaxUint64-a.Latency[i] {
			return telemetryCounts{}, false
		}
		a.Latency[i] += v
	}
	return a, true
}
func validHTTPHistory(d httpHistoryFile, now time.Time) bool {
	if d.Version != 1 || d.LastMinute < 0 || d.LastMinute >= now.Unix()/60 {
		return false
	}
	for _, set := range []struct {
		b        []httpHistoryBucket
		interval int
	}{{d.Day[:], 15}, {d.Week[:], 60}} {
		for i, b := range set.b {
			if b.N == 0 {
				if b.C != (telemetryCounts{}) {
					return false
				}
				continue
			}
			if b.N < 0 || b.N > set.interval || b.Slot < 0 || b.Slot > d.LastMinute/int64(set.interval) || rollupIndex(b.Slot, len(set.b)) != i || !validHTTPCounts(b.C) {
				return false
			}
		}
	}
	return true
}
func readHTTPHistory(p string) ([]byte, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > httpHistoryLimit {
		return nil, errors.New("invalid HTTP history file")
	}
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !os.SameFile(st, fi) {
		return nil, errors.New("history identity changed")
	}
	b, err := io.ReadAll(io.LimitReader(f, httpHistoryLimit+1))
	if err != nil || len(b) > httpHistoryLimit {
		return nil, errors.New("history exceeds limit")
	}
	return b, nil
}
func (h *httpHistory) load(p string, now time.Time) {
	b, err := readHTTPHistory(p)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.data = httpHistoryFile{Version: 1, LastMinute: -1}
	h.state = "host_rollup_waiting"
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	var d httpHistoryFile
	if err != nil || json.Unmarshal(b, &d) != nil || !validHTTPHistory(d, now) {
		h.blocked = true
		h.state = "host_rollup_blocked"
		return
	}
	h.data = d
	h.digest = sha256.Sum256(b)
	h.hasFile = true
	h.state = "host_rollup_saved"
	h.attempted = true
	h.lastAttempt = d.LastMinute / 15
}
func nextHTTPBucket(old httpHistoryBucket, slot int64, c telemetryCounts) (httpHistoryBucket, bool) {
	if old.N == 0 || old.Slot != slot {
		old = httpHistoryBucket{Slot: slot}
	}
	merged, ok := mergeHTTPCounts(old.C, c)
	if !ok {
		return httpHistoryBucket{}, false
	}
	old.N++
	old.C = merged
	return old, true
}

// Copy the existing request minute ring only in the background. Include zero
// requests only in full minutes of this known-running process. Do not invent
// missing intervals on restart or after a sampling delay beyond the ring.
func (m *serverTelemetry) collectHistory(started, now time.Time) {
	if started.IsZero() || now.Before(started) {
		return
	}
	m.mu.Lock()
	mins := m.minutes
	m.mu.Unlock()
	h := &m.history
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.data.Version == 0 {
		h.data = httpHistoryFile{Version: 1, LastMinute: -1}
	}
	first := started.Unix()/60 + 1
	last := now.Unix()/60 - 1
	if first < last-telemetryMinutes+1 {
		first = last - telemetryMinutes + 1
	}
	if first <= h.data.LastMinute {
		first = h.data.LastMinute + 1
	}
	for minute := first; minute <= last; minute++ {
		if minute < 0 {
			continue
		}
		h.data.LastMinute = minute
		h.dirty = true
		mslot := mins[rollupIndex(minute, telemetryMinutes)]
		var c telemetryCounts
		if mslot.Valid && mslot.Minute == minute {
			c = mslot.Counts
		}
		if !validHTTPCounts(c) {
			continue
		}
		ds, ws := minute/15, minute/60
		di, wi := rollupIndex(ds, hostDaySlots), rollupIndex(ws, hostWeekSlots)
		d, ok := nextHTTPBucket(h.data.Day[di], ds, c)
		w, wok := nextHTTPBucket(h.data.Week[wi], ws, c)
		if ok && wok && d.N <= 15 && w.N <= 60 {
			h.data.Day[di] = d
			h.data.Week[wi] = w
		}
	}
}
func writeHTTPHistory(p string, d httpHistoryFile) ([32]byte, error) {
	var zero [32]byte
	b, err := json.Marshal(d)
	if err != nil || len(b) > httpHistoryLimit {
		return zero, errors.New("history encode exceeds limit")
	}
	f, err := os.CreateTemp(filepath.Dir(p), ".http-history-*")
	if err != nil {
		return zero, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, err = f.Write(b); err != nil {
		return zero, err
	}
	if err = f.Sync(); err != nil {
		return zero, err
	}
	if err = f.Close(); err != nil {
		return zero, err
	}
	if err = os.Rename(f.Name(), p); err != nil {
		return zero, err
	}
	if dir, err := os.Open(filepath.Dir(p)); err == nil {
		_ = dir.Sync()
		_ = dir.Close()
	}
	return sha256.Sum256(b), nil
}
func (h *httpHistory) persist(p string, now time.Time, force bool) {
	slot := now.Unix() / 60 / 15
	h.mu.Lock()
	if h.blocked || !h.dirty || (!force && h.attempted && slot <= h.lastAttempt) {
		h.mu.Unlock()
		return
	}
	d, expected, exists := h.data, h.digest, h.hasFile
	h.attempted = true
	h.lastAttempt = slot
	h.mu.Unlock()
	// The application owns this private file. Preserve unrelated external
	// replacement or corruption rather than overwrite it.
	previous, err := readHTTPHistory(p)
	if (exists && (err != nil || sha256.Sum256(previous) != expected)) || (!exists && !errors.Is(err, os.ErrNotExist)) {
		h.mu.Lock()
		h.blocked = true
		h.state = "host_rollup_blocked"
		h.mu.Unlock()
		return
	}
	digest, err := writeHTTPHistory(p, d)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		h.state = "host_rollup_failed"
		return
	}
	h.digest = digest
	h.hasFile = true
	h.state = "host_rollup_saved"
	if h.data.LastMinute == d.LastMinute {
		h.dirty = false
	}
}
func (m *serverTelemetry) runHistory(ctx context.Context, dataDir string, started time.Time) {
	p := filepath.Join(dataDir, "http-history-rollup.json")
	m.history.load(p, time.Now())
	tick := time.NewTicker(time.Minute)
	defer tick.Stop()
	defer func() { now := time.Now(); m.collectHistory(started, now); m.history.persist(p, now, true) }()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			m.collectHistory(started, now)
			m.history.persist(p, now, false)
		}
	}
}

type httpHistoryPlot struct {
	Observed, Minutes          int
	Requests, Errors           uint64
	P95, Max                   string
	RequestPoints, ErrorPoints []hostPlotPoint
	RequestLines, ErrorLines   []string
}
type httpHistoryView struct {
	State     string
	Day, Week httpHistoryPlot
}

func plotHTTPHistory(b []httpHistoryBucket, interval int, now time.Time) httpHistoryPlot {
	v := httpHistoryPlot{Max: "—", P95: "—"}
	last := now.Unix() / 60 / int64(interval)
	first := last - int64(len(b)) + 1
	var total telemetryCounts
	max := 0.0
	for slot := first; slot <= last; slot++ {
		x := b[rollupIndex(slot, len(b))]
		if x.N == 0 || x.Slot != slot {
			continue
		}
		v.Observed++
		v.Minutes += x.N
		max = math.Max(max, float64(x.C.Requests)/float64(x.N))
		x.C.InBytes, x.C.OutBytes = 0, 0 // Summarize only displayed counts/histogram.
		if d, ok := mergeHTTPCounts(total, x.C); ok {
			total = d
		}
	}
	if v.Observed == 0 {
		return v
	}
	v.Requests = total.Requests
	v.Errors = total.ServerErrors
	v.P95 = percentileBound(total, 95)
	v.Max = fmt.Sprintf("%.2f", max)
	if max == 0 {
		max = 1
	}
	v.RequestPoints = make([]hostPlotPoint, 0, v.Observed)
	v.ErrorPoints = make([]hostPlotPoint, 0, v.Observed)
	segment := 0
	flush := func() {
		if len(v.RequestPoints)-segment > 1 {
			v.RequestLines = append(v.RequestLines, hostLine(v.RequestPoints[segment:]))
			v.ErrorLines = append(v.ErrorLines, hostLine(v.ErrorPoints[segment:]))
		}
		segment = len(v.RequestPoints)
	}
	for slot := first; slot <= last; slot++ {
		x := b[rollupIndex(slot, len(b))]
		if x.N == 0 || x.Slot != slot {
			flush()
			continue
		}
		i := int(slot - first)
		a := longHostPoint(i, len(b), 100*float64(x.C.Requests)/float64(x.N)/max)
		e := longHostPoint(i, len(b), 100*float64(x.C.ServerErrors)/float64(x.N)/max)
		v.RequestPoints = append(v.RequestPoints, a)
		v.ErrorPoints = append(v.ErrorPoints, e)
	}
	flush()
	return v
}
func (h *httpHistory) snapshot(now time.Time) httpHistoryView {
	h.mu.Lock()
	d, state := h.data, h.state
	h.mu.Unlock()
	if state == "" {
		state = "host_rollup_waiting"
	}
	return httpHistoryView{State: state, Day: plotHTTPHistory(d.Day[:], 15, now), Week: plotHTTPHistory(d.Week[:], 60, now)}
}
