package iorollup

import (
	"errors"
	"os"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/sysio"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const pinnedCheckpointName = "host-io-rollup.json"

// Private interface only for deterministic tests; production constructor
// accepts a concrete pinned StateNamespace and no path or external adapter.
type pinnedCheckpointIO interface {
	ReadCheckpoint(string) ([]byte, *volumeguard.StateCheckpoint, error)
	CompareReplaceCheckpoint(string, *volumeguard.StateCheckpoint, []byte) (*volumeguard.StateCheckpoint, error)
}

// PinnedHistory wraps the existing in-memory history and exact persisted
// schema, without exposing legacy ambient-path Persist or a background sampler.
// One trusted exclusive namespace owner controls this adapter for its lifetime.
type PinnedHistory struct {
	history    *History
	io         pinnedCheckpointIO
	stamp      *volumeguard.StateCheckpoint
	lastMinute int64
	generation uint64
}

// OpenPinnedHistory requires an existing valid checkpoint unless the caller
// explicitly requests creation. Creation is no-clobber; a missing observed
// checkpoint or corrupted existing file is never silently initialized.
func OpenPinnedHistory(ns *volumeguard.StateNamespace, now time.Time, create bool) (*PinnedHistory, error) {
	if ns == nil || ns.Verify() != nil {
		return nil, ErrBlocked
	}
	return openPinnedHistory(ns, now, create)
}
func openPinnedHistory(io pinnedCheckpointIO, now time.Time, create bool) (*PinnedHistory, error) {
	if io == nil || now.IsZero() || now.Unix() < 0 {
		return nil, ErrBlocked
	}
	h := &History{}
	h.initialize()
	p := &PinnedHistory{history: h, io: io, lastMinute: -1}
	raw, stamp, e := io.ReadCheckpoint(pinnedCheckpointName)
	if errors.Is(e, os.ErrNotExist) && create {
		return p, nil
	}
	if e != nil || stamp == nil || create {
		return nil, ErrBlocked
	}
	d, e := decodeCheckpoint(raw, now)
	if e != nil {
		return nil, ErrBlocked
	}
	h.data = d
	h.persistence = Saved
	h.lastAttempt = d.LastMinute / DayMinutes
	h.attempted = true
	p.stamp = stamp
	p.lastMinute = d.LastMinute
	p.generation = d.NextGeneration
	// raw baselines/active lifetimes aren't persisted, so restart begins a
	// fresh observation generation instead of bridging unobserved intervals.
	return p, nil
}
func (p *PinnedHistory) Record(at time.Time, boot string, s sysio.IOSnapshot, networkIDs map[string]string) {
	if p != nil && p.history != nil {
		p.history.Record(at, boot, s, networkIDs)
	}
}
func (p *PinnedHistory) Series() []SeriesInfo {
	if p == nil || p.history == nil {
		return nil
	}
	return p.history.Series()
}
func (p *PinnedHistory) Points(gen uint64, window Window, now time.Time) []Point {
	if p == nil || p.history == nil {
		return nil
	}
	return p.history.Points(gen, window, now)
}
func (p *PinnedHistory) Status() Status {
	if p == nil || p.history == nil {
		return Blocked
	}
	return p.history.Status()
}

// Persist is explicit and background-only. Existing generation/schema
// validators and the 15-minute ordinary-write limit are retained. External
// replacement/corruption or namespace loss blocks further persistence; no
// automatic reset, deletion, or retries. Existing volatile sampling can
// continue; missing observations remain unknown.
func (p *PinnedHistory) Persist(now time.Time, force bool) error {
	if p == nil || p.history == nil || p.io == nil {
		return ErrBlocked
	}
	h := p.history
	h.saveMu.Lock()
	defer h.saveMu.Unlock()
	h.mu.Lock()
	if h.blocked {
		h.mu.Unlock()
		return ErrBlocked
	}
	slot := now.Unix() / 60 / DayMinutes
	if now.IsZero() || now.Unix() < 0 || !h.dirty || (!force && h.attempted && slot <= h.lastAttempt) {
		h.mu.Unlock()
		return nil
	}
	d := h.data
	d.Series = append([]series(nil), h.data.Series...)
	revision := h.revision
	h.attempted = true
	h.lastAttempt = slot
	h.mu.Unlock()
	var stamp *volumeguard.StateCheckpoint
	raw, e := encodeCheckpoint(d)
	if e == nil {
		_, e = decodeCheckpoint(raw, now)
	}
	if e == nil && (d.LastMinute <= p.lastMinute || d.NextGeneration < p.generation) {
		e = ErrBlocked
	}
	if e == nil {
		stamp, e = p.io.CompareReplaceCheckpoint(pinnedCheckpointName, p.stamp, raw)
		if stamp == nil && e == nil {
			e = ErrBlocked
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if e != nil {
		h.blocked = true
		h.persistence = Blocked
		return ErrBlocked
	}
	p.stamp = stamp
	p.lastMinute = d.LastMinute
	p.generation = d.NextGeneration
	h.persistence = Saved
	if revision == h.revision {
		h.dirty = false
	}
	return nil
}
