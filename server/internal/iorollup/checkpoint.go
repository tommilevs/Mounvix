package iorollup

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"os"
	"path/filepath"
	"sort"
	"time"
)

const Version = 1
const maxCheckpointBytes = 768 << 10

type Status string

const (
	Waiting Status = "waiting"
	Saved   Status = "saved"
	Failed  Status = "failed"
	Blocked Status = "blocked"
)

var ErrBlocked = errors.New("IO history checkpoint blocked; original file preserved")

type fileSeries struct {
	Descriptor
	Day  []bucket `json:"day"`
	Week []bucket `json:"week"`
}
type fileData struct {
	Version        int          `json:"version"`
	LastMinute     int64        `json:"last_minute"`
	NextGeneration uint64       `json:"next_generation"`
	Series         []fileSeries `json:"series"`
}
type fingerprint struct {
	Exists bool
	Sum    [32]byte
}

func readFile(p string) ([]byte, fingerprint, error) {
	var zero fingerprint
	fi, e := os.Lstat(p)
	if errors.Is(e, os.ErrNotExist) {
		return nil, zero, nil
	}
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > maxCheckpointBytes {
		return nil, zero, ErrBlocked
	}
	f, e := os.Open(p)
	if e != nil {
		return nil, zero, ErrBlocked
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !actual.Mode().IsRegular() || !os.SameFile(fi, actual) {
		return nil, zero, ErrBlocked
	}
	b, e := io.ReadAll(io.LimitReader(f, maxCheckpointBytes+1))
	if e != nil || len(b) > maxCheckpointBytes {
		return nil, zero, ErrBlocked
	}
	after, e := os.Lstat(p)
	if e != nil || !after.Mode().IsRegular() || !os.SameFile(fi, after) {
		return nil, zero, ErrBlocked
	}
	return b, fingerprint{true, sha256.Sum256(b)}, nil
}

// Open loads a bounded checkpoint for the trusted internal path. A malformed,
// oversized, future-dated, symlink or otherwise unreadable checkpoint is
// preserved and disables writes, while volatile sampling continues.
func Open(p string, now time.Time) *History {
	h := &History{}
	h.initialize()
	if !validStorePath(p) || now.IsZero() || now.Unix() < 0 {
		h.blocked = true
		h.persistence = Blocked
		return h
	}
	absolute, e := filepath.Abs(p)
	if e != nil {
		h.blocked = true
		h.persistence = Blocked
		return h
	}
	h.path = absolute
	raw, fp, e := readFile(absolute)
	if e != nil {
		h.blocked = true
		h.persistence = Blocked
		return h
	}
	h.expected = fp
	if !fp.Exists {
		return h
	}
	d, e := decodeCheckpoint(raw, now)
	if e != nil {
		h.blocked = true
		h.persistence = Blocked
		return h
	}
	h.data = d
	h.persistence = Saved
	h.lastAttempt = d.LastMinute / DayMinutes
	h.attempted = true
	// Raw counters and active lifetimes are deliberately not persisted. A
	// post-restart sample cannot bridge an unobserved interval.
	return h
}
func (h *History) Status() Status {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.persistence == "" {
		return Waiting
	}
	return h.persistence
}

// The caller chooses a trusted internal application directory, never a request path.
func validStorePath(p string) bool {
	return p != "" && filepath.Base(p) != "." && filepath.Base(p) != ".." && filepath.Base(p) != string(filepath.Separator)
}
func finite(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) }
func validateBucket(b bucket, width, size int, s Descriptor, last int64) bool {
	end := last / int64(width)
	return b.N > 0 && b.N <= width && b.Slot >= s.FirstMinute/int64(width) && b.Slot <= s.LastMinute/int64(width) &&
		b.Slot >= end-int64(size)+1 && b.Slot <= end &&
		finite(b.Seconds) && b.Seconds >= float64(b.N) && b.Seconds <= 120*float64(b.N) &&
		finite(b.In) && finite(b.Out) && b.In >= 0 && b.Out >= 0 && b.In <= float64(b.N)*float64(math.MaxUint64) && b.Out <= float64(b.N)*float64(math.MaxUint64)
}
func install(dst []bucket, src []bucket, width int, s Descriptor, last int64) bool {
	if len(src) > len(dst) {
		return false
	}
	for _, b := range src {
		if !validateBucket(b, width, len(dst), s, last) {
			return false
		}
		i := index(b.Slot, len(dst))
		if dst[i].N != 0 {
			return false
		}
		dst[i] = b
	}
	return true
}
func decodeCheckpoint(raw []byte, now time.Time) (historyData, error) {
	bad := errors.New("invalid IO history checkpoint")
	if len(raw) == 0 || len(raw) > maxCheckpointBytes {
		return historyData{}, bad
	}
	var f fileData
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if e := dec.Decode(&f); e != nil {
		return historyData{}, bad
	}
	if e := dec.Decode(new(any)); !errors.Is(e, io.EOF) {
		return historyData{}, bad
	}
	if f.Version != Version || f.LastMinute < 0 || f.LastMinute > now.Unix()/60 || len(f.Series) > MaxSeries || f.NextGeneration == math.MaxUint64 {
		return historyData{}, bad
	}
	d := historyData{LastMinute: f.LastMinute, NextGeneration: f.NextGeneration}
	ids := map[uint64]bool{}
	counts := map[Kind]int{}
	for _, p := range f.Series {
		s := p.Descriptor
		counts[s.Kind]++
		if (s.Kind != Disk && s.Kind != Network) || counts[s.Kind] > MaxSeriesPerKind || s.Generation == 0 || s.Generation > f.NextGeneration || ids[s.Generation] ||
			!validName(s.Name) || !validIdentity(s.Kind, s.Identity) || !validBoot(s.BootID) ||
			s.FirstMinute < 0 || s.LastMinute < s.FirstMinute || s.LastMinute > f.LastMinute || len(p.Week) == 0 {
			return historyData{}, bad
		}
		ids[s.Generation] = true
		current := series{Descriptor: s}
		if !install(current.Day[:], p.Day, DayMinutes, s, f.LastMinute) || !install(current.Week[:], p.Week, WeekMinutes, s, f.LastMinute) {
			return historyData{}, bad
		}
		d.Series = append(d.Series, current)
	}
	return d, nil
}
func retained(src []bucket, width int, last int64) []bucket {
	end := last / int64(width)
	out := make([]bucket, 0, len(src))
	for _, b := range src {
		if b.N > 0 && b.Slot >= end-int64(len(src))+1 && b.Slot <= end {
			out = append(out, b)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}
func encodeCheckpoint(d historyData) ([]byte, error) {
	f := fileData{Version: Version, LastMinute: d.LastMinute, NextGeneration: d.NextGeneration}
	for _, s := range d.Series {
		week := retained(s.Week[:], WeekMinutes, d.LastMinute)
		if len(week) == 0 {
			continue
		}
		f.Series = append(f.Series, fileSeries{Descriptor: s.Descriptor, Day: retained(s.Day[:], DayMinutes, d.LastMinute), Week: week})
	}
	raw, e := json.Marshal(f)
	if e != nil || len(raw) > maxCheckpointBytes {
		return nil, errors.New("IO checkpoint exceeds bound")
	}
	return raw, nil
}
func unchanged(p string, expect fingerprint) bool {
	_, fp, e := readFile(p)
	return e == nil && fp == expect
}
func writeAtomic(p string, raw []byte, expect fingerprint) (fingerprint, error) {
	if !unchanged(p, expect) {
		return expect, ErrBlocked
	}
	dir := filepath.Dir(p)
	f, e := os.CreateTemp(dir, ".io-rollup-*")
	if e != nil {
		return expect, e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if _, e = f.Write(raw); e != nil {
		return expect, e
	}
	if e = f.Sync(); e != nil {
		return expect, e
	}
	if e = f.Close(); e != nil {
		return expect, e
	}
	// Single background owner required. Recheck exact contents immediately
	// before replacing; do not silently overwrite an externally changed file.
	if !unchanged(p, expect) {
		return expect, ErrBlocked
	}
	if !expect.Exists {
		// Atomic create-if-absent avoids a race overwriting a newly-created file.
		if e = os.Link(f.Name(), p); e != nil {
			if errors.Is(e, os.ErrExist) {
				return expect, ErrBlocked
			}
			return expect, e
		}
	} else if e = os.Rename(f.Name(), p); e != nil {
		return expect, e
	}
	if !expect.Exists {
		_ = os.Remove(f.Name())
	}
	fresh := fingerprint{true, sha256.Sum256(raw)}
	if !unchanged(p, fresh) {
		return expect, ErrBlocked
	}
	if d, e := os.Open(dir); e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return fresh, nil
}

// Persist is for a single background scheduler. It attempts no more than one
// ordinary write per 15-minute slot (plus caller-controlled graceful shutdown)
// and serializes writers. Request paths must not call it. If local I/O stalls
// the kernel syscall itself may be uninterruptible; never spawn retries.
func (h *History) Persist(now time.Time, force bool) error {
	h.saveMu.Lock()
	defer h.saveMu.Unlock()
	h.mu.Lock()
	h.initialize()
	if h.blocked {
		h.mu.Unlock()
		return ErrBlocked
	}
	slot := now.Unix() / 60 / DayMinutes
	if now.IsZero() || now.Unix() < 0 || !h.dirty || (!force && h.attempted && slot <= h.lastAttempt) {
		h.mu.Unlock()
		return nil
	}
	if !validStorePath(h.path) {
		h.blocked = true
		h.persistence = Blocked
		h.mu.Unlock()
		return ErrBlocked
	}
	h.attempted = true
	h.lastAttempt = slot
	d := h.data
	d.Series = append([]series(nil), h.data.Series...)
	revision, p, expect := h.revision, h.path, h.expected
	h.mu.Unlock()
	raw, e := encodeCheckpoint(d)
	var fp fingerprint
	if e == nil {
		fp, e = writeAtomic(p, raw, expect)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if e != nil {
		h.persistence = Failed
		if errors.Is(e, ErrBlocked) {
			h.blocked = true
			h.persistence = Blocked
		}
		return e
	}
	h.persistence = Saved
	h.expected = fp
	if revision == h.revision {
		h.dirty = false
	}
	return nil
}
