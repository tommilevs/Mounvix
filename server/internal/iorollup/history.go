// Package iorollup records fixed-size histories of observed byte rates.
// Series are separate per device/interface, boot and observation generation.
// Missing history is unknown, never an inferred zero or a sum of devices.
package iorollup

import (
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/sysio"
)

const MaxSeriesPerKind = 8
const MaxSeries = 2 * MaxSeriesPerKind
const DaySlots = 96
const WeekSlots = 168
const DayMinutes = 15
const WeekMinutes = 60
const MaxInputCounters = 128

type Kind string

const (
	Disk    Kind = "disk"
	Network Kind = "network"
)

type Window string

const (
	Day  Window = "day"
	Week Window = "week"
)

// Descriptor.Generation distinguishes lifetimes, even if a kernel name and
// device identity repeat. A new boot, reset, observed absence, missed minute
// or process restart starts a new generation (first valid interval).
// Kernel major:minor and network ifindex are observation identities, not
// persistent hardware IDs; unseen replacement between samples is unknowable.
type Descriptor struct {
	Generation  uint64 `json:"generation"`
	Kind        Kind   `json:"kind"`
	Name        string `json:"name"`
	Identity    string `json:"identity"`
	BootID      string `json:"boot_id"`
	FirstMinute int64  `json:"first_minute"`
	LastMinute  int64  `json:"last_minute"`
}
type SeriesInfo struct {
	Descriptor
	Active bool
}
type Point struct {
	SlotStart                     time.Time
	Available                     bool
	Samples                       int
	ObservedSeconds               float64
	InBytesPerSec, OutBytesPerSec float64
}

// A bucket stores actual observed byte deltas and elapsed seconds, yielding
// an elapsed-weighted average rather than averaging rates with unequal
// durations. Samples are attributed to their ending wall-clock minute;
// this is not an exact byte ledger for wall-clock intervals.
type bucket struct {
	Slot    int64   `json:"slot"`
	N       int     `json:"n"`
	Seconds float64 `json:"seconds"`
	In      float64 `json:"in"`
	Out     float64 `json:"out"`
}
type series struct {
	Descriptor
	Day  [DaySlots]bucket
	Week [WeekSlots]bucket
}
type historyData struct {
	LastMinute     int64
	NextGeneration uint64
	Series         []series
}
type key struct {
	kind Kind
	name string
}
type candidate struct {
	key      key
	identity string
	in, out  uint64
}
type baseline struct {
	candidate
	at, seenAt      time.Time
	minute          int64
	seenIn, seenOut uint64
	generation      uint64
}

type History struct {
	mu                        sync.Mutex
	saveMu                    sync.Mutex
	data                      historyData
	active                    map[key]baseline
	boot                      string
	initialized               bool
	path                      string
	persistence               Status
	expected                  fingerprint
	dirty, blocked, attempted bool
	lastAttempt               int64
	revision                  uint64
}

func (h *History) initialize() {
	if h.initialized {
		return
	}
	h.initialized = true
	h.data.LastMinute = -1
	h.active = make(map[key]baseline, MaxSeries)
	if h.persistence == "" {
		h.persistence = Waiting
	}
}

func validName(s string) bool {
	if len(s) == 0 || len(s) > 32 || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '.' || r == '-' || r == '_' || r == ':') {
			return false
		}
	}
	return true
}
func validBoot(s string) bool {
	if len(s) != 36 || s == "00000000-0000-0000-0000-000000000000" {
		return false
	}
	for i, r := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if r != '-' {
				return false
			}
			continue
		}
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}
func validDecimal(s string, bits int, nonzero bool) bool {
	v, e := strconv.ParseUint(s, 10, bits)
	return e == nil && (!nonzero || v > 0) && strconv.FormatUint(v, 10) == s
}
func validIdentity(kind Kind, id string) bool {
	a, b, ok := strings.Cut(id, ":")
	if !ok {
		return false
	}
	switch kind {
	case Disk:
		return validDecimal(a, 32, false) && validDecimal(b, 32, false)
	case Network:
		return a == "ifindex" && validDecimal(b, 32, true)
	}
	return false
}
func index(slot int64, size int) int { return int((slot%int64(size) + int64(size)) % int64(size)) }

func (h *History) choose(kind Kind, s sysio.IOCounterSet, networkIDs map[string]string) []candidate {
	if !s.Available || len(s.Counters) > MaxInputCounters || kind == Network && len(networkIDs) > MaxInputCounters {
		return nil
	}
	candidates := make([]candidate, 0, len(s.Counters))
	counts := map[string]int{}
	for name, c := range s.Counters {
		if !validName(name) {
			continue
		}
		identity := c.Identity
		if kind == Network {
			// sysio currently reports name-only network identity. Require a
			// separately observed stable ifindex; do not pretend a name identifies
			// an interface lifetime.
			identity = networkIDs[name]
		}
		if !validIdentity(kind, identity) {
			continue
		}
		counts[identity]++
		candidates = append(candidates, candidate{key{kind, name}, identity, c.InBytes, c.OutBytes})
	}
	filtered := candidates[:0]
	for _, c := range candidates {
		if counts[c.identity] == 1 {
			filtered = append(filtered, c)
		}
	}
	candidates = filtered
	// Prefer already observed active names, then stable name ordering.
	sort.Slice(candidates, func(i, j int) bool {
		a, b := candidates[i], candidates[j]
		x, xok := h.active[a.key]
		y, yok := h.active[b.key]
		xok = xok && x.identity == a.identity
		yok = yok && y.identity == b.identity
		if xok != yok {
			return xok
		}
		return a.key.name < b.key.name
	})
	if len(candidates) > MaxSeriesPerKind {
		candidates = candidates[:MaxSeriesPerKind]
	}
	return candidates
}
func fresh(c candidate, at time.Time, minute int64, gen uint64) baseline {
	return baseline{candidate: c, at: at, seenAt: at, minute: minute, seenIn: c.in, seenOut: c.out, generation: gen}
}
func changed(b baseline, c candidate, at time.Time) bool {
	return b.identity != c.identity || c.in < b.seenIn || c.out < b.seenOut || at.Before(b.seenAt)
}

// Record admits at most one interval per wall-clock minute, with actual
// monotonic elapsed time (1s..120s) and consecutive accepted minute numbers.
// Unknown boot identity disables sampling; missing or changed observed
// identities retire the current baseline. On duplicates, no bucket is
// incremented, but a reset/disappearance still invalidates continuity.
func (h *History) Record(at time.Time, bootID string, s sysio.IOSnapshot, networkIDs map[string]string) {
	if at.IsZero() || at.Unix() < 0 {
		return
	}
	minute := at.Unix() / 60
	h.mu.Lock()
	defer h.mu.Unlock()
	h.initialize()
	if minute < h.data.LastMinute {
		clear(h.active)
		return
	}
	if !validBoot(bootID) || h.boot != bootID {
		clear(h.active)
		h.boot = ""
		if validBoot(bootID) {
			h.boot = bootID
		}
	}
	if h.boot == "" {
		if minute > h.data.LastMinute {
			h.data.LastMinute = minute
		}
		return
	}
	chosen := append(h.choose(Disk, s.Disk, networkIDs), h.choose(Network, s.Network, networkIDs)...)
	selected := make(map[key]candidate, len(chosen))
	for _, c := range chosen {
		selected[c.key] = c
	}
	// Remove missing/invalid identities before allocating slots.
	for k, b := range h.active {
		c, ok := selected[k]
		if !ok || changed(b, c, at) {
			delete(h.active, k)
		}
	}
	if minute == h.data.LastMinute {
		for _, c := range chosen {
			if b, ok := h.active[c.key]; ok {
				b.seenIn, b.seenOut, b.seenAt = c.in, c.out, at
				h.active[c.key] = b
			}
		}
		return
	}
	h.data.LastMinute = minute
	for _, c := range chosen {
		old, ok := h.active[c.key]
		elapsed := at.Sub(old.at)
		if !ok || minute != old.minute+1 || elapsed < time.Second || elapsed > 2*time.Minute {
			h.active[c.key] = fresh(c, at, minute, 0)
			continue
		}
		gen := old.generation
		cur := h.find(gen)
		if cur == nil {
			cur = h.allocate(c, minute)
			if cur == nil {
				h.active[c.key] = fresh(c, at, minute, 0)
				continue
			}
			gen = cur.Generation
		}
		sec := elapsed.Seconds()
		in, out := float64(c.in-old.in), float64(c.out-old.out)
		add(&cur.Day[index(minute/DayMinutes, DaySlots)], minute/DayMinutes, sec, in, out)
		add(&cur.Week[index(minute/WeekMinutes, WeekSlots)], minute/WeekMinutes, sec, in, out)
		cur.LastMinute = minute
		h.active[c.key] = fresh(c, at, minute, gen)
		h.dirty = true
		h.revision++
	}
}
func add(b *bucket, slot int64, seconds, in, out float64) {
	if b.N == 0 || b.Slot != slot {
		*b = bucket{Slot: slot}
	}
	b.N++
	b.Seconds += seconds
	b.In += in
	b.Out += out
}
func (h *History) find(gen uint64) *series {
	if gen == 0 {
		return nil
	}
	for i := range h.data.Series {
		if h.data.Series[i].Generation == gen {
			return &h.data.Series[i]
		}
	}
	return nil
}
func (h *History) allocate(c candidate, minute int64) *series {
	if h.data.NextGeneration >= math.MaxUint64-1 {
		return nil
	}
	active := map[uint64]bool{}
	for _, b := range h.active {
		if b.generation != 0 {
			active[b.generation] = true
		}
	}
	count := 0
	victim := -1
	for i, s := range h.data.Series {
		if s.Kind != c.key.kind {
			continue
		}
		count++
		if active[s.Generation] {
			continue
		}
		if victim < 0 || s.LastMinute < h.data.Series[victim].LastMinute ||
			s.LastMinute == h.data.Series[victim].LastMinute && s.Generation < h.data.Series[victim].Generation {
			victim = i
		}
	}
	if count < MaxSeriesPerKind {
		if len(h.data.Series) >= MaxSeries {
			return nil
		}
		victim = len(h.data.Series)
		h.data.Series = append(h.data.Series, series{})
	}
	if victim < 0 {
		return nil
	}
	h.data.NextGeneration++
	h.data.Series[victim] = series{Descriptor: Descriptor{Generation: h.data.NextGeneration, Kind: c.key.kind, Name: c.key.name, Identity: c.identity, BootID: h.boot, FirstMinute: minute, LastMinute: minute}}
	return &h.data.Series[victim]
}

// Series lists bounded retained generations; active means a live baseline for
// that generation exists, not that wall clock recency was checked by a UI.
func (h *History) Series() []SeriesInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	active := map[uint64]bool{}
	for _, b := range h.active {
		active[b.generation] = true
	}
	out := make([]SeriesInfo, 0, len(h.data.Series))
	for _, s := range h.data.Series {
		out = append(out, SeriesInfo{s.Descriptor, active[s.Generation]})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Generation < out[j].Generation
	})
	return out
}

// Points returns one generation's fixed-size history and explicit gaps.
// No request-time I/O and no interpolation or aggregation across identities.
func (h *History) Points(gen uint64, window Window, now time.Time) []Point {
	if now.IsZero() || now.Unix() < 0 {
		return nil
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.find(gen)
	if s == nil {
		return nil
	}
	switch window {
	case Day:
		return points(s.Day[:], DayMinutes, now)
	case Week:
		return points(s.Week[:], WeekMinutes, now)
	}
	return nil
}
func points(buckets []bucket, width int, now time.Time) []Point {
	n := len(buckets)
	last := now.Unix() / 60 / int64(width)
	first := last - int64(n) + 1
	out := make([]Point, n)
	for i := 0; i < n; i++ {
		slot := first + int64(i)
		b := buckets[index(slot, n)]
		p := Point{SlotStart: time.Unix(slot*int64(width)*60, 0).UTC()}
		if b.N > 0 && b.Slot == slot && b.Seconds > 0 {
			p.Available = true
			p.Samples = b.N
			p.ObservedSeconds = b.Seconds
			p.InBytesPerSec = b.In / b.Seconds
			p.OutBytesPerSec = b.Out / b.Seconds
		}
		out[i] = p
	}
	return out
}

// StableNetworkIDs retains only explicit ifindex identities observed on both
// sides of a counter read. Missing/changed IDs are omitted, not converted
// into name-based identities.
func StableNetworkIDs(before, after map[string]string) map[string]string {
	result := map[string]string{}
	if len(before) > MaxInputCounters || len(after) > MaxInputCounters {
		return result
	}
	countBefore, countAfter := map[string]int{}, map[string]int{}
	for _, id := range before {
		countBefore[id]++
	}
	for _, id := range after {
		countAfter[id]++
	}
	for name, id := range before {
		if validName(name) && validIdentity(Network, id) && after[name] == id && countBefore[id] == 1 && countAfter[id] == 1 {
			result[name] = id
		}
	}
	return result
}

// CurrentBootID and NetworkIDs read bounded fixed kernel metadata. Obtain
// network IDs before/after sysio.ReadIO and pass StableNetworkIDs to Record.
// Unavailable metadata produces empty identity observations.
func CurrentBootID() string         { return platformBootID() }
func NetworkIDs() map[string]string { return platformNetworkIDs() }
