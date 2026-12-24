// Package capacityrollup records bounded local mount capacity gauges.
// It never sums devices, infers zero from missing data or merges observed
// mount lifetimes across gaps, reappearance, boot or process restart.
package capacityrollup

import (
	"math"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
)

const MaxSeries = syscapacity.MaxFilesystems
const DaySlots = 96
const WeekSlots = 168
const DayMinutes = 15
const WeekMinutes = 60
const MaxMountPointBytes = 512

type Window string

const (
	Day  Window = "day"
	Week Window = "week"
)

// MountIdentity is a current kernel observation, not a durable volume UUID.
// A matching identity after an observed gap still receives a new generation.
// Unseen replacement reusing all the same identifiers between samples cannot
// be detected. Capacity changes within an observed lifetime are gauges.
type MountIdentity struct {
	MountID    uint64 `json:"mount_id"`
	Device     string `json:"device"`
	MountPoint string `json:"mount_point"`
	FileSystem string `json:"filesystem"`
}
type Descriptor struct {
	Generation uint64 `json:"generation"`
	BootID     string `json:"boot_id"`
	MountIdentity
	FirstMinute int64 `json:"first_minute"`
	LastMinute  int64 `json:"last_minute"`
}
type SeriesInfo struct {
	Descriptor
	Active bool
}

// Point is the last actual gauge observation in the bucket, with a minimum
// available gauge and number of observed minutes. Available=false means
// unknown/missing; only Available=true can represent genuinely zero bytes.
type Point struct {
	SlotStart, ObservedAt                                    time.Time
	Available                                                bool
	Samples                                                  int
	TotalBytes, FreeBytes, AvailableBytes, MinAvailableBytes uint64
}
type bucket struct {
	Slot       int64  `json:"slot"`
	LastMinute int64  `json:"last_minute"`
	N          int    `json:"n"`
	Total      uint64 `json:"total"`
	Free       uint64 `json:"free"`
	Avail      uint64 `json:"available"`
	MinAvail   uint64 `json:"min_available"`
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
type baseline struct {
	gen    uint64
	minute int64
	at     time.Time
}
type History struct {
	mu                        sync.Mutex
	saveMu                    sync.Mutex
	data                      historyData
	active                    map[MountIdentity]baseline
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
	h.active = make(map[MountIdentity]baseline, MaxSeries)
	if h.persistence == "" {
		h.persistence = Waiting
	}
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
func validDecimal(s string) bool {
	v, e := strconv.ParseUint(s, 10, 32)
	return e == nil && strconv.FormatUint(v, 10) == s
}
func validDevice(s string) bool {
	a, b, ok := strings.Cut(s, ":")
	return ok && validDecimal(a) && validDecimal(b)
}
func validFS(s string) bool {
	switch s {
	case "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat", "msdos", "exfat", "ntfs3":
		return true
	}
	return false
}
func validIdentity(m MountIdentity) bool {
	if m.MountID == 0 || !validDevice(m.Device) || !validFS(m.FileSystem) ||
		len(m.MountPoint) > MaxMountPointBytes || !utf8.ValidString(m.MountPoint) ||
		!strings.HasPrefix(m.MountPoint, "/") || path.Clean(m.MountPoint) != m.MountPoint {
		return false
	}
	for _, r := range m.MountPoint {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func mountOf(f syscapacity.Filesystem) MountIdentity {
	return MountIdentity{f.MountID, f.Device, f.MountPoint, f.FileSystem}
}
func validGauge(f syscapacity.Filesystem) bool {
	return f.TotalBytes > 0 && f.FreeBytes <= f.TotalBytes && f.AvailableBytes <= f.FreeBytes && f.UsedBytes == f.TotalBytes-f.FreeBytes
}

type observation struct {
	mount MountIdentity
	gauge syscapacity.Filesystem
}

// Only individually verified rows from syscapacity. Ambiguous IDs, duplicate
// mount points or device/filesystem aliases and invalid capacity counters
// remain unknown. Omitted rows (including partial snapshots) retire activity.
func observations(s syscapacity.Snapshot) []observation {
	if !s.Available || len(s.Filesystems) > MaxSeries {
		return nil
	}
	ids := map[uint64]int{}
	points := map[string]int{}
	devices := map[string]int{}
	alias := func(m MountIdentity) string { return m.Device + "|" + m.FileSystem }
	for _, f := range s.Filesystems {
		m := mountOf(f)
		ids[m.MountID]++
		if len(m.MountPoint) <= MaxMountPointBytes {
			points[m.MountPoint]++
		}
		if len(m.Device) <= 21 && len(m.FileSystem) <= 16 {
			devices[alias(m)]++
		}
	}
	out := make([]observation, 0, len(s.Filesystems))
	for _, f := range s.Filesystems {
		m := mountOf(f)
		if len(m.Device) > 21 || len(m.FileSystem) > 16 || !validIdentity(m) || !validGauge(f) || ids[m.MountID] != 1 || points[m.MountPoint] != 1 || devices[alias(m)] != 1 {
			continue
		}
		out = append(out, observation{m, f})
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i].mount, out[j].mount
		if a.MountPoint != b.MountPoint {
			return a.MountPoint < b.MountPoint
		}
		return a.MountID < b.MountID
	})
	return out
}
func index(slot int64, size int) int { return int((slot%int64(size) + int64(size)) % int64(size)) }

// Record admits at most one observation per minute. A duplicate cannot add
// a sample, but duplicate disappearance/identity changes retire continuity.
// A valid zero-available gauge is accepted; absence is never recorded as zero.
func (h *History) Record(at time.Time, bootID string, s syscapacity.Snapshot) {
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
	rows := observations(s)
	selected := make(map[MountIdentity]bool, len(rows))
	for _, r := range rows {
		selected[r.mount] = true
	}
	duplicate := minute == h.data.LastMinute
	for m, b := range h.active {
		elapsed := at.Sub(b.at)
		if !selected[m] || elapsed < 0 || (!duplicate && (minute != b.minute+1 || elapsed < time.Second || elapsed > 2*time.Minute)) {
			delete(h.active, m)
		}
	}
	if duplicate {
		return
	}
	h.data.LastMinute = minute
	for _, r := range rows {
		old := h.active[r.mount]
		current := h.find(old.gen)
		if current == nil {
			current = h.allocate(r.mount, minute)
		}
		if current == nil {
			continue
		}
		add(&current.Day[index(minute/DayMinutes, DaySlots)], minute/DayMinutes, minute, r.gauge)
		add(&current.Week[index(minute/WeekMinutes, WeekSlots)], minute/WeekMinutes, minute, r.gauge)
		current.LastMinute = minute
		h.active[r.mount] = baseline{current.Generation, minute, at}
		h.dirty = true
		h.revision++
	}
}
func add(b *bucket, slot, minute int64, f syscapacity.Filesystem) {
	if b.N == 0 || b.Slot != slot {
		*b = bucket{Slot: slot, MinAvail: f.AvailableBytes}
	}
	b.N++
	b.LastMinute = minute
	b.Total = f.TotalBytes
	b.Free = f.FreeBytes
	b.Avail = f.AvailableBytes
	if f.AvailableBytes < b.MinAvail {
		b.MinAvail = f.AvailableBytes
	}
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
func (h *History) allocate(m MountIdentity, minute int64) *series {
	if h.data.NextGeneration >= math.MaxUint64-1 {
		return nil
	}
	active := map[uint64]bool{}
	for _, b := range h.active {
		active[b.gen] = true
	}
	victim := -1
	for i, s := range h.data.Series {
		if active[s.Generation] {
			continue
		}
		if victim < 0 || s.LastMinute < h.data.Series[victim].LastMinute ||
			s.LastMinute == h.data.Series[victim].LastMinute && s.Generation < h.data.Series[victim].Generation {
			victim = i
		}
	}
	if len(h.data.Series) < MaxSeries {
		victim = len(h.data.Series)
		h.data.Series = append(h.data.Series, series{})
	}
	if victim < 0 {
		return nil
	}
	h.data.NextGeneration++
	h.data.Series[victim] = series{Descriptor: Descriptor{Generation: h.data.NextGeneration, BootID: h.boot, MountIdentity: m, FirstMinute: minute, LastMinute: minute}}
	return &h.data.Series[victim]
}

// Series lists bounded retained generations. Active indicates the last
// observation was continuous, not a recency guarantee; compare LastMinute.
func (h *History) Series() []SeriesInfo {
	h.mu.Lock()
	defer h.mu.Unlock()
	active := map[uint64]bool{}
	for _, b := range h.active {
		active[b.gen] = true
	}
	out := make([]SeriesInfo, 0, len(h.data.Series))
	for _, s := range h.data.Series {
		out = append(out, SeriesInfo{s.Descriptor, active[s.Generation]})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].MountPoint != out[j].MountPoint {
			return out[i].MountPoint < out[j].MountPoint
		}
		return out[i].Generation < out[j].Generation
	})
	return out
}

// Points returns one generation's fixed-size history and explicit gaps, with
// no filesystem I/O. Empty buckets are unknown. This is a gauge history;
// samples are not summed or interpolated.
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
	nowMinute := now.Unix() / 60
	last := nowMinute / int64(width)
	first := last - int64(n) + 1
	out := make([]Point, n)
	for i := 0; i < n; i++ {
		slot := first + int64(i)
		b := buckets[index(slot, n)]
		p := Point{SlotStart: time.Unix(slot*int64(width)*60, 0).UTC()}
		if b.N > 0 && b.Slot == slot && b.LastMinute <= nowMinute {
			p.Available = true
			p.Samples = b.N
			p.ObservedAt = time.Unix(b.LastMinute*60, 0).UTC()
			p.TotalBytes = b.Total
			p.FreeBytes = b.Free
			p.AvailableBytes = b.Avail
			p.MinAvailableBytes = b.MinAvail
		}
		out[i] = p
	}
	return out
}
