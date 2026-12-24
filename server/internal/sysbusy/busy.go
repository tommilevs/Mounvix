// Package sysbusy estimates local logical block-device activity from the
// kernel diskstats io_ticks counter. It does not sum overlapping partitions,
// logical and physical devices, or infer utilization from throughput.
package sysbusy

import (
	"context"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"
)

const maxDiskstatsBytes = 128 << 10
const maxDiskstatsRows = 512
const MaxCounters = 128
const MinInterval = time.Second
const MaxInterval = 2 * time.Minute

// Counter is the kernel-reported cumulative milliseconds doing I/O. It is
// not an operation latency, queue depth, nor a guarantee of saturation.
type Counter struct {
	Device     string // decimal major:minor
	Name       string
	BusyMillis uint64
}

type Snapshot struct {
	At                 time.Time // in-process monotonic sample time where available
	Counters           map[string]Counter
	Available, Partial bool
}

// MountRef must be supplied by a verified local mount sampler (e.g.
// syscapacity). IDs are current mount namespace observations, not durable
// UUIDs. Discard baselines when the mount is missing, unavailable or changed;
// never persist rates across reboot or an interrupted observation interval.
type MountRef struct {
	MountID                        uint64
	Device, MountPoint, FileSystem string
}

type State string

const (
	Valid           State = "valid"
	Unavailable     State = "unavailable"
	MountUnknown    State = "mount_unknown"
	MountChanged    State = "mount_changed"
	CounterMissing  State = "counter_missing"
	DeviceChanged   State = "device_changed"
	CounterReset    State = "counter_reset"
	IntervalInvalid State = "interval_invalid"
	DeltaInvalid    State = "delta_invalid"
)

type Estimate struct {
	Available bool
	State     State
	Percent   float64 // meaningful only if Available
}

// Read is a bounded procfs-only observation. Schedule it off request paths;
// unsupported platforms report unavailable.
func Read(ctx context.Context) Snapshot {
	if ctx == nil || ctx.Err() != nil {
		return Snapshot{}
	}
	return readPlatform(ctx)
}

type dev struct{ major, minor uint32 }

func (d dev) key() string {
	return strconv.FormatUint(uint64(d.major), 10) + ":" + strconv.FormatUint(uint64(d.minor), 10)
}
func parseDev(a, b string) (dev, bool) {
	maj, e1 := strconv.ParseUint(a, 10, 32)
	min, e2 := strconv.ParseUint(b, 10, 32)
	d := dev{uint32(maj), uint32(min)}
	return d, e1 == nil && e2 == nil
}
func deviceKey(s string) bool {
	a, b, ok := strings.Cut(s, ":")
	if !ok {
		return false
	}
	d, ok := parseDev(a, b)
	return ok && d.key() == s
}
func deviceName(s string) bool {
	if len(s) == 0 || len(s) > 64 || s == "." || s == ".." {
		return false
	}
	for _, r := range s {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '.' || r == '-' || r == '_' || r == '!' || r == ':') {
			return false
		}
	}
	return true
}

func parseDiskstats(b []byte, at time.Time) Snapshot {
	if at.IsZero() || len(b) == 0 || len(b) > maxDiskstatsBytes || b[len(b)-1] != '\n' {
		return Snapshot{}
	}
	lines := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	if len(lines) > maxDiskstatsRows {
		return Snapshot{}
	}
	counters := map[dev]Counter{}
	// Track identities even for truncated/invalid rows, so a duplicate with
	// one valid row cannot be treated as trustworthy. Old kernels exposing
	// short partition rows cannot supply busy time; omit those devices.
	seenD := map[dev]bool{}
	invalidD := map[dev]bool{}
	seenN := map[string]dev{}
	invalidN := map[string]bool{}
	partial := false
	for _, line := range lines {
		f := strings.Fields(line)
		if len(f) < 3 {
			partial = true
			continue
		}
		d, ok := parseDev(f[0], f[1])
		name := f[2]
		if !ok {
			partial = true
			continue
		}
		if !deviceName(name) {
			partial = true
			seenD[d] = true
			invalidD[d] = true
			delete(counters, d)
			continue
		}
		if seenD[d] {
			partial = true
			invalidD[d] = true
			delete(counters, d)
		}
		seenD[d] = true
		if old, ok := seenN[name]; ok {
			partial = true
			invalidN[name] = true
			invalidD[old] = true
			delete(counters, old)
		} else {
			seenN[name] = d
		}
		if invalidD[d] || invalidN[name] {
			continue
		}
		if len(f) < 14 {
			partial = true
			invalidD[d] = true
			continue
		}
		// Mandatory standard 11 I/O statistics follow major, minor and name.
		// io_ticks is the tenth of those stats (column 13, index 12).
		ticks, err := strconv.ParseUint(f[12], 10, 64)
		if err != nil {
			partial = true
			invalidD[d] = true
			continue
		}
		counters[d] = Counter{Device: d.key(), Name: name, BusyMillis: ticks}
	}
	keys := make([]dev, 0, len(counters))
	for d := range counters {
		keys = append(keys, d)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.major != b.major {
			return a.major < b.major
		}
		return a.minor < b.minor
	})
	if len(keys) > MaxCounters {
		partial = true
		keys = keys[:MaxCounters]
	}
	out := make(map[string]Counter, len(keys))
	for _, d := range keys {
		c := counters[d]
		out[c.Device] = c
	}
	return Snapshot{At: at, Counters: out, Available: true, Partial: partial}
}

func validMount(m MountRef) bool {
	return m.MountID != 0 && deviceKey(m.Device) && m.FileSystem != "" && strings.HasPrefix(m.MountPoint, "/") && path.Clean(m.MountPoint) == m.MountPoint
}

// Between maps one specific observed filesystem mount to its exact block
// device; no fallback to another disk/parent and no aggregate utilization.
// Counter deltas outside the elapsed interval are unknown rather than
// clamped. Linux io_ticks accounting (including kernel changes around 5.0)
// and virtual/parallel devices can underreport actual pressure, so this is a
// passive activity estimate, not physical-disk saturation.
func Between(before, after Snapshot, oldMount, newMount MountRef) Estimate {
	fail := func(s State) Estimate { return Estimate{State: s} }
	if !before.Available || !after.Available {
		return fail(Unavailable)
	}
	if !validMount(oldMount) || !validMount(newMount) {
		return fail(MountUnknown)
	}
	if oldMount != newMount {
		return fail(MountChanged)
	}
	elapsed := after.At.Sub(before.At)
	if before.At.IsZero() || after.At.IsZero() || elapsed < MinInterval || elapsed > MaxInterval {
		return fail(IntervalInvalid)
	}
	old, ok1 := before.Counters[oldMount.Device]
	cur, ok2 := after.Counters[newMount.Device]
	if !ok1 || !ok2 {
		return fail(CounterMissing)
	}
	if old.Device != oldMount.Device || cur.Device != newMount.Device || !deviceName(old.Name) || old.Name != cur.Name {
		return fail(DeviceChanged)
	}
	if cur.BusyMillis < old.BusyMillis {
		return fail(CounterReset)
	}
	delta := cur.BusyMillis - old.BusyMillis
	// Check integer milliseconds first to avoid overflow when converting to
	// time.Duration. Nanosecond interval may include a fractional millisecond.
	if delta > uint64(elapsed/time.Millisecond) {
		return fail(DeltaInvalid)
	}
	percent := 100 * float64(delta) * float64(time.Millisecond) / float64(elapsed)
	return Estimate{Available: true, State: Valid, Percent: percent}
}
