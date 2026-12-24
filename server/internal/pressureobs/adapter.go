// Package pressureobs adapts passive, bounded metric observations to the
// pressure admission gate. It performs no filesystem/network I/O, creates no
// goroutines, and never infers a storage target or refreshes stale measurements.
package pressureobs

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/pressure"
	"github.com/tommilevs/Mounvix/server/internal/sysbusy"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
	"github.com/tommilevs/Mounvix/server/internal/sysmetrics"
)

type Policy struct {
	HostMaxAge, TargetMaxAge, CapacityMaxAge, BusyMaxAge time.Duration
	WANMaxAge, VPNMaxAge, MaxLocalSkew                   time.Duration
}

// DefaultPolicy is a conservative fixture profile, not a measured optimal
// router threshold. Actual background sampling cadence and gate.MaxAge must
// be calibrated together; the gate additionally caps per-signal expiry.
func DefaultPolicy() Policy {
	return Policy{HostMaxAge: time.Minute, TargetMaxAge: time.Minute, CapacityMaxAge: time.Minute, BusyMaxAge: time.Minute,
		WANMaxAge: 45 * time.Second, VPNMaxAge: 45 * time.Second, MaxLocalSkew: 15 * time.Second}
}
func (p Policy) valid() bool {
	for _, d := range []time.Duration{p.HostMaxAge, p.TargetMaxAge, p.CapacityMaxAge, p.BusyMaxAge, p.WANMaxAge, p.VPNMaxAge, p.MaxLocalSkew} {
		if d <= 0 || d > time.Hour {
			return false
		}
	}
	return true
}

type CPUAndMemory struct {
	Snapshot sysmetrics.Snapshot
	// Collected must be false on any sysmetrics.Collect error. A zero CPU
	// percent is valid only on a successful, timestamped observation.
	Collected bool
}

type Target struct {
	Mount      sysbusy.MountRef
	ObservedAt time.Time
	// Verified means the caller independently verified this exact mounted
	// target against its authorized volume identity (not just a configured
	// pathname or a guessed device). Never infer it from these numeric metrics.
	Verified bool
}

type CapacityObservation struct {
	Snapshot syscapacity.Snapshot
	// Captured at or before starting the bounded capacity sampler, since
	// syscapacity.Snapshot itself intentionally has no timestamp.
	ObservedAt time.Time
}

type BusyObservation struct {
	Before, After sysbusy.Snapshot
	// Both bound to independently observed exact target mounts at their
	// respective sampling points. These must be invalid/zero if verification
	// failed or the mount disappeared. Never borrow another disk's counters.
	BeforeMount, AfterMount sysbusy.MountRef
}

type PassiveHealth struct {
	ObservedAt time.Time
	Health     pressure.Health
	// HealthUnknown is required when the passive check failed to produce a
	// trustworthy result. Do not refresh ObservedAt when rereading a cache.
}

type Input struct {
	Host     CPUAndMemory
	Target   Target
	Capacity CapacityObservation
	Busy     BusyObservation
	WAN, VPN PassiveHealth
}

type Status string

const (
	Valid          Status = "valid"
	Unavailable    Status = "unavailable"
	Stale          Status = "stale"
	Future         Status = "future"
	Invalid        Status = "invalid"
	TargetMismatch Status = "target_mismatch"
	Incoherent     Status = "incoherent"
	CounterInvalid Status = "counter_invalid"
)

// Report contains only fixed diagnostic codes, no mount path, device names,
// UUIDs, host credentials or user data.
type Report struct {
	CPU, Memory, Target, Capacity, Busy, WAN, VPN Status
	Local                                         Status
	BusyState                                     sysbusy.State
}

func fresh(now, at time.Time, maxAge time.Duration) Status {
	if at.IsZero() {
		return Unavailable
	}
	if at.After(now) {
		return Future
	}
	if now.Sub(at) > maxAge {
		return Stale
	}
	return Valid
}
func percentOK(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 100 }
func deviceOK(dev string) bool {
	a, b, ok := strings.Cut(dev, ":")
	if !ok {
		return false
	}
	major, e1 := strconv.ParseUint(a, 10, 32)
	minor, e2 := strconv.ParseUint(b, 10, 32)
	return e1 == nil && e2 == nil && strconv.FormatUint(major, 10) == a && strconv.FormatUint(minor, 10) == b
}
func safeMountRef(m sysbusy.MountRef) bool {
	// Input verified by an authorized local mount observer; reject malformed
	// identities before hashing or comparing bounded rows.
	if m.MountID == 0 || !deviceOK(m.Device) || len(m.MountPoint) > 4096 ||
		!strings.HasPrefix(m.MountPoint, "/") || path.Clean(m.MountPoint) != m.MountPoint ||
		len(m.FileSystem) == 0 || len(m.FileSystem) > 32 {
		return false
	}
	for _, r := range m.MountPoint {
		if r < 32 || r == 127 {
			return false
		}
	}
	switch m.FileSystem {
	case "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "vfat", "msdos", "exfat", "ntfs3":
		return true
	}
	return false
}
func fingerprint(m sysbusy.MountRef) [32]byte {
	// Fixed-size, in-process comparison token. Mount IDs are not durable across
	// reboot; this fingerprint must never replace a verified storage UUID.
	h := sha256.New()
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], m.MountID)
	h.Write(buf[:])
	for _, value := range []string{m.Device, m.MountPoint, m.FileSystem} {
		binary.BigEndian.PutUint64(buf[:], uint64(len(value)))
		h.Write(buf[:])
		h.Write([]byte(value))
	}
	var result [32]byte
	copy(result[:], h.Sum(nil))
	return result
}
func ref(f syscapacity.Filesystem) sysbusy.MountRef {
	return sysbusy.MountRef{MountID: f.MountID, Device: f.Device, MountPoint: f.MountPoint, FileSystem: f.FileSystem}
}
func exactCapacity(s syscapacity.Snapshot, target sysbusy.MountRef) (pressure.Capacity, Status) {
	if !s.Available {
		return pressure.Capacity{}, Unavailable
	}
	if len(s.Filesystems) > syscapacity.MaxFilesystems {
		return pressure.Capacity{}, Invalid
	}
	var found *syscapacity.Filesystem
	for i := range s.Filesystems {
		f := &s.Filesystems[i]
		// Same-device mounts are distinct; don't sum aliases or partitions.
		if f.MountID != target.MountID && f.MountPoint != target.MountPoint {
			continue
		}
		if ref(*f) != target || found != nil {
			return pressure.Capacity{}, TargetMismatch
		}
		found = f
	}
	if found == nil {
		return pressure.Capacity{}, TargetMismatch
	}
	if found.TotalBytes == 0 || found.FreeBytes > found.TotalBytes || found.AvailableBytes > found.FreeBytes ||
		found.UsedBytes != found.TotalBytes-found.FreeBytes {
		return pressure.Capacity{}, Invalid
	}
	// A partial observation may omit unrelated candidates; the exact matched
	// row is independently revalidated by syscapacity. No fallback if absent.
	return pressure.Capacity{Available: found.AvailableBytes, Total: found.TotalBytes, Known: true}, Valid
}
func timed(at time.Time, age time.Duration) pressure.Timing {
	if at.IsZero() {
		return pressure.Timing{}
	}
	return pressure.Timing{ObservedAt: at, ValidUntil: at.Add(age)}
}
func health(now time.Time, p PassiveHealth, age time.Duration) (pressure.Health, pressure.Timing, Status) {
	t := timed(p.ObservedAt, age)
	status := fresh(now, p.ObservedAt, age)
	if status != Valid {
		return pressure.HealthUnknown, t, status
	}
	switch p.Health {
	case pressure.HealthOK, pressure.HealthFailed:
		return p.Health, t, Valid
	case pressure.HealthUnknown:
		return pressure.HealthUnknown, t, Unavailable
	default:
		return pressure.HealthUnknown, t, Invalid
	}
}
func localTiming(now time.Time, l []pressure.Timing, skew time.Duration) (pressure.Timing, bool) {
	var first, last, until time.Time
	for _, t := range l {
		if t.ObservedAt.IsZero() || t.ValidUntil.IsZero() || t.ObservedAt.After(now) || t.ValidUntil.Before(now) {
			return pressure.Timing{}, false
		}
		if first.IsZero() || t.ObservedAt.Before(first) {
			first = t.ObservedAt
		}
		if last.IsZero() || t.ObservedAt.After(last) {
			last = t.ObservedAt
		}
		if until.IsZero() || t.ValidUntil.Before(until) {
			until = t.ValidUntil
		}
	}
	if first.IsZero() || last.Sub(first) > skew {
		return pressure.Timing{}, false
	}
	// The earliest source is the conservative observation watermark and minimum
	// per-source deadline prevents reuse from extending freshness. The gate
	// additionally tracks all four independent source timestamps.
	return pressure.Timing{ObservedAt: first, ValidUntil: until}, true
}

// Build assembles an explicitly timed sample at now. On invalid policy/clock
// it also returns a fail-closed sample (all signals unknown); callers should
// observe that sample instead of retaining the last known healthy reading.
// An invalid/absent measurement is never replaced with a zero-valued known
// metric. Source times are supplied by collectors, not synthesized here.
func Build(now time.Time, p Policy, in Input) (pressure.Sample, Report, error) {
	out := pressure.Sample{At: now, IndependentTimes: true}
	out.Times.LocalSources = [4]time.Time{in.Host.Snapshot.SampledAt, in.Target.ObservedAt, in.Capacity.ObservedAt, in.Busy.After.At}
	report := Report{CPU: Unavailable, Memory: Unavailable, Target: Unavailable, Capacity: Unavailable, Busy: Unavailable, WAN: Unavailable, VPN: Unavailable, Local: Unavailable}
	if now.IsZero() || !p.valid() {
		return out, report, errors.New("invalid observation policy or clock")
	}
	out.WAN, out.Times.WAN, report.WAN = health(now, in.WAN, p.WANMaxAge)
	out.VPN, out.Times.VPN, report.VPN = health(now, in.VPN, p.VPNMaxAge)
	if in.Host.Collected {
		status := fresh(now, in.Host.Snapshot.SampledAt, p.HostMaxAge)
		report.CPU, report.Memory = status, status
		if status == Valid {
			if percentOK(in.Host.Snapshot.CPUPercent) {
				out.CPU = pressure.Percent{Value: in.Host.Snapshot.CPUPercent, Known: true}
			} else {
				report.CPU = Invalid
			}
			m := in.Host.Snapshot.Memory
			if m.TotalBytes > 0 && m.AvailableBytes <= m.TotalBytes {
				out.Memory = pressure.Capacity{Available: m.AvailableBytes, Total: m.TotalBytes, Known: true}
			} else {
				report.Memory = Invalid
			}
		}
	}
	if in.Target.Verified {
		report.Target = fresh(now, in.Target.ObservedAt, p.TargetMaxAge)
		if report.Target == Valid && !safeMountRef(in.Target.Mount) {
			report.Target = Invalid
		}
	}
	if report.Target == Valid {
		out.Times.Target = fingerprint(in.Target.Mount)
		report.Capacity = fresh(now, in.Capacity.ObservedAt, p.CapacityMaxAge)
		if report.Capacity == Valid {
			out.Disk, report.Capacity = exactCapacity(in.Capacity.Snapshot, in.Target.Mount)
		}
		report.Busy = fresh(now, in.Busy.After.At, p.BusyMaxAge)
		if report.Busy == Valid {
			if !in.Busy.Before.Available || !in.Busy.After.Available {
				report.Busy = Unavailable
			} else if len(in.Busy.Before.Counters) > sysbusy.MaxCounters || len(in.Busy.After.Counters) > sysbusy.MaxCounters {
				report.Busy = Invalid
			} else if in.Busy.AfterMount != in.Target.Mount || in.Busy.BeforeMount != in.Target.Mount {
				report.Busy = TargetMismatch
			} else {
				estimate := sysbusy.Between(in.Busy.Before, in.Busy.After, in.Busy.BeforeMount, in.Busy.AfterMount)
				report.BusyState = estimate.State
				if estimate.Available && estimate.State == sysbusy.Valid && percentOK(estimate.Percent) {
					out.DiskBusy = pressure.Percent{Value: estimate.Percent, Known: true}
				} else {
					report.Busy = CounterInvalid
				}
			}
		}
	}
	if out.CPU.Known && out.Memory.Known && out.Disk.Known && out.DiskBusy.Known {
		t, ok := localTiming(now, []pressure.Timing{
			timed(in.Host.Snapshot.SampledAt, p.HostMaxAge),
			timed(in.Target.ObservedAt, p.TargetMaxAge),
			timed(in.Capacity.ObservedAt, p.CapacityMaxAge),
			timed(in.Busy.After.At, p.BusyMaxAge),
		}, p.MaxLocalSkew)
		if ok {
			out.Times.Local = t
			report.Local = Valid
		} else {
			// Individually fresh but far-apart readings are not a coherent pressure
			// snapshot. Do not let a valid old component average away pressure.
			out.CPU = pressure.Percent{}
			out.Memory = pressure.Capacity{}
			out.Disk = pressure.Capacity{}
			out.DiskBusy = pressure.Percent{}
			report.Local = Incoherent
		}
	}
	return out, report, nil
}
