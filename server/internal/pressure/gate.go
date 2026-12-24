// Package pressure provides a cooperative admission gate for heavy background work.
// It owns no queue, timers, probes, goroutines or persistent state. Callers supply
// passive observations and keep their job IDs/checkpoints in the durable job store.
// One shared Gate coordinates all heavy workers; interactive requests bypass it.
package pressure

import (
	"errors"
	"math"
	"sync"
	"time"
)

// Percent and Capacity distinguish unavailable metrics from genuine zero values.
// Capacity.Available must represent usable bytes (e.g. MemAvailable or f_bavail),
// rather than reclaimable storage or reserved blocks.
type Percent struct {
	Value float64
	Known bool
}
type Capacity struct {
	Available, Total uint64
	Known            bool
}

type Health uint8

const (
	HealthUnknown Health = iota
	HealthOK
	HealthFailed
)

// Timing identifies an actual source observation and its independent expiry.
// A later assembly cycle may reuse an observation but must not extend its
// expiry or count it as another recovery sample.
type Timing struct {
	ObservedAt, ValidUntil time.Time
}

// SampleTimes binds local readings to an exact observed target fingerprint;
// the adapter must change Target when mount identity changes and provide a
// zero target when unavailable. WAN and VPN have independent source timing.
type SampleTimes struct {
	Local, WAN, VPN Timing
	// Host, target verification, capacity, and current disk-busy timestamps.
	LocalSources [4]time.Time
	Target       [32]byte
}

// Sample.At is the assembly cycle timestamp. Legacy callers without
// IndependentTimes retain the original one-timestamp policy. WAN/VPN are
// passive health results, never a request to change routing or start a probe.
type Sample struct {
	At               time.Time
	CPU, DiskBusy    Percent
	Memory, Disk     Capacity
	WAN, VPN         Health
	IndependentTimes bool
	Times            SampleTimes
}

// BusyLimits uses a high stop watermark and a lower recovery watermark.
type BusyLimits struct{ Stop, Resume float64 }

// ReserveLimits stops below either reserve and recovers only above both.
type ReserveLimits struct {
	StopBytes, ResumeBytes     uint64
	StopPercent, ResumePercent float64
}

type Config struct {
	CPU, DiskBusy       BusyLimits
	Memory, Disk        ReserveLimits
	MaxAge              time.Duration
	RecoverySamples     uint8
	RecoveryFor         time.Duration
	RetryBase, RetryMax time.Duration
}

// DefaultConfig is a conservative starting point for fixture tests, not a
// measured optimal profile for the router. Tune against the actual baseline.
func DefaultConfig() Config {
	return Config{
		CPU: BusyLimits{85, 65}, DiskBusy: BusyLimits{90, 70},
		Memory: ReserveLimits{32 << 20, 64 << 20, 10, 15},
		Disk:   ReserveLimits{128 << 20, 256 << 20, 5, 10},
		MaxAge: 2 * time.Minute, RecoverySamples: 3, RecoveryFor: 30 * time.Second,
		RetryBase: 5 * time.Second, RetryMax: 2 * time.Minute,
	}
}
func percentOK(v float64) bool { return !math.IsNaN(v) && !math.IsInf(v, 0) && v >= 0 && v <= 100 }
func busyOK(v BusyLimits) bool { return percentOK(v.Stop) && percentOK(v.Resume) && v.Resume < v.Stop }
func reserveOK(v ReserveLimits) bool {
	return percentOK(v.StopPercent) && percentOK(v.ResumePercent) && v.StopPercent < v.ResumePercent && v.StopBytes < v.ResumeBytes
}
func (c Config) valid() bool {
	return busyOK(c.CPU) && busyOK(c.DiskBusy) && reserveOK(c.Memory) && reserveOK(c.Disk) &&
		c.MaxAge > 0 && c.MaxAge <= time.Hour && c.RecoverySamples > 0 && c.RecoverySamples <= 32 &&
		c.RecoveryFor >= 0 && c.RecoveryFor <= time.Hour && c.RetryBase > 0 && c.RetryBase <= c.RetryMax && c.RetryMax <= time.Hour
}

// Reason is a compact bitset of why admission or further heavy work is unsafe.
// Stale represents absent/expired observations. Unknown flags identify malformed
// or unavailable signals separately from genuine high pressure.
type Reason uint32

const (
	Stale Reason = 1 << iota
	CPUHigh
	CPUUnknown
	MemoryLow
	MemoryUnknown
	DiskLow
	DiskUnknown
	DiskBusyHigh
	DiskBusyUnknown
	WANFailed
	WANUnknown
	VPNFailed
	VPNUnknown
	Recovering
	ManualPause
	Occupied
	LeaseClosed
)

type Requirements struct{ WAN, VPN bool }

type Decision struct {
	Allowed    bool
	Reasons    Reason
	RetryAfter time.Duration
}

// A latch admits only after recovery samples spanning a minimum duration. A
// bad/unknown sample closes it immediately; intermediate samples cannot open it.
type latch struct {
	ready               bool
	count               uint8
	since               time.Time
	reason              Reason
	observedAt, expires time.Time
}

// Preserve the observation watermark across stale/unknown resets; otherwise
// a repeated old observation could be counted again during recovery.
func (l *latch) reset(r Reason) { at := l.observedAt; *l = latch{reason: r, observedAt: at} }
func (l *latch) update(at time.Time, bad Reason, recovered bool, c Config) {
	if bad != 0 {
		l.reset(bad)
		return
	}
	if l.ready {
		return
	}
	if !recovered {
		l.count = 0
		l.since = time.Time{}
		l.reason = Recovering
		return
	}
	if l.count == 0 {
		l.since = at
	}
	if l.count < c.RecoverySamples {
		l.count++
	}
	if l.count >= c.RecoverySamples && at.Sub(l.since) >= c.RecoveryFor {
		l.ready = true
		l.reason = 0
		return
	}
	l.reason = Recovering
}

// updateTimed only advances recovery on a distinct, timely source result.
// Bad/unknown input overrides readiness immediately, including when a newer
// assembly cycle carries the same timestamp. Replay never extends expiry.
func (l *latch) updateTimed(now, cycle time.Time, t Timing, bad, unknown Reason, recovered bool, c Config) {
	at := t.ObservedAt
	deadline := t.ValidUntil
	validAt := !at.IsZero() && !at.After(now) && !at.After(cycle)
	if !validAt || deadline.IsZero() || deadline.Before(at) || (!l.observedAt.IsZero() && at.Before(l.observedAt)) {
		if validAt && at.After(l.observedAt) {
			l.observedAt = at
		}
		l.reset(unknown | bad)
		return
	}
	cap := at.Add(c.MaxAge)
	if deadline.After(cap) {
		deadline = cap
	}
	if now.After(deadline) {
		if at.After(l.observedAt) {
			l.observedAt = at
		}
		l.reset(unknown)
		return
	}
	if at.Equal(l.observedAt) {
		if bad != 0 {
			previous := l.expires
			l.reset(bad)
			if !previous.IsZero() {
				if deadline.Before(previous) {
					l.expires = deadline
				} else {
					l.expires = previous
				}
			}
			return
		}
		// An equal observation cannot turn an unknown/expired result into healthy,
		// even if a caller supplies a new deadline. Preserve the earlier expiry.
		if l.expires.IsZero() {
			return
		}
		if deadline.Before(l.expires) {
			l.expires = deadline
		}
		if !l.ready && !recovered {
			l.count = 0
			l.since = time.Time{}
			l.reason = Recovering
		}
		return
	}
	if !l.expires.IsZero() && (now.After(l.expires) || at.After(l.expires)) {
		l.reset(unknown)
	}
	l.observedAt = at
	l.update(at, bad, recovered, c)
	l.expires = deadline
}

func (l *latch) blockedAt(now time.Time, unknown Reason) Reason {
	if !l.expires.IsZero() && (now.After(l.expires) || now.Before(l.observedAt)) {
		l.reset(unknown)
	}
	return l.blocked()
}

func (l *latch) blocked() Reason {
	if l.ready {
		return 0
	}
	if l.reason != 0 {
		return l.reason
	}
	return Recovering
}

type Gate struct {
	mu              sync.Mutex
	config          Config
	now             func() time.Time
	last            time.Time
	local, wan, vpn latch
	independent     bool
	target          [32]byte
	localSources    [4]time.Time
	paused          bool
	active          *Lease
}

// New requires an explicit validated policy and a clock; time.Now is fine for
// production. Clock calls happen outside the mutex and must be concurrency-safe.
func New(c Config, now func() time.Time) (*Gate, error) {
	if !c.valid() || now == nil {
		return nil, errors.New("invalid pressure gate configuration or clock")
	}
	return &Gate{config: c, now: now}, nil
}

func busy(v Percent, w BusyLimits, high, unknown Reason) (Reason, bool) {
	if !v.Known || !percentOK(v.Value) {
		return unknown, false
	}
	if v.Value >= w.Stop {
		return high, false
	}
	return 0, v.Value <= w.Resume
}
func reserve(v Capacity, w ReserveLimits, low, unknown Reason) (Reason, bool) {
	if !v.Known || v.Total == 0 || v.Available > v.Total {
		return unknown, false
	}
	p := float64(v.Available) / float64(v.Total) * 100
	if v.Available <= w.StopBytes || p <= w.StopPercent {
		return low, false
	}
	return 0, v.Available >= w.ResumeBytes && p >= w.ResumePercent
}
func health(v Health, failed, unknown Reason) (Reason, bool) {
	switch v {
	case HealthOK:
		return 0, true
	case HealthFailed:
		return failed, false
	default:
		return unknown, false
	}
}

// Observe accepts only newer, non-future observations. Duplicate or older
// timestamps do not increment recovery counts. Missing/invalid timestamps
// invalidate current readiness. Long gaps reset recovery instead of reusing
// earlier good observations.
func (g *Gate) Observe(s Sample) bool {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if s.At.IsZero() || now.IsZero() || s.At.After(now) {
		g.local.reset(Stale)
		g.wan.reset(Stale)
		g.vpn.reset(Stale)
		return false
	}
	if !g.last.IsZero() && !s.At.After(g.last) {
		return false
	}
	if g.last.IsZero() || now.Sub(s.At) > g.config.MaxAge || s.At.Sub(g.last) > g.config.MaxAge {
		g.local.reset(Stale)
		g.wan.reset(Stale)
		g.vpn.reset(Stale)
	}
	g.last = s.At
	if now.Sub(s.At) > g.config.MaxAge {
		return false
	}
	// Timing-aware mode is sticky. A producer bug that falls back to the
	// legacy assembly timestamp must not revive independently expired signals.
	if g.independent && !s.IndependentTimes {
		g.local.reset(Stale)
		g.wan.reset(WANUnknown)
		g.vpn.reset(VPNUnknown)
		return false
	}
	if s.IndependentTimes && !g.independent {
		g.independent = true
		g.local.reset(Stale)
		g.wan.reset(WANUnknown)
		g.vpn.reset(VPNUnknown)
	}
	cpu, cr := busy(s.CPU, g.config.CPU, CPUHigh, CPUUnknown)
	mem, mr := reserve(s.Memory, g.config.Memory, MemoryLow, MemoryUnknown)
	disk, dr := reserve(s.Disk, g.config.Disk, DiskLow, DiskUnknown)
	io, ir := busy(s.DiskBusy, g.config.DiskBusy, DiskBusyHigh, DiskBusyUnknown)
	wr, wok := health(s.WAN, WANFailed, WANUnknown)
	vr, vok := health(s.VPN, VPNFailed, VPNUnknown)
	if !g.independent {
		g.local.update(s.At, cpu|mem|disk|io, cr && mr && dr && ir, g.config)
		g.wan.update(s.At, wr, wok, g.config)
		g.vpn.update(s.At, vr, vok, g.config)
		return true
	}
	if s.Times.Target != g.target {
		g.local.reset(Stale)
		g.target = s.Times.Target
	}
	if g.target == ([32]byte{}) {
		disk |= DiskUnknown
		io |= DiskBusyUnknown
		dr = false
		ir = false
	}
	g.updateLocalTimed(now, s, cpu|mem|disk|io, cr && mr && dr && ir)
	g.wan.updateTimed(now, s.At, s.Times.WAN, wr, WANUnknown, wok, g.config)
	g.vpn.updateTimed(now, s.At, s.Times.VPN, vr, VPNUnknown, vok, g.config)
	return true
}

// Do not count a locally recovered sample merely because one source advanced:
// host, target verification, capacity and busy samples must all be distinct
// from the previously counted set. Any newly reported pressure still blocks
// immediately, even when some other component is reused.
func (g *Gate) updateLocalTimed(now time.Time, s Sample, bad Reason, recovered bool) {
	t := s.Times.Local
	var oldest time.Time
	valid := !t.ObservedAt.IsZero()
	complete := true
	for i, at := range s.Times.LocalSources {
		if at.IsZero() || at.After(s.At) || at.After(now) {
			valid = false
			complete = false
			continue
		}
		if oldest.IsZero() || at.Before(oldest) {
			oldest = at
		}
		if !g.localSources[i].IsZero() && at.Before(g.localSources[i]) {
			valid = false
		}
		if !at.After(g.localSources[i]) {
			complete = false
		}
	}
	if !oldest.Equal(t.ObservedAt) {
		valid = false
	}
	if !valid {
		if bad == 0 {
			bad = Stale
		}
		t = Timing{}
	}
	if bad != 0 || complete && valid {
		for i, at := range s.Times.LocalSources {
			if !at.IsZero() && !at.After(s.At) && !at.After(now) && at.After(g.localSources[i]) {
				g.localSources[i] = at
			}
		}
	} else if valid && !complete {
		// Preserve earlier expiry and duplicate watermark in the latch.
		t.ObservedAt = g.local.observedAt
	}
	g.local.updateTimed(now, s.At, t, bad, Stale, recovered && valid, g.config)
}

func (g *Gate) reasonsLocked(now time.Time, r Requirements, acquire bool) Reason {
	var reasons Reason
	if g.last.IsZero() || now.IsZero() || now.Before(g.last) || now.Sub(g.last) > g.config.MaxAge {
		reasons |= Stale
		// Once stale, discard readiness even if a clock later moves backwards.
		g.local.reset(Stale)
		g.wan.reset(Stale)
		g.vpn.reset(Stale)
	} else {
		if g.independent {
			reasons |= g.local.blockedAt(now, Stale)
			if r.WAN {
				reasons |= g.wan.blockedAt(now, WANUnknown)
			}
			if r.VPN {
				reasons |= g.vpn.blockedAt(now, VPNUnknown)
			}
		} else {
			reasons |= g.local.blocked()
			if r.WAN {
				reasons |= g.wan.blocked()
			}
			if r.VPN {
				reasons |= g.vpn.blocked()
			}
		}
	}
	if g.paused {
		reasons |= ManualPause
	}
	if acquire && g.active != nil {
		reasons |= Occupied
	}
	return reasons
}
func (g *Gate) decision(reason Reason) Decision {
	if reason == 0 {
		return Decision{Allowed: true}
	}
	return Decision{Reasons: reason, RetryAfter: g.config.RetryBase}
}

// SetPaused is an operator-level hold. It never grants an override for missing
// resources. A running worker is notified at its next safe checkpoint.
func (g *Gate) SetPaused(paused bool) { g.mu.Lock(); g.paused = paused; g.mu.Unlock() }

// Admission reports readiness without reserving the globally exclusive slot.
func (g *Gate) Admission(r Requirements) Decision {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.decision(g.reasonsLocked(now, r, true))
}

// TryAcquire atomically reserves the single heavy-work slot. The caller must
// Release only after its worker has actually stopped/checkpointed. Pausing a
// lease does NOT free the slot and cannot accidentally overlap another job.
func (g *Gate) TryAcquire(r Requirements) (*Lease, Decision) {
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	d := g.decision(g.reasonsLocked(now, r, true))
	if !d.Allowed {
		return nil, d
	}
	l := &Lease{gate: g, requirements: r}
	g.active = l
	return l, d
}

type Lease struct {
	gate         *Gate
	requirements Requirements
}

// Checkpoint tells a cooperative worker to continue or pause at a safe unit of
// work. It does not kill processes, roll back files, or persist progress.
func (l *Lease) Checkpoint() Decision {
	if l == nil || l.gate == nil {
		return Decision{Reasons: LeaseClosed}
	}
	g := l.gate
	now := g.now()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active != l {
		return g.decision(LeaseClosed)
	}
	return g.decision(g.reasonsLocked(now, l.requirements, false))
}
func (l *Lease) Release() {
	if l == nil || l.gate == nil {
		return
	}
	g := l.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.active == l {
		g.active = nil
	}
}

// RetryDelay applies bounded exponential delay and deterministic downward
// jitter in [75%,100%]. The caller supplies stable per-job entropy and attempt
// count; there is no internal unbounded per-job map or PRNG.
func (g *Gate) RetryDelay(attempt uint, entropy uint64) time.Duration {
	d := g.config.RetryBase
	for i := uint(0); i < attempt && d < g.config.RetryMax; i++ {
		if d > g.config.RetryMax/2 {
			d = g.config.RetryMax
			break
		}
		d *= 2
	}
	if d > g.config.RetryMax {
		d = g.config.RetryMax
	}
	// SplitMix64 mixes the job token and attempt so retries spread out.
	x := entropy + uint64(attempt)*0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	x ^= x >> 31
	jitter := time.Duration(x % uint64(d/4+1))
	return d - jitter
}
