package pressureobs

import (
	"math"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/pressure"
	"github.com/tommilevs/Mounvix/server/internal/sysbusy"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
	"github.com/tommilevs/Mounvix/server/internal/sysmetrics"
)

const MiB = 1 << 20
const GiB = 1 << 30

func mount() sysbusy.MountRef {
	return sysbusy.MountRef{MountID: 17, Device: "8:2", MountPoint: "/tmp/mnt/fixture", FileSystem: "ext4"}
}
func fixture(at time.Time, tick uint64) Input {
	m := mount()
	return Input{
		Host: CPUAndMemory{Collected: true, Snapshot: sysmetrics.Snapshot{SampledAt: at.Add(-3 * time.Second), CPUPercent: 30,
			Memory: sysmetrics.MemorySnapshot{TotalBytes: 256 * MiB, AvailableBytes: 128 * MiB, UsedBytes: 128 * MiB, UsedPercent: 50}}},
		Target: Target{Mount: m, ObservedAt: at.Add(-2 * time.Second), Verified: true},
		Capacity: CapacityObservation{ObservedAt: at.Add(-time.Second), Snapshot: syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{
			{MountID: 99, Device: "8:0", MountPoint: "/other", FileSystem: "ext4", TotalBytes: 8 * GiB, FreeBytes: 7 * GiB, UsedBytes: GiB, AvailableBytes: 6 * GiB},
			{MountID: m.MountID, Device: m.Device, MountPoint: m.MountPoint, FileSystem: m.FileSystem, TotalBytes: 8 * GiB, UsedBytes: 5 * GiB, FreeBytes: 3 * GiB, AvailableBytes: 2 * GiB},
		}}},
		Busy: BusyObservation{Before: sysbusy.Snapshot{At: at.Add(-10 * time.Second), Available: true, Counters: map[string]sysbusy.Counter{
			"8:2": {Device: "8:2", Name: "sda2", BusyMillis: tick}, "8:0": {Device: "8:0", Name: "sda", BusyMillis: tick},
		}}, After: sysbusy.Snapshot{At: at, Available: true, Counters: map[string]sysbusy.Counter{
			"8:2": {Device: "8:2", Name: "sda2", BusyMillis: tick + 2000}, "8:0": {Device: "8:0", Name: "sda", BusyMillis: tick + 9000},
		}}, BeforeMount: m, AfterMount: m},
		WAN: PassiveHealth{ObservedAt: at.Add(-time.Second), Health: pressure.HealthOK},
		VPN: PassiveHealth{ObservedAt: at.Add(-2 * time.Second), Health: pressure.HealthOK},
	}
}
func TestBuildExactTargetAndIndependentTimes(t *testing.T) {
	now := time.Unix(100000, 0)
	in := fixture(now, 1000)
	policy := DefaultPolicy()
	s, r, err := Build(now, policy, in)
	if err != nil || r.Local != Valid || r.CPU != Valid || r.Memory != Valid || r.Target != Valid || r.Capacity != Valid || r.Busy != Valid || r.WAN != Valid || r.VPN != Valid {
		t.Fatalf("build=%+v err=%v", r, err)
	}
	if !s.IndependentTimes || !s.At.Equal(now) || s.CPU.Value != 30 || s.Memory.Total != 256*MiB || s.Memory.Available != 128*MiB ||
		s.Disk.Total != 8*GiB || s.Disk.Available != 2*GiB || s.DiskBusy.Value != 20 || !s.DiskBusy.Known {
		t.Fatalf("wrong per-target observations: %+v", s)
	}
	if !s.Times.Local.ObservedAt.Equal(in.Host.Snapshot.SampledAt) || !s.Times.Local.ValidUntil.Equal(in.Host.Snapshot.SampledAt.Add(policy.HostMaxAge)) ||
		!s.Times.WAN.ObservedAt.Equal(in.WAN.ObservedAt) || !s.Times.VPN.ObservedAt.Equal(in.VPN.ObservedAt) ||
		!s.Times.WAN.ValidUntil.Equal(in.WAN.ObservedAt.Add(policy.WANMaxAge)) || s.Times.Target == ([32]byte{}) {
		t.Fatal("independent timing fields incorrect")
	}
	// Partial due unrelated omitted candidates is allowed when target row and
	// exact diskstats counter are independently valid.
	in.Capacity.Snapshot.Partial = true
	in.Busy.After.Partial = true
	s, r, err = Build(now, policy, in)
	if err != nil || !s.Disk.Known || !s.DiskBusy.Known || r.Local != Valid {
		t.Fatal("unrelated partial rows incorrectly blocked exact target")
	}
	// AvailableBytes, not reserved/free bytes; no summing physical disk.
	in.Capacity.Snapshot.Filesystems[1].AvailableBytes = 0
	s, _, _ = Build(now, policy, in)
	if !s.Disk.Known || s.Disk.Available != 0 {
		t.Fatal("zero nonreserved bytes interpreted as unknown")
	}
}
func TestUnknownStaleFutureAndMalformedInputs(t *testing.T) {
	now := time.Unix(100000, 0)
	p := DefaultPolicy()
	for _, tc := range []struct {
		name   string
		mutate func(*Input)
		check  func(pressure.Sample, Report) bool
	}{
		{"host unavailable", func(i *Input) { i.Host.Collected = false }, func(s pressure.Sample, r Report) bool { return !s.CPU.Known && !s.Memory.Known && r.CPU == Unavailable }},
		{"host stale", func(i *Input) { i.Host.Snapshot.SampledAt = now.Add(-p.HostMaxAge - time.Second) }, func(s pressure.Sample, r Report) bool { return !s.CPU.Known && !s.Memory.Known && r.CPU == Stale }},
		{"host future", func(i *Input) { i.Host.Snapshot.SampledAt = now.Add(time.Second) }, func(s pressure.Sample, r Report) bool { return !s.CPU.Known && r.CPU == Future }},
		{"cpu invalid", func(i *Input) { i.Host.Snapshot.CPUPercent = math.NaN() }, func(s pressure.Sample, r Report) bool { return !s.CPU.Known && r.CPU == Invalid }},
		{"memory invalid", func(i *Input) { i.Host.Snapshot.Memory.AvailableBytes = i.Host.Snapshot.Memory.TotalBytes + 1 }, func(s pressure.Sample, r Report) bool { return !s.Memory.Known && r.Memory == Invalid }},
		{"no verified target", func(i *Input) { i.Target.Verified = false }, func(s pressure.Sample, r Report) bool {
			return !s.Disk.Known && !s.DiskBusy.Known && s.Times.Target == ([32]byte{})
		}},
		{"target stale", func(i *Input) { i.Target.ObservedAt = now.Add(-p.TargetMaxAge - time.Second) }, func(s pressure.Sample, r Report) bool { return r.Target == Stale && !s.Disk.Known }},
		{"target invalid", func(i *Input) { i.Target.Mount.Device = "08:2" }, func(s pressure.Sample, r Report) bool { return r.Target == Invalid && !s.Disk.Known }},
		{"capacity missing", func(i *Input) { i.Capacity.Snapshot.Available = false }, func(s pressure.Sample, r Report) bool { return r.Capacity == Unavailable && !s.Disk.Known }},
		{"capacity invalid", func(i *Input) { i.Capacity.Snapshot.Filesystems[1].AvailableBytes = 4 * GiB }, func(s pressure.Sample, r Report) bool { return r.Capacity == Invalid && !s.Disk.Known }},
		{"capacity stale", func(i *Input) { i.Capacity.ObservedAt = now.Add(-p.CapacityMaxAge - time.Second) }, func(s pressure.Sample, r Report) bool { return r.Capacity == Stale && !s.Disk.Known }},
		{"target row missing", func(i *Input) { i.Capacity.Snapshot.Filesystems = i.Capacity.Snapshot.Filesystems[:1] }, func(s pressure.Sample, r Report) bool { return r.Capacity == TargetMismatch && !s.Disk.Known }},
		{"target row device mismatch", func(i *Input) { i.Capacity.Snapshot.Filesystems[1].Device = "8:3" }, func(s pressure.Sample, r Report) bool { return r.Capacity == TargetMismatch && !s.Disk.Known }},
		{"ambiguous row", func(i *Input) {
			i.Capacity.Snapshot.Filesystems = append(i.Capacity.Snapshot.Filesystems, i.Capacity.Snapshot.Filesystems[1])
		}, func(s pressure.Sample, r Report) bool { return r.Capacity == TargetMismatch && !s.Disk.Known }},
		{"busy stale", func(i *Input) { i.Busy.After.At = now.Add(-p.BusyMaxAge - time.Second) }, func(s pressure.Sample, r Report) bool { return r.Busy == Stale && !s.DiskBusy.Known }},
		{"busy mount changed", func(i *Input) { i.Busy.BeforeMount.MountID++ }, func(s pressure.Sample, r Report) bool { return r.Busy == TargetMismatch && !s.DiskBusy.Known }},
		{"busy counter reset", func(i *Input) {
			i.Busy.After.Counters["8:2"] = sysbusy.Counter{Device: "8:2", Name: "sda2", BusyMillis: 10}
		}, func(s pressure.Sample, r Report) bool {
			return r.BusyState == sysbusy.CounterReset && !s.DiskBusy.Known
		}},
		{"busy device missing", func(i *Input) { delete(i.Busy.After.Counters, "8:2") }, func(s pressure.Sample, r Report) bool {
			return r.BusyState == sysbusy.CounterMissing && !s.DiskBusy.Known
		}},
		{"busy sample gap", func(i *Input) { i.Busy.Before.At = now.Add(-3 * time.Minute) }, func(s pressure.Sample, r Report) bool {
			return r.BusyState == sysbusy.IntervalInvalid && !s.DiskBusy.Known
		}},
		{"incoherent local", func(i *Input) { i.Host.Snapshot.SampledAt = now.Add(-20 * time.Second) }, func(s pressure.Sample, r Report) bool { return r.Local == Incoherent && !s.CPU.Known && !s.Disk.Known }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := fixture(now, 1000)
			tc.mutate(&in)
			s, r, err := Build(now, p, in)
			if err != nil || !tc.check(s, r) || r.Local == Valid || !s.Times.Local.ObservedAt.IsZero() {
				t.Fatalf("not fail closed: %+v err=%v", r, err)
			}
		})
	}
}
func TestPassiveHealthFreshnessIndependent(t *testing.T) {
	now := time.Unix(100000, 0)
	p := DefaultPolicy()
	in := fixture(now, 100)
	in.WAN.ObservedAt = now.Add(-p.WANMaxAge - time.Second)
	in.VPN.Health = pressure.HealthFailed
	s, r, err := Build(now, p, in)
	if err != nil || s.WAN != pressure.HealthUnknown || r.WAN != Stale || s.VPN != pressure.HealthFailed || r.VPN != Valid || r.Local != Valid {
		t.Fatalf("passive results %+v %v", r, err)
	}
	in.VPN.ObservedAt = now.Add(time.Second)
	s, r, _ = Build(now, p, in)
	if s.VPN != pressure.HealthUnknown || r.VPN != Future || r.Local != Valid {
		t.Fatal("future VPN timestamp accepted")
	}
	in.VPN.ObservedAt = now
	in.VPN.Health = pressure.Health(200)
	s, r, _ = Build(now, p, in)
	if s.VPN != pressure.HealthUnknown || r.VPN != Invalid {
		t.Fatal("invalid health enum accepted")
	}
}
func TestInvalidPolicyStillYieldsFailClosedSample(t *testing.T) {
	now := time.Unix(100000, 0)
	p := DefaultPolicy()
	p.HostMaxAge = 0
	s, _, err := Build(now, p, fixture(now, 0))
	if err == nil || !s.IndependentTimes || s.CPU.Known || s.Disk.Known || s.WAN != pressure.HealthUnknown || !s.At.Equal(now) {
		t.Fatal("invalid policy yields non-fail-safe sample")
	}
}

func gateFixture(t *testing.T) (*pressure.Gate, *time.Time, Policy) {
	t.Helper()
	now := time.Unix(100000, 0)
	c := pressure.DefaultConfig()
	c.RecoverySamples = 3
	c.RecoveryFor = 10 * time.Second
	g, err := pressure.New(c, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	p := DefaultPolicy()
	p.WANMaxAge = 25 * time.Second
	p.VPNMaxAge = 40 * time.Second
	return g, &now, p
}
func observe(t *testing.T, g *pressure.Gate, n time.Time, p Policy, in Input) pressure.Sample {
	t.Helper()
	s, _, err := Build(n, p, in)
	if err != nil || !g.Observe(s) {
		t.Fatalf("observation rejected: %v", err)
	}
	return s
}
func assertAllowed(t *testing.T, g *pressure.Gate, req pressure.Requirements, allowed bool, mask pressure.Reason) {
	t.Helper()
	d := g.Admission(req)
	if d.Allowed != allowed || d.Reasons&mask != mask {
		t.Fatalf("decision=%+v want allowed=%v mask=%v", d, allowed, mask)
	}
}
func TestGateReusedWANDoesNotAdvanceAndExpiresIndependently(t *testing.T) {
	g, n, p := gateFixture(t)
	networkAt := n.Add(-time.Second)
	// Three independent local observations, one reused passive WAN observation.
	for i := 0; i < 3; i++ {
		*n = n.Add(5 * time.Second)
		in := fixture(*n, uint64(i)*2000)
		in.WAN.ObservedAt = networkAt
		observe(t, g, *n, p, in)
	}
	assertAllowed(t, g, pressure.Requirements{}, true, 0)
	assertAllowed(t, g, pressure.Requirements{WAN: true}, false, pressure.Recovering)
	// Fresh independent passive results recover WAN separately.
	for i := 0; i < 3; i++ {
		*n = n.Add(5 * time.Second)
		observe(t, g, *n, p, fixture(*n, 6000+uint64(i)*2000))
	}
	assertAllowed(t, g, pressure.Requirements{WAN: true, VPN: true}, true, 0)
	last := fixture(*n, 11000)
	// No new local cycle required: WAN deadline passes while local/VPN remain fresh.
	*n = n.Add(26 * time.Second)
	assertAllowed(t, g, pressure.Requirements{WAN: true}, false, pressure.WANUnknown)
	assertAllowed(t, g, pressure.Requirements{VPN: true}, true, 0)
	assertAllowed(t, g, pressure.Requirements{}, true, 0)
	// A reread of the stale health result cannot grant network admission.
	observe(t, g, *n, p, last)
	assertAllowed(t, g, pressure.Requirements{WAN: true}, false, pressure.WANUnknown)
}
func TestGateAllLocalObservationsMustAdvanceAndBadReuseBlocks(t *testing.T) {
	g, n, p := gateFixture(t)
	p.MaxLocalSkew = 30 * time.Second
	fixedTargetAt := n.Add(-time.Second)
	for i := 0; i < 3; i++ {
		*n = n.Add(5 * time.Second)
		in := fixture(*n, 1000+uint64(i)*2000)
		in.Target.ObservedAt = fixedTargetAt
		observe(t, g, *n, p, in)
	}
	// Three assembly cycles do not count as three target verifications.
	assertAllowed(t, g, pressure.Requirements{}, false, pressure.Recovering)
	for i := 0; i < 3; i++ {
		*n = n.Add(5 * time.Second)
		observe(t, g, *n, p, fixture(*n, 7000+uint64(i)*2000))
	}
	assertAllowed(t, g, pressure.Requirements{}, true, 0)
	oldTargetAt := n.Add(-2 * time.Second)
	*n = n.Add(5 * time.Second)
	in := fixture(*n, 15000)
	in.Target.ObservedAt = oldTargetAt
	in.Host.Snapshot.Memory.AvailableBytes = 4 * MiB
	observe(t, g, *n, p, in)
	assertAllowed(t, g, pressure.Requirements{}, false, pressure.MemoryLow)
	for i := 0; i < 3; i++ {
		*n = n.Add(5 * time.Second)
		observe(t, g, *n, p, fixture(*n, 17000+uint64(i)*2000))
	}
	assertAllowed(t, g, pressure.Requirements{}, true, 0)
}
func TestGateTargetReplacementForcesNewRecoveryAndCounterReset(t *testing.T) {
	g, n, p := gateFixture(t)
	for i := 0; i < 3; i++ {
		*n = n.Add(5 * time.Second)
		observe(t, g, *n, p, fixture(*n, 1000+uint64(i)*2000))
	}
	assertAllowed(t, g, pressure.Requirements{}, true, 0)
	// New valid mount and complete interval must recover instead of inheriting
	// old target readiness even if the missing period wasn't observed.
	newInput := func(at time.Time, ticks uint64) Input {
		in := fixture(at, ticks)
		in.Target.Mount.MountID++
		in.Capacity.Snapshot.Filesystems[1].MountID = in.Target.Mount.MountID
		in.Busy.BeforeMount = in.Target.Mount
		in.Busy.AfterMount = in.Target.Mount
		return in
	}
	*n = n.Add(5 * time.Second)
	observe(t, g, *n, p, newInput(*n, 7000))
	assertAllowed(t, g, pressure.Requirements{}, false, pressure.Recovering)
	for i := 0; i < 2; i++ {
		*n = n.Add(5 * time.Second)
		observe(t, g, *n, p, newInput(*n, 9000+uint64(i)*2000))
	}
	assertAllowed(t, g, pressure.Requirements{}, true, 0)
	*n = n.Add(5 * time.Second)
	in := newInput(*n, 13000)
	in.Busy.After.Counters["8:2"] = sysbusy.Counter{Device: "8:2", Name: "sda2", BusyMillis: 10}
	observe(t, g, *n, p, in)
	assertAllowed(t, g, pressure.Requirements{}, false, pressure.DiskBusyUnknown)
	for i := 0; i < 3; i++ {
		*n = n.Add(5 * time.Second)
		observe(t, g, *n, p, newInput(*n, 100+uint64(i)*2000))
	}
	assertAllowed(t, g, pressure.Requirements{}, true, 0)
}
func TestGateRejectsReplayAndCannotDowngradeToLegacy(t *testing.T) {
	g, n, p := gateFixture(t)
	for i := 0; i < 3; i++ {
		*n = n.Add(5 * time.Second)
		observe(t, g, *n, p, fixture(*n, 1000+uint64(i)*2000))
	}
	assertAllowed(t, g, pressure.Requirements{WAN: true}, true, 0)
	old := fixture(*n, 6000)
	*n = n.Add(5 * time.Second)
	in := fixture(*n, 9000)
	in.WAN.Health = pressure.HealthUnknown
	observe(t, g, *n, p, in)
	assertAllowed(t, g, pressure.Requirements{WAN: true}, false, pressure.WANUnknown)
	*n = n.Add(5 * time.Second)
	in = fixture(*n, 11000)
	in.WAN = old.WAN // old good health must not revive
	observe(t, g, *n, p, in)
	assertAllowed(t, g, pressure.Requirements{WAN: true}, false, pressure.WANUnknown)
	*n = n.Add(5 * time.Second)
	s, _, err := Build(*n, p, fixture(*n, 13000))
	if err != nil {
		t.Fatal(err)
	}
	s.IndependentTimes = false
	if g.Observe(s) {
		t.Fatal("timed gate accepted legacy timestamp downgrade")
	}
	assertAllowed(t, g, pressure.Requirements{}, false, pressure.Stale)
}

func TestGateDuplicateHealthCannotExtendExpiry(t *testing.T) {
	g, n, p := gateFixture(t)
	var old pressure.Sample
	for i := 0; i < 3; i++ {
		*n = n.Add(5 * time.Second)
		old = observe(t, g, *n, p, fixture(*n, 1000+uint64(i)*2000))
	}
	assertAllowed(t, g, pressure.Requirements{WAN: true}, true, 0)
	*n = n.Add(10 * time.Second)
	s, _, err := Build(*n, p, fixture(*n, 7000))
	if err != nil {
		t.Fatal(err)
	}
	s.Times.WAN = old.Times.WAN
	s.Times.WAN.ValidUntil = n.Add(time.Minute)
	if !g.Observe(s) {
		t.Fatal("cycle not accepted")
	}
	assertAllowed(t, g, pressure.Requirements{WAN: true}, true, 0)
	*n = old.Times.WAN.ValidUntil.Add(time.Second)
	assertAllowed(t, g, pressure.Requirements{WAN: true}, false, pressure.WANUnknown)
	assertAllowed(t, g, pressure.Requirements{}, true, 0)
}
