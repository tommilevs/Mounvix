package app

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/plugins"
	"github.com/tommilevs/Mounvix/server/internal/pressure"
	"github.com/tommilevs/Mounvix/server/internal/pressureobs"
	"github.com/tommilevs/Mounvix/server/internal/sysbusy"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
	"github.com/tommilevs/Mounvix/server/internal/sysmetrics"
)

type pressureClock struct{ n atomic.Int64 }

func (c *pressureClock) now() time.Time          { return time.Unix(0, c.n.Load()) }
func (c *pressureClock) advance(d time.Duration) { c.n.Add(int64(d)) }
func pressureFixture(t *testing.T, req pressure.Requirements) (*jobPressure, *pressureClock, jobPressureKey) {
	t.Helper()
	clock := &pressureClock{}
	clock.n.Store(time.Unix(100000, 0).UnixNano())
	g := pressure.DefaultConfig()
	g.RecoverySamples = 2
	g.RecoveryFor = time.Second
	g.RetryBase = time.Second
	g.RetryMax = time.Second
	key := jobPressureKey{"plugin", "fixture", "task", "run"}
	cfg := jobPressureConfig{Enabled: true, VolumeID: "fixture-volume", Gate: g, Observations: pressureobs.DefaultPolicy(), ScopeMaxAge: 30 * time.Second, Rules: []jobPressureRule{{key, req}}}
	p, e := newJobPressure(cfg, clock.now)
	if e != nil {
		t.Fatal(e)
	}
	return p, clock, key
}
func pressureMount() sysbusy.MountRef {
	return sysbusy.MountRef{MountID: 17, Device: "8:2", MountPoint: "/mnt/fixture", FileSystem: "ext4"}
}
func pressureInput(now time.Time, tick uint64) pressureobs.Input {
	m := pressureMount()
	return pressureobs.Input{
		Host:     pressureobs.CPUAndMemory{Collected: true, Snapshot: sysmetrics.Snapshot{SampledAt: now, CPUPercent: 20, Memory: sysmetrics.MemorySnapshot{TotalBytes: 256 << 20, AvailableBytes: 128 << 20, UsedBytes: 128 << 20, UsedPercent: 50}}},
		Target:   pressureobs.Target{Mount: m, ObservedAt: now, Verified: true},
		Capacity: pressureobs.CapacityObservation{ObservedAt: now, Snapshot: syscapacity.Snapshot{Available: true, Filesystems: []syscapacity.Filesystem{{MountID: m.MountID, Device: m.Device, MountPoint: m.MountPoint, FileSystem: m.FileSystem, TotalBytes: 8 << 30, FreeBytes: 4 << 30, AvailableBytes: 4 << 30, UsedBytes: 4 << 30}}}},
		Busy:     pressureobs.BusyObservation{Before: sysbusy.Snapshot{At: now.Add(-10 * time.Second), Available: true, Counters: map[string]sysbusy.Counter{"8:2": {Device: "8:2", Name: "sda2", BusyMillis: tick}}}, After: sysbusy.Snapshot{At: now, Available: true, Counters: map[string]sysbusy.Counter{"8:2": {Device: "8:2", Name: "sda2", BusyMillis: tick + 1000}}}, BeforeMount: m, AfterMount: m},
		WAN:      pressureobs.PassiveHealth{ObservedAt: now, Health: pressure.HealthOK}, VPN: pressureobs.PassiveHealth{ObservedAt: now, Health: pressure.HealthOK},
	}
}
func observePressure(t *testing.T, p *jobPressure, c *pressureClock, tick uint64, mutate func(*pressureobs.Input)) {
	t.Helper()
	i := pressureInput(c.now(), tick)
	if mutate != nil {
		mutate(&i)
	}
	if _, e := p.observe("fixture-volume", i); e != nil {
		t.Fatal(e)
	}
}
func scopeFor(r plugins.JobRecord, now time.Time, req pressure.Requirements) jobPressureScope {
	return jobPressureScope{RunID: r.RunID, Job: pressureKey(r), VolumeID: "fixture-volume", Mount: pressureMount(), ObservedAt: now, Verified: true, AllIOOnTarget: true, RouteVerified: true, Network: req}
}
func fixtureRecord(key jobPressureKey, id string) plugins.JobRecord {
	return plugins.JobRecord{RunID: id, Kind: key.Kind, PluginID: key.PluginID, JobID: key.JobID, Operation: key.Operation}
}
func TestGuardedJobPressureScopeUnknownRecoveryAndExclusive(t *testing.T) {
	p, c, key := pressureFixture(t, pressure.Requirements{})
	r := fixtureRecord(key, "run-a")
	ctx := context.Background()
	if l, _ := p.admit(ctx, r, 0); l != nil {
		t.Fatal("unknown admitted")
	}
	observePressure(t, p, c, 1000, nil)
	c.advance(2 * time.Second)
	observePressure(t, p, c, 2000, nil)
	if l, _ := p.admit(ctx, r, 0); l != nil {
		t.Fatal("no scope admitted")
	}
	s := scopeFor(r, c.now(), pressure.Requirements{})
	if e := p.recordScope(s); e != nil {
		t.Fatal(e)
	}
	l, _ := p.admit(ctx, r, 0)
	if l == nil {
		t.Fatal("healthy deferred", p.status())
	}
	r2 := fixtureRecord(key, "run-b")
	if e := p.recordScope(scopeFor(r2, c.now(), pressure.Requirements{})); e != nil {
		t.Fatal(e)
	}
	if another, _ := p.admit(ctx, r2, 0); another != nil {
		t.Fatal("overlapping heavy lease")
	}
	c.advance(2 * time.Second)
	observePressure(t, p, c, 3000, func(i *pressureobs.Input) { i.Host.Snapshot.CPUPercent = 99 })
	if pressureLease, ok := l.(*pressure.Lease); !ok || pressureLease.Checkpoint().Allowed {
		t.Fatal("pressure not reflected")
	}
	if another, _ := p.admit(ctx, r2, 0); another != nil {
		t.Fatal("active lease released on pressure")
	}
	l.Release()
	c.advance(2 * time.Second)
	observePressure(t, p, c, 4000, nil)
	if other, _ := p.admit(ctx, r2, 0); other != nil {
		t.Fatal("recovered prematurely")
	}
	c.advance(2 * time.Second)
	observePressure(t, p, c, 5000, nil)
	other, _ := p.admit(ctx, r2, 0)
	if other == nil {
		t.Fatal("no recovery", p.status())
	}
	other.Release()
}
func TestGuardedJobPressureIndependentNetworkAndStaleScopes(t *testing.T) {
	req := pressure.Requirements{WAN: true, VPN: true}
	p, c, key := pressureFixture(t, req)
	r := fixtureRecord(key, "run")
	observePressure(t, p, c, 1000, func(i *pressureobs.Input) { i.VPN.Health = pressure.HealthUnknown })
	c.advance(2 * time.Second)
	observePressure(t, p, c, 2000, func(i *pressureobs.Input) { i.VPN.Health = pressure.HealthUnknown })
	if e := p.recordScope(scopeFor(r, c.now(), req)); e != nil {
		t.Fatal(e)
	}
	if l, _ := p.admit(context.Background(), r, 0); l != nil {
		t.Fatal("unknown VPN admitted")
	}
	c.advance(2 * time.Second)
	observePressure(t, p, c, 3000, nil)
	c.advance(2 * time.Second)
	observePressure(t, p, c, 4000, nil)
	l, _ := p.admit(context.Background(), r, 0)
	if l == nil {
		t.Fatal("no VPN recovery", p.status())
	}
	l.Release()
	c.advance(31 * time.Second)
	observePressure(t, p, c, 5000, nil)
	if l, _ := p.admit(context.Background(), r, 0); l != nil {
		t.Fatal("stale scope admitted")
	}
}
func TestGuardedJobPressureMountChangeRevocationAndReplay(t *testing.T) {
	p, c, key := pressureFixture(t, pressure.Requirements{})
	r := fixtureRecord(key, "run")
	observePressure(t, p, c, 1000, nil)
	c.advance(2 * time.Second)
	observePressure(t, p, c, 2000, nil)
	s := scopeFor(r, c.now(), pressure.Requirements{})
	if e := p.recordScope(s); e != nil {
		t.Fatal(e)
	}
	c.advance(time.Second)
	bad := s
	bad.Verified = false
	bad.ObservedAt = c.now()
	if e := p.recordScope(bad); e == nil {
		t.Fatal("bad scope accepted")
	}
	if e := p.recordScope(s); e == nil {
		t.Fatal("revoked replay accepted")
	}
	if l, _ := p.admit(context.Background(), r, 0); l != nil {
		t.Fatal("revoked admitted")
	}
	c.advance(time.Second)
	s.ObservedAt = c.now()
	if e := p.recordScope(s); e != nil {
		t.Fatal(e)
	}
	// Target mismatch must invalidate prior healthy gate immediately.
	c.advance(time.Second)
	i := pressureInput(c.now(), 3000)
	if _, e := p.observe("wrong-volume", i); e != nil {
		t.Fatal(e)
	}
	if l, _ := p.admit(context.Background(), r, 0); l != nil {
		t.Fatal("wrong target admitted")
	}
	c.advance(2 * time.Second)
	observePressure(t, p, c, 4000, nil)
	c.advance(2 * time.Second)
	observePressure(t, p, c, 5000, nil)
	if l, _ := p.admit(context.Background(), r, 0); l != nil {
		t.Fatal("pre-remount scope admitted")
	}
	s.ObservedAt = c.now()
	if e := p.recordScope(s); e != nil {
		t.Fatal(e)
	}
	l, _ := p.admit(context.Background(), r, 0)
	if l == nil {
		t.Fatal("no recovery after scope refresh", p.status())
	}
	l.Release()
	// Same-cycle observation cannot manufacture recovery or retain readiness.
	if _, e := p.observe("fixture-volume", pressureInput(c.now(), 5000)); e == nil {
		t.Fatal("duplicate assembly accepted")
	}
	if l, _ := p.admit(context.Background(), r, 0); l != nil {
		t.Fatal("duplicate clock admitted")
	}
}
func TestGuardedJobPressureHostCacheAndBounds(t *testing.T) {
	p, c, key := pressureFixture(t, pressure.Requirements{})
	var m hostMetrics
	s := hostFixture()
	m.record(c.now(), s, nil)
	in := pressureInput(c.now(), 1000)
	if rep, e := p.observeCached(&m, "fixture-volume", in); e != nil || rep.Local != pressureobs.Valid {
		t.Fatal(rep, e)
	}
	c.advance(time.Minute)
	m.record(c.now(), sysmetrics.Snapshot{}, context.Canceled)
	if m.latestPressureHost().Collected {
		t.Fatal("older healthy cached sample substituted")
	}
	if rep, e := p.observeCached(&m, "fixture-volume", pressureInput(c.now(), 2000)); e != nil || rep.Local == pressureobs.Valid {
		t.Fatal(rep, e)
	}
	// The safe scope cache is bounded by the job queue and never evicts live rows.
	for j := 0; j < maxPressureScopes; j++ {
		id := string(rune('A'+j/10)) + string(rune('0'+j%10))
		if e := p.recordScope(scopeFor(fixtureRecord(key, id), c.now(), pressure.Requirements{})); e != nil {
			t.Fatal(j, e)
		}
	}
	if e := p.recordScope(scopeFor(fixtureRecord(key, "extra"), c.now(), pressure.Requirements{})); e == nil {
		t.Fatal("scope cap")
	}
	if p.status().ScopeCount != maxPressureScopes {
		t.Fatal(p.status())
	}
	c.advance(31 * time.Second)
	if e := p.recordScope(scopeFor(fixtureRecord(key, "extra"), c.now(), pressure.Requirements{})); e != nil || p.status().ScopeCount != 1 {
		t.Fatal(e, p.status())
	}
}
func TestGuardedJobPressureExplicitOptInAndPersistedQueue(t *testing.T) {
	off, e := newJobPressure(jobPressureConfig{}, nil)
	if e != nil || off.status().Enabled || off.install(nil) != nil {
		t.Fatal(e)
	}
	p, c, key := pressureFixture(t, pressure.Requirements{})
	dir := t.TempDir()
	ctx := context.Background()
	store, e := p.openStore(dir)
	if e != nil {
		t.Fatal(e)
	}
	queued, e := store.Enqueue(ctx, plugins.JobRequest{ActorID: "fixture", Kind: key.Kind, PluginID: key.PluginID, JobID: key.JobID, Operation: key.Operation})
	if e != nil {
		t.Fatal(e)
	}
	// Simulate process restart by reopening persisted queued history, not a fake
	// successful job or active executor. Only a synthetic callback executes.
	store, e = p.openStore(dir)
	if e != nil {
		t.Fatal(e)
	}
	ran := make(chan string, 1)
	mgr, e := plugins.NewJobManager(store, func(_ context.Context, r plugins.JobRecord) (string, error) { ran <- r.RunID; return "fixture", nil }, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = p.install(mgr); e != nil {
		t.Fatal(e)
	}
	if e = mgr.Start(ctx); e != nil {
		t.Fatal(e)
	}
	defer mgr.Close()
	select {
	case <-ran:
		t.Fatal("persisted job ran on unknown pressure")
	case <-time.After(100 * time.Millisecond):
	}
	observePressure(t, p, c, 1000, nil)
	c.advance(2 * time.Second)
	observePressure(t, p, c, 2000, nil)
	if e = p.recordScope(scopeFor(queued, c.now(), pressure.Requirements{})); e != nil {
		t.Fatal(e)
	}
	select {
	case run := <-ran:
		if run != queued.RunID {
			t.Fatal(run)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("persisted deferred job did not resume")
	}
}
