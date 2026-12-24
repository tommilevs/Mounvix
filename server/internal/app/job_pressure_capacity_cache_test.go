package app

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/pressure"
	"github.com/tommilevs/Mounvix/server/internal/pressureobs"
	"github.com/tommilevs/Mounvix/server/internal/syscapacity"
)

func TestPressureCapacityCacheWindowCopyAndUnknown(t *testing.T) {
	var h hostCapacityState
	now := time.Unix(100000, 0)
	s := pressureInput(now, 0).Capacity.Snapshot
	h.record(now, s)
	if got := h.latestPressureCapacity(now); !got.ObservedAt.IsZero() {
		t.Fatal("completion-only panel sample eligible")
	}
	start, end := now.Add(time.Second), now.Add(2*time.Second)
	h.recordWindow(start, end, s)
	orig := s.Filesystems[0].TotalBytes
	s.Filesystems[0].TotalBytes = 1
	got := h.latestPressureCapacity(end)
	if got.ObservedAt != start || got.Snapshot.Filesystems[0].TotalBytes != orig {
		t.Fatal("cache replaced source timestamp or aliased input", got)
	}
	got.Snapshot.Filesystems[0].TotalBytes = 2
	if got = h.latestPressureCapacity(end.Add(time.Second)); got.ObservedAt != start || got.Snapshot.Filesystems[0].TotalBytes != orig {
		t.Fatal("cache read changed source", got)
	}
	if got = h.latestPressureCapacity(start); !got.ObservedAt.IsZero() {
		t.Fatal("uncompleted future sample accepted")
	}
	h.recordWindow(start, end, s) // duplicated completion is ambiguous
	if got = h.latestPressureCapacity(end); !got.ObservedAt.IsZero() {
		t.Fatal("duplicate completion renewed eligibility")
	}
	h.recordWindow(end, end.Add(time.Second), syscapacity.Snapshot{})
	if got = h.latestPressureCapacity(end.Add(time.Second)); !got.ObservedAt.IsZero() {
		t.Fatal("failed newest sample fell back to old healthy data")
	}
	over := pressureInput(now, 0).Capacity.Snapshot
	over.Filesystems = make([]syscapacity.Filesystem, syscapacity.MaxFilesystems+1)
	h.recordWindow(end.Add(time.Second), end.Add(2*time.Second), over)
	if got = h.latestPressureCapacity(end.Add(2 * time.Second)); !got.ObservedAt.IsZero() {
		t.Fatal("oversized source became eligible after truncation")
	}
}

func TestPressureCapacitySamplerActualWindow(t *testing.T) {
	var h hostCapacityState
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	started, completed, done := make(chan time.Time, 1), make(chan time.Time, 1), make(chan struct{})
	s := pressureInput(time.Unix(100000, 0), 0).Capacity.Snapshot
	go func() {
		h.runSamplerObserved(ctx, time.Millisecond, func(context.Context) syscapacity.Snapshot {
			started <- time.Now()
			return s
		}, func(at time.Time, _ syscapacity.Snapshot) {
			completed <- at
			cancel()
		})
		close(done)
	}()
	var inside, end time.Time
	select {
	case inside = <-started:
	case <-time.After(time.Second):
		t.Fatal("collector fixture did not start")
	}
	select {
	case end = <-completed:
	case <-time.After(time.Second):
		t.Fatal("collector fixture did not complete")
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("sampler fixture did not drain")
	}
	got := h.latestPressureCapacity(time.Now())
	if got.ObservedAt.IsZero() || got.ObservedAt.After(inside) || end.Before(inside) || got.ObservedAt.After(end) {
		t.Fatal("start not captured before existing collector", got.ObservedAt, inside, end)
	}
	if h.snapshot(end).State != "host_available" {
		t.Fatal("panel completion semantics changed")
	}
}

func TestJobPressureCachedResourcesNoRetimestamp(t *testing.T) {
	p, clock, key := pressureFixture(t, pressure.Requirements{})
	m := &hostMetrics{}
	fixture := fixtureRecord(key, "run-cache")
	ctx := context.Background()
	observe := func(tick uint64, freshHost, freshCapacity bool) pressureobs.Report {
		now := clock.now()
		in := pressureInput(now, tick)
		if freshHost {
			m.record(now, in.Host.Snapshot, nil)
		}
		if freshCapacity {
			m.capacity.recordWindow(now.Add(-time.Millisecond), now, in.Capacity.Snapshot)
		}
		// In contains apparently healthy caller-provided Host and Capacity:
		// the explicit cached bridge must override both even if unavailable.
		report, err := p.observeCachedResources(m, "fixture-volume", in)
		if err != nil {
			t.Fatal(err)
		}
		return report
	}
	if report := observe(1000, false, false); report.CPU != pressureobs.Unavailable || report.Capacity != pressureobs.Unavailable || report.Local == pressureobs.Valid {
		t.Fatal("caller override bypassed missing caches", report)
	}
	clock.advance(2 * time.Second)
	if report := observe(2000, true, true); report.Local != pressureobs.Valid {
		t.Fatal("fresh coherent source cache rejected", report)
	}
	clock.advance(2 * time.Second)
	if report := observe(3000, false, false); report.Local != pressureobs.Valid {
		t.Fatal("cached source unexpectedly incoherent", report)
	}
	if e := p.recordScope(scopeFor(fixture, clock.now(), pressure.Requirements{})); e != nil {
		t.Fatal(e)
	}
	if l, _ := p.admit(ctx, fixture, 0); l != nil {
		l.Release()
		t.Fatal("duplicate cached timestamps counted as recovery")
	}
	clock.advance(2 * time.Second)
	if report := observe(4000, true, true); report.Local != pressureobs.Valid {
		t.Fatal("fresh recovery cache rejected", report)
	}
	l, _ := p.admit(ctx, fixture, 0)
	if l == nil {
		t.Fatal("distinct fresh resource observations did not recover")
	}
	l.Release()
	clock.advance(61 * time.Second)
	if report := observe(5000, true, false); report.Capacity != pressureobs.Stale || report.Local == pressureobs.Valid {
		t.Fatal("capacity source start was refreshed instead of expiring", report)
	}
	if l, _ := p.admit(ctx, fixture, 0); l != nil {
		l.Release()
		t.Fatal("stale capacity admitted")
	}
	clock.advance(2 * time.Second)
	// Exact independently supplied target mismatch cannot be promoted by cache.
	now := clock.now()
	in := pressureInput(now, 6000)
	m.record(now, in.Host.Snapshot, nil)
	m.capacity.recordWindow(now.Add(-time.Millisecond), now, in.Capacity.Snapshot)
	in.Target.Mount.MountID++
	report, err := p.observeCachedResources(m, "fixture-volume", in)
	if err != nil || report.Capacity != pressureobs.TargetMismatch || report.Local == pressureobs.Valid {
		t.Fatal("cached capacity inferred wrong target identity", report, err)
	}
}

func TestJobPressureCachedAcquisitionSerializesObservation(t *testing.T) {
	type cachedObserver func(*jobPressure, *hostMetrics, string, pressureobs.Input) (pressureobs.Report, error)
	for _, tc := range []struct {
		name    string
		observe cachedObserver
	}{
		{"explicit-capacity", (*jobPressure).observeCached},
		{"cached-resources", (*jobPressure).observeCachedResources},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, clock, _ := pressureFixture(t, pressure.Requirements{})
			m := &hostMetrics{}
			firstTime := clock.now()
			in := pressureInput(firstTime, 1000)
			m.record(firstTime, in.Host.Snapshot, nil)
			m.capacity.recordWindow(firstTime.Add(-time.Millisecond), firstTime, in.Capacity.Snapshot)

			// Block only the existing in-memory host cache. The first call
			// observes the clock under the pressure lock, then must wait for
			// this cache; no sleeps or actual sampler I/O are involved.
			m.mu.Lock()
			locked := true
			defer func() {
				if locked {
					m.mu.Unlock()
				}
			}()
			entered := make(chan struct{})
			var once sync.Once
			p.now = func() time.Time {
				now := clock.now()
				once.Do(func() { close(entered) })
				return now
			}
			type result struct {
				report pressureobs.Report
				err    error
			}
			first := make(chan result, 1)
			go func() {
				r, e := tc.observe(p, m, "fixture-volume", in)
				first <- result{r, e}
			}()
			select {
			case <-entered:
			case <-time.After(2 * time.Second):
				t.Fatal("cached observer did not enter before acquiring host cache")
			}
			// Deterministic: host cache is still held here. An observer which
			// gathers before taking p.mu would allow this lock to succeed.
			if p.mu.TryLock() {
				p.mu.Unlock()
				t.Fatal("cache gathering was outside observation serialization")
			}
			clock.advance(2 * time.Second)
			secondTime := clock.now()
			revoked := pressureInput(secondTime, 2000)
			revoked.Target.Verified = false
			secondStarted := make(chan struct{})
			second := make(chan result, 1)
			go func() {
				close(secondStarted)
				r, e := p.observe("fixture-volume", revoked)
				second <- result{r, e}
			}()
			<-secondStarted
			m.mu.Unlock()
			locked = false
			var a, b result
			select {
			case a = <-first:
			case <-time.After(2 * time.Second):
				t.Fatal("cached observation failed to drain")
			}
			select {
			case b = <-second:
			case <-time.After(2 * time.Second):
				t.Fatal("later observation failed to drain")
			}
			if a.err != nil || a.report.Local != pressureobs.Valid {
				t.Fatal("first observation invalid", a)
			}
			if b.err != nil || b.report.Local == pressureobs.Valid || b.report.Target != pressureobs.Unavailable {
				t.Fatal("revocation not observed", b)
			}
			p.mu.Lock()
			last, valid := p.lastCycle, p.localValid
			p.mu.Unlock()
			if last != secondTime || valid {
				t.Fatal("earlier cached observation overwrote later revocation", last, valid)
			}
		})
	}
}
