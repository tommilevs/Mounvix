//go:build linux

package volumewriter

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

type testClock struct{ n atomic.Int64 }

func (c *testClock) now() time.Time          { return time.Unix(0, c.n.Load()) }
func (c *testClock) advance(d time.Duration) { c.n.Add(int64(d)) }
func testIdentity(n int) volumeguard.Identity {
	return volumeguard.Identity{MountPoint: fmt.Sprintf("/mnt/fixture-%d", n), UUID: fmt.Sprintf("10000000-0000-0000-0000-%012x", n), Marker: "0123456789abcdef0123456789abcdef"}
}
func testProof(id volumeguard.Identity, f Feature, now time.Time, gen uint64) FenceProof {
	return FenceProof{Identity: id, Feature: f, Instance: MountInstance{BootID: "20000000-0000-0000-0000-000000000001", NamespaceID: 42, MountID: 17, Major: 8, Minor: 2}, Generation: gen, ObservedAt: now, VolumeVerified: true, LegacyWritersFenced: true, ExternalWritersFenced: true, DurableFenceHeld: true}
}

type fakeFence struct {
	mu                   sync.Mutex
	proof                FenceProof
	proofErr, releaseErr error
	releaseCalls         int
	beforeProof          func(*fakeFence)
}

func (f *fakeFence) Proof() (FenceProof, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.beforeProof != nil {
		f.beforeProof(f)
	}
	return f.proof, f.proofErr
}
func (f *fakeFence) Release() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.releaseCalls++
	return f.releaseErr
}

type fakeAuthority struct {
	mu      sync.Mutex
	calls   int
	acquire func(context.Context, volumeguard.Identity, Feature) (ExternalFence, error)
}

func (a *fakeAuthority) AcquireExclusive(ctx context.Context, id volumeguard.Identity, f Feature) (ExternalFence, error) {
	a.mu.Lock()
	a.calls++
	fn := a.acquire
	a.mu.Unlock()
	return fn(ctx, id, f)
}
func newFixture(t *testing.T, ids ...volumeguard.Identity) (*registry, *testClock, *fakeAuthority, *Coordinator) {
	t.Helper()
	reg := &registry{entries: map[string]*entry{}}
	clock := &testClock{}
	clock.n.Store(time.Unix(100000, 0).UnixNano())
	a := &fakeAuthority{}
	opts := Options{time.Second, clock.now}
	c, e := newCoordinator(reg, ids, a, opts)
	if e != nil {
		t.Fatal(e)
	}
	return reg, clock, a, c
}
func mustLease(t *testing.T, c *Coordinator, id volumeguard.Identity, f Feature) *Lease {
	t.Helper()
	l, e := c.Acquire(context.Background(), id, f)
	if e != nil || l == nil {
		t.Fatal(l, e)
	}
	return l
}
func TestWriterLifetimeConflictsAcrossFeaturesAndCoordinators(t *testing.T) {
	id := testIdentity(1)
	reg, clock, a, c := newFixture(t, id)
	var generation uint64
	a.acquire = func(_ context.Context, id volumeguard.Identity, f Feature) (ExternalFence, error) {
		generation++
		return &fakeFence{proof: testProof(id, f, clock.now(), generation)}, nil
	}
	second, e := newCoordinator(reg, []volumeguard.Identity{id}, a, c.opts)
	if e != nil {
		t.Fatal(e)
	}
	l := mustLease(t, c, id, DAV)
	// Existing R3/R4 structural method contracts are both satisfied.
	var r3 interface {
		VerifyExclusive(volumeguard.Identity) error
	} = l
	var r4 interface {
		Verify(volumeguard.Identity) error
	} = l
	if r3.VerifyExclusive(id) != nil || r4.Verify(id) != nil {
		t.Fatal("valid lease denied")
	}
	for _, f := range []Feature{DAV, ResumableUpload, GuestUpload, PeerUpload, Trash, Background} {
		if _, e = second.Acquire(context.Background(), id, f); !errors.Is(e, ErrBusy) {
			t.Fatal(f, e)
		}
	}
	if a.calls != 1 {
		t.Fatal("conflicting feature called authority")
	}
	if e = c.Seal(); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	if e = l.Verify(id); e != nil {
		t.Fatal("seal revoked active route", e)
	}
	copied := *l
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	if e = copied.Release(); e != nil {
		t.Fatal("copied lease idempotent release", e)
	}
	if e = copied.Verify(id); !errors.Is(e, ErrUnavailable) {
		t.Fatal("copied lease revived ownership", e)
	}
	if e = l.Verify(id); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if e = c.Seal(); e != nil {
		t.Fatal(e)
	}
	if _, e = c.Acquire(context.Background(), id, DAV); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	next := mustLease(t, second, id, GuestUpload)
	defer next.Release()
	if generation != 2 {
		t.Fatal(generation)
	}
}
func TestWriterPendingConcurrentAcquireAndIndependentVolume(t *testing.T) {
	id, other := testIdentity(1), testIdentity(2)
	_, clock, a, c := newFixture(t, id, other)
	entered, unblock := make(chan struct{}), make(chan struct{})
	a.acquire = func(_ context.Context, d volumeguard.Identity, f Feature) (ExternalFence, error) {
		p := testProof(d, f, clock.now(), 1)
		if d == id {
			close(entered)
			<-unblock
		} else {
			p.Instance.MountID = 18
			p.Instance.Minor = 3
		}
		return &fakeFence{proof: p}, nil
	}
	type answer struct {
		l *Lease
		e error
	}
	out := make(chan answer, 1)
	go func() { l, e := c.Acquire(context.Background(), id, DAV); out <- answer{l, e} }()
	<-entered
	var wg sync.WaitGroup
	for j := 0; j < 20; j++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, e := c.Acquire(context.Background(), id, Trash); !errors.Is(e, ErrBusy) {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	l2 := mustLease(t, c, other, Background)
	defer l2.Release()
	close(unblock)
	first := <-out
	if first.e != nil || first.l == nil {
		t.Fatal(first.e)
	}
	defer first.l.Release()
	if a.calls != 2 {
		t.Fatal(a.calls)
	}
}
func TestWriterRemountRevocationAndStaleGeneration(t *testing.T) {
	id := testIdentity(1)
	_, clock, a, c := newFixture(t, id)
	f := &fakeFence{proof: testProof(id, ResumableUpload, clock.now(), 7)}
	a.acquire = func(context.Context, volumeguard.Identity, Feature) (ExternalFence, error) { return f, nil }
	l := mustLease(t, c, id, ResumableUpload)
	wrong := id
	wrong.Marker = "ffffffffffffffffffffffffffffffff"
	if e := l.Verify(wrong); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if e := l.Verify(id); e != nil {
		t.Fatal("mismatched request revoked valid lease", e)
	}
	// Revoked lease never silently revalidates even if a later proof reappears.
	f.proof.Instance.MountID++
	if e := l.Verify(id); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	f.proof.Instance.MountID--
	if e := l.Verify(id); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if _, e := c.Acquire(context.Background(), id, Trash); !errors.Is(e, ErrBusy) {
		t.Fatal("revocation freed lifetime", e)
	}
	if f.releaseCalls != 0 {
		t.Fatal("auto released while route active")
	}
	if e := l.Release(); e != nil {
		t.Fatal(e)
	}
	f.proof.Feature = Trash // same generation; reject even after release
	if _, e := c.Acquire(context.Background(), id, Trash); !errors.Is(e, ErrUnavailable) {
		t.Fatal("stale epoch accepted", e)
	}
	f.proof.Generation++
	f.proof.Instance.MountID++
	next := mustLease(t, c, id, Trash)
	defer next.Release()
	if e := next.Verify(id); e != nil {
		t.Fatal(e)
	}
}
func TestWriterAliasAndFreshnessFailClosed(t *testing.T) {
	id, other := testIdentity(1), testIdentity(2)
	_, clock, a, c := newFixture(t, id, other)
	f1 := &fakeFence{proof: testProof(id, DAV, clock.now(), 1)}
	f2 := &fakeFence{proof: testProof(other, GuestUpload, clock.now(), 1)}
	f2.proof.Instance.NamespaceID++
	f2.proof.Instance.MountID++ // same device, alias
	a.acquire = func(_ context.Context, d volumeguard.Identity, _ Feature) (ExternalFence, error) {
		if d == id {
			return f1, nil
		}
		return f2, nil
	}
	l := mustLease(t, c, id, DAV)
	defer l.Release()
	if _, e := c.Acquire(context.Background(), other, GuestUpload); !errors.Is(e, ErrBusy) {
		t.Fatal("device alias admitted", e)
	}
	if f2.releaseCalls != 1 {
		t.Fatal("rejected fence not cleaned")
	}
	// Live proof at the end of the observation call is valid, not future.
	f1.beforeProof = func(f *fakeFence) { clock.advance(time.Millisecond); f.proof.ObservedAt = clock.now() }
	if e := l.Verify(id); e != nil {
		t.Fatal(e)
	}
	f1.beforeProof = nil
	clock.advance(2 * time.Second)
	if e := l.Verify(id); !errors.Is(e, ErrUnavailable) {
		t.Fatal("stale proof admitted", e)
	}
	f1.proof.ObservedAt = clock.now()
	if e := l.Verify(id); !errors.Is(e, ErrUnavailable) {
		t.Fatal("revoked proof resurrected", e)
	}
}
func TestWriterExternalProofRequiredAndCleanupUncertainty(t *testing.T) {
	id, other := testIdentity(1), testIdentity(2)
	_, clock, a, c := newFixture(t, id, other)
	for _, change := range []func(*FenceProof){
		func(p *FenceProof) { p.LegacyWritersFenced = false }, func(p *FenceProof) { p.ExternalWritersFenced = false }, func(p *FenceProof) { p.DurableFenceHeld = false }, func(p *FenceProof) { p.VolumeVerified = false }, func(p *FenceProof) { p.ObservedAt = clock.now().Add(time.Second) }, func(p *FenceProof) { p.Instance.NamespaceID = 0 }, func(p *FenceProof) { p.Generation = 0 },
	} {
		f := &fakeFence{proof: testProof(id, DAV, clock.now(), 1)}
		change(&f.proof)
		a.acquire = func(context.Context, volumeguard.Identity, Feature) (ExternalFence, error) { return f, nil }
		if _, e := c.Acquire(context.Background(), id, DAV); !errors.Is(e, ErrUnavailable) {
			t.Fatal(e)
		}
		if f.releaseCalls != 1 {
			t.Fatal("invalid fence not released")
		}
	}
	f := &fakeFence{proof: testProof(id, DAV, clock.now(), 1), releaseErr: errors.New("uncertain")}
	f.proof.LegacyWritersFenced = false
	a.acquire = func(context.Context, volumeguard.Identity, Feature) (ExternalFence, error) { return f, nil }
	if _, e := c.Acquire(context.Background(), id, DAV); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal(e)
	}
	if _, e := c.Acquire(context.Background(), other, Background); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal("unclear acquisition cleanup allowed another writer", e)
	}
	if e := c.RetryFailedAcquisitionCleanup(); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal(e)
	}
	f.releaseErr = nil
	if e := c.RetryFailedAcquisitionCleanup(); e != nil {
		t.Fatal(e)
	}
	f.proof.LegacyWritersFenced = true
	l := mustLease(t, c, id, DAV)
	f.releaseErr = errors.New("uncertain")
	if e := l.Release(); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal(e)
	}
	if e := l.Verify(id); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if _, e := c.Acquire(context.Background(), other, Background); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal(e)
	}
	before := f.releaseCalls
	if e := c.RetryFailedAcquisitionCleanup(); e != nil {
		t.Fatal(e)
	}
	if f.releaseCalls != before {
		t.Fatal("coordinator cleaned owner-held lifetime")
	}
	f.releaseErr = nil
	if e := l.Release(); e != nil {
		t.Fatal(e)
	}
}
func TestWriterCancelledAcquireAndRegistryBound(t *testing.T) {
	id := testIdentity(1)
	reg, clock, a, c := newFixture(t, id)
	ctx, cancel := context.WithCancel(context.Background())
	f := &fakeFence{proof: testProof(id, DAV, clock.now(), 1)}
	a.acquire = func(context.Context, volumeguard.Identity, Feature) (ExternalFence, error) { cancel(); return f, nil }
	if _, e := c.Acquire(ctx, id, DAV); !errors.Is(e, ErrUnavailable) || f.releaseCalls != 1 {
		t.Fatal(e, f.releaseCalls)
	}
	if len(reg.entries) != 0 {
		t.Fatal("failed reservation leaked")
	}
	// Bound accepted UUID watermark registry without evicting old generations.
	for n := 0; n < MaxRememberedVolumes; n++ {
		reg.entries[testIdentity(n+10).UUID] = &entry{highest: 1}
	}
	if _, e := c.Acquire(context.Background(), id, DAV); !errors.Is(e, ErrUnavailable) {
		t.Fatal("watermark cap ignored", e)
	}
	if a.calls != 1 {
		t.Fatal("authority called beyond cap")
	}
	if _, e := c.Acquire(context.Background(), testIdentity(3), DAV); !errors.Is(e, ErrUnavailable) {
		t.Fatal("unconfigured UUID admitted", e)
	}
	if _, e := newCoordinator(reg, []volumeguard.Identity{id}, nil, c.opts); !errors.Is(e, ErrUnavailable) {
		t.Fatal("missing external authority accepted", e)
	}
	if _, e := newCoordinator(reg, []volumeguard.Identity{id, id}, a, c.opts); !errors.Is(e, ErrUnavailable) {
		t.Fatal("duplicate configured identity accepted", e)
	}
}
