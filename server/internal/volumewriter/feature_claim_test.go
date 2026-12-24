//go:build linux

package volumewriter

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

func TestFeatureClaimExactTypeSingleAttachmentAndDrain(t *testing.T) {
	id := testIdentity(1)
	_, clock, a, c := newFixture(t, id)
	f := &fakeFence{proof: testProof(id, GuestUpload, clock.now(), 1)}
	a.acquire = func(context.Context, volumeguard.Identity, Feature) (ExternalFence, error) { return f, nil }
	l := mustLease(t, c, id, GuestUpload)
	for _, other := range []Feature{DAV, ResumableUpload, PeerUpload, Trash, Background} {
		if _, e := l.ClaimFeature(id, other); !errors.Is(e, ErrUnavailable) {
			t.Fatal(other, e)
		}
	}
	wrong := id
	wrong.Marker = "ffffffffffffffffffffffffffffffff"
	if _, e := l.ClaimFeature(wrong, GuestUpload); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	var wg sync.WaitGroup
	claims := make(chan FeatureClaim, 20)
	for n := 0; n < 20; n++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			claim, e := l.ClaimFeature(id, GuestUpload)
			if e == nil {
				claims <- claim
			} else if !errors.Is(e, ErrBusy) {
				t.Error(e)
			}
		}()
	}
	wg.Wait()
	close(claims)
	if len(claims) != 1 {
		t.Fatal("multiple constructors attached", len(claims))
	}
	claim := <-claims
	if e := claim.VerifyFeature(id, GuestUpload); e != nil {
		t.Fatal(e)
	}
	if e := claim.VerifyFeature(id, PeerUpload); !errors.Is(e, ErrUnavailable) {
		t.Fatal("cross-feature reuse", e)
	}
	if e := l.Verify(id); !errors.Is(e, ErrUnavailable) {
		t.Fatal("legacy identity-only bypass", e)
	}
	if e := l.Release(); !errors.Is(e, ErrBusy) || f.releaseCalls != 0 {
		t.Fatal("released while active", e)
	}
	if e := claim.CloseAfterDrain(nil); e != nil {
		t.Fatal(e)
	}
	if e := claim.VerifyFeature(id, GuestUpload); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if _, e := l.ClaimFeature(id, GuestUpload); !errors.Is(e, ErrBusy) {
		t.Fatal("reattached after drain", e)
	}
	if e := l.Release(); e != nil || f.releaseCalls != 1 {
		t.Fatal(e, f.releaseCalls)
	}
	if e := l.Release(); e != nil || f.releaseCalls != 1 {
		t.Fatal(e, f.releaseCalls)
	}
}
func TestFeatureClaimUncertainCloseCannotBeCleared(t *testing.T) {
	id, other := testIdentity(1), testIdentity(2)
	_, clock, a, c := newFixture(t, id, other)
	f := &fakeFence{proof: testProof(id, Trash, clock.now(), 1)}
	a.acquire = func(context.Context, volumeguard.Identity, Feature) (ExternalFence, error) { return f, nil }
	l := mustLease(t, c, id, Trash)
	claim, e := l.ClaimFeature(id, Trash)
	if e != nil {
		t.Fatal(e)
	}
	if e = claim.CloseAfterDrain(errors.New("uncertain store close")); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal(e)
	}
	if e = claim.CloseAfterDrain(nil); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal("later nil cleared uncertainty", e)
	}
	if e = claim.VerifyFeature(id, Trash); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if e = l.Release(); !errors.Is(e, ErrCleanupUncertain) || f.releaseCalls != 0 {
		t.Fatal("uncertain close released external fence", e)
	}
	if _, e = c.Acquire(context.Background(), other, Background); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal(e)
	}
	if e = c.Seal(); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
}
func TestFeatureClaimActualFileAuthorityLifetimeFixture(t *testing.T) {
	dir := authorityDir(t)
	a, ext, _, clock := authorityFixture(t, dir, 0)
	if e := a.Provision(context.Background()); e != nil {
		t.Fatal(e)
	}
	reg := &registry{entries: map[string]*entry{}}
	c, e := newCoordinator(reg, []volumeguard.Identity{a.cfg.Identity}, a, Options{MaxProofAge: a.cfg.MaxProofAge, Now: clock.now})
	if e != nil {
		t.Fatal(e)
	}
	l := mustLease(t, c, a.cfg.Identity, ResumableUpload)
	claim, e := l.ClaimFeature(a.cfg.Identity, ResumableUpload)
	if e != nil {
		t.Fatal(e)
	}
	if e = claim.VerifyFeature(a.cfg.Identity, ResumableUpload); e != nil {
		t.Fatal(e)
	}
	if e = l.Release(); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	if r := receiptFixture(t, a); r.Phase != EpochHeld || ext.last.releaseCalls != 0 {
		t.Fatal(r)
	}
	if e = claim.CloseAfterDrain(nil); e != nil {
		t.Fatal(e)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	if r := receiptFixture(t, a); r.Phase != EpochIdle || ext.last.releaseCalls != 1 {
		t.Fatal(r)
	}
}
