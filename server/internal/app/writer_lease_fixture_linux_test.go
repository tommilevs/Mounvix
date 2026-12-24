//go:build linux

package app

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

// Synthetic external authority is TEST-ONLY, no real host exclusion or mount
// claim. App fixture uses the real coordinator/feature claim state machine.
type routeFixtureAuthority struct {
	valid    atomic.Bool
	epoch    atomic.Uint64
	released atomic.Uint64
}
type routeFixtureFence struct {
	authority *routeFixtureAuthority
	proof     volumewriter.FenceProof
	closed    atomic.Bool
}

func (a *routeFixtureAuthority) AcquireExclusive(_ context.Context, id volumeguard.Identity, f volumewriter.Feature) (volumewriter.ExternalFence, error) {
	if !a.valid.Load() {
		return nil, volumewriter.ErrUnavailable
	}
	return &routeFixtureFence{authority: a, proof: volumewriter.FenceProof{Identity: id, Feature: f, Instance: volumewriter.MountInstance{BootID: "11111111-2222-3333-4444-555555555555", NamespaceID: 1, MountID: 2, Major: 8, Minor: 1}, Generation: a.epoch.Add(1), VolumeVerified: true, LegacyWritersFenced: true, ExternalWritersFenced: true, DurableFenceHeld: true}}, nil
}
func (f *routeFixtureFence) Proof() (volumewriter.FenceProof, error) {
	if f.closed.Load() || !f.authority.valid.Load() {
		return volumewriter.FenceProof{}, volumewriter.ErrUnavailable
	}
	p := f.proof
	p.ObservedAt = time.Now()
	return p, nil
}
func (f *routeFixtureFence) Release() error {
	if f.closed.CompareAndSwap(false, true) {
		f.authority.released.Add(1)
	}
	return nil
}
func newRouteWriterFixture(t *testing.T, id volumeguard.Identity) (*volumewriter.Coordinator, *routeFixtureAuthority) {
	t.Helper()
	a := &routeFixtureAuthority{}
	a.valid.Store(true)
	c, e := volumewriter.New([]volumeguard.Identity{id}, a, volumewriter.Options{Now: time.Now, MaxProofAge: 3 * time.Second})
	if e != nil {
		t.Fatal(e)
	}
	return c, a
}
