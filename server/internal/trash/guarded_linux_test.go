//go:build linux && (amd64 || arm64)

package trash

import (
	"context"
	"errors"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

const trashMarkerFixture = "0123456789abcdef0123456789abcdef"

type trashLeaseFixture struct{ allow atomic.Bool }

func (l *trashLeaseFixture) VerifyExclusive(volumeguard.Identity) error {
	if !l.allow.Load() {
		return ErrUnavailable
	}
	return nil
}
func guardedTrashFixture(t *testing.T) (string, *volumeguard.PinnedRoot, volumeguard.Identity, GuardedOptions, *trashLeaseFixture, *atomic.Bool, *atomic.Bool) {
	t.Helper()
	d := t.TempDir()
	if e := os.WriteFile(filepath.Join(d, MarkerName), []byte(trashMarkerFixture), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(d)
	if e != nil {
		t.Fatal(e)
	}
	p, e := volumeguard.PinDirectory(f, trashMarkerFixture)
	if e != nil {
		f.Close()
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Close() })
	id := volumeguard.Identity{MountPoint: d, UUID: "12345678-1234-1234-1234-123456789abc", Marker: trashMarkerFixture}
	lease := &trashLeaseFixture{}
	lease.allow.Store(true)
	allow := &atomic.Bool{}
	allow.Store(true)
	iso := &atomic.Bool{}
	iso.Store(true)
	o := GuardedOptions{Limits: Limits{ScanLimit: 8, MaxEntries: 4, MaxBytes: 32, Retention: time.Hour}, ReserveBytes: 4096, Lease: lease, Isolated: func(*volumeguard.PinnedRoot) bool { return iso.Load() }, Authorize: func(_ context.Context, a Access) error {
		if !allow.Load() || a.Owner == "blocked" || a.Destination == "denied" {
			return ErrForbidden
		}
		return nil
	}}
	return d, p, id, o, lease, allow, iso
}
func TestGuardedTrashExactMoveRestoreACLQuotaAndCollision(t *testing.T) {
	c := context.Background()
	d, p, id, o, lease, allow, iso := guardedTrashFixture(t)
	g, e := openGuardedPinned(c, p, id, p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if dup, e := openGuardedPinned(c, p, id, p.VerifyMarker, o); dup != nil || !errors.Is(e, ErrBusy) {
		t.Fatal("second store admitted", e)
	}
	if _, e = p.Stat(StageName); !errors.Is(e, os.ErrPermission) {
		t.Fatalf("public stage stat %v", e)
	}
	if _, e = p.OpenFile(StageName, os.O_RDONLY, 0); !errors.Is(e, os.ErrPermission) {
		t.Fatalf("public stage open %v", e)
	}
	if e = p.Rename(StageName, "stolen"); !errors.Is(e, os.ErrPermission) {
		t.Fatalf("public stage rename %v", e)
	}
	name := "leaf.bin"
	source := filepath.Join(d, name)
	if e = os.WriteFile(source, []byte("original"), 0644); e != nil {
		t.Fatal(e)
	}
	info, e := os.Stat(source)
	if e != nil {
		t.Fatal(e)
	}
	allow.Store(false)
	if _, e = g.Move(c, "alice", name); !errors.Is(e, ErrForbidden) {
		t.Fatal("ACL denial lost", e)
	}
	allow.Store(true)
	lease.allow.Store(false)
	if _, e = g.Move(c, "alice", name); !errors.Is(e, ErrUnavailable) {
		t.Fatal("lease revocation bypassed", e)
	}
	lease.allow.Store(true)
	iso.Store(false)
	if _, e = g.Move(c, "alice", name); !errors.Is(e, ErrUnavailable) {
		t.Fatal("isolation revocation bypassed", e)
	}
	iso.Store(true)
	r, e := g.Move(c, "alice", name)
	if e != nil || r.Phase != Trashed {
		t.Fatal(r, e)
	}
	if _, e = os.Stat(source); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("source still exists")
	}
	b, e := os.ReadFile(filepath.Join(d, payload(r.ID)))
	if e != nil || string(b) != "original" {
		t.Fatal("private content failed", e)
	}
	if e = os.WriteFile(source, []byte("collision"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Restore(c, "bob", r.ID, ""); !errors.Is(e, ErrNotFound) {
		t.Fatal("cross owner restored", e)
	}
	if _, e = g.Restore(c, "alice", r.ID, "denied"); !errors.Is(e, ErrForbidden) {
		t.Fatal("dest ACL denied", e)
	}
	if _, e = g.Restore(c, "alice", r.ID, ""); !errors.Is(e, ErrCollision) {
		t.Fatal("collision not rejected", e)
	}
	r, e = g.Restore(c, "alice", r.ID, "restored.bin")
	if e != nil || r.Phase != Restored {
		t.Fatal(r, e)
	}
	restored, e := os.Stat(filepath.Join(d, "restored.bin"))
	if e != nil || !os.SameFile(info, restored) || restored.Mode().Perm() != 0644 {
		t.Fatal("restore lost inode/mode", e)
	}
	b, e = os.ReadFile(source)
	if e != nil || string(b) != "collision" {
		t.Fatal("collision changed")
	}
	plan, e := g.DryRun(c, "alice")
	if e != nil || len(plan.Records) != 1 || plan.OwnerBytes != 0 {
		t.Fatal(plan, e)
	}
	if e = os.WriteFile(filepath.Join(d, "large.bin"), make([]byte, 33), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Move(c, "alice", "large.bin"); !errors.Is(e, ErrQuota) {
		t.Fatal("quota bypass", e)
	}
	if _, e = os.Stat(filepath.Join(d, "large.bin")); e != nil {
		t.Fatal("quota rejected source changed", e)
	}
}
func TestGuardedTrashRejectsAmbientMarkerStageAndAliases(t *testing.T) {
	c := context.Background()
	d, p, id, o, _, _, _ := guardedTrashFixture(t)
	if g, e := OpenGuarded(c, id, o); g != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("ambient directory accepted", e)
	}
	if _, e := os.Stat(filepath.Join(d, StageName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("ambient staging created")
	}
	g, e := openGuardedPinned(c, p, id, p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if e = os.WriteFile(filepath.Join(d, "keep.bin"), []byte("keep"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(filepath.Join(d, "keep.bin"), filepath.Join(d, "alias")); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Move(c, "alice", "alias"); !errors.Is(e, ErrUnsupportedFile) {
		t.Fatal("hardlink alias accepted", e)
	}
	if e = os.Symlink("keep.bin", filepath.Join(d, "sym")); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Move(c, "alice", "sym"); e == nil {
		t.Fatal("symlink accepted")
	}
	if e = os.Rename(filepath.Join(d, StageName), filepath.Join(d, "old-stage")); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(d, StageName), 0700); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Move(c, "alice", "keep.bin"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("replacement stage accepted", e)
	}
	if e = os.Remove(filepath.Join(d, StageName)); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(d, "old-stage"), filepath.Join(d, StageName)); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(d, MarkerName), filepath.Join(d, "old-marker")); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(d, MarkerName), []byte(trashMarkerFixture), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Move(c, "alice", "keep.bin"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("marker replacement accepted", e)
	}
	b, e := os.ReadFile(filepath.Join(d, "keep.bin"))
	if e != nil || string(b) != "keep" {
		t.Fatal("original changed", e)
	}
}
func TestGuardedTrashReserveAndPrivateSymlink(t *testing.T) {
	c := context.Background()
	d, p, id, o, _, _, _ := guardedTrashFixture(t)
	o.ReserveBytes = ^uint64(0)
	if g, e := openGuardedPinned(c, p, id, p.VerifyMarker, o); g != nil || !errors.Is(e, ErrQuota) {
		t.Fatal("reserve accepted", e)
	}
	if e := os.Remove(filepath.Join(d, StageName)); e != nil {
		t.Fatal(e)
	}
	outside := t.TempDir()
	if e := os.Symlink(outside, filepath.Join(d, StageName)); e != nil {
		t.Fatal(e)
	}
	o.ReserveBytes = 4096
	if g, e := openGuardedPinned(c, p, id, p.VerifyMarker, o); g != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("symlink stage accepted", e)
	}
	if b, e := os.ReadDir(outside); e != nil || len(b) != 0 {
		t.Fatal("outside changed", e)
	}
}
func TestGuardedTrashInterruptedMoveReceiptResume(t *testing.T) {
	c := context.Background()
	d, p, id, o, _, _, _ := guardedTrashFixture(t)
	g, e := openGuardedPinned(c, p, id, p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	name := "pending.bin"
	original := filepath.Join(d, name)
	if e = os.WriteFile(original, []byte("payload"), 0640); e != nil {
		t.Fatal(e)
	}
	st, e := os.Stat(original)
	if e != nil {
		t.Fatal(e)
	}
	stamp, e := sourceStamp(st)
	if e != nil {
		t.Fatal(e)
	}
	rid := "0123456789abcdef0123456789abcdef"
	now := time.Now().UTC()
	r := Record{ID: rid, Owner: "alice", Original: name, Phase: Moving, Size: st.Size(), Stamp: stamp, CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	// Synthetic durable intent + completed namespace move, before its receipt.
	if e = g.stage.Mkdir(entry(rid), 0700); e != nil {
		t.Fatal(e)
	}
	if e = g.store.save(r); e != nil {
		t.Fatal(e)
	}
	if e = g.store.rename(c, r, OpMove, false); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(original, []byte("new"), 0600); e != nil {
		t.Fatal(e)
	}
	rr, e := g.Resume(c, "alice", rid)
	if e != nil || rr.Phase != Trashed {
		t.Fatal(rr, e)
	}
	b, e := os.ReadFile(original)
	if e != nil || string(b) != "new" {
		t.Fatal("unrelated replacement changed")
	}
	rr, e = g.Restore(c, "alice", rid, "recovered.bin")
	if e != nil || rr.Phase != Restored {
		t.Fatal(rr, e)
	}
	b, e = os.ReadFile(filepath.Join(d, "recovered.bin"))
	if e != nil || string(b) != "payload" {
		t.Fatal("recovered corrupt", e)
	}
}
