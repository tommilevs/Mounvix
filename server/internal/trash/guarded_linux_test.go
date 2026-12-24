//go:build linux && (amd64 || arm64)

package trash

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const trashMarkerFixture = "0123456789abcdef0123456789abcdef"

type trashLeaseFixture struct {
	allow                      atomic.Bool
	mu                         sync.Mutex
	id                         volumeguard.Identity
	feature                    volumewriter.Feature
	claimed, active, failClose bool
}

func (l *trashLeaseFixture) ClaimFeature(id volumeguard.Identity, f volumewriter.Feature) (volumewriter.FeatureClaim, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.allow.Load() || l.id != id || l.feature != f {
		return nil, volumewriter.ErrUnavailable
	}
	if l.claimed {
		return nil, volumewriter.ErrBusy
	}
	l.claimed = true
	l.active = true
	return l, nil
}
func (l *trashLeaseFixture) VerifyFeature(id volumeguard.Identity, f volumewriter.Feature) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.allow.Load() || !l.active || l.id != id || l.feature != f {
		return ErrUnavailable
	}
	return nil
}
func (l *trashLeaseFixture) CloseAfterDrain(e error) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.active = false
	if e != nil || l.failClose {
		l.failClose = true
		return volumewriter.ErrCleanupUncertain
	}
	return nil
}
func freshTrashPin(t *testing.T, d string) *volumeguard.PinnedRoot {
	t.Helper()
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
	return p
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
	lease := &trashLeaseFixture{id: id, feature: volumewriter.Trash}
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
	}, MutationGrant: func(_ context.Context, a Access) (func(), error) {
		if !allow.Load() || a.Owner == "blocked" || a.Destination == "denied" {
			return nil, ErrForbidden
		}
		return func() {}, nil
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
	p2 := freshTrashPin(t, d)
	if dup, e := openGuardedPinned(c, p2, id, p2.VerifyMarker, o); dup != nil || !errors.Is(e, ErrBusy) {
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
	p = freshTrashPin(t, d)
	lease := &trashLeaseFixture{id: id, feature: volumewriter.Trash}
	lease.allow.Store(true)
	o.Lease = lease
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
	release, e := g.store.ensureGrant(c, recordAccess(OpMove, r))
	if e != nil {
		t.Fatal(e)
	}
	if e = g.store.save(r); e != nil {
		release()
		t.Fatal(e)
	}
	if e = g.store.rename(c, r, OpMove, false); e != nil {
		release()
		t.Fatal(e)
	}
	release()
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

func TestGuardedTrashStableLateGrantIntentAndReceipt(t *testing.T) {
	c := context.Background()
	d, p, id, o, _, _, _ := guardedTrashFixture(t)
	grantAllowed := false
	held := false
	receipts := 0
	o.Authorize = func(_ context.Context, a Access) error {
		if held {
			t.Error("recursive ACL lookup while mutation grant held")
			return ErrForbidden
		}
		return nil
	}
	o.MutationGrant = func(_ context.Context, a Access) (func(), error) {
		if !grantAllowed {
			return nil, ErrForbidden
		}
		if held || a.Owner != "alice" || a.Original != "grant.bin" || a.ID == "" || a.Size != 4 {
			return nil, ErrForbidden
		}
		held = true
		return func() {
			raw, e := os.ReadFile(filepath.Join(d, meta(a.ID)))
			var r Record
			if e != nil || json.Unmarshal(raw, &r) != nil {
				t.Error("stable grant released before durable receipt", e)
			}
			if a.Operation == OpMove {
				if r.Phase != Trashed || a.Destination != "" {
					t.Error("move grant released before trashed receipt")
				}
				if _, e = os.Stat(filepath.Join(d, "grant.bin")); !errors.Is(e, os.ErrNotExist) {
					t.Error("move grant released before namespace mutation")
				}
			} else if a.Operation == OpRestore {
				if r.Phase != Restored || a.Destination != "restored-grant.bin" {
					t.Error("restore grant released before restored receipt")
				}
				if b, e := os.ReadFile(filepath.Join(d, a.Destination)); e != nil || string(b) != "file" {
					t.Error("restore grant released before namespace mutation")
				}
			} else {
				t.Error("wrong mutation grant")
			}
			receipts++
			held = false
		}, nil
	}
	g, e := openGuardedPinned(c, p, id, p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	defer g.Close()
	if e = os.WriteFile(filepath.Join(d, "grant.bin"), []byte("file"), 0644); e != nil {
		t.Fatal(e)
	}
	if _, e = g.Move(c, "alice", "grant.bin"); !errors.Is(e, ErrForbidden) {
		t.Fatal("late grant denial accepted", e)
	}
	if items, e := os.ReadDir(filepath.Join(d, StageName)); e != nil || len(items) != 0 {
		t.Fatal("denied grant persisted intent")
	}
	grantAllowed = true
	r, e := g.Move(c, "alice", "grant.bin")
	if e != nil || r.Phase != Trashed || held {
		t.Fatal(r, e)
	}
	grantAllowed = false
	if _, e = g.Restore(c, "alice", r.ID, "restored-grant.bin"); !errors.Is(e, ErrForbidden) {
		t.Fatal("late restore denial accepted", e)
	}
	if _, e = os.Stat(filepath.Join(d, "restored-grant.bin")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("denied restore changed namespace")
	}
	grantAllowed = true
	rr, e := g.Restore(c, "alice", r.ID, "restored-grant.bin")
	if e != nil || rr.Phase != Restored || held || receipts != 2 {
		t.Fatal(rr, e, receipts)
	}
}
func TestGuardedTrashFeatureMismatchNoGrantStickyDrain(t *testing.T) {
	c := context.Background()
	d, p, id, o, _, _, _ := guardedTrashFixture(t)
	o.MutationGrant = nil
	if g, e := openGuardedPinned(c, p, id, p.VerifyMarker, o); g != nil || !errors.Is(e, ErrInvalid) {
		t.Fatal("missing mutation grant accepted", e)
	}
	p = freshTrashPin(t, d)
	o.MutationGrant = func(context.Context, Access) (func(), error) { return func() {}, nil }
	wrong := &trashLeaseFixture{id: id, feature: volumewriter.ResumableUpload}
	wrong.allow.Store(true)
	o.Lease = wrong
	if g, e := openGuardedPinned(c, p, id, p.VerifyMarker, o); g != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("wrong feature accepted", e)
	}
	if _, e := os.Stat(filepath.Join(d, StageName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("wrong feature created stage")
	}
	p = freshTrashPin(t, d)
	lease := &trashLeaseFixture{id: id, feature: volumewriter.Trash, failClose: true}
	lease.allow.Store(true)
	o.Lease = lease
	g, e := openGuardedPinned(c, p, id, p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	if e = g.Close(); !errors.Is(e, volumewriter.ErrCleanupUncertain) {
		t.Fatal("uncertain close lost", e)
	}
	if e = g.Close(); !errors.Is(e, volumewriter.ErrCleanupUncertain) {
		t.Fatal("sticky close cleared", e)
	}
	if claimTrash(id) {
		releaseTrash(id)
		t.Fatal("uncertain drain released local registry")
	}
	// Fixture-only cleanup of process map for independent tests; the production
	// uncertain path never clears this registry.
	releaseTrash(id)
}
