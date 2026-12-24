//go:build linux && (amd64 || arm64)

package fileversions

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

type restoreAuthorityFixture struct {
	source, storage          volumeguard.Identity
	active, claimed, allow   bool
	watch, mutate, collision string
	acted                    bool
}

func (a *restoreAuthorityFixture) ClaimVersionRestore(s, d volumeguard.Identity) (RestoreClaim, error) {
	if a.claimed || !a.allow || s != a.source || d != a.storage {
		return nil, ErrUnavailable
	}
	a.claimed = true
	a.active = true
	return a, nil
}
func (a *restoreAuthorityFixture) VerifyVersionRestore(s, d volumeguard.Identity) error {
	if !a.active || !a.allow || s != a.source || d != a.storage {
		return ErrUnavailable
	}
	if a.watch != "" && !a.acted {
		if st, e := os.Stat(a.watch); e == nil && st.Size() > 0 {
			a.acted = true
			if a.mutate != "" {
				if e = os.Chmod(a.mutate, 0600); e != nil {
					return e
				}
				if e = os.WriteFile(a.mutate, []byte("other"), 0600); e != nil {
					return e
				}
				if e = os.Chmod(a.mutate, 0400); e != nil {
					return e
				}
			}
			if a.collision != "" {
				if e = os.WriteFile(a.collision, []byte("unrelated"), 0600); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
func (a *restoreAuthorityFixture) CloseAfterDrain(e error) error { a.active = false; return e }

type restoredFixture struct {
	f           *providerFixture
	r           *restoreExecutor
	authority   *restoreAuthorityFixture
	q           RestoreRequest
	confirmed   Receipt
	allow, held bool
	permit      bool
}

func newRestoreFixture(t *testing.T) *restoredFixture {
	return newRestoreFixtureContent(t, "hello", 64, nil)
}
func newRestoreFixtureContent(t *testing.T, contents string, maxFile int64, observe func() func()) *restoredFixture {
	return newRestoreFixtureWithOptions(t, contents, maxFile, observe, nil, nil)
}
func newRestoreFixtureMetadata(t *testing.T, before func(string), after func(*providerFixture, SnapshotRequest, SnapshotResult)) *restoredFixture {
	return newRestoreFixtureWithOptions(t, "hello", 64, nil, before, after)
}
func newRestoreFixtureWithOptions(t *testing.T, contents string, maxFile int64, observe func() func(), before func(string), after func(*providerFixture, SnapshotRequest, SnapshotResult)) *restoredFixture {
	t.Helper()
	c := context.Background()
	f := newProviderFixtureLimits(t, maxFile, maxFile*2)
	q := fixtureSource(t, f, "folder/file.txt", contents)
	if before != nil {
		before(filepath.Join(f.sourceDir, q.Path))
	}
	done := func() {}
	if observe != nil {
		done = observe()
	}
	snap, e := f.p.Snapshot(c, q)
	done()
	if e != nil {
		t.Fatal(e)
	}
	if after != nil {
		after(f, q, snap)
	}
	stateDir := t.TempDir()
	if e = os.Chmod(stateDir, 0700); e != nil {
		t.Fatal(e)
	}
	state, e := os.OpenRoot(stateDir)
	if e != nil {
		t.Fatal(e)
	}
	pin := pinProviderFixture(t, f.sourceDir, markerFixture)
	o := Options{Limits: Limits{MaxRecords: 4, MaxPerFile: 2, KeepLatest: 1, MaxFileBytes: maxFile, MaxTotalBytes: maxFile * 2, MaxOwnerBytes: maxFile * 2, MaxAge: time.Hour}, Isolated: func(*volumeguard.PinnedRoot) bool { return true }, Authorize: func(context.Context, Access) error { return nil }, RecordGrant: func(context.Context, Access) (func(), error) { return func() {}, nil }, VerifyObject: f.p.VerifyObject, ProofTimeout: time.Second * 3}
	index, e := openPinned(c, f.sourceID, pin, state, pin.VerifyMarker, o, false)
	if e != nil {
		t.Fatal(e)
	}
	req, e := snap.IndexRequest(q.RequestKey)
	if e != nil {
		t.Fatal(e)
	}
	v, e := index.Record(c, req)
	if e != nil {
		t.Fatal(e)
	}
	plan, e := index.PrepareRestore(c, "alice", v.ID, "folder/restored.txt")
	if e != nil || plan.Receipt != v {
		t.Fatal(plan, e)
	}
	if e = index.Close(); e != nil {
		t.Fatal(e)
	}
	if e = f.p.Close(); e != nil {
		t.Fatal(e)
	}
	// Restore only after previous snapshot lease has drained.
	s := pinProviderFixture(t, f.sourceDir, markerFixture)
	d := pinProviderFixture(t, f.dstDir, storageFixtureMarker)
	a := &restoreAuthorityFixture{source: f.sourceID, storage: f.dstID, allow: true}
	x := &restoredFixture{f: f, authority: a, confirmed: v, allow: true, permit: true, q: RestoreRequest{Owner: "alice", RequestKey: "restore-unique", Target: plan.Target, Confirmed: v}}
	r, e := newRestorePinned(s, d, f.sourceID, f.dstID, func() error {
		if s.VerifyMarker() != nil || d.VerifyMarker() != nil {
			return ErrUnavailable
		}
		return nil
	}, RestoreOptions{Authority: a, Isolated: func(*volumeguard.PinnedRoot, *volumeguard.PinnedRoot) bool { return true }, ConfirmGrant: func(_ context.Context, q RestoreRequest) (Receipt, func(), error) {
		if !x.allow || x.held || q.Owner != "alice" || q.Confirmed != x.confirmed || q.Target != x.q.Target {
			return Receipt{}, nil, ErrForbidden
		}
		x.held = true
		return x.confirmed, func() { x.held = false }, nil
	}, PermitMetadata: func(_ context.Context, q RestoreRequest, m FileMetadata) error {
		if !x.held || !x.permit || m != x.confirmed.Metadata || q.Confirmed != x.confirmed {
			return ErrForbidden
		}
		return nil
	}, MaxReceipts: 4, ReserveBytes: 4096, WorkTimeout: time.Second * 5})
	if e != nil {
		t.Fatal(e)
	}
	x.r = r
	t.Cleanup(func() { r.Close() })
	return x
}
func TestRestoreConfirmedReceiptReadbackReplay(t *testing.T) {
	f := newRestoreFixture(t)
	c := context.Background()
	target := filepath.Join(f.f.sourceDir, f.q.Target)
	f.allow = false
	if _, e := f.r.Restore(c, f.q); !errors.Is(e, ErrForbidden) {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(f.f.sourceDir, volumeguard.VersionObjectsName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("denied created stage", e)
	}
	f.allow = true
	if e := os.WriteFile(filepath.Join(f.f.sourceDir, f.q.Confirmed.Path), []byte("world"), 0644); e != nil {
		t.Fatal(e)
	}
	v, e := f.r.Restore(c, f.q)
	if e != nil || f.held || v.SHA256 != f.q.Confirmed.SHA256 {
		t.Fatal(v, e)
	}
	if b, e := os.ReadFile(target); e != nil || string(b) != "hello" {
		t.Fatal(string(b), e)
	}
	if b, e := os.ReadFile(filepath.Join(f.f.sourceDir, f.q.Confirmed.Path)); e != nil || string(b) != "world" {
		t.Fatal("original changed", e)
	}
	if again, e := f.r.Restore(c, f.q); e != nil || again != v {
		t.Fatal(again, e)
	}
	if _, e := os.Stat(filepath.Join(f.f.sourceDir, volumeguard.VersionObjectsName, v.ID, "receipt.json")); e != nil {
		t.Fatal(e)
	}
	f.authority.allow = false
	if _, e := f.r.Restore(c, f.q); !errors.Is(e, ErrUnavailable) {
		t.Fatal("authority loss", e)
	}
}
func TestRestoreCollisionMutationAndCancellation(t *testing.T) {
	for _, mode := range []string{"existing", "late-collision", "source-mutation", "canceled"} {
		t.Run(mode, func(t *testing.T) {
			f := newRestoreFixture(t)
			c := context.Background()
			target := filepath.Join(f.f.sourceDir, f.q.Target)
			id, _ := restoreID(f.f.sourceID, f.q)
			scratch := filepath.Join(f.f.sourceDir, volumeguard.VersionObjectsName, ".new-"+id)
			switch mode {
			case "existing":
				if e := os.WriteFile(target, []byte("unrelated"), 0600); e != nil {
					t.Fatal(e)
				}
			case "late-collision":
				f.authority.watch = filepath.Join(scratch, "receipt.json")
				f.authority.collision = target
			case "source-mutation":
				f.authority.watch = filepath.Join(scratch, "receipt.json")
				f.authority.mutate = filepath.Join(f.f.dstDir, volumeguard.VersionObjectsName, f.q.Confirmed.ObjectID, "blob")
				// Mutate the sealed source only after the actual stage intent
				// is written; same size/different contents and ctime.
			case "canceled":
				cancelCtx, cancel := context.WithCancel(c)
				cancel()
				c = cancelCtx
			}
			if _, e := f.r.Restore(c, f.q); e == nil {
				t.Fatal("unexpected success")
			}
			if mode == "existing" || mode == "late-collision" {
				if b, e := os.ReadFile(target); e != nil || string(b) != "unrelated" {
					t.Fatal(string(b), e)
				}
			} else if _, e := os.Stat(target); !errors.Is(e, os.ErrNotExist) {
				t.Fatal("published despite failure", e)
			}
			if mode == "source-mutation" {
				if !f.authority.acted {
					t.Fatal("late source mutation fault not exercised")
				}
				if _, e := os.Stat(filepath.Join(scratch, "receipt.json")); e != nil {
					t.Fatal("pending evidence lost", e)
				}
			}
			if mode == "late-collision" {
				if _, e := os.Stat(filepath.Join(scratch, "receipt.json")); e != nil {
					t.Fatal("pending evidence lost", e)
				}
				if e := os.Remove(target); e != nil {
					t.Fatal(e)
				}
				if _, e := f.r.Restore(c, f.q); !errors.Is(e, ErrCorrupt) {
					t.Fatal("pending incorrectly replayed", e)
				}
			}
		})
	}
}
