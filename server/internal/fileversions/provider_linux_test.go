//go:build linux && (amd64 || arm64)

package fileversions

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const storageFixtureMarker = "abcdef0123456789abcdef0123456789"

type snapshotAuthorityFixture struct {
	mu                                sync.Mutex
	sourceID, storageID               volumeguard.Identity
	active, claimed, allow, failClose bool
	// Deliberate external *fixture only* fault after copy or receipt.
	watch, mutate, collision string
	acted                    bool
}

func (a *snapshotAuthorityFixture) ClaimVersionStorage(src, dst volumeguard.Identity) (SnapshotClaim, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.claimed || !a.allow || src != a.sourceID || dst != a.storageID {
		return nil, ErrUnavailable
	}
	a.claimed = true
	a.active = true
	return a, nil
}
func (a *snapshotAuthorityFixture) VerifyVersionStorage(src, dst volumeguard.Identity) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.active || !a.allow || src != a.sourceID || dst != a.storageID {
		return ErrUnavailable
	}
	if a.watch != "" && !a.acted {
		st, e := os.Stat(a.watch)
		if e == nil && st.Size() > 0 {
			a.acted = true
			if a.mutate != "" {
				if e = os.WriteFile(a.mutate, []byte("other"), 0644); e != nil {
					return e
				}
			}
			if a.collision != "" {
				if e = os.Mkdir(a.collision, 0700); e != nil {
					return e
				}
				if e = os.WriteFile(filepath.Join(a.collision, "keep"), []byte("unrelated"), 0600); e != nil {
					return e
				}
			}
		}
	}
	return nil
}
func (a *snapshotAuthorityFixture) CloseAfterDrain(e error) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.active = false
	if e != nil || a.failClose {
		return ErrProviderCleanupUncertain
	}
	return nil
}
func pinProviderFixture(t *testing.T, dir, marker string) *volumeguard.PinnedRoot {
	t.Helper()
	f, e := os.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	p, e := volumeguard.PinDirectory(f, marker)
	if e != nil {
		f.Close()
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

type providerFixture struct {
	sourceDir, dstDir    string
	sourceID, dstID      volumeguard.Identity
	source, destination  *volumeguard.PinnedRoot
	authority            *snapshotAuthorityFixture
	opts                 ProviderOptions
	p                    *Provider
	allowed, grant, held atomic.Bool
}

func newProviderFixture(t *testing.T) *providerFixture {
	return newProviderFixtureLimits(t, 64, 128)
}
func newProviderFixtureLimits(t *testing.T, maxFile, maxStored int64) *providerFixture {
	t.Helper()
	f := &providerFixture{sourceDir: t.TempDir(), dstDir: t.TempDir()}
	f.sourceID = volumeguard.Identity{MountPoint: f.sourceDir, UUID: "12345678-1234-1234-1234-123456789abc", Marker: markerFixture}
	f.dstID = volumeguard.Identity{MountPoint: f.dstDir, UUID: "abcd1234-5678-90ab-cdef-123456789abc", Marker: storageFixtureMarker}
	for _, id := range []volumeguard.Identity{f.sourceID, f.dstID} {
		if e := os.WriteFile(filepath.Join(id.MountPoint, volumeguard.MarkerName), []byte(id.Marker), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e := os.Mkdir(filepath.Join(f.sourceDir, "folder"), 0700); e != nil {
		t.Fatal(e)
	}
	f.source = pinProviderFixture(t, f.sourceDir, markerFixture)
	f.destination = pinProviderFixture(t, f.dstDir, storageFixtureMarker)
	f.authority = &snapshotAuthorityFixture{sourceID: f.sourceID, storageID: f.dstID, allow: true}
	f.allowed.Store(true)
	f.grant.Store(true)
	f.opts = ProviderOptions{MaxFileBytes: maxFile, MaxStoredBytes: maxStored, MaxObjects: 4, ReserveBytes: 4096, WorkTimeout: time.Second * 5, Authority: f.authority,
		Isolated: func(*volumeguard.PinnedRoot, *volumeguard.PinnedRoot) bool { return true },
		Authorize: func(_ context.Context, a CopyAccess) error {
			if f.held.Load() {
				t.Error("recursive ACL lookup while grant held")
				return ErrForbidden
			}
			if !f.allowed.Load() || a.Owner != "alice" {
				return ErrForbidden
			}
			return nil
		},
		ReadGrant: func(_ context.Context, a CopyAccess) (func(), error) {
			if !f.grant.Load() || a.Owner != "alice" || !f.held.CompareAndSwap(false, true) {
				return nil, ErrForbidden
			}
			return func() { f.held.Store(false) }, nil
		}}
	var e error
	f.p, e = openProviderPinned(f.source, f.destination, f.sourceID, f.dstID, func() error {
		if f.source.VerifyMarker() != nil || f.destination.VerifyMarker() != nil {
			return ErrUnavailable
		}
		return nil
	}, f.opts, false)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { f.p.Close() })
	return f
}
func fixtureSource(t *testing.T, f *providerFixture, name, contents string) SnapshotRequest {
	t.Helper()
	if e := os.WriteFile(filepath.Join(f.sourceDir, name), []byte(contents), 0644); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256([]byte(contents))
	return SnapshotRequest{Owner: "alice", Path: name, RequestKey: "key-" + hashText(name)[:24], ExpectedSHA256: hex.EncodeToString(sum[:])}
}
func fixtureObjectPath(f *providerFixture, q SnapshotRequest, scratch bool) string {
	id := objectID(f.sourceID, snapshotKey(q.Owner, q.Path, q.RequestKey))
	if scratch {
		id = ".new-" + id
	}
	return filepath.Join(f.dstDir, volumeguard.VersionObjectsName, id)
}
func proofRequest(f *providerFixture, r SnapshotResult) ObjectRequest {
	return ObjectRequest{Identity: f.sourceID, Owner: r.Owner, Path: r.Path, ObjectID: r.ObjectID, SHA256: r.SHA256, Size: r.Size}
}

func TestIndependentVersionCopyReceiptIndexReadback(t *testing.T) {
	c := context.Background()
	f := newProviderFixture(t)
	q := fixtureSource(t, f, "folder/file.txt", "hello")
	src := filepath.Join(f.sourceDir, q.Path)
	f.grant.Store(false)
	if _, e := f.p.Snapshot(c, q); !errors.Is(e, ErrForbidden) {
		t.Fatal("late read grant not enforced", e)
	}
	if _, e := os.Stat(fixtureObjectPath(f, q, true)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("denied grant created scratch")
	}
	f.grant.Store(true)
	r, e := f.p.Snapshot(c, q)
	if e != nil || r.Size != 5 || r.SHA256 != q.ExpectedSHA256 || f.held.Load() {
		t.Fatal(r, e)
	}
	blob := filepath.Join(fixtureObjectPath(f, q, false), "blob")
	a, e := os.Stat(src)
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.Stat(blob)
	if e != nil || os.SameFile(a, b) || b.Mode().Perm() != 0400 {
		t.Fatal("not independent sealed copy", e)
	}
	if got, e := os.ReadFile(blob); e != nil || string(got) != "hello" {
		t.Fatal("copy readback", e)
	}
	if _, e = f.destination.Stat(volumeguard.VersionObjectsName); !errors.Is(e, os.ErrPermission) {
		t.Fatal("private objects public", e)
	}
	if e = os.WriteFile(src, []byte("world"), 0644); e != nil {
		t.Fatal(e)
	}
	proof, e := f.p.VerifyObject(c, proofRequest(f, r))
	if e != nil || !proof.Immutable || !proof.IndependentCopy || proof.Links != 1 {
		t.Fatal("historical copy changed", e)
	}
	if again, e := f.p.Snapshot(c, q); e != nil || again.ObjectID != r.ObjectID || again.SHA256 != r.SHA256 {
		t.Fatal("idempotent receipt changed", e)
	}
	if _, e = r.IndexRequest("wrong-key"); !errors.Is(e, ErrInvalid) {
		t.Fatal("wrong receipt key accepted")
	}
	// Real receipt-only version index uses actual provider proof callback.
	stateDir := t.TempDir()
	if e = os.Chmod(stateDir, 0700); e != nil {
		t.Fatal(e)
	}
	state, e := os.OpenRoot(stateDir)
	if e != nil {
		t.Fatal(e)
	}
	defer state.Close()
	pin := pinProviderFixture(t, f.sourceDir, markerFixture)
	o := Options{Limits: Limits{MaxRecords: 4, MaxPerFile: 2, KeepLatest: 1, MaxFileBytes: 64, MaxTotalBytes: 128, MaxOwnerBytes: 128, MaxAge: time.Hour}, Isolated: func(*volumeguard.PinnedRoot) bool { return true }, Authorize: func(context.Context, Access) error { return nil }, RecordGrant: func(context.Context, Access) (func(), error) { return func() {}, nil }, VerifyObject: f.p.VerifyObject, ProofTimeout: time.Second * 3}
	index, e := openPinned(c, f.sourceID, pin, state, pin.VerifyMarker, o, false)
	if e != nil {
		t.Fatal(e)
	}
	defer index.Close()
	req, e := r.IndexRequest(q.RequestKey)
	if e != nil {
		t.Fatal(e)
	}
	v, e := index.Record(c, req)
	if e != nil || v.ObjectID != r.ObjectID || v.SHA256 != r.SHA256 {
		t.Fatal(v, e)
	}
	plan, e := index.PrepareRestore(c, "alice", v.ID, "folder/new")
	if e != nil || !plan.RequiresNoReplace {
		t.Fatal(plan, e)
	}
	if _, e = os.Stat(filepath.Join(f.sourceDir, "folder", "new")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("actual restore performed")
	}
	got, e := os.ReadFile(src)
	if e != nil || string(got) != "world" {
		t.Fatal("source overwritten", e)
	}
}
func TestSourceHardlinkMutationAndUnknownScratchPreserved(t *testing.T) {
	c := context.Background()
	f := newProviderFixture(t)
	q := fixtureSource(t, f, "folder/mutation.txt", "hello")
	src := filepath.Join(f.sourceDir, q.Path)
	alias := filepath.Join(f.sourceDir, "alias")
	if e := os.Link(src, alias); e != nil {
		t.Fatal(e)
	}
	if _, e := f.p.Snapshot(c, q); !errors.Is(e, ErrUnavailable) {
		t.Fatal("hardlink source accepted", e)
	}
	if _, e := os.Stat(fixtureObjectPath(f, q, true)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("untrusted source created stage")
	}
	if e := os.Remove(alias); e != nil {
		t.Fatal(e)
	}
	// Actual same-size external write while copy in flight (fixture authority
	// injects it at the next storage check after bytes exist).
	f.authority.mu.Lock()
	f.authority.watch = filepath.Join(fixtureObjectPath(f, q, true), "blob")
	f.authority.mutate = src
	f.authority.mu.Unlock()
	if _, e := f.p.Snapshot(c, q); !errors.Is(e, ErrSourceChanged) {
		t.Fatal("source changed undetected", e)
	}
	if _, e := os.Stat(fixtureObjectPath(f, q, false)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("changed source published")
	}
	scratch := filepath.Join(fixtureObjectPath(f, q, true), "blob")
	if b, e := os.ReadFile(scratch); e != nil || string(b) != "hello" {
		t.Fatal("unknown scratch not preserved", e)
	}
	q2 := fixtureSource(t, f, "folder/next.txt", "next")
	if _, e := f.p.Snapshot(c, q2); !errors.Is(e, ErrCorrupt) {
		t.Fatal("unknown old scratch ignored", e)
	}
	if b, e := os.ReadFile(src); e != nil || string(b) != "other" {
		t.Fatal("source mutation overwritten", e)
	}
}
func TestDigestMismatchAndAtomicCollisionPreserveEvidence(t *testing.T) {
	c := context.Background()
	t.Run("digest mismatch", func(t *testing.T) {
		f := newProviderFixture(t)
		q := fixtureSource(t, f, "folder/bad.txt", "hello")
		q.ExpectedSHA256 = strings.Repeat("a", 64)
		if _, e := f.p.Snapshot(c, q); !errors.Is(e, ErrConflict) {
			t.Fatal("bad digest accepted", e)
		}
		if _, e := os.Stat(fixtureObjectPath(f, q, false)); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("bad digest published")
		}
		if b, e := os.ReadFile(filepath.Join(fixtureObjectPath(f, q, true), "blob")); e != nil || string(b) != "hello" {
			t.Fatal("failed copy evidence lost", e)
		}
	})
	t.Run("collision after durable receipt", func(t *testing.T) {
		f := newProviderFixture(t)
		q := fixtureSource(t, f, "folder/race.txt", "hello")
		f.authority.mu.Lock()
		f.authority.watch = filepath.Join(fixtureObjectPath(f, q, true), "receipt.json")
		f.authority.collision = fixtureObjectPath(f, q, false)
		f.authority.mu.Unlock()
		if _, e := f.p.Snapshot(c, q); !errors.Is(e, ErrCollision) {
			t.Fatal("late collision not rejected", e)
		}
		if b, e := os.ReadFile(filepath.Join(fixtureObjectPath(f, q, false), "keep")); e != nil || string(b) != "unrelated" {
			t.Fatal("existing destination overwritten", e)
		}
		if _, e := os.Stat(filepath.Join(fixtureObjectPath(f, q, true), "receipt.json")); e != nil {
			t.Fatal("durable pending receipt lost", e)
		}
		if _, e := f.p.Snapshot(c, q); !errors.Is(e, ErrCorrupt) {
			t.Fatal("untrusted existing receipt inferred", e)
		}
	})
}
func TestMissingMountRevokedAuthorityAndChangedBlobFailClosed(t *testing.T) {
	c := context.Background()
	f := newProviderFixture(t)
	if p, e := OpenProvider(f.sourceID, f.dstID, f.opts); p != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("ambient dirs accepted", e)
	}
	q := fixtureSource(t, f, "folder/file.txt", "hello")
	f.authority.mu.Lock()
	f.authority.allow = false
	f.authority.mu.Unlock()
	if _, e := f.p.Snapshot(c, q); !errors.Is(e, ErrUnavailable) {
		t.Fatal("revoked external authority accepted", e)
	}
	f.authority.mu.Lock()
	f.authority.allow = true
	f.authority.mu.Unlock()
	r, e := f.p.Snapshot(c, q)
	if e != nil {
		t.Fatal(e)
	}
	proof := proofRequest(f, r)
	bad := proof
	bad.SHA256 = strings.Repeat("b", 64)
	if _, e = f.p.VerifyObject(c, bad); !errors.Is(e, ErrForbidden) {
		t.Fatal("wrong digest proof accepted", e)
	}
	f.allowed.Store(false)
	if _, e = f.p.VerifyObject(c, proof); !errors.Is(e, ErrForbidden) {
		t.Fatal("current ACL revoked but proof accepted", e)
	}
	f.allowed.Store(true)
	blob := filepath.Join(fixtureObjectPath(f, q, false), "blob")
	alias := filepath.Join(f.dstDir, "untrusted-alias")
	if e = os.Link(blob, alias); e != nil {
		t.Fatal(e)
	}
	if _, e = f.p.VerifyObject(c, proof); e == nil {
		t.Fatal("untrusted blob hardlink accepted")
	}
	if e = os.Remove(alias); e != nil {
		t.Fatal(e)
	}
	if _, e = f.p.VerifyObject(c, proof); e == nil {
		t.Fatal("changed ctime accepted after unlink")
	}
	// Same-value marker replacement still invalidates the pinned destination.
	if e = os.Rename(filepath.Join(f.dstDir, volumeguard.MarkerName), filepath.Join(f.dstDir, "old-marker")); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(f.dstDir, volumeguard.MarkerName), []byte(storageFixtureMarker), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = f.p.VerifyObject(c, proof); !errors.Is(e, ErrUnavailable) {
		t.Fatal("replaced destination marker accepted", e)
	}
	if b, e := os.ReadFile(blob); e != nil || string(b) != "hello" {
		t.Fatal("failed proof modified blob", e)
	}
}
