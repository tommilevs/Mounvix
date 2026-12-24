//go:build linux

package fileversions

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const markerFixture = "0123456789abcdef0123456789abcdef"

type fixture struct {
	volumeDir, stateDir, objects string
	state                        *os.Root
	pin                          *volumeguard.PinnedRoot
	idx                          *Index
	id                           volumeguard.Identity
	opts                         Options
	now                          atomic.Int64
	acl, grant, proof            atomic.Bool
}

func pinFixture(t *testing.T, dir string) *volumeguard.PinnedRoot {
	t.Helper()
	d, e := os.Open(dir)
	if e != nil {
		t.Fatal(e)
	}
	p, e := volumeguard.PinDirectory(d, markerFixture)
	if e != nil {
		d.Close()
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Close() })
	return p
}
func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{volumeDir: t.TempDir(), stateDir: t.TempDir()}
	if e := os.Chmod(f.stateDir, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(f.volumeDir, volumeguard.MarkerName), []byte(markerFixture), 0600); e != nil {
		t.Fatal(e)
	}
	f.objects = filepath.Join(f.volumeDir, "private-fixture-objects")
	if e := os.Mkdir(f.objects, 0700); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(f.volumeDir, "folder"), 0700); e != nil {
		t.Fatal(e)
	}
	var e error
	f.state, e = os.OpenRoot(f.stateDir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { f.state.Close() })
	f.pin = pinFixture(t, f.volumeDir)
	f.id = volumeguard.Identity{MountPoint: f.volumeDir, UUID: "12345678-1234-1234-1234-123456789abc", Marker: markerFixture}
	f.now.Store(1000)
	f.acl.Store(true)
	f.grant.Store(true)
	f.proof.Store(true)
	f.opts = Options{Limits: Limits{MaxRecords: 6, MaxPerFile: 3, KeepLatest: 1, MaxFileBytes: 16, MaxTotalBytes: 48, MaxOwnerBytes: 32, MaxAge: time.Minute}, Now: func() time.Time { return time.Unix(f.now.Load(), 0).UTC() }, ProofTimeout: time.Second,
		Isolated: func(*volumeguard.PinnedRoot) bool { return true },
		Authorize: func(_ context.Context, a Access) error {
			if !f.acl.Load() || a.Owner == "blocked" || a.Target == "folder/denied" {
				return ErrForbidden
			}
			return nil
		},
		RecordGrant: func(_ context.Context, a Access) (func(), error) {
			if !f.grant.Load() || a.Operation != OpRecord || !validHex(a.VersionID, 16) {
				return nil, ErrForbidden
			}
			return func() {}, nil
		},
		VerifyObject: func(_ context.Context, q ObjectRequest) (ObjectProof, error) {
			// Disposable independent fixture objects only: actual digest/size and
			// nlink/mode checked. Not a real ext4 snapshot provider or immutable seal.
			if !f.proof.Load() {
				return ObjectProof{}, ErrUnavailable
			}
			p := filepath.Join(f.objects, q.ObjectID)
			info, e := os.Lstat(p)
			if e != nil || !info.Mode().IsRegular() {
				return ObjectProof{}, ErrUnavailable
			}
			st, ok := info.Sys().(*syscall.Stat_t)
			if !ok {
				return ObjectProof{}, ErrUnavailable
			}
			b, e := os.ReadFile(p)
			if e != nil {
				return ObjectProof{}, e
			}
			sum := sha256.Sum256(b)
			q.SHA256 = hex.EncodeToString(sum[:])
			q.Size = int64(len(b))
			return ObjectProof{ObjectRequest: q, IndependentCopy: true, Immutable: info.Mode().Perm()&0222 == 0, Links: uint64(st.Nlink)}, nil
		}}
	f.idx, e = openPinned(context.Background(), f.id, f.pin, f.state, f.pin.VerifyMarker, f.opts, false)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { f.idx.Close() })
	return f
}
func object(t *testing.T, f *fixture, id, v string) Request {
	t.Helper()
	if e := os.WriteFile(filepath.Join(f.objects, id), []byte(v), 0400); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256([]byte(v))
	return Request{Owner: "alice", Path: "folder/file.txt", ObjectID: id, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(v)), RequestKey: "key-" + id}
}
func mustReceipt(t *testing.T, f *fixture, r Request) Receipt {
	t.Helper()
	v, e := f.idx.Record(context.Background(), r)
	if e != nil {
		t.Fatal(e)
	}
	return v
}
func reopen(t *testing.T, f *fixture, o Options) {
	t.Helper()
	if e := f.idx.Close(); e != nil {
		t.Fatal(e)
	}
	f.pin = pinFixture(t, f.volumeDir)
	var e error
	f.idx, e = openPinned(context.Background(), f.id, f.pin, f.state, f.pin.VerifyMarker, o, false)
	if e != nil {
		t.Fatal(e)
	}
}
func TestVersionReceiptLimitsIdempotencyAndIndependentDigests(t *testing.T) {
	c := context.Background()
	f := newFixture(t)
	a := object(t, f, "obj-a", "same")
	f.grant.Store(false)
	if _, e := f.idx.Record(c, a); !errors.Is(e, ErrForbidden) {
		t.Fatal("late grant denial not enforced", e)
	}
	if _, e := f.state.Lstat(stateName); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("denied grant persisted metadata")
	}
	f.grant.Store(true)
	v1 := mustReceipt(t, f, a)
	v2 := mustReceipt(t, f, a)
	if v1.ID != v2.ID {
		t.Fatal("idempotent key duplicated")
	}
	copyA := a
	copyA.RequestKey = "new-key"
	if _, e := f.idx.Record(c, copyA); !errors.Is(e, ErrConflict) {
		t.Fatal("object reused across versions", e)
	}
	b := object(t, f, "obj-b", "same")
	f.now.Store(1010)
	v3 := mustReceipt(t, f, b)
	if v3.ID == v1.ID || v3.SHA256 != v1.SHA256 || v3.ObjectID == v1.ObjectID {
		t.Fatal("same digest merged independent copies")
	}
	// Untrusted link topology cannot be accepted as immutable independent data.
	cReq := object(t, f, "obj-c", "next")
	if e := os.Link(filepath.Join(f.objects, "obj-c"), filepath.Join(f.objects, "obj-c-alias")); e != nil {
		t.Fatal(e)
	}
	if _, e := f.idx.Record(c, cReq); !errors.Is(e, ErrUnavailable) {
		t.Fatal("hardlink proof accepted", e)
	}
	if e := os.Remove(filepath.Join(f.objects, "obj-c-alias")); e != nil {
		t.Fatal(e)
	}
	bad := cReq
	bad.SHA256 = strings.Repeat("a", 64)
	if _, e := f.idx.Record(c, bad); !errors.Is(e, ErrUnavailable) {
		t.Fatal("incorrect digest accepted", e)
	}
	f.proof.Store(false)
	if _, e := f.idx.Record(c, cReq); !errors.Is(e, ErrUnavailable) {
		t.Fatal("unknown object proof accepted", e)
	}
	f.proof.Store(true)
	f.now.Store(1020)
	v4 := mustReceipt(t, f, cReq)
	if v4.ID == "" {
		t.Fatal("missing id")
	}
	d := object(t, f, "obj-d", "overflow")
	if _, e := f.idx.Record(c, d); !errors.Is(e, ErrQuota) {
		t.Fatal("per-file cap bypassed", e)
	}
	f.now.Store(1100)
	dry, e := f.idx.RetentionDryRun(c, "alice", "folder/file.txt")
	if e != nil || len(dry.Receipts) != 3 || len(dry.Candidates) != 2 || dry.Receipts[0].ID != v4.ID || dry.Candidates[0].VersionID == v4.ID || !dry.AtAdmissionLimit {
		t.Fatal("retention", dry, e)
	}
	for _, candidate := range dry.Candidates {
		if candidate.Reason != "older_than_retention" {
			t.Fatal(candidate)
		}
	}
	for _, name := range []string{"obj-a", "obj-b", "obj-c", "obj-d"} {
		if _, e = os.Stat(filepath.Join(f.objects, name)); e != nil {
			t.Fatal("dry run deleted content", e)
		}
	}
	// Lowered policy never prunes/migrates old receipts or silently frees quota.
	next := f.opts
	next.Limits.MaxPerFile = 1
	next.Limits.MaxRecords = 1
	reopen(t, f, next)
	all, e := f.idx.Receipts(c, "alice", "folder/file.txt")
	if e != nil || len(all) != 3 {
		t.Fatal("old receipts lost after policy reduction", e)
	}
	if _, e = f.idx.Record(c, d); !errors.Is(e, ErrQuota) {
		t.Fatal("over-limit policy admitted", e)
	}
	disk, e := f.state.ReadFile(stateName)
	if e != nil || strings.Contains(string(disk), a.RequestKey) {
		t.Fatal("raw request key persisted", e)
	}
}
func TestRestoreDryRunScopeCollisionAndMissingProof(t *testing.T) {
	c := context.Background()
	f := newFixture(t)
	r := object(t, f, "obj-restore", "version")
	v := mustReceipt(t, f, r)
	if e := os.WriteFile(filepath.Join(f.volumeDir, "folder", "file.txt"), []byte("current"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := f.idx.PrepareRestore(c, "alice", v.ID, ""); !errors.Is(e, ErrCollision) {
		t.Fatal("overwrite plan accepted", e)
	}
	if _, e := f.idx.PrepareRestore(c, "bob", v.ID, "folder/new"); !errors.Is(e, ErrNotFound) {
		t.Fatal("cross owner plan accepted", e)
	}
	if _, e := f.idx.PrepareRestore(c, "alice", v.ID, "folder/denied"); !errors.Is(e, ErrForbidden) {
		t.Fatal("target ACL bypassed", e)
	}
	if _, e := f.idx.PrepareRestore(c, "alice", v.ID, "../escape"); !errors.Is(e, ErrInvalid) {
		t.Fatal("traversal plan accepted", e)
	}
	if _, e := f.idx.PrepareRestore(c, "alice", v.ID, "missing/new"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("missing parent accepted", e)
	}
	if e := os.Symlink("file.txt", filepath.Join(f.volumeDir, "folder", "alias")); e != nil {
		t.Fatal(e)
	}
	if _, e := f.idx.PrepareRestore(c, "alice", v.ID, "folder/alias"); e == nil {
		t.Fatal("symlink target accepted")
	}
	plan, e := f.idx.PrepareRestore(c, "alice", v.ID, "folder/restore.txt")
	if e != nil || !plan.RequiresNoReplace || plan.Receipt.SHA256 != v.SHA256 || plan.Target != "folder/restore.txt" {
		t.Fatal(plan, e)
	}
	if _, e = os.Stat(filepath.Join(f.volumeDir, "folder", "restore.txt")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("restore plan actually wrote target")
	}
	f.acl.Store(false)
	if _, e = f.idx.PrepareRestore(c, "alice", v.ID, "folder/restore.txt"); !errors.Is(e, ErrForbidden) {
		t.Fatal("revocation not observed", e)
	}
	f.acl.Store(true)
	if e = os.Remove(filepath.Join(f.objects, "obj-restore")); e != nil {
		t.Fatal(e)
	}
	if _, e = f.idx.PrepareRestore(c, "alice", v.ID, "folder/restore.txt"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("missing immutable object accepted", e)
	}
	dry, e := f.idx.RetentionDryRun(c, "alice", "folder/file.txt")
	if !errors.Is(e, ErrUnavailable) || len(dry.Candidates) != 0 {
		t.Fatal("unknown object proposed for purge", dry, e)
	}
	receipts, e := f.idx.Receipts(c, "alice", "folder/file.txt")
	if e != nil || len(receipts) != 1 {
		t.Fatal("historical metadata lost", e)
	}
	b, e := os.ReadFile(filepath.Join(f.volumeDir, "folder", "file.txt"))
	if e != nil || string(b) != "current" {
		t.Fatal("mutable source modified", e)
	}
}
func TestUnknownOldStateAndDirectoryLockFailClosed(t *testing.T) {
	c := context.Background()
	f := newFixture(t)
	r := object(t, f, "obj-lock", "data")
	mustReceipt(t, f, r)
	p2 := pinFixture(t, f.volumeDir)
	if second, e := openPinned(c, f.id, p2, f.state, p2.VerifyMarker, f.opts, false); second != nil || !errors.Is(e, ErrBusy) {
		t.Fatal("second metadata writer admitted", e)
	}
	if e := f.idx.Close(); e != nil {
		t.Fatal(e)
	}
	old, e := f.state.ReadFile(stateName)
	if e != nil {
		t.Fatal(e)
	}
	if e = f.state.WriteFile(tempName, []byte("unknown pending"), 0600); e != nil {
		t.Fatal(e)
	}
	p2 = pinFixture(t, f.volumeDir)
	if second, e := openPinned(c, f.id, p2, f.state, p2.VerifyMarker, f.opts, false); second != nil || !errors.Is(e, ErrCorrupt) {
		t.Fatal("unknown pending receipt inferred", e)
	}
	now, e := f.state.ReadFile(stateName)
	if e != nil || !bytes.Equal(old, now) {
		t.Fatal("old state overwritten")
	}
	temp, e := f.state.ReadFile(tempName)
	if e != nil || string(temp) != "unknown pending" {
		t.Fatal("pending evidence removed")
	}
	if e = f.state.Remove(tempName); e != nil {
		t.Fatal(e)
	} // explicit synthetic fixture cleanup only
	// Noncanonical duplicate JSON keys are not silently accepted.
	bad := append([]byte("{\"Version\":1,"), old[1:]...)
	if e = f.state.WriteFile(stateName, bad, 0600); e != nil {
		t.Fatal(e)
	}
	p2 = pinFixture(t, f.volumeDir)
	if second, e := openPinned(c, f.id, p2, f.state, p2.VerifyMarker, f.opts, false); second != nil || !errors.Is(e, ErrCorrupt) {
		t.Fatal("duplicate old field accepted", e)
	}
	now, e = f.state.ReadFile(stateName)
	if e != nil || !bytes.Equal(now, bad) {
		t.Fatal("corrupt old state changed", e)
	}
}
func TestRealMountRefusalAndMarkerRevocation(t *testing.T) {
	c := context.Background()
	f := newFixture(t)
	if i, e := OpenGuarded(c, f.id, f.state, f.opts); i != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("ordinary directory accepted as volume", e)
	}
	p2 := pinFixture(t, f.volumeDir)
	if i, e := openPinned(c, f.id, p2, f.state, p2.VerifyMarker, f.opts, true); i != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("app-state same filesystem accepted", e)
	}
	r := object(t, f, "obj-marker", "data")
	mustReceipt(t, f, r)
	old, e := f.state.ReadFile(stateName)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(f.volumeDir, volumeguard.MarkerName), filepath.Join(f.volumeDir, "old-marker")); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(f.volumeDir, volumeguard.MarkerName), []byte(markerFixture), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = f.idx.Receipts(c, "alice", "folder/file.txt"); !errors.Is(e, ErrUnavailable) {
		t.Fatal("replacement marker accepted", e)
	}
	now, e := f.state.ReadFile(stateName)
	if e != nil || !bytes.Equal(now, old) {
		t.Fatal("state changed after revocation")
	}
}
func TestStableReceiptGrantHoldsThroughDurableMetadata(t *testing.T) {
	c := context.Background()
	f := newFixture(t)
	if e := f.idx.Close(); e != nil {
		t.Fatal(e)
	}
	held := false
	released := false
	o := f.opts
	o.Authorize = func(context.Context, Access) error {
		if held {
			t.Error("recursive ACL lookup under grant")
			return ErrForbidden
		}
		return nil
	}
	o.RecordGrant = func(_ context.Context, a Access) (func(), error) {
		if held || a.Operation != OpRecord || a.Owner != "alice" || a.Path != "folder/file.txt" || a.ObjectID != "obj-grant" || !validHex(a.VersionID, 16) {
			return nil, ErrForbidden
		}
		held = true
		return func() {
			b, e := f.state.ReadFile(stateName)
			var ds diskState
			if e != nil || json.Unmarshal(b, &ds) != nil || len(ds.Records) != 1 || ds.Records[0].Receipt.ID != a.VersionID {
				t.Error("grant released before durable receipt")
			}
			held = false
			released = true
		}, nil
	}
	f.pin = pinFixture(t, f.volumeDir)
	var e error
	f.idx, e = openPinned(c, f.id, f.pin, f.state, f.pin.VerifyMarker, o, false)
	if e != nil {
		t.Fatal(e)
	}
	mustReceipt(t, f, object(t, f, "obj-grant", "ok"))
	if held || !released {
		t.Fatal("grant not released exactly after receipt")
	}
}
