//go:build linux && (amd64 || arm64)

package trash

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

var ctx = context.Background()

type fixture struct {
	root    *os.Root
	s       *Store
	dir     string
	opts    Options
	mounted atomic.Bool
	allow   atomic.Bool
	secs    atomic.Int64
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	d := t.TempDir()
	root, e := os.OpenRoot(d)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { root.Close() })
	if e = root.WriteFile(MarkerName, []byte("synthetic verified marker"), 0600); e != nil {
		t.Fatal(e)
	}
	f := &fixture{root: root, dir: d}
	f.mounted.Store(true)
	f.allow.Store(true)
	f.secs.Store(1000)
	f.opts = Options{Limits: Limits{ScanLimit: 8, MaxEntries: 4, MaxBytes: 32, Retention: time.Hour},
		Now: func() time.Time { return time.Unix(f.secs.Load(), 0).UTC() },
		VerifyMount: func(_ context.Context, r *os.Root) error {
			if r != root || !f.mounted.Load() {
				return ErrUnavailable
			}
			return nil
		},
		Authorize: func(_ context.Context, a Access) error {
			if !f.allow.Load() {
				return ErrForbidden
			}
			return nil
		}}
	f.s, e = Open(ctx, root, f.opts)
	if e != nil {
		t.Fatal(e)
	}
	return f
}
func (f *fixture) write(t *testing.T, name, content string) {
	t.Helper()
	if e := f.root.WriteFile(name, []byte(content), 0640); e != nil {
		t.Fatal(e)
	}
}
func (f *fixture) check(t *testing.T, name, content string) {
	t.Helper()
	b, e := f.root.ReadFile(name)
	if e != nil || string(b) != content {
		t.Fatalf("%s readback mismatch %v", name, e)
	}
}
func (f *fixture) missing(t *testing.T, name string) {
	t.Helper()
	if _, e := f.root.Lstat(name); !errors.Is(e, os.ErrNotExist) {
		t.Fatalf("%s expected absent", name)
	}
}
func want(t *testing.T, e, target error) {
	t.Helper()
	if !errors.Is(e, target) {
		t.Fatalf("got %v want %v", e, target)
	}
}
func move(t *testing.T, f *fixture, owner, name string) Record {
	t.Helper()
	r, e := f.s.Move(ctx, owner, name)
	if e != nil || r.Phase != Trashed {
		t.Fatalf("move %v phase=%s", e, r.Phase)
	}
	return r
}
func TestAtomicMoveRestoreCollisionAndReceipt(t *testing.T) {
	f := newFixture(t)
	f.write(t, "doc.bin", "contents")
	original, e := f.root.Stat("doc.bin")
	if e != nil {
		t.Fatal(e)
	}
	r := move(t, f, "one", "doc.bin")
	f.missing(t, "doc.bin")
	f.check(t, payload(r.ID), "contents")
	p, e := f.root.Stat(payload(r.ID))
	if e != nil || !os.SameFile(original, p) || p.Mode() != original.Mode() || !p.ModTime().Equal(original.ModTime()) {
		t.Fatal("inode/mode/mtime not preserved")
	}
	f.write(t, "doc.bin", "replacement")
	_, e = f.s.Restore(ctx, "one", r.ID, "")
	want(t, e, ErrCollision)
	f.check(t, "doc.bin", "replacement")
	f.check(t, payload(r.ID), "contents")
	_, e = f.s.Restore(ctx, "other", r.ID, "restored.bin")
	want(t, e, ErrNotFound)
	result, e := f.s.Restore(ctx, "one", r.ID, "restored.bin")
	if e != nil || result.Phase != Restored {
		t.Fatal(e)
	}
	f.check(t, "restored.bin", "contents")
	f.check(t, "doc.bin", "replacement")
	f.missing(t, payload(r.ID))
	restored, e := f.root.Stat("restored.bin")
	if e != nil || !os.SameFile(original, restored) {
		t.Fatal("different restored inode")
	}
	again, e := f.s.Restore(ctx, "one", r.ID, "restored.bin")
	if e != nil || again.Phase != Restored {
		t.Fatal("receipt retry failed")
	}
	_, e = f.s.Restore(ctx, "one", r.ID, "another")
	want(t, e, ErrCollision)
}
func TestKernelNoReplaceLeavesBothFiles(t *testing.T) {
	f := newFixture(t)
	f.write(t, "a", "a")
	f.write(t, "b", "b")
	fd, e := f.s.dirFD(".")
	if e != nil {
		t.Fatal(e)
	}
	defer fd.Close()
	want(t, renameNoReplace(fd, "a", fd, "b"), ErrCollision)
	f.check(t, "a", "a")
	f.check(t, "b", "b")
}
func pendingMove(t *testing.T, f *fixture, id, name string) Record {
	t.Helper()
	info, e := f.s.regular(name)
	if e != nil {
		t.Fatal(e)
	}
	st, e := sourceStamp(info)
	if e != nil {
		t.Fatal(e)
	}
	r := Record{ID: id, Owner: "one", Original: name, Phase: Moving, Stamp: st, Size: st.Size, CreatedAt: f.opts.Now(), ExpiresAt: f.opts.Now().Add(time.Hour)}
	if e = f.root.Mkdir(entry(id), 0700); e != nil {
		t.Fatal(e)
	}
	if e = f.s.save(r); e != nil {
		t.Fatal(e)
	}
	return r
}
func interruptRename(t *testing.T, f *fixture, r Record, reverse bool) {
	t.Helper()
	a, e := f.s.dirFD(".")
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	b, e := f.s.dirFD(entry(r.ID))
	if e != nil {
		t.Fatal(e)
	}
	defer b.Close()
	if reverse {
		e = renameNoReplace(b, "payload", a, r.Destination)
	} else {
		e = renameNoReplace(a, r.Original, b, "payload")
	}
	if e != nil {
		t.Fatal(e)
	}
	if e = a.Sync(); e != nil {
		t.Fatal(e)
	}
	if e = b.Sync(); e != nil {
		t.Fatal(e)
	}
}
func TestInterruptedMoveAndRestoreExplicitReconciliation(t *testing.T) {
	f := newFixture(t)
	f.write(t, "pending", "original")
	r := pendingMove(t, f, strings.Repeat("a", 32), "pending")
	interruptRename(t, f, r, false)
	f.write(t, "pending", "replacement")
	reopened, e := Open(ctx, f.root, f.opts)
	if e != nil {
		t.Fatal(e)
	}
	f.s = reopened
	plan, e := f.s.DryRun(ctx, "one")
	if e != nil || plan.Pending != 1 || len(plan.Candidates) != 0 {
		t.Fatal("pending classified as expired/deleted")
	}
	if rr, e := f.s.load(r.ID); e != nil || rr.Phase != Moving {
		t.Fatal("dry-run changed metadata")
	}
	f.allow.Store(false)
	_, e = f.s.Resume(ctx, "one", r.ID)
	want(t, e, ErrForbidden)
	f.allow.Store(true)
	r, e = f.s.Resume(ctx, "one", r.ID)
	if e != nil || r.Phase != Trashed {
		t.Fatal("move receipt not reconciled")
	}
	f.check(t, "pending", "replacement")
	f.check(t, payload(r.ID), "original")
	r.Phase = Restoring
	r.Destination = "alternate"
	if e = f.s.save(r); e != nil {
		t.Fatal(e)
	}
	interruptRename(t, f, r, true)
	reopened, e = Open(ctx, f.root, f.opts)
	if e != nil {
		t.Fatal(e)
	}
	f.s = reopened
	plan, e = f.s.DryRun(ctx, "one")
	if e != nil || plan.Pending != 1 || len(plan.Candidates) != 0 {
		t.Fatal("restore intent not preserved")
	}
	r, e = f.s.Resume(ctx, "one", r.ID)
	if e != nil || r.Phase != Restored {
		t.Fatal("restore receipt not reconciled")
	}
	f.check(t, "alternate", "original")
	f.check(t, "pending", "replacement")
}
func TestResumeUnmovedIntentMountAndUnknownFailClosed(t *testing.T) {
	f := newFixture(t)
	f.write(t, "before", "safe")
	r := pendingMove(t, f, strings.Repeat("b", 32), "before")
	f.mounted.Store(false)
	_, e := f.s.Resume(ctx, "one", r.ID)
	want(t, e, ErrUnavailable)
	f.check(t, "before", "safe")
	f.missing(t, payload(r.ID))
	f.mounted.Store(true)
	r, e = f.s.Resume(ctx, "one", r.ID)
	if e != nil || r.Phase != Trashed {
		t.Fatal(e)
	}
	f.check(t, payload(r.ID), "safe")
	f.write(t, "unknown", "gone")
	u := pendingMove(t, f, strings.Repeat("c", 32), "unknown")
	// An external writer removing the original is modelled in this fixture;
	// resume must neither synthesize a receipt nor touch any other entry.
	if e = f.root.Remove("unknown"); e != nil {
		t.Fatal(e)
	}
	_, e = f.s.Resume(ctx, "one", u.ID)
	want(t, e, ErrCorrupt)
	f.secs.Add(7200)
	plan, e := f.s.DryRun(ctx, "one")
	if e != nil || plan.Pending != 1 || len(plan.Candidates) != 1 || plan.Candidates[0].ID != r.ID {
		t.Fatal("unknown state proposed for purge")
	}
	f.check(t, payload(r.ID), "safe")
}
func TestGuardRejectsAliasesSpecialPathsAndMountReplacement(t *testing.T) {
	f := newFixture(t)
	f.write(t, "keep", "safe")
	if e := f.root.Link(MarkerName, "marker-alias"); e != nil {
		t.Fatal(e)
	}
	if e := f.root.Link("keep", "hard-alias"); e != nil {
		t.Fatal(e)
	}
	if e := f.root.Symlink("keep", "symlink"); e != nil {
		t.Fatal(e)
	}
	if e := f.root.Mkdir("dir", 0700); e != nil {
		t.Fatal(e)
	}
	if e := syscall.Mkfifo(filepath.Join(f.dir, "fifo"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"marker-alias", "hard-alias", "keep", "symlink", "dir", "fifo"} {
		_, e := f.s.Move(ctx, "one", name)
		want(t, e, ErrUnsupportedFile)
	}
	for _, name := range []string{"../keep", "/keep", "a/b", "a\\b", StageName, MarkerName, ".mounvix-upload-staging"} {
		_, e := f.s.Move(ctx, "one", name)
		want(t, e, ErrInvalid)
	}
	f.check(t, "keep", "safe")
	if e := f.root.Remove("hard-alias"); e != nil {
		t.Fatal(e)
	}
	// Actual marker identity change, even if an injected verifier erroneously
	// still says available, must prevent all trash mutation.
	if e := f.root.Rename(MarkerName, "marker-old"); e != nil {
		t.Fatal(e)
	}
	f.write(t, MarkerName, "new marker")
	_, e := f.s.Move(ctx, "one", "keep")
	want(t, e, ErrUnavailable)
	f.check(t, "keep", "safe")
}
func TestPressureExpiryDryRunNeverPurgesAndOwnerScope(t *testing.T) {
	f := newFixture(t)
	f.write(t, "one", "12345678")
	f.write(t, "two", "12345678")
	a := move(t, f, "alice", "one")
	b := move(t, f, "bob", "two")
	reduced := f.opts
	reduced.Limits.MaxBytes = 4
	reduced.Limits.MaxEntries = 1
	s, e := Open(ctx, f.root, reduced)
	if e != nil {
		t.Fatal(e)
	}
	f.s = s
	plan, e := f.s.DryRun(ctx, "alice")
	if e != nil || !plan.Pressure || len(plan.Records) != 1 || plan.Records[0].ID != a.ID || len(plan.Candidates) != 1 || plan.Candidates[0].Reason != "budget" {
		t.Fatal("unexpected pressure plan")
	}
	f.secs.Add(7200)
	plan, e = f.s.DryRun(ctx, "alice")
	if e != nil || len(plan.Candidates) != 1 || plan.Candidates[0].Reason != "expired" {
		t.Fatal("expiry plan")
	}
	f.check(t, payload(a.ID), "12345678")
	f.check(t, payload(b.ID), "12345678")
	f.write(t, "cannot", "x")
	_, e = f.s.Move(ctx, "alice", "cannot")
	want(t, e, ErrQuota)
	f.check(t, "cannot", "x")
	plan, e = f.s.DryRun(ctx, "bob")
	if e != nil || len(plan.Records) != 1 || plan.Records[0].ID != b.ID {
		t.Fatal("owner scope leaking records")
	}
}
func TestAnchoredRootNeverFallsBackToReplacementPath(t *testing.T) {
	f := newFixture(t)
	f.write(t, "a", "old")
	detached := f.dir + "-detached"
	if e := os.Rename(f.dir, detached); e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(detached) })
	if e := os.Mkdir(f.dir, 0700); e != nil {
		t.Fatal(e)
	}
	r := move(t, f, "one", "a")
	if _, e := f.s.Restore(ctx, "one", r.ID, "a"); e != nil {
		t.Fatal(e)
	}
	f.check(t, "a", "old")
	if _, e := os.Stat(filepath.Join(f.dir, "a")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("replacement path touched")
	}
}
func TestOpenUnverifiedMountOrACLDoesNotCreateStage(t *testing.T) {
	d := t.TempDir()
	root, e := os.OpenRoot(d)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	if e = root.WriteFile(MarkerName, []byte("identity"), 0600); e != nil {
		t.Fatal(e)
	}
	opts := Options{Limits: Limits{ScanLimit: 4, MaxEntries: 2, MaxBytes: 20, Retention: time.Hour},
		VerifyMount: func(context.Context, *os.Root) error { return ErrUnavailable },
		Authorize:   func(context.Context, Access) error { return nil }}
	_, e = Open(ctx, root, opts)
	want(t, e, ErrUnavailable)
	opts.VerifyMount = func(context.Context, *os.Root) error { return nil }
	opts.Authorize = func(context.Context, Access) error { return ErrForbidden }
	_, e = Open(ctx, root, opts)
	want(t, e, ErrForbidden)
	if _, e = root.Lstat(StageName); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("stage created without permissions")
	}
}
