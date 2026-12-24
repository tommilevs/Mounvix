//go:build linux

package volumewriter

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

type fixtureMount struct {
	current MountInstance
	invalid bool
}
type fixturePin struct {
	control *fixtureMount
	initial MountInstance
}

func (p *fixturePin) Instance() MountInstance { return p.initial }
func (p *fixturePin) Verify(volumeguard.Identity, os.FileInfo) error {
	if p.control.invalid || p.control.current != p.initial {
		return ErrUnavailable
	}
	return nil
}
func (p *fixturePin) Close() error { return nil }
func (m *fixtureMount) open(_ volumeguard.Identity, off os.FileInfo) (mountPin, error) {
	if m.invalid || off == nil {
		return nil, ErrUnavailable
	}
	return &fixturePin{m, m.current}, nil
}

type fixtureIsolation struct {
	clock                *testClock
	highest              uint64
	denyReconcile        bool
	reconciles, acquires int
	prior                PriorEpoch
	last                 *fixtureIsolationLease
}
type fixtureIsolationLease struct {
	owner        *fixtureIsolation
	request      IsolationRequest
	releaseErr   error
	releaseCalls int
	deny         bool
}

func (a *fixtureIsolation) ReconcilePrevious(_ context.Context, p PriorEpoch) error {
	a.reconciles++
	a.prior = p
	if a.denyReconcile || p.Generation != a.highest {
		return ErrUnavailable
	}
	return nil
}
func (a *fixtureIsolation) AcquireIsolation(_ context.Context, r IsolationRequest) (IsolationLease, error) {
	a.acquires++
	if r.PreviousGeneration != a.highest || r.Generation != a.highest+1 {
		return nil, ErrUnavailable
	}
	a.highest = r.Generation
	a.last = &fixtureIsolationLease{owner: a, request: r}
	return a.last, nil
}
func (l *fixtureIsolationLease) Proof() (IsolationProof, error) {
	if l.deny {
		return IsolationProof{}, ErrUnavailable
	}
	return IsolationProof{Request: l.request, ObservedAt: l.owner.clock.now(), Dedicated: true, LegacyWritersFenced: true, ExternalWritersFenced: true, StateProtected: true, DurableEpochVerified: true}, nil
}
func (l *fixtureIsolationLease) Release() error { l.releaseCalls++; return l.releaseErr }
func authorityFixture(t *testing.T, dir string, highest uint64) (*FileAuthority, *fixtureIsolation, *fixtureMount, *testClock) {
	t.Helper()
	clock := &testClock{}
	clock.n.Store(time.Unix(100000, 0).UnixNano())
	id := testIdentity(1)
	m := &fixtureMount{current: testProof(id, DAV, clock.now(), 1).Instance}
	ext := &fixtureIsolation{clock: clock, highest: highest}
	a, e := newFileAuthority(FileAuthorityConfig{true, dir, id, clock.now, time.Second}, ext, m.open)
	if e != nil {
		t.Fatal(e)
	}
	return a, ext, m, clock
}
func authorityDir(t *testing.T) string {
	t.Helper()
	d := t.TempDir()
	if e := os.Chmod(d, 0700); e != nil {
		t.Fatal(e)
	}
	return d
}
func receiptFixture(t *testing.T, a *FileAuthority) epochReceipt {
	t.Helper()
	dir, e := a.openDir()
	if e != nil {
		t.Fatal(e)
	}
	defer dir.Close()
	r, e := a.readReceipt(dir)
	if e != nil {
		t.Fatal(e)
	}
	return r
}
func acquireFile(t *testing.T, a *FileAuthority, f Feature) ExternalFence {
	t.Helper()
	l, e := a.AcquireExclusive(context.Background(), a.cfg.Identity, f)
	if e != nil || l == nil {
		t.Fatal(l, e)
	}
	return l
}
func TestFileAuthorityEpochAndProofAcrossReopen(t *testing.T) {
	dir := authorityDir(t)
	a, ext, m, clock := authorityFixture(t, dir, 0)
	ctx := context.Background()
	if _, e := a.AcquireExclusive(ctx, a.cfg.Identity, DAV); !errors.Is(e, ErrUnavailable) {
		t.Fatal("unprovisioned admitted", e)
	}
	if e := a.Provision(ctx); e != nil {
		t.Fatal(e)
	}
	if e := a.Provision(ctx); e == nil {
		t.Fatal("genesis overwritten")
	}
	if r := receiptFixture(t, a); r.Generation != 0 || r.Phase != EpochIdle {
		t.Fatal(r)
	}
	l := acquireFile(t, a, DAV)
	p, e := l.Proof()
	if e != nil || p.Generation != 1 || p.Instance != m.current || !p.LegacyWritersFenced || !p.ExternalWritersFenced || !p.DurableFenceHeld {
		t.Fatal(p, e)
	}
	if r := receiptFixture(t, a); r.Generation != 1 || r.Phase != EpochHeld {
		t.Fatal(r)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	if ext.last.releaseCalls != 1 {
		t.Fatal("double external release")
	}
	if r := receiptFixture(t, a); r.Generation != 1 || r.Phase != EpochIdle {
		t.Fatal(r)
	}
	b, e := newFileAuthority(a.cfg, ext, m.open)
	if e != nil {
		t.Fatal(e)
	}
	clock.advance(time.Second)
	l = acquireFile(t, b, Trash)
	if p, e = l.Proof(); e != nil || p.Generation != 2 {
		t.Fatal(p, e)
	}
	if ext.prior.Generation != 1 || ext.prior.Phase != EpochIdle {
		t.Fatal(ext.prior)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
}
func TestFileAuthorityRejectsRollbackMalformedAndUntrustedMode(t *testing.T) {
	dir := authorityDir(t)
	a, ext, m, _ := authorityFixture(t, dir, 0)
	ctx := context.Background()
	if e := a.Provision(ctx); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, a.receiptName())
	genesis, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	l := acquireFile(t, a, DAV)
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	// Restore an older internally valid checksummed receipt. Independent epoch
	// authority must reject it BEFORE another generation is reserved.
	if e = os.WriteFile(path, genesis, 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = a.AcquireExclusive(ctx, a.cfg.Identity, DAV); !errors.Is(e, ErrUnavailable) {
		t.Fatal("rolled back receipt accepted", e)
	}
	if r := receiptFixture(t, a); r.Generation != 0 || ext.acquires != 1 {
		t.Fatal(r, ext.acquires)
	}
	if e = os.WriteFile(path, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = a.AcquireExclusive(ctx, a.cfg.Identity, DAV); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if e = a.Provision(ctx); e == nil {
		t.Fatal("malformed state recreated")
	}
	c := a.cfg
	c.DedicatedIsolated = false
	if _, e = newFileAuthority(c, ext, m.open); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if _, e = NewFileAuthority(a.cfg, nil); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
}
func TestFileAuthorityMountChangeAndReleaseUncertainty(t *testing.T) {
	dir := authorityDir(t)
	a, ext, m, _ := authorityFixture(t, dir, 0)
	ctx := context.Background()
	if e := a.Provision(ctx); e != nil {
		t.Fatal(e)
	}
	l := acquireFile(t, a, ResumableUpload)
	m.current.MountID++
	if _, e := l.Proof(); !errors.Is(e, ErrUnavailable) {
		t.Fatal("remount accepted", e)
	}
	m.current.MountID--
	if _, e := l.Proof(); !errors.Is(e, ErrUnavailable) {
		t.Fatal("revocation recovered", e)
	}
	ext.last.releaseErr = errors.New("uncertain")
	if e := l.Release(); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal(e)
	}
	if r := receiptFixture(t, a); r.Phase != EpochReleasing {
		t.Fatal(r)
	}
	if _, e := a.AcquireExclusive(ctx, a.cfg.Identity, Trash); !errors.Is(e, ErrBusy) {
		t.Fatal("unclear release lost flock", e)
	}
	ext.last.releaseErr = nil
	if e := l.Release(); e != nil {
		t.Fatal(e)
	}
	if r := receiptFixture(t, a); r.Phase != EpochIdle || r.Generation != 1 {
		t.Fatal(r)
	}
	m.current.MountID++
	l = acquireFile(t, a, Trash)
	defer l.Release()
	if p, e := l.Proof(); e != nil || p.Generation != 2 || p.Instance != m.current {
		t.Fatal(p, e)
	}
}
func TestFileAuthorityAtomicStageFailureAndOwnedCleanup(t *testing.T) {
	dir := authorityDir(t)
	a, ext, _, _ := authorityFixture(t, dir, 0)
	ctx := context.Background()
	if e := a.Provision(ctx); e != nil {
		t.Fatal(e)
	}
	tmp := filepath.Join(dir, a.tempName())
	if e := os.Mkdir(tmp, 0700); e != nil {
		t.Fatal(e)
	}
	l, e := a.AcquireExclusive(ctx, a.cfg.Identity, DAV)
	if e == nil || l == nil {
		t.Fatal("failed reservation claimed success", l, e)
	}
	if _, e = l.Proof(); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if r := receiptFixture(t, a); r.Generation != 0 || ext.acquires != 0 {
		t.Fatal(r)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	} // reserve never committed
	if e = os.Remove(tmp); e != nil {
		t.Fatal(e)
	}
	l = acquireFile(t, a, DAV)
	if e = os.Mkdir(tmp, 0700); e != nil {
		t.Fatal(e)
	}
	if e = l.Release(); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal("failed phase receipt released external", e)
	}
	if ext.last.releaseCalls != 0 {
		t.Fatal("external release before durable releasing receipt")
	}
	if e = os.Remove(tmp); e != nil {
		t.Fatal(e)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	if ext.last.releaseCalls != 1 {
		t.Fatal(ext.last.releaseCalls)
	}
}
func TestFileAuthorityActualVerifierRejectsAmbientDirectory(t *testing.T) {
	dir := authorityDir(t)
	a, ext, m, _ := authorityFixture(t, dir, 0)
	// A fake valid path is not a verified ext4 mount/UUID. Test production
	// opener against an ordinary directory; no real mounts are created.
	fake := authorityDir(t)
	id := a.cfg.Identity
	id.MountPoint = fake
	st, e := os.Stat(dir)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = openRealMount(id, st); !errors.Is(e, ErrUnavailable) {
		t.Fatal("ambient directory accepted", e)
	}
	f, e := os.Open(fake)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if inst, e := mountInstanceFromFD(f); e != nil || !inst.valid() {
		t.Fatal(inst, e)
	}
	if _, e = parseWriterMountID([]byte("mnt_id: 1\nmnt_id: 2\n")); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if _, e = parseWriterMountID([]byte("pos: 0\n")); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	m.invalid = true
	if e = a.Provision(context.Background()); !errors.Is(e, ErrUnavailable) {
		t.Fatal("unverified/off-volume state provisioned", e)
	}
	if ext.acquires != 0 {
		t.Fatal(ext.acquires)
	}
}

// Subprocess helper exercises real kernel flock/abrupt process exit with
// fixture mount and trusted fake external authority only, no live services.
func TestFileAuthorityProcessHelper(t *testing.T) {
	mode := os.Getenv("MOUNVIX_WRITER_TEST_MODE")
	if mode == "" {
		return
	}
	dir := os.Getenv("MOUNVIX_WRITER_TEST_DIR")
	highest, e := strconv.ParseUint(os.Getenv("MOUNVIX_WRITER_TEST_EPOCH"), 10, 64)
	if e != nil {
		t.Fatal(e)
	}
	a, _, _, _ := authorityFixture(t, dir, highest)
	l, e := a.AcquireExclusive(context.Background(), a.cfg.Identity, DAV)
	if mode == "contend" {
		if l != nil || !errors.Is(e, ErrBusy) {
			t.Fatal(l, e)
		}
		return
	}
	if mode != "crash" || e != nil || l == nil {
		t.Fatal(mode, l, e)
	}
	if _, e = l.Proof(); e != nil {
		t.Fatal(e)
	}
	os.Exit(0) // no defers/Release: kernel drops lock, held receipt remains
}
func runHelper(t *testing.T, dir, mode string, epoch uint64) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^TestFileAuthorityProcessHelper$")
	cmd.Env = append(os.Environ(), "MOUNVIX_WRITER_TEST_MODE="+mode, "MOUNVIX_WRITER_TEST_DIR="+dir, "MOUNVIX_WRITER_TEST_EPOCH="+strconv.FormatUint(epoch, 10))
	b, e := cmd.CombinedOutput()
	if e != nil {
		t.Fatalf("helper %s: %v %s", mode, e, b)
	}
}
func TestFileAuthorityKernelContentionAndCrashReconciliation(t *testing.T) {
	dir := authorityDir(t)
	a, ext, _, _ := authorityFixture(t, dir, 0)
	ctx := context.Background()
	if e := a.Provision(ctx); e != nil {
		t.Fatal(e)
	}
	l := acquireFile(t, a, DAV)
	runHelper(t, dir, "contend", 0)
	if e := l.Release(); e != nil {
		t.Fatal(e)
	}
	runHelper(t, dir, "crash", 1)
	if r := receiptFixture(t, a); r.Generation != 2 || r.Phase != EpochHeld {
		t.Fatal(r)
	}
	// Independent durable external epoch is simulated, not inferred from flock.
	ext.highest = 2
	ext.denyReconcile = true
	if _, e := a.AcquireExclusive(ctx, a.cfg.Identity, Trash); !errors.Is(e, ErrUnavailable) {
		t.Fatal("unreconciled owner reused", e)
	}
	if r := receiptFixture(t, a); r.Generation != 2 || r.Phase != EpochHeld {
		t.Fatal(r)
	}
	ext.denyReconcile = false
	l = acquireFile(t, a, Trash)
	defer l.Release()
	if p, e := l.Proof(); e != nil || p.Generation != 3 || ext.prior.Phase != EpochHeld || ext.prior.Generation != 2 {
		t.Fatal(p, e, ext.prior)
	}
}

func TestFileAuthorityLiveReceiptTamperPreservesFence(t *testing.T) {
	dir := authorityDir(t)
	a, ext, _, _ := authorityFixture(t, dir, 0)
	ctx := context.Background()
	if e := a.Provision(ctx); e != nil {
		t.Fatal(e)
	}
	l := acquireFile(t, a, DAV)
	path := filepath.Join(dir, a.receiptName())
	original, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, []byte("{}"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = l.Proof(); !errors.Is(e, ErrUnavailable) {
		t.Fatal(e)
	}
	if e = l.Release(); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal(e)
	}
	if ext.last.releaseCalls != 0 {
		t.Fatal("corrupt ownership receipt released external fence")
	}
	if _, e = a.AcquireExclusive(ctx, a.cfg.Identity, Trash); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	// Restore only the exact known fixture receipt, not a guessed epoch.
	if e = os.WriteFile(path, original, 0600); e != nil {
		t.Fatal(e)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
}

func TestFileAuthorityCoordinatorCompositionAndLockReplacement(t *testing.T) {
	dir := authorityDir(t)
	a, ext, _, clock := authorityFixture(t, dir, 0)
	ctx := context.Background()
	if e := a.Provision(ctx); e != nil {
		t.Fatal(e)
	}
	reg := &registry{entries: map[string]*entry{}}
	c, e := newCoordinator(reg, []volumeguard.Identity{a.cfg.Identity}, a, Options{time.Second, clock.now})
	if e != nil {
		t.Fatal(e)
	}
	l := mustLease(t, c, a.cfg.Identity, GuestUpload)
	if e = l.Verify(a.cfg.Identity); e != nil {
		t.Fatal(e)
	}
	if _, e = c.Acquire(ctx, a.cfg.Identity, PeerUpload); !errors.Is(e, ErrBusy) {
		t.Fatal(e)
	}
	path := filepath.Join(dir, a.lockName())
	old := path + ".original"
	if e = os.Rename(path, old); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, nil, 0600); e != nil {
		t.Fatal(e)
	}
	if e = l.VerifyExclusive(a.cfg.Identity); !errors.Is(e, ErrUnavailable) {
		t.Fatal("replaced inode accepted", e)
	}
	if e = l.Release(); !errors.Is(e, ErrCleanupUncertain) {
		t.Fatal(e)
	}
	if ext.last.releaseCalls != 0 {
		t.Fatal("replaced lock released external exclusion")
	}
	// Fixture recovery restores the exact still-held kernel lock inode.
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(old, path); e != nil {
		t.Fatal(e)
	}
	if e = l.Release(); e != nil {
		t.Fatal(e)
	}
	l = mustLease(t, c, a.cfg.Identity, PeerUpload)
	defer l.Release()
	if e = l.Verify(a.cfg.Identity); e != nil {
		t.Fatal(e)
	}
	if r := receiptFixture(t, a); r.Generation != 2 || r.Phase != EpochHeld {
		t.Fatal(r)
	}
}
