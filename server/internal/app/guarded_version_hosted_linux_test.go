//go:build linux && (amd64 || arm64)

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/fileversions"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// TEST-ONLY snapshot authority for two disposable mounted images. Actual
// provider still verifies distinct UUIDs, mount instances, marker and device.
// This fixture does NOT establish host-wide external writer exclusion.
type hostedSnapshotFence struct {
	source, storage volumeguard.Identity
	used, active    atomic.Bool
}

func (f *hostedSnapshotFence) ClaimVersionStorage(s, d volumeguard.Identity) (fileversions.SnapshotClaim, error) {
	if s != f.source || d != f.storage || !f.used.CompareAndSwap(false, true) {
		return nil, fileversions.ErrUnavailable
	}
	f.active.Store(true)
	return f, nil
}
func (f *hostedSnapshotFence) VerifyVersionStorage(s, d volumeguard.Identity) error {
	if !f.active.Load() || s != f.source || d != f.storage {
		return fileversions.ErrUnavailable
	}
	return nil
}
func (f *hostedSnapshotFence) CloseAfterDrain(e error) error {
	if e != nil {
		return fileversions.ErrProviderCleanupUncertain
	}
	f.active.Store(false)
	return nil
}

// Public actual provider + receipt index + confirmed restore plan only.
// The real restore executor is still package-private and deliberately not
// exposed merely for a fixture. No restore write or purge is attempted.
func TestGuardedRealMountVersionCopyPlan(t *testing.T) {
	a, sourceDir, sourceID, unmountSource := newHostedRouteVolume(t)
	storageDir := t.TempDir()
	storageID := volumeguard.Identity{MountPoint: storageDir, UUID: mountFixtureUUID(t), Marker: strings.Repeat("b", 32)}
	if sourceID.UUID == storageID.UUID {
		t.Fatal("fixture UUID collision")
	}
	loop := newMountFixtureLoop(t, storageID.UUID)
	unmountStorage := mountFixture(t, []string{"-t", "ext4", "-o", "nodev,nosuid,noexec", "--source", loop}, storageDir)
	if e := os.WriteFile(filepath.Join(storageDir, volumeguard.MarkerName), []byte(storageID.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Mkdir(filepath.Join(sourceDir, "folder"), 0700); e != nil {
		t.Fatal(e)
	}
	const relative = "folder/version.bin"
	const contents = "immutable version"
	sourcePath := filepath.Join(sourceDir, relative)
	if e := os.WriteFile(sourcePath, []byte(contents), 0644); e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256([]byte(contents))
	digest := hex.EncodeToString(sum[:])
	ctx := context.Background()
	var allow, held atomic.Bool
	allow.Store(true)
	providerOptions := func() fileversions.ProviderOptions {
		return fileversions.ProviderOptions{MaxFileBytes: 128, MaxStoredBytes: 256, MaxObjects: 4, ReserveBytes: 4096, WorkTimeout: 5 * time.Second,
			Authority: &hostedSnapshotFence{source: sourceID, storage: storageID},
			Isolated: func(s, d *volumeguard.PinnedRoot) bool {
				return s != nil && d != nil && guardedStateIsolated(a.cfg, a.cfgPath, s) && guardedStateIsolated(a.cfg, a.cfgPath, d)
			},
			Authorize: func(_ context.Context, ac fileversions.CopyAccess) error {
				if !allow.Load() || held.Load() || ac.Owner != "owner" || ac.Path != relative {
					return fileversions.ErrForbidden
				}
				return nil
			},
			ReadGrant: func(_ context.Context, ac fileversions.CopyAccess) (func(), error) {
				if !allow.Load() || ac.Owner != "owner" || ac.Path != relative || !held.CompareAndSwap(false, true) {
					return nil, fileversions.ErrForbidden
				}
				return func() { held.Store(false) }, nil
			}}
	}
	if p, e := fileversions.OpenProvider(sourceID, sourceID, providerOptions()); p != nil || !errors.Is(e, fileversions.ErrInvalid) {
		t.Fatal("same UUID storage accepted", e)
	}
	provider, e := fileversions.OpenProvider(sourceID, storageID, providerOptions())
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = provider.Close() }()
	q := fileversions.SnapshotRequest{Owner: "owner", Path: relative, RequestKey: "fixture-version", ExpectedSHA256: digest}
	allow.Store(false)
	if _, e = provider.Snapshot(ctx, q); !errors.Is(e, fileversions.ErrForbidden) {
		t.Fatal("revoked snapshot accepted", e)
	}
	allow.Store(true)
	snapshot, e := provider.Snapshot(ctx, q)
	if e != nil || snapshot.Size != int64(len(contents)) || snapshot.SHA256 != digest || held.Load() {
		t.Fatal("snapshot receipt", e)
	}
	blob := filepath.Join(storageDir, volumeguard.VersionObjectsName, snapshot.ObjectID, "blob")
	sourceInfo, e := os.Stat(sourcePath)
	if e != nil {
		t.Fatal(e)
	}
	blobInfo, e := os.Stat(blob)
	if e != nil || volumeguard.SameFilesystem(sourceInfo, blobInfo) || os.SameFile(sourceInfo, blobInfo) || blobInfo.Mode().Perm() != 0400 {
		t.Fatal("not independent sealed ext4 copy", e)
	}
	if b, e := os.ReadFile(blob); e != nil || string(b) != contents {
		t.Fatal("snapshot readback", e)
	}
	if e = provider.Close(); e != nil {
		t.Fatal(e)
	}
	// Change the disposable source only after the snapshot authority has drained.
	if e = os.WriteFile(sourcePath, []byte("new source"), 0644); e != nil {
		t.Fatal(e)
	}
	provider, e = fileversions.OpenProvider(sourceID, storageID, providerOptions())
	if e != nil {
		t.Fatal(e)
	}
	proof, e := provider.VerifyObject(ctx, fileversions.ObjectRequest{Identity: sourceID, Owner: snapshot.Owner, Path: snapshot.Path, ObjectID: snapshot.ObjectID, SHA256: snapshot.SHA256, Size: snapshot.Size})
	if e != nil || !proof.IndependentCopy || !proof.Immutable || proof.Links != 1 {
		t.Fatal("historical copy proof", e)
	}
	if replay, e := provider.Snapshot(ctx, q); e != nil || replay.ObjectID != snapshot.ObjectID || replay.SHA256 != digest {
		t.Fatal("snapshot replay", e)
	}
	stateDir := t.TempDir()
	// testing.TempDir's child follows the process umask; the hosted index
	// requires an EUID-owned private directory, not an ordinary 0755 temp.
	before, e := os.Stat(stateDir)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(stateDir, 0700); e != nil {
		t.Fatal(e)
	}
	stateInfo, e := os.Stat(stateDir)
	if e != nil {
		t.Fatal(e)
	}
	stateStat, ok := stateInfo.Sys().(*syscall.Stat_t)
	if !ok || stateInfo.Mode().Perm() != 0700 || stateStat.Uid != uint32(os.Geteuid()) ||
		volumeguard.SameFilesystem(stateInfo, sourceInfo) || volumeguard.SameFilesystem(stateInfo, blobInfo) {
		t.Fatal("index fixture state not private and separate from both ext4 volumes")
	}
	t.Logf("index state fixture initial_mode=%04o private_mode=%04o uid=%d separate_source_storage=true", before.Mode().Perm(), stateInfo.Mode().Perm(), stateStat.Uid)
	state, e := os.OpenRoot(stateDir)
	if e != nil {
		t.Fatal(e)
	}
	defer state.Close()
	var indexHeld atomic.Bool
	index, e := fileversions.OpenGuarded(ctx, sourceID, state, fileversions.Options{
		Limits:   fileversions.Limits{MaxRecords: 4, MaxPerFile: 2, KeepLatest: 1, MaxFileBytes: 128, MaxTotalBytes: 256, MaxOwnerBytes: 256, MaxAge: time.Hour},
		Isolated: func(pin *volumeguard.PinnedRoot) bool { return guardedStateIsolated(a.cfg, a.cfgPath, pin) },
		Authorize: func(_ context.Context, ac fileversions.Access) error {
			if ac.Operation == fileversions.OpInitialize {
				return nil
			}
			if !allow.Load() || ac.Owner != "owner" || (ac.Path != "" && ac.Path != relative) {
				return fileversions.ErrForbidden
			}
			return nil
		},
		RecordGrant: func(_ context.Context, ac fileversions.Access) (func(), error) {
			if !allow.Load() || ac.Owner != "owner" || ac.Path != relative || ac.Operation != fileversions.OpRecord || ac.ObjectID != snapshot.ObjectID || ac.SHA256 != digest || !indexHeld.CompareAndSwap(false, true) {
				return nil, fileversions.ErrForbidden
			}
			return func() { indexHeld.Store(false) }, nil
		},
		VerifyObject: provider.VerifyObject, ProofTimeout: 5 * time.Second,
	})
	if e != nil {
		t.Fatal(e)
	}
	defer index.Close()
	request, e := snapshot.IndexRequest(q.RequestKey)
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := index.Record(ctx, request)
	if e != nil || receipt.ObjectID != snapshot.ObjectID || receipt.SHA256 != digest || indexHeld.Load() {
		t.Fatal("index receipt", e)
	}
	if replay, e := index.Record(ctx, request); e != nil || replay != receipt {
		t.Fatal("index replay", e)
	}
	allow.Store(false)
	if _, e = index.PrepareRestore(ctx, "owner", receipt.ID, "folder/restored.bin"); !errors.Is(e, fileversions.ErrForbidden) {
		t.Fatal("revoked restore plan accepted", e)
	}
	allow.Store(true)
	if _, e = index.PrepareRestore(ctx, "owner", receipt.ID, relative); !errors.Is(e, fileversions.ErrCollision) {
		t.Fatal("restore plan would overwrite current source", e)
	}
	plan, e := index.PrepareRestore(ctx, "owner", receipt.ID, "folder/restored.bin")
	if e != nil || plan.Receipt != receipt || !plan.RequiresNoReplace || plan.Target != "folder/restored.bin" {
		t.Fatal("confirmed no-overwrite restore plan", e)
	}
	if _, e = os.Stat(filepath.Join(sourceDir, plan.Target)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("planning performed restore", e)
	}
	if b, e := os.ReadFile(blob); e != nil || string(b) != contents {
		t.Fatal("historical copy changed", e)
	}
	if b, e := os.ReadFile(sourcePath); e != nil || string(b) != "new source" {
		t.Fatal("current source changed", e)
	}
	if e = index.Close(); e != nil {
		t.Fatal(e)
	}
	if e = state.Close(); e != nil {
		t.Fatal(e)
	}
	if e = provider.Close(); e != nil {
		t.Fatal(e)
	}
	unmountStorage(false)
	unmountSource(false)
	t.Log("R8_HOSTED_REAL_EXT4_VERSION_COPY_PLAN_OK two independent UUIDs, immutable object, index replay, confirmed no-replace plan; no restore execution")
}
