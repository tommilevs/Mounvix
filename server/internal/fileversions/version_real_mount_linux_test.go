//go:build linux && amd64

package fileversions

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

const hostedVersionMountTest = "MOUNVIX_MOUNT_FIXTURE"

var versionLoopDevice = regexp.MustCompile("^/dev/loop[0-9]+$")

// Only the hosted runner's explicit privileged, private-namespace harness may
// allocate loop devices; default local/race runs skip BEFORE any file/device
// action. No environment-supplied path, device, mountpoint, UUID or marker.
func requireHostedVersionMount(t *testing.T) {
	t.Helper()
	if os.Getenv(hostedVersionMountTest) != "1" {
		t.Skip("hosted dual ext4 fixture opt-in absent")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || os.Geteuid() != 0 {
		t.Fatal("hosted privileged runner required")
	}
	a, e := os.Readlink("/proc/self/ns/mnt")
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.Readlink("/proc/1/ns/mnt")
	if e != nil || a == b {
		t.Fatal("private mount namespace required", e)
	}
	info, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil {
		t.Fatal(e)
	}
	for _, line := range strings.Split(string(info), "\n") {
		fields := strings.Fields(line)
		for _, field := range fields {
			if field == "-" {
				break
			}
			if strings.HasPrefix(field, "shared:") {
				t.Fatal("shared propagation prohibited")
			}
		}
	}
}
func versionFixtureCmd(name string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	b, e := exec.CommandContext(c, name, args...).CombinedOutput()
	if e != nil {
		return "", fmt.Errorf("%s failed: %w: %s", name, e, strings.TrimSpace(string(b)))
	}
	return strings.TrimSpace(string(b)), nil
}
func versionFixtureMountAt(target string) (device string, present bool, err error) {
	raw, e := os.ReadFile("/proc/self/mountinfo")
	if e != nil {
		return "", false, e
	}
	for _, line := range strings.Split(string(raw), "\n") {
		f := strings.Fields(line)
		if len(f) < 10 || f[4] != target {
			continue
		}
		if present {
			return "", false, errors.New("ambiguous fixture mount")
		}
		present = true
		for i, s := range f {
			if s == "-" && i+2 < len(f) {
				if f[i+1] != "ext4" {
					return "", false, errors.New("unexpected fixture filesystem")
				}
				device = f[i+2]
				break
			}
		}
		if device == "" {
			return "", false, errors.New("unverified fixture mount")
		}
	}
	return device, present, nil
}
func versionFixtureLoopOwned(device, image string) bool {
	if !versionLoopDevice.MatchString(device) {
		return false
	}
	info, e := os.Lstat(image)
	if e != nil || !info.Mode().IsRegular() {
		return false
	}
	s, e := versionFixtureCmd("losetup", "--list", "--noheadings", "--raw", "--output", "BACK-FILE", device)
	return e == nil && s == image
}

// Creates exactly one new 64MiB sparse regular image and its own loop device.
// Every cleanup revalidates exact mount and backing image before unmount or
// detach. On uncertainty retain the fixture; never detach an unknown device.
// A hard test-process timeout can bypass cleanup and leave a disposable loop
// until GitHub-hosted VM teardown; never run this harness on a persistent host.
func newHostedVersionVolume(t *testing.T) volumeguard.Identity {
	t.Helper()
	base, e := os.MkdirTemp("", "mounvix-version-fixture-")
	if e != nil {
		t.Fatal(e)
	}
	resolved, e := filepath.EvalSymlinks(base)
	if e != nil || resolved != base || strings.ContainsAny(base, " \t\r\n\\") {
		// No children have been created: remove only our fresh empty entry.
		// Never traverse the rejected root recursively.
		if removeErr := os.Remove(base); removeErr != nil && !errors.Is(removeErr, os.ErrNotExist) {
			t.Error("fresh fixture root cleanup", removeErr)
		}
		t.Fatal("unsafe fixture root", e)
	}
	image, target := filepath.Join(base, "image.ext4"), filepath.Join(base, "mount")
	device := ""
	uncertain := false
	t.Cleanup(func() {
		if uncertain {
			t.Error("uncertain loop allocation; fixture retained")
			return
		}
		mounted, present, e := versionFixtureMountAt(target)
		if e != nil {
			t.Error(e)
			return
		}
		if present {
			if mounted != device || !versionFixtureLoopOwned(device, image) {
				t.Error("unexpected mount/backing; fixture retained")
				return
			}
			if _, e = versionFixtureCmd("umount", "--", target); e != nil {
				t.Error(e)
				return
			}
			if _, present, e = versionFixtureMountAt(target); e != nil || present {
				t.Error("unmount not confirmed", e)
				return
			}
		}
		if device != "" {
			if !versionFixtureLoopOwned(device, image) {
				t.Error("loop backing changed; fixture retained")
				return
			}
			if _, e = versionFixtureCmd("losetup", "--detach", device); e != nil {
				t.Error(e)
				return
			}
		}
		// Remove only the two exact test-created entries and empty parent, never
		// recursively traverse an uncertain mount.
		for _, p := range []string{image, target, base} {
			if e = os.Remove(p); e != nil && !errors.Is(e, os.ErrNotExist) {
				t.Error(e)
			}
		}
	})
	if e = os.Mkdir(target, 0700); e != nil {
		t.Fatal(e)
	}
	f, e := os.OpenFile(image, os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if e != nil {
		t.Fatal(e)
	}
	e = f.Truncate(64 << 20)
	ce := f.Close()
	if e != nil || ce != nil {
		t.Fatal(e, ce)
	}
	var raw [32]byte
	if _, e = rand.Read(raw[:]); e != nil {
		t.Fatal(e)
	}
	uuid := fmt.Sprintf("%x-%x-%x-%x-%x", raw[:4], raw[4:6], raw[6:8], raw[8:10], raw[10:16])
	marker := hex.EncodeToString(raw[16:])
	if _, e = versionFixtureCmd("mkfs.ext4", "-F", "-q", "-U", uuid, image); e != nil {
		t.Fatal(e)
	}
	uncertain = true
	device, e = versionFixtureCmd("losetup", "--find", "--show", "--nooverlap", image)
	if e != nil || !versionFixtureLoopOwned(device, image) {
		t.Fatal("loop association not proved", e)
	}
	uncertain = false
	if _, e = versionFixtureCmd("mount", "-t", "ext4", "-o", "nodev,nosuid,noexec", "--source", device, "--target", target); e != nil {
		t.Fatal(e)
	}
	mounted, present, e := versionFixtureMountAt(target)
	if e != nil || !present || mounted != device {
		t.Fatal("fixture mount not verified", e)
	}
	if e = os.WriteFile(filepath.Join(target, volumeguard.MarkerName), []byte(marker), 0600); e != nil {
		t.Fatal(e)
	}
	id := volumeguard.Identity{MountPoint: target, UUID: uuid, Marker: marker}
	p, e := volumeguard.Open(id)
	if e != nil {
		t.Fatal("actual ext4 guarded open", e)
	}
	if e = p.Close(); e != nil {
		t.Fatal(e)
	}
	return id
}

// Only exact anonymous initialization of the private receipt index is allowed;
// every actual record/restore-plan operation retains the fixture owner check.
// This is a test-only grant, not a production authority or owner fallback.
func authorizeHostedVersionIndex(_ context.Context, a Access) error {
	if a.Operation == OpInitialize {
		if a == (Access{Operation: OpInitialize}) {
			return nil
		}
		return ErrForbidden
	}
	if a.Owner != "fixture-owner" {
		return ErrForbidden
	}
	return nil
}

// Runs without hosted opt-in or root; catches fixture policy mistakes before
// the privileged dual-volume acceptance lane allocates any device.
func TestHostedVersionIndexInitializationScope(t *testing.T) {
	c := context.Background()
	for _, a := range []Access{{Operation: OpInitialize}, {Operation: OpRecord, Owner: "fixture-owner"}, {Operation: OpRestorePlan, Owner: "fixture-owner"}} {
		if e := authorizeHostedVersionIndex(c, a); e != nil {
			t.Fatal("valid fixture scope", a, e)
		}
	}
	for _, a := range []Access{{Operation: OpInitialize, Owner: "fixture-owner"}, {Operation: OpInitialize, Path: "original.bin"}, {Operation: OpInitialize, Metadata: FileMetadata{Known: true, Mode: 0644}}, {Operation: OpRecord}, {Operation: OpRecord, Owner: "other"}, {Operation: OpRestorePlan, Owner: "other"}} {
		if e := authorizeHostedVersionIndex(c, a); !errors.Is(e, ErrForbidden) {
			t.Fatal("invalid fixture scope accepted", a, e)
		}
	}
}

// Hosted-only actual ext4 mount/UUID/device proof + synthetic test-only fence.
// Existing public OpenProvider and OpenGuarded Index are exercised; restore
// remains the private opt-in executor, NOT an enabled production route.
func TestHostedDualExt4VersionRestore(t *testing.T) {
	requireHostedVersionMount(t)
	c := context.Background()
	source, storage := newHostedVersionVolume(t), newHostedVersionVolume(t)
	if source.UUID == storage.UUID || source.MountPoint == storage.MountPoint {
		t.Fatal("not independent volumes")
	}
	data := bytes.Repeat([]byte{0, 255, 1, 128, 45, 79, 10, 0}, 128<<10)
	digest := sha256.Sum256(data)
	expected := hex.EncodeToString(digest[:])
	original := "original.bin"
	target := "restored.bin"
	path := filepath.Join(source.MountPoint, original)
	old := time.Unix(1600000000, 123456789)
	if e := os.WriteFile(path, data, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(path, 0750|os.ModeSetuid|os.ModeSetgid|os.ModeSticky); e != nil {
		t.Fatal(e)
	}
	if e := os.Chtimes(path, old, old); e != nil {
		t.Fatal(e)
	}
	metadata := FileMetadata{Known: true, Mode: 0750, MtimeNS: old.UnixNano()}
	authority := &snapshotAuthorityFixture{sourceID: source, storageID: storage, allow: true}
	held := false
	provider, e := OpenProvider(source, storage, ProviderOptions{MaxFileBytes: 2 << 20, MaxStoredBytes: 4 << 20, MaxObjects: 4, ReserveBytes: 4096, WorkTimeout: 10 * time.Second, Authority: authority, Isolated: func(a, b *volumeguard.PinnedRoot) bool {
		info, e := b.Stat(".")
		return e == nil && !a.SharesFilesystem(info)
	}, Authorize: func(_ context.Context, a CopyAccess) error {
		if held || a.Owner != "fixture-owner" || a.Path != original {
			return ErrForbidden
		}
		return nil
	}, ReadGrant: func(_ context.Context, a CopyAccess) (func(), error) {
		if held || a.Owner != "fixture-owner" || a.Path != original || a.Metadata != metadata {
			return nil, ErrForbidden
		}
		held = true
		return func() { held = false }, nil
	}})
	if e != nil {
		t.Fatal("actual provider", e)
	}
	t.Cleanup(func() {
		if e := provider.Close(); e != nil {
			t.Error(e)
		}
	})
	snap, e := provider.Snapshot(c, SnapshotRequest{Owner: "fixture-owner", Path: original, RequestKey: "fixture-snapshot", ExpectedSHA256: expected})
	if e != nil || snap.Size != int64(len(data)) || snap.SHA256 != expected || snap.Metadata != metadata || held {
		t.Fatal("snapshot", snap, e)
	}
	// Open actual guarded index with state on runner filesystem, not either loop.
	stateDir := t.TempDir()
	if e = os.Chmod(stateDir, 0700); e != nil {
		t.Fatal(e)
	}
	state, e := os.OpenRoot(stateDir)
	if e != nil {
		t.Fatal(e)
	}
	index, e := OpenGuarded(c, source, state, Options{Limits: Limits{MaxRecords: 4, MaxPerFile: 2, KeepLatest: 1, MaxFileBytes: 2 << 20, MaxTotalBytes: 4 << 20, MaxOwnerBytes: 4 << 20, MaxAge: time.Hour}, Isolated: func(p *volumeguard.PinnedRoot) bool {
		info, e := state.Stat(".")
		return e == nil && !p.SharesFilesystem(info)
	}, Authorize: authorizeHostedVersionIndex, RecordGrant: func(_ context.Context, a Access) (func(), error) {
		if a.Owner != "fixture-owner" || a.Metadata != metadata {
			return nil, ErrForbidden
		}
		return func() {}, nil
	}, VerifyObject: provider.VerifyObject, ProofTimeout: 5 * time.Second})
	if e != nil {
		state.Close()
		t.Fatal("actual index", e)
	}
	t.Cleanup(func() {
		if e := index.Close(); e != nil {
			t.Error(e)
		}
	})
	req, e := snap.IndexRequest("fixture-snapshot")
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := index.Record(c, req)
	if e != nil || receipt.Metadata != metadata {
		t.Fatal(receipt, e)
	}
	plan, e := index.PrepareRestore(c, receipt.Owner, receipt.ID, target)
	if e != nil || plan.Receipt != receipt {
		t.Fatal(plan, e)
	}
	if e = index.Close(); e != nil {
		t.Fatal(e)
	}
	if e = provider.Close(); e != nil {
		t.Fatal(e)
	}
	// Actual provider drained; fresh exact verified pinned roots and distinct
	// synthetic restore authority, never reuse the snapshot claim.
	dst, e := volumeguard.Open(source)
	if e != nil {
		t.Fatal(e)
	}
	src, e := volumeguard.Open(storage)
	if e != nil {
		dst.Close()
		t.Fatal(e)
	}
	actualCheck := func() error {
		if dst.VerifyTrashAttached(source) != nil || src.VerifyTrashAttached(storage) != nil {
			return ErrUnavailable
		}
		info, e := src.Stat(".")
		if e != nil || dst.SharesFilesystem(info) {
			return ErrUnavailable
		}
		return nil
	}
	ra := &restoreAuthorityFixture{source: source, storage: storage, allow: true}
	permitted := true
	grantHeld := false
	q := RestoreRequest{Owner: receipt.Owner, RequestKey: "fixture-restore", Target: plan.Target, Confirmed: plan.Receipt}
	r, e := newRestorePinned(dst, src, source, storage, actualCheck, RestoreOptions{Authority: ra, Isolated: func(a, b *volumeguard.PinnedRoot) bool {
		info, e := b.Stat(".")
		return e == nil && !a.SharesFilesystem(info)
	}, ConfirmGrant: func(_ context.Context, got RestoreRequest) (Receipt, func(), error) {
		if grantHeld || !permitted || got != q {
			return Receipt{}, nil, ErrForbidden
		}
		grantHeld = true
		return receipt, func() { grantHeld = false }, nil
	}, PermitMetadata: func(_ context.Context, got RestoreRequest, m FileMetadata) error {
		if !grantHeld || got != q || m != metadata {
			return ErrForbidden
		}
		return nil
	}, MaxReceipts: 4, ReserveBytes: 4096, WorkTimeout: 10 * time.Second})
	if e != nil {
		t.Fatal("actual pinned restore executor", e)
	}
	t.Cleanup(func() {
		if e := r.Close(); e != nil {
			t.Error(e)
		}
	})
	public := filepath.Join(source.MountPoint, target)
	ra.allow = false
	if _, e = r.Restore(c, q); !errors.Is(e, ErrUnavailable) {
		t.Fatal("stale authority accepted", e)
	}
	if _, e = os.Stat(filepath.Join(source.MountPoint, volumeguard.VersionObjectsName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("stale authority created stage", e)
	}
	ra.allow = true
	permitted = false
	if _, e = r.Restore(c, q); !errors.Is(e, ErrForbidden) {
		t.Fatal("revoked grant accepted", e)
	}
	permitted = true
	if e = os.WriteFile(public, []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e = r.Restore(c, q); !errors.Is(e, ErrCollision) {
		t.Fatal("existing overwritten", e)
	}
	if b, e := os.ReadFile(public); e != nil || string(b) != "existing" {
		t.Fatal("collision modified", e)
	}
	if e = os.Remove(public); e != nil {
		t.Fatal(e)
	} // disposable fixture target only
	if e = os.WriteFile(path, []byte("newer"), 0600); e != nil {
		t.Fatal(e)
	}
	result, e := r.Restore(c, q)
	if e != nil || result.Metadata != metadata || result.SHA256 != expected || result.Size != int64(len(data)) || grantHeld {
		t.Fatal(result, e)
	}
	b, e := os.ReadFile(public)
	got := sha256.Sum256(b)
	if e != nil || len(b) != len(data) || got != digest {
		t.Fatal("actual SHA readback", e)
	}
	info, e := os.Stat(public)
	if e != nil || info.Mode().Perm() != 0750 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || !info.ModTime().Equal(old) {
		t.Fatal("actual mode/mtime", info, e)
	}
	if b, e = os.ReadFile(path); e != nil || string(b) != "newer" {
		t.Fatal("original changed", e)
	}
	immutable := filepath.Join(storage.MountPoint, volumeguard.VersionObjectsName, receipt.ObjectID, "blob")
	st, e := os.Stat(immutable)
	if e != nil || os.SameFile(info, st) || st.Mode().Perm() != 0400 {
		t.Fatal("independent receipt object", e)
	}
	if _, e = os.Stat(filepath.Join(source.MountPoint, volumeguard.VersionObjectsName, result.ID, "receipt.json")); e != nil {
		t.Fatal("durable restore receipt missing", e)
	}
	if again, e := r.Restore(c, q); e != nil || again != result {
		t.Fatal("exact replay", again, e)
	}
	ra.allow = false
	if _, e = r.Restore(c, q); !errors.Is(e, ErrUnavailable) {
		t.Fatal("stale replay accepted", e)
	}
	ra.allow = true
	t.Logf("actual dual ext4 guarded source/storage, bytes=%d sha256=%s mode=%04o mtime_ns=%d collision+stale+replay verified", len(data), expected, info.Mode().Perm(), info.ModTime().UnixNano())
}
