//go:build linux

package resumable

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const markerFixture = "0123456789abcdef0123456789abcdef"

// Synthetic trusted authority fixture: the real coordinator has its own
// cross-feature/one-claim tests; this proves the handler uses the boundary.
type uploadFeatureFixture struct {
	mu                         sync.Mutex
	want                       volumewriter.Feature
	claimed, active, failClose bool
	id                         volumeguard.Identity
}

func (f *uploadFeatureFixture) ClaimFeature(id volumeguard.Identity, kind volumewriter.Feature) (volumewriter.FeatureClaim, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if kind != f.want || id != f.id {
		return nil, volumewriter.ErrUnavailable
	}
	if f.claimed {
		return nil, volumewriter.ErrBusy
	}
	f.claimed = true
	f.active = true
	return f, nil
}
func (f *uploadFeatureFixture) VerifyFeature(id volumeguard.Identity, kind volumewriter.Feature) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.active || id != f.id || kind != f.want {
		return volumewriter.ErrUnavailable
	}
	return nil
}
func (f *uploadFeatureFixture) CloseAfterDrain(e error) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.active = false
	if e != nil || f.failClose {
		f.failClose = true
		return volumewriter.ErrCleanupUncertain
	}
	return nil
}
func uploadFixtureIdentity(d string) volumeguard.Identity {
	return volumeguard.Identity{MountPoint: d, UUID: "12345678-1234-1234-1234-123456789abc", Marker: markerFixture}
}
func freshUploadPin(t *testing.T, d string) *volumeguard.PinnedRoot {
	t.Helper()
	f, e := os.Open(d)
	if e != nil {
		t.Fatal(e)
	}
	p, e := volumeguard.PinDirectory(f, markerFixture)
	if e != nil {
		f.Close()
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Close() })
	return p
}
func guardedFixture(t *testing.T) (string, *volumeguard.PinnedRoot, GuardedOptions, *atomic.Bool, *atomic.Bool) {
	t.Helper()
	d := t.TempDir()
	if e := os.WriteFile(filepath.Join(d, volumeguard.MarkerName), []byte(markerFixture), 0600); e != nil {
		t.Fatal(e)
	}
	f, e := os.Open(d)
	if e != nil {
		t.Fatal(e)
	}
	p, e := volumeguard.PinDirectory(f, markerFixture)
	if e != nil {
		f.Close()
		t.Fatal(e)
	}
	t.Cleanup(func() { p.Close() })
	allowed := &atomic.Bool{}
	allowed.Store(true)
	isolated := &atomic.Bool{}
	isolated.Store(true)
	o := GuardedOptions{Limits: Limits{MaxUploads: 6, MaxOwnerUploads: 4, MaxFileBytes: 64, MaxChunkBytes: 4, MaxReservedBytes: 64, MaxOwnerReservedBytes: 32, TTL: time.Hour}, ReserveBytes: 4096, Lease: &uploadFeatureFixture{want: volumewriter.ResumableUpload, id: uploadFixtureIdentity(d)}, Isolated: func(*volumeguard.PinnedRoot) bool { return isolated.Load() }, HTTP: HTTPOptions{BasePath: "/files", BodyTimeout: time.Second, PublishTimeout: time.Second, Owner: func(r *http.Request) (string, error) {
		v := r.Header.Get("X-Test-Owner")
		if v == "" {
			return "", ErrUnauthenticated
		}
		return v, nil
	}, Authorize: func(_ *http.Request, a Access) error {
		if !allowed.Load() || a.Name == "denied" {
			return ErrForbidden
		}
		return nil
	}, PublishGrant: func(_ *http.Request, a Access) (func(), error) {
		if !allowed.Load() || a.Name == "denied" {
			return nil, ErrForbidden
		}
		return func() {}, nil
	}}}
	return d, p, o, allowed, isolated
}
func TestGuardedHTTPPinnedStageRootAndACL(t *testing.T) {
	d, p, o, allowed, isolated := guardedFixture(t)
	h, e := openGuardedPinned(p, uploadFixtureIdentity(d), p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	srv := httptest.NewServer(h)
	defer srv.Close()
	loc := createHTTP(t, srv, "alice", "ok.bin", "6").h.Get("Location")
	if _, e = p.Stat(StageName); !errors.Is(e, os.ErrPermission) {
		t.Fatalf("public stage stat %v", e)
	}
	if _, e = p.OpenFile(StageName, os.O_RDONLY, 0); !errors.Is(e, os.ErrPermission) {
		t.Fatalf("public stage open %v", e)
	}
	if e = p.Rename(StageName, "stolen"); !errors.Is(e, os.ErrPermission) {
		t.Fatalf("public stage rename %v", e)
	}
	expect(t, patchHTTP(t, srv, loc, "alice", "0", "abc", nil), 204)
	expect(t, req(t, srv, "HEAD", loc, "bob", "", nil), 404)
	allowed.Store(false)
	expect(t, patchHTTP(t, srv, loc, "alice", "3", "def", nil), 403)
	allowed.Store(true)
	isolated.Store(false)
	denied := patchHTTP(t, srv, loc, "alice", "3", "def", nil)
	if denied.code < 400 {
		t.Fatal("isolation revoked but patch accepted")
	}
	isolated.Store(true)
	r := req(t, srv, "HEAD", loc, "alice", "", nil)
	expect(t, r, 200)
	if r.h.Get("Upload-Offset") != "3" {
		t.Fatal("denied patch advanced")
	}
	expect(t, patchHTTP(t, srv, loc, "alice", "3", "def", nil), 204)
	b, e := os.ReadFile(filepath.Join(d, "ok.bin"))
	if e != nil || string(b) != "abcdef" {
		t.Fatal("readback", e)
	}
	expect(t, req(t, srv, "HEAD", loc, "alice", "", nil), 200)
	// Existing different inode/leaf may never be overwritten by publication.
	loc = createHTTP(t, srv, "alice", "race.bin", "3").h.Get("Location")
	if e = os.WriteFile(filepath.Join(d, "race.bin"), []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	expect(t, patchHTTP(t, srv, loc, "alice", "0", "xyz", nil), 409)
	b, e = os.ReadFile(filepath.Join(d, "race.bin"))
	if e != nil || string(b) != "existing" {
		t.Fatal("collision modified file")
	}
}
func TestGuardedRejectsReplacedMarkerStageAndAmbientMount(t *testing.T) {
	d, p, o, _, _ := guardedFixture(t)
	id := volumeguard.Identity{MountPoint: d, UUID: "12345678-1234-1234-1234-123456789abc", Marker: markerFixture}
	if h, e := OpenGuarded(id, o); h != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("ambient directory accepted", e)
	}
	h, e := openGuardedPinned(p, uploadFixtureIdentity(d), p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	srv := httptest.NewServer(h)
	defer srv.Close()
	loc := createHTTP(t, srv, "alice", "a.bin", "4").h.Get("Location")
	if e = os.Rename(filepath.Join(d, StageName), filepath.Join(d, "old-stage")); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(d, StageName), 0700); e != nil {
		t.Fatal(e)
	}
	if r := patchHTTP(t, srv, loc, "alice", "0", "evil", nil); r.code < 400 {
		t.Fatal("replaced stage accepted")
	}
	if ents, e := os.ReadDir(filepath.Join(d, StageName)); e != nil || len(ents) != 0 {
		t.Fatal("replacement modified", e)
	}
	if e = os.Remove(filepath.Join(d, StageName)); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(d, "old-stage"), filepath.Join(d, StageName)); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(d, volumeguard.MarkerName), filepath.Join(d, "old-marker")); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(d, volumeguard.MarkerName), []byte(markerFixture), 0600); e != nil {
		t.Fatal(e)
	}
	if r := patchHTTP(t, srv, loc, "alice", "0", "evil", nil); r.code < 400 {
		t.Fatal("marker replacement accepted")
	}
	if _, e = os.Stat(filepath.Join(d, "a.bin")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("destination unexpectedly exists")
	}
}
func TestGuardedReserveAndStageSymlinkFailClosed(t *testing.T) {
	d, p, o, _, _ := guardedFixture(t)
	o.ReserveBytes = ^uint64(0)
	if h, e := openGuardedPinned(p, uploadFixtureIdentity(d), p.VerifyMarker, o); h != nil || !errors.Is(e, ErrQuota) {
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
	p = freshUploadPin(t, d)
	o.Lease = &uploadFeatureFixture{want: volumewriter.ResumableUpload, id: uploadFixtureIdentity(d)}
	if h, e := openGuardedPinned(p, uploadFixtureIdentity(d), p.VerifyMarker, o); h != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("symlink accepted", e)
	}
	if b, e := os.ReadDir(outside); e != nil || len(b) != 0 {
		t.Fatal("outside changed", e)
	}
}
func TestGuardedPublishedOnlyExactHashedDescriptor(t *testing.T) {
	d, p, o, _, _ := guardedFixture(t)
	stage, e := volumeguard.OpenUploadRoot(p, p.VerifyMarker)
	if e != nil {
		t.Fatal(e)
	}
	defer stage.Close()
	s, e := openFS(stage, o.Limits, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	st, e := s.Create("alice", "final.bin", 3, "")
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.Append("alice", st.ID, 0, 3, strings.NewReader("abc"), nil); e != nil {
		t.Fatal(e)
	}
	original, e := stage.Open(data(st.ID))
	if e != nil {
		t.Fatal(e)
	}
	defer original.Close()
	if e = os.Rename(filepath.Join(d, data(st.ID)), filepath.Join(d, "old-data")); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(filepath.Join(d, data(st.ID)), []byte("xyz"), 0600); e != nil {
		t.Fatal(e)
	}
	if e = stage.LinkVerified(data(st.ID), "final.bin", original); e == nil {
		t.Fatal("substituted inode linked")
	}
	if _, e = os.Stat(filepath.Join(d, "final.bin")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("destination modified")
	}
}

func TestGuardedLatePublishGrantAndIntentRecovery(t *testing.T) {
	d, p, o, _, _ := guardedFixture(t)
	grant := &atomic.Bool{}
	o.HTTP.PublishGrant = func(_ *http.Request, a Access) (func(), error) {
		if a.Operation != OpPublish || a.Offset != a.Length || !grant.Load() {
			return nil, ErrForbidden
		}
		return func() {}, nil
	}
	h, e := openGuardedPinned(p, uploadFixtureIdentity(d), p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	defer h.Close()
	srv := httptest.NewServer(h)
	defer srv.Close()
	loc := createHTTP(t, srv, "alice", "late.bin", "4").h.Get("Location")
	expect(t, patchHTTP(t, srv, loc, "alice", "0", "data", nil), 403)
	if _, e = os.Stat(filepath.Join(d, "late.bin")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("late grant denial published")
	}
	id := strings.TrimPrefix(loc, "/files/")
	raw, e := os.ReadFile(filepath.Join(d, meta(id)))
	if e != nil {
		t.Fatal(e)
	}
	var st State
	if e = json.Unmarshal(raw, &st); e != nil || st.Offset != 4 || st.PublishIntentSHA256 != "" {
		t.Fatal("denied grant persisted publish intent", e)
	}
	grant.Store(true)
	expect(t, patchHTTP(t, srv, loc, "alice", "4", "", nil), 204)
	raw, e = os.ReadFile(filepath.Join(d, meta(id)))
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(raw, &st); e != nil || !st.Published || st.PublishIntentSHA256 != st.SHA256 || st.SHA256 == "" {
		t.Fatal("missing durable grant intent receipt", e)
	}
	b, e := os.ReadFile(filepath.Join(d, "late.bin"))
	if e != nil || string(b) != "data" {
		t.Fatal("retry readback failed", e)
	}
}
func TestGuardedHardlinkProvenanceAndExplicitIntent(t *testing.T) {
	d, p, o, _, _ := guardedFixture(t)
	u, e := volumeguard.OpenUploadRoot(p, p.VerifyMarker)
	if e != nil {
		t.Fatal(e)
	}
	defer u.Close()
	s, e := openFS(u, o.Limits, nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	a, e := s.Create("alice", "untrusted.bin", 4, "")
	if e != nil {
		t.Fatal(e)
	}
	a, e = s.Append("alice", a.ID, 0, 4, strings.NewReader("evil"), nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Link(filepath.Join(d, data(a.ID)), filepath.Join(d, a.Name)); e != nil {
		t.Fatal(e)
	}
	allow := func(State) (func(), error) { return func() {}, nil }
	if _, e = s.finish(context.Background(), "alice", a.ID, allow); e == nil {
		t.Fatal("untrusted prior link accepted as recovery")
	}
	raw, e := os.ReadFile(filepath.Join(d, meta(a.ID)))
	if e != nil {
		t.Fatal(e)
	}
	var st State
	if e = json.Unmarshal(raw, &st); e != nil || st.Published || st.PublishIntentSHA256 != "" {
		t.Fatal("unexpected durable receipt")
	}
	if e = os.Remove(filepath.Join(d, a.Name)); e != nil {
		t.Fatal(e)
	}
	// Actual interrupted publication: persist completed digest, make exact link,
	// then retry under another current grant to finalize the durable receipt.
	if _, e = s.Finish(context.Background(), "alice", a.ID); !errors.Is(e, ErrForbidden) {
		t.Fatal("guarded finish without grant accepted", e)
	}
	b, e := s.Create("alice", "trusted.bin", 4, "")
	if e != nil {
		t.Fatal(e)
	}
	b, e = s.Append("alice", b.ID, 0, 4, strings.NewReader("good"), nil)
	if e != nil {
		t.Fatal(e)
	}
	sum := sha256.Sum256([]byte("good"))
	b.PublishIntentSHA256 = hex.EncodeToString(sum[:])
	if e = s.save(b); e != nil {
		t.Fatal(e)
	}
	f, e := u.Open(data(b.ID))
	if e != nil {
		t.Fatal(e)
	}
	e = u.LinkVerified(data(b.ID), b.Name, f)
	f.Close()
	if e != nil {
		t.Fatal(e)
	}
	b, e = s.finish(context.Background(), "alice", b.ID, allow)
	if e != nil || !b.Published || b.SHA256 != b.PublishIntentSHA256 {
		t.Fatal("valid intent recovery failed", e)
	}
	if _, e = os.Stat(filepath.Join(d, data(b.ID))); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("private alias not cleaned")
	}
	if e = os.Link(filepath.Join(d, meta(a.ID)), filepath.Join(d, "meta-alias")); e != nil {
		t.Fatal(e)
	}
	if _, e = s.peek("alice", a.ID); e == nil {
		t.Fatal("hardlinked metadata accepted")
	}
}

func TestUploadFeatureClaimWrongFeatureReuseAndStickyDrain(t *testing.T) {
	d, p, o, _, _ := guardedFixture(t)
	id := uploadFixtureIdentity(d)
	wrong := &uploadFeatureFixture{want: volumewriter.Trash, id: id}
	o.Lease = wrong
	if h, e := openGuardedPinned(p, id, p.VerifyMarker, o); h != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("wrong feature accepted", e)
	}
	if _, e := os.Stat(filepath.Join(d, StageName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("wrong feature created staging")
	}
	p = freshUploadPin(t, d)
	f := &uploadFeatureFixture{want: volumewriter.ResumableUpload, id: id, failClose: true}
	o.Lease = f
	h, e := openGuardedPinned(p, id, p.VerifyMarker, o)
	if e != nil {
		t.Fatal(e)
	}
	p2 := freshUploadPin(t, d)
	if other, e := openGuardedPinned(p2, id, p2.VerifyMarker, o); other != nil || !errors.Is(e, ErrUnavailable) {
		t.Fatal("duplicate claim accepted", e)
	}
	if e = h.Close(); !errors.Is(e, volumewriter.ErrCleanupUncertain) {
		t.Fatal("uncertain drain not propagated", e)
	}
	if e = h.Close(); !errors.Is(e, volumewriter.ErrCleanupUncertain) {
		t.Fatal("uncertain drain cleared", e)
	}
	if e = f.VerifyFeature(id, volumewriter.ResumableUpload); e == nil {
		t.Fatal("drained feature still valid")
	}
}
