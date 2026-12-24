//go:build linux

package app

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/eventrules"
	"github.com/tommilevs/Mounvix/server/internal/resumable"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

// Test-only lifetime fence; does not claim exclusion of Samba or external
// processes. Both fixture variants own the entire disposable test directory.
type registrationFeatureFixture struct {
	id   volumeguard.Identity
	held atomic.Bool
	used atomic.Bool
}

func (f *registrationFeatureFixture) ClaimFeature(id volumeguard.Identity, kind volumewriter.Feature) (volumewriter.FeatureClaim, error) {
	if id != f.id || kind != volumewriter.ResumableUpload || !f.used.CompareAndSwap(false, true) {
		return nil, volumewriter.ErrUnavailable
	}
	f.held.Store(true)
	return f, nil
}
func (f *registrationFeatureFixture) VerifyFeature(id volumeguard.Identity, kind volumewriter.Feature) error {
	if id != f.id || kind != volumewriter.ResumableUpload || !f.held.Load() {
		return volumewriter.ErrUnavailable
	}
	return nil
}
func (f *registrationFeatureFixture) CloseAfterDrain(e error) error {
	if e != nil {
		return volumewriter.ErrCleanupUncertain
	}
	f.held.Store(false)
	return nil
}

func TestUploadAutomationRegistrationDisabledAndUnbound(t *testing.T) {
	off, e := (*App)(nil).newGuardedUploadAutomation(localUploadAutomationOptions{})
	if e != nil {
		t.Fatal(e)
	}
	w := httptest.NewRecorder()
	off.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "http://example.test/api/v1/uploads/share", nil))
	if w.Code != 404 {
		t.Fatal(w.Code)
	}
	if _, e = off.SubmitCommitted(context.Background(), "id", "session"); !errors.Is(e, errLocalEventIngress) {
		t.Fatal(e)
	}
	if e = off.Close(); e != nil {
		t.Fatal(e)
	}
	a := &App{mux: http.NewServeMux()}
	if h, e := a.newGuardedUploadAutomation(localUploadAutomationOptions{Enabled: true}); h != nil || e == nil {
		t.Fatal("normal app accepted", e)
	}
}

// Hosted actual mount fixture is deliberately not run on the Windows/WSL
// development machine. Same E2E below is also run through the explicit tag
// synthetic descriptor fixture, which does not establish block UUID.
func TestUploadAutomationHostedRealMount(t *testing.T) {
	requireHostedMountFixture(t)
	cfg, cfgPath, volume := guardedFixtureConfig(t)
	cfg.Roots[0].VolumeGuard.UUID = mountFixtureUUID(t)
	loop := newMountFixtureLoop(t, cfg.Roots[0].VolumeGuard.UUID)
	mountFixture(t, []string{loop}, volume)
	if e := os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(cfg.Roots[0].VolumeGuard.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	runUploadAutomationE2E(t, cfg, cfgPath, resumable.OpenGuarded)
}

func runUploadAutomationE2E(t *testing.T, cfg Config, cfgPath string, open guardedUploadOpener) {
	t.Helper()
	s, e := NewStore(cfg.DataDir)
	if e != nil {
		t.Fatal(e)
	}
	defer s.auditF.Close()
	for _, u := range []string{"alice", "bob"} {
		if e = s.AddUser(u, "fixture-pass", "user"); e != nil {
			t.Fatal(e)
		}
		s.SetACL(u, map[string]string{"share": "rw"})
	}
	a := &App{cfg: cfg, cfgPath: cfgPath, store: s}
	alice := s.CreateBrowserSession("alice")
	bob := s.CreateBrowserSession("bob")
	var clock atomic.Int64
	clock.Store(time.Now().UTC().Truncate(time.Second).UnixNano())
	now := func() time.Time { return time.Unix(0, clock.Load()).UTC() }
	lease := func() *registrationFeatureFixture { return &registrationFeatureFixture{id: *cfg.Roots[0].VolumeGuard} }
	policy := eventrules.DefaultPolicy()
	rules := []eventrules.Rule{{ID: "notify", Enabled: true, Kind: eventrules.UploadDone, Action: eventrules.Action{Kind: eventrules.NotifyAdmin}, PerMinute: 4, PerDay: 8}}
	dp := eventrules.DeliveryPolicy{Lease: 30 * time.Second, MaxAttempts: 2, MaxRetry: time.Minute}
	outDir := filepath.Join(cfg.DataDir, localUploadOutboxDirectory)
	if e = os.Mkdir(outDir, 0700); e != nil {
		t.Fatal(e)
	}
	out, e := eventrules.CreateOutbox(outDir, policy, rules, eventrules.Catalog{}, dp)
	if e != nil {
		t.Fatal(e)
	}
	defer func() { _ = out.Close() }()
	limits := uploadTestLimits()
	ctx := context.Background()
	call := func(srv *httptest.Server, method, target, session, body string, h map[string]string, want int) http.Header {
		t.Helper()
		req, e := http.NewRequest(method, srv.URL+target, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		req.Header.Set("Tus-Resumable", "1.0.0")
		req.Header.Set("Origin", srv.URL)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		req.Header.Set("X-CSRF-Token", sessionCSRFToken(session))
		for k, v := range h {
			req.Header.Set(k, v)
		}
		resp, e := srv.Client().Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want {
			t.Fatalf("%s wanted %d got %d: %s", method, want, resp.StatusCode, b)
		}
		return resp.Header
	}
	create := func(srv *httptest.Server, name, length string) string {
		return call(srv, http.MethodPost, "/api/v1/uploads/share", alice, "", map[string]string{"Upload-Length": length, "Upload-Metadata": "filename " + base64.StdEncoding.EncodeToString([]byte(name))}, 201).Get("Location")
	}
	patch := func(srv *httptest.Server, loc, offset, data string) {
		call(srv, http.MethodPatch, loc, alice, data, map[string]string{"Upload-Offset": offset, "Content-Type": "application/offset+octet-stream"}, 204)
	}
	// First create an actual legacy successful receipt without completion stamps.
	legacy, e := a.openGuardedUploadRoute("share", limits, 4096, time.Second, time.Second, lease(), false, now, nil, open)
	if e != nil {
		t.Fatal(e)
	}
	ls := httptest.NewServer(legacy)
	legacyLoc := create(ls, "legacy.bin", "3")
	patch(ls, legacyLoc, "0", "old")
	ls.Close()
	if e = legacy.Close(); e != nil {
		t.Fatal(e)
	}
	opt := localUploadAutomationOptions{Enabled: true, Root: "share", Limits: limits, ReserveBytes: 4096, BodyTimeout: time.Second, PublishTimeout: time.Second, Lease: lease(), Outbox: out, Now: now}
	// A different pinned outbox is not silently treated as configured state.
	wrongDir := filepath.Join(cfg.DataDir, "wrong-outbox")
	if e = os.Mkdir(wrongDir, 0700); e != nil {
		t.Fatal(e)
	}
	wrong, e := eventrules.CreateOutbox(wrongDir, policy, rules, eventrules.Catalog{}, dp)
	if e != nil {
		t.Fatal(e)
	}
	bad := opt
	bad.Outbox = wrong
	if h, e := a.openGuardedUploadAutomation(bad, open); h != nil || e == nil {
		t.Fatal("wrong outbox accepted", e)
	}
	wrong.Close()
	reg, e := a.openGuardedUploadAutomation(opt, open)
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(reg)
	defer srv.Close()
	defer func() { _ = reg.Close() }()
	deny := func(id, session string) {
		t.Helper()
		if _, e := reg.SubmitCommitted(ctx, id, session); e == nil {
			t.Fatal("unverified completion accepted")
		}
	}
	deny(path.Base(legacyLoc), alice)
	loc := create(srv, "actual.bin", "6")
	id := path.Base(loc)
	deny(id, alice)
	patch(srv, loc, "0", "abc")
	deny(id, alice)
	clock.Add(int64(time.Minute))
	patch(srv, loc, "3", "def")
	if b, e := os.ReadFile(filepath.Join(cfg.Roots[0].Path, "actual.bin")); e != nil || string(b) != "abcdef" {
		t.Fatal("wrong publication", e)
	}
	if ds, e := out.Snapshot(now()); e != nil || len(ds) != 0 {
		t.Fatal("automatic dispatch/admission", ds, e)
	}
	deny(id, bob)
	s.SetACL("alice", map[string]string{"share": "r"})
	deny(id, alice)
	s.SetACL("alice", map[string]string{"share": "rw"})
	a.cfg.Roots[0].ReadOnly = true
	deny(id, alice)
	a.cfg.Roots[0].ReadOnly = false
	r, e := reg.SubmitCommitted(ctx, id, alice)
	if e != nil || len(r.PendingIntentIDs) != 1 || r.Duplicate {
		t.Fatal(r, e)
	}
	intent := r.PendingIntentIDs[0]
	if r, e := reg.SubmitCommitted(ctx, id, alice); e != nil || !r.Duplicate || len(r.PendingIntentIDs) != 0 {
		t.Fatal(r, e)
	}
	if ds, e := out.Snapshot(now()); e != nil || len(ds) != 1 || ds[0].IntentID != intent || ds[0].Status != eventrules.Pending {
		t.Fatal(ds, e)
	}
	// A replacement visible lock is not ownership of the original flock.
	lockPath := filepath.Join(outDir, "checkpoint.lock")
	oldLock := lockPath + ".old"
	if e = os.Rename(lockPath, oldLock); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(lockPath, nil, 0600); e != nil {
		t.Fatal(e)
	}
	deny(id, alice)
	if e = os.Remove(lockPath); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(oldLock, lockPath); e != nil {
		t.Fatal(e)
	}
	// Replacing the ambient pathname cannot redirect pinned outbox state.
	moved := outDir + ".old"
	if e = os.Rename(outDir, moved); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(outDir, 0700); e != nil {
		t.Fatal(e)
	}
	deny(id, alice)
	if e = os.Remove(outDir); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(moved, outDir); e != nil {
		t.Fatal(e)
	}
	srv.Close()
	if e = reg.Close(); e != nil {
		t.Fatal(e)
	}
	deny(id, alice)
	if e = out.Close(); e != nil {
		t.Fatal(e)
	}
	out, e = eventrules.OpenOutbox(outDir, policy, rules, eventrules.Catalog{}, dp)
	if e != nil {
		t.Fatal(e)
	}
	opt.Outbox = out
	opt.Lease = lease()
	reg, e = a.openGuardedUploadAutomation(opt, open)
	if e != nil {
		t.Fatal(e)
	}
	// Actual persisted publication and pending outbox survive both handle restarts.
	s.DropSession(alice)
	deny(id, alice)
	alice = s.CreateBrowserSession("alice")
	if r, e := reg.SubmitCommitted(ctx, id, alice); e != nil || !r.Duplicate || len(r.PendingIntentIDs) != 0 {
		t.Fatal(r, e)
	}
	if ds, e := out.Snapshot(now()); e != nil || len(ds) != 1 || ds[0].IntentID != intent || ds[0].Status != eventrules.Pending {
		t.Fatal(ds, e)
	}
	s.ToggleUser("alice")
	deny(id, alice)
	s.ToggleUser("alice")
	clock.Add(int64(time.Hour))
	deny(id, alice)
	if e = reg.Close(); e != nil {
		t.Fatal(e)
	}
}
