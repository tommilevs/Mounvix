//go:build linux && (amd64 || arm64)

package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/trash"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

func appTrashLimits() trash.Limits {
	return trash.Limits{ScanLimit: 8, MaxEntries: 6, MaxBytes: 128, Retention: time.Hour}
}

type appTrashLeaseFixture struct{ calls int }

func (l *appTrashLeaseFixture) ClaimFeature(volumeguard.Identity, volumewriter.Feature) (volumewriter.FeatureClaim, error) {
	l.calls++
	return nil, volumewriter.ErrUnavailable
}

type appTrashBackendFixture struct {
	*trash.Store
	root      *os.Root
	failClose bool
	closes    int
}

func (f *appTrashBackendFixture) Close() error {
	f.closes++
	e := f.root.Close()
	if f.failClose {
		return errors.Join(e, volumewriter.ErrCleanupUncertain)
	}
	return e
}

func TestTrashOptInNormalAppAndMissingMountRefused(t *testing.T) {
	cfg, p, volume := guardedFixtureConfig(t)
	seedTestAdmin(t, cfg.DataDir)
	if e := os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(cfg.Roots[0].VolumeGuard.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	lease := &appTrashLeaseFixture{}
	if h, e := a.newGuardedTrashRoute(context.Background(), "share", appTrashLimits(), 4096, time.Second, lease); h != nil || !errors.Is(e, errTrashWriterIsolation) {
		t.Fatal("normal app registered trash", e)
	}
	if lease.calls != 0 {
		t.Fatal("normal App tried to claim Trash")
	}
	r := httptest.NewRequest("POST", "http://example.test/api/v1/trash/share/move", strings.NewReader("{\"name\":\"x\"}"))
	r.AddCookie(&http.Cookie{Name: cookieName, Value: a.store.CreateSession("admin")})
	out := httptest.NewRecorder()
	a.ServeHTTP(out, r)
	if out.Code == 201 {
		t.Fatal("normal default app exposed trash")
	}
	// Dedicated auth-only lifecycle still refuses ordinary path+matching marker.
	only := &App{cfg: cfg, cfgPath: p, store: a.store}
	if h, e := only.newGuardedTrashRoute(context.Background(), "share", appTrashLimits(), 4096, time.Second, lease); h != nil || !errors.Is(e, trash.ErrUnavailable) {
		t.Fatal("ambient mount accepted", e)
	}
	if lease.calls != 0 {
		t.Fatal("claimed before read-only UUID proof")
	}
	if _, e = os.Stat(filepath.Join(volume, trash.StageName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("unmounted stage created")
	}
	wrong := &App{cfg: cfg, cfgPath: p, store: &Store{Dir: volume}}
	if _, e = wrong.trashPolicy("share"); !errors.Is(e, trash.ErrUnavailable) {
		t.Fatal("auth store path mismatch accepted", e)
	}
	cfg.Roots = append([]Root(nil), cfg.Roots...)
	cfg.Roots[0].ReadOnly = true
	only.cfg = cfg
	if h, e := only.newGuardedTrashRoute(context.Background(), "share", appTrashLimits(), 4096, time.Second, lease); h != nil || !errors.Is(e, trash.ErrUnavailable) {
		t.Fatal("read-only root accepted", e)
	}
}

func TestTrashAppRealSessionACLReceiptHistoryAndNoOverwrite(t *testing.T) {
	cfg, p, _ := guardedFixtureConfig(t)
	cfg.PublicBasePath = "/mvx"
	seedTestAdmin(t, cfg.DataDir)
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if e = a.store.AddUser("alice", "fixture-alice-secret", "user"); e != nil {
		t.Fatal(e)
	}
	if e = a.store.AddUser("bob", "fixture-bob-secret", "user"); e != nil {
		t.Fatal(e)
	}
	a.store.SetACL("alice", map[string]string{"share": "rw"})
	a.store.SetACL("bob", map[string]string{"share": "rw"})
	alice := a.store.CreateBrowserSession("alice")
	bob := a.store.CreateBrowserSession("bob")
	native := a.store.CreateSession("alice")
	policy, e := a.trashPolicy("share")
	if e != nil {
		t.Fatal(e)
	}
	// Actual trash implementation + actual App auth callbacks in disposable
	// standalone os.Root fixture. Real guarded UUID constructor separately fails
	// closed; this test is not a real mounted-volume or external lease success.
	dir := t.TempDir()
	if e = os.WriteFile(filepath.Join(dir, trash.MarkerName), []byte(cfg.Roots[0].VolumeGuard.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	lease := &atomic.Bool{}
	lease.Store(true)
	st, e := trash.Open(policy.initializeContext(context.Background()), root, trash.Options{Limits: appTrashLimits(), VerifyMount: func(_ context.Context, r *os.Root) error {
		if !lease.Load() {
			return trash.ErrUnavailable
		}
		b, e := r.ReadFile(trash.MarkerName)
		if e != nil || string(b) != cfg.Roots[0].VolumeGuard.Marker {
			return trash.ErrUnavailable
		}
		return nil
	}, Authorize: policy.authorize, MutationGrant: policy.mutationGrant})
	if e != nil {
		root.Close()
		t.Fatal(e)
	}
	backend := &appTrashBackendFixture{Store: st, root: root}
	route := &appGuardedTrashRoute{policy: policy, backend: backend, bodyTimeout: time.Second}
	srv := httptest.NewServer(route)
	defer srv.Close()
	defer route.Close()
	base := policy.base
	call := func(method, target, session, body string, headers map[string]string, want int) []byte {
		t.Helper()
		r, e := http.NewRequest(method, srv.URL+target, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		if session != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		if method == http.MethodPost {
			r.Header.Set("Content-Type", "application/json")
		}
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		rr, e := srv.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer rr.Body.Close()
		b, e := io.ReadAll(rr.Body)
		if e != nil {
			t.Fatal(e)
		}
		if rr.StatusCode != want {
			t.Fatalf("%s %s status=%d want=%d body=%s", method, target, rr.StatusCode, want, b)
		}
		if rr.Header.Get("Cache-Control") != "no-store" || strings.Contains(string(b), alice) || strings.Contains(string(b), bob) || strings.Contains(string(b), native) {
			t.Fatal("unsafe response")
		}
		return b
	}
	csrf := map[string]string{"X-CSRF-Token": sessionCSRFToken(alice)}
	bobCSRF := map[string]string{"X-CSRF-Token": sessionCSRFToken(bob)}
	name := "file.bin"
	source := filepath.Join(dir, name)
	if e = os.WriteFile(source, []byte("original"), 0644); e != nil {
		t.Fatal(e)
	}
	before, e := os.Stat(source)
	if e != nil {
		t.Fatal(e)
	}
	moveBody := "{\"name\":\"file.bin\"}"
	call("GET", base+"/history", "", "", nil, 401)
	call("POST", base+"/move", "", moveBody, nil, 401)
	call("POST", base+"/move", alice, moveBody, nil, 403)
	call("POST", base+"/move", alice, moveBody, map[string]string{"X-CSRF-Token": sessionCSRFToken(bob)}, 403)
	call("POST", base+"/move", alice, moveBody, map[string]string{"X-CSRF-Token": sessionCSRFToken(alice), "Origin": "https://other.invalid"}, 403)
	call("GET", base+"/history", alice, "", map[string]string{"X-HTTP-Method-Override": "POST"}, 400)
	call("POST", base+"/move", alice, moveBody, map[string]string{"X-HTTP-Method-Override": "GET", "X-CSRF-Token": sessionCSRFToken(alice)}, 400)
	call("POST", base+"/move", alice, "{\"name\":\"file.bin\",\"name\":\"other\"}", csrf, 400)
	call("POST", base+"/move", alice, "{\"name\":\"file.bin\",\"owner\":\"bob\"}", csrf, 400)
	call("POST", base+"/move", alice, "{\"name\":\"../file.bin\"}", csrf, 400)
	call("POST", base+"/move", alice, "{\"name\":\".mounvix-trash\"}", csrf, 400)
	call("POST", base+"/move", native, moveBody, map[string]string{"Sec-Fetch-Site": "cross-site"}, 403)
	a.store.SetACL("alice", map[string]string{"share": "r"})
	call("POST", base+"/move", alice, moveBody, csrf, 403)
	if b, e := os.ReadFile(source); e != nil || string(b) != "original" {
		t.Fatal("denied requests changed original", e)
	}
	a.store.SetACL("alice", map[string]string{"share": "rw"})
	lease.Store(false)
	call("POST", base+"/move", alice, moveBody, csrf, 503)
	lease.Store(true)
	raw := call("POST", base+"/move", alice, moveBody, csrf, 201)
	var rec trashReceiptView
	if e = json.Unmarshal(raw, &rec); e != nil || rec.Phase != trash.Trashed || !validTrashRecordID(rec.ID) {
		t.Fatal("invalid receipt", e)
	}
	if strings.Contains(string(raw), "Stamp") || strings.Contains(string(raw), "Owner") || strings.Contains(string(raw), "payload") {
		t.Fatal("private metadata exposed")
	}
	if _, e = os.Stat(source); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("move did not change fixture path")
	}
	hist := call("GET", base+"/history", alice, "", nil, 200)
	if !strings.Contains(string(hist), rec.ID) {
		t.Fatal("own history absent")
	}
	hist = call("GET", base+"/history", bob, "", nil, 200)
	if strings.Contains(string(hist), rec.ID) {
		t.Fatal("cross owner history leaked")
	}
	target := base + "/records/" + rec.ID + "/restore"
	call("POST", target, bob, "{}", bobCSRF, 404)
	if e = os.WriteFile(source, []byte("collision"), 0600); e != nil {
		t.Fatal(e)
	}
	call("POST", target, alice, "{}", csrf, 409)
	a.store.SetACL("alice", map[string]string{"share": "r"})
	call("POST", target, alice, "{\"target\":\"restored.bin\"}", csrf, 403)
	a.store.SetACL("alice", map[string]string{"share": "rw"})
	raw = call("POST", target, alice, "{\"target\":\"restored.bin\"}", csrf, 200)
	if e = json.Unmarshal(raw, &rec); e != nil || rec.Phase != trash.Restored {
		t.Fatal("restore receipt", e)
	}
	restored, e := os.Stat(filepath.Join(dir, "restored.bin"))
	if e != nil || !os.SameFile(before, restored) || restored.Mode().Perm() != 0644 {
		t.Fatal("inode or mode changed", e)
	}
	if b, e := os.ReadFile(source); e != nil || string(b) != "collision" {
		t.Fatal("collision overwritten", e)
	}
	call("POST", base+"/records/"+rec.ID+"/resume", alice, "{}", csrf, 200)
	call("POST", base+"/records/"+rec.ID+"/purge", alice, "{}", csrf, 404)
	call("DELETE", base+"/history", alice, "", csrf, 405)
	// Native cookie uses the actual session path without a browser CSRF token.
	if e = os.WriteFile(filepath.Join(dir, "native.bin"), []byte("native"), 0600); e != nil {
		t.Fatal(e)
	}
	raw = call("POST", base+"/move", native, "{\"name\":\"native.bin\"}", nil, 201)
	var nativeReceipt trashReceiptView
	if e = json.Unmarshal(raw, &nativeReceipt); e != nil || nativeReceipt.Phase != trash.Trashed {
		t.Fatal("native fixture move failed", e)
	}
	call("POST", base+"/records/"+nativeReceipt.ID+"/restore", native, "{}", nil, 200)
	if b, e := os.ReadFile(filepath.Join(dir, "native.bin")); e != nil || string(b) != "native" {
		t.Fatal("native restore readback", e)
	}
	// Native cookie still uses real current ACL, revocation invalidates it.
	a.store.DropSession(native)
	call("POST", base+"/move", native, moveBody, nil, 401)
	a.store.ToggleUser("alice")
	call("GET", base+"/history", alice, "", nil, 401)
	srv.Close()
	backend.failClose = true
	if e = route.Close(); !errors.Is(e, volumewriter.ErrCleanupUncertain) {
		t.Fatal("close uncertainty lost", e)
	}
	if e = route.Close(); !errors.Is(e, volumewriter.ErrCleanupUncertain) || backend.closes != 1 {
		t.Fatal("close uncertainty cleared or retried", e)
	}
}

func TestTrashAppStableMutationGrantExactScopeAndRevocation(t *testing.T) {
	cfg, p, _ := guardedFixtureConfig(t)
	seedTestAdmin(t, cfg.DataDir)
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if e = a.store.AddUser("writer", "fixture-writer-secret", "user"); e != nil {
		t.Fatal(e)
	}
	a.store.SetACL("writer", map[string]string{"share": "rw"})
	tok := a.store.CreateBrowserSession("writer")
	policy, e := a.trashPolicy("share")
	if e != nil {
		t.Fatal(e)
	}
	id := "0123456789abcdef0123456789abcdef"
	req := httptest.NewRequest("POST", "http://example.test"+policy.base+"/records/"+id+"/restore", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
	req.Header.Set("X-CSRF-Token", sessionCSRFToken(tok))
	ctx := context.WithValue(context.Background(), appTrashScopeKey{}, &trashRequestScope{request: req, owner: "writer", action: "restore", id: id, target: "restored.bin"})
	ac := trash.Access{Operation: trash.OpRestore, Owner: "writer", ID: id, Original: "old.bin", Destination: "restored.bin", Size: 4}
	wrong := ac
	wrong.Destination = "other.bin"
	if rel, e := policy.mutationGrant(ctx, wrong); rel != nil || !errors.Is(e, trash.ErrForbidden) {
		if rel != nil {
			rel()
		}
		t.Fatal("unscoped destination grant", e)
	}
	wrong = ac
	wrong.ID = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	if rel, e := policy.mutationGrant(ctx, wrong); rel != nil || !errors.Is(e, trash.ErrForbidden) {
		if rel != nil {
			rel()
		}
		t.Fatal("unscoped record grant", e)
	}
	rel, e := policy.mutationGrant(ctx, ac)
	if e != nil || rel == nil {
		t.Fatal("valid grant denied", e)
	}
	heldStore := !a.store.mu.TryLock()
	if !heldStore {
		a.store.mu.Unlock()
	}
	heldCfg := !a.cfgMu.TryLock()
	if !heldCfg {
		a.cfgMu.Unlock()
	}
	if !heldStore || !heldCfg {
		rel()
		t.Fatal("grant missing stable config/account lock")
	}
	done := make(chan struct{})
	go func() { a.store.SetACL("writer", map[string]string{"share": "r"}); close(done) }()
	rel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("revocation blocked after grant close")
	}
	if rel, e := policy.mutationGrant(ctx, ac); rel != nil || !errors.Is(e, trash.ErrForbidden) {
		if rel != nil {
			rel()
		}
		t.Fatal("revocation ignored", e)
	}
}
