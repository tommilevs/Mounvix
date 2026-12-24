//go:build linux

package app

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/resumable"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

func uploadTestLimits() resumable.Limits {
	return resumable.Limits{MaxUploads: 6, MaxOwnerUploads: 4, MaxFileBytes: 64, MaxChunkBytes: 4, MaxReservedBytes: 64, MaxOwnerReservedBytes: 32, TTL: time.Hour}
}

type fixtureExclusiveLease struct {
	denied bool
	calls  int
}

func (l *fixtureExclusiveLease) ClaimFeature(volumeguard.Identity, volumewriter.Feature) (volumewriter.FeatureClaim, error) {
	l.calls++
	return nil, volumewriter.ErrUnavailable
}

func TestUploadOnlyRouteRefusesNormalAppAndMissingVolume(t *testing.T) {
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
	lease := &fixtureExclusiveLease{}
	if h, e := a.newGuardedUploadRoute("share", uploadTestLimits(), 4096, time.Second, time.Second, lease); h != nil || !errors.Is(e, errUploadWriterIsolation) {
		t.Fatal("normal App with DAV/jobs admitted", e)
	}
	if lease.calls != 0 {
		t.Fatal("external callback overrode known writer conflict")
	}
	// The route is not registered at all. The ordinary App fallback must not
	// gain upload capabilities as a side effect of constructing App.New.
	r := httptest.NewRequest("POST", "http://example.test/api/v1/uploads/share", nil)
	r.Header.Set("Tus-Resumable", "1.0.0")
	r.Header.Set("Upload-Length", "5")
	r.AddCookie(&http.Cookie{Name: cookieName, Value: a.store.CreateSession("admin")})
	out := httptest.NewRecorder()
	a.ServeHTTP(out, r)
	if out.Code == 201 || out.Header().Get("Location") != "" && strings.Contains(out.Header().Get("Location"), "/uploads/share/") {
		t.Fatal("default route unexpectedly active")
	}
	// Dedicated minimal auth-only lifecycle still cannot accept an ambient
	// directory even if its marker and external admission callback match.
	wrongStore := &App{cfg: cfg, cfgPath: p, store: &Store{Dir: volume}}
	if _, e := wrongStore.uploadPolicy("share"); !errors.Is(e, resumable.ErrUnavailable) {
		t.Fatal("auth state path mismatch accepted", e)
	}
	only := &App{cfg: cfg, cfgPath: p, store: a.store}
	if h, e := only.newGuardedUploadRoute("share", uploadTestLimits(), 4096, time.Second, time.Second, lease); h != nil || !errors.Is(e, resumable.ErrUnavailable) {
		t.Fatal("unmounted root admitted", e)
	}
	if _, e = os.Stat(filepath.Join(volume, resumable.StageName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("fallback staging created")
	}
	// Failed constructor released in-process UUID claim.
	id := *cfg.Roots[0].VolumeGuard
	if !claimUploadVolume(id) {
		t.Fatal("failed constructor leaked UUID")
	}
	if claimUploadVolume(id) {
		t.Fatal("duplicate UUID writer admitted")
	}
	releaseUploadVolume(id)
	lease.denied = true
	if h, e := only.newGuardedUploadRoute("share", uploadTestLimits(), 4096, time.Second, time.Second, lease); h != nil || !errors.Is(e, resumable.ErrUnavailable) {
		t.Fatal("revoked external lease admitted", e)
	}
}

func TestUploadAppPolicyRealSessionACLOriginAndEffectiveMethod(t *testing.T) {
	cfg, p, _ := guardedFixtureConfig(t)
	cfg.PublicBasePath = "/mvx"
	seedTestAdmin(t, cfg.DataDir)
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if e = a.store.AddUser("alice", "fixture-pass-alice", "user"); e != nil {
		t.Fatal(e)
	}
	if e = a.store.AddUser("bob", "fixture-pass-bob", "user"); e != nil {
		t.Fatal(e)
	}
	a.store.SetACL("alice", map[string]string{"share": "rw"})
	a.store.SetACL("bob", map[string]string{"share": "rw"})
	alice := a.store.CreateBrowserSession("alice")
	bob := a.store.CreateBrowserSession("bob")
	native := a.store.CreateSession("alice")
	policy, e := a.uploadPolicy("share")
	if e != nil {
		t.Fatal(e)
	}
	// Actual tus handler behind actual App session/ACL callbacks, against a
	// separate disposable os.Root fixture. This is not a mounted-volume success
	// or production route test; production constructor above refuses the mount.
	dir := t.TempDir()
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	s, e := resumable.Open(root, uploadTestLimits(), nil)
	if e != nil {
		t.Fatal(e)
	}
	h, e := resumable.NewHTTPHandler(s, policy.options(time.Second, time.Second))
	if e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if policy.preflight(w, r) {
			h.ServeHTTP(w, r)
		}
	}))
	defer srv.Close()
	call := func(method, target, session, body string, headers map[string]string, want int) http.Header {
		t.Helper()
		r, e := http.NewRequest(method, srv.URL+target, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		if session != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		}
		r.Header.Set("Tus-Resumable", "1.0.0")
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		rr, e := srv.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer rr.Body.Close()
		b, _ := io.ReadAll(rr.Body)
		if rr.StatusCode != want {
			t.Fatalf("%s status=%d want=%d response=%q", method, rr.StatusCode, want, b)
		}
		if strings.Contains(string(b), alice) || strings.Contains(string(b), bob) || strings.Contains(string(b), native) {
			t.Fatal("session secret in response")
		}
		return rr.Header
	}
	base := policy.base
	creation := func(name, token string) map[string]string {
		v := map[string]string{"Upload-Length": "4", "Upload-Metadata": "filename " + base64.StdEncoding.EncodeToString([]byte(name))}
		if token != "" {
			v["X-CSRF-Token"] = token
		}
		return v
	}
	call("OPTIONS", base, "", "", nil, 401)
	call("POST", base, "", "", creation("a.bin", ""), 401)
	call("POST", base, alice, "", creation("a.bin", ""), 403)
	bad := creation("a.bin", sessionCSRFToken(alice))
	bad["Origin"] = "https://other.invalid"
	call("POST", base, alice, "", bad, 403)
	loc := call("POST", base, alice, "", creation("a.bin", sessionCSRFToken(alice)), 201).Get("Location")
	if !strings.HasPrefix(loc, base+"/") {
		t.Fatal("missing base path")
	}
	call("HEAD", loc, bob, "", nil, 404)
	patch := map[string]string{"Upload-Offset": "0", "Content-Type": "application/offset+octet-stream", "X-HTTP-Method-Override": "PATCH"}
	call("HEAD", loc, alice, "abcd", patch, 400)
	call("POST", loc, alice, "abcd", patch, 403)
	patch["X-CSRF-Token"] = sessionCSRFToken(bob)
	call("POST", loc, alice, "abcd", patch, 403)
	patch["X-CSRF-Token"] = sessionCSRFToken(alice)
	a.store.SetACL("alice", map[string]string{"share": "r"})
	call("POST", loc, alice, "abcd", patch, 403)
	head := call("HEAD", loc, alice, "", nil, 200)
	if head.Get("Upload-Offset") != "0" {
		t.Fatal("denied upload changed offset")
	}
	a.store.SetACL("alice", map[string]string{"share": "rw"})
	call("POST", loc, alice, "abcd", patch, 204)
	b, e := os.ReadFile(filepath.Join(dir, "a.bin"))
	if e != nil || string(b) != "abcd" {
		t.Fatal("fixture readback failed", e)
	}
	nloc := call("POST", base, native, "", creation("native.bin", ""), 201).Get("Location")
	p2 := map[string]string{"Upload-Offset": "0", "Content-Type": "application/offset+octet-stream", "Sec-Fetch-Site": "cross-site"}
	call("PATCH", nloc, native, "abcd", p2, 403)
	a.store.DropSession(native)
	call("PATCH", nloc, native, "abcd", nil, 401)
	a.store.ToggleUser("alice")
	call("HEAD", loc, alice, "", nil, 401)
}

func TestUploadPublishGrantHoldsCurrentAccountAndConfig(t *testing.T) {
	cfg, p, _ := guardedFixtureConfig(t)
	seedTestAdmin(t, cfg.DataDir)
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if e = a.store.AddUser("writer", "fixture-writer-pass", "user"); e != nil {
		t.Fatal(e)
	}
	a.store.SetACL("writer", map[string]string{"share": "rw"})
	tok := a.store.CreateBrowserSession("writer")
	policy, e := a.uploadPolicy("share")
	if e != nil {
		t.Fatal(e)
	}
	req := httptest.NewRequest("PATCH", "http://example.test"+policy.base+"/fixture", nil)
	req.AddCookie(&http.Cookie{Name: cookieName, Value: tok})
	req.Header.Set("X-CSRF-Token", sessionCSRFToken(tok))
	ac := resumable.Access{Operation: resumable.OpPublish, Owner: "writer", Name: "fixture.bin", Offset: 4, Length: 4}
	opts := policy.options(time.Second, time.Second)
	rel, e := opts.PublishGrant(req, ac)
	if e != nil || rel == nil {
		t.Fatal("grant rejected", e)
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
		t.Fatal("grant does not hold current ACL/config")
	}
	done := make(chan struct{})
	go func() { a.store.SetACL("writer", map[string]string{"share": "r"}); close(done) }()
	rel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("grant release blocked revocation")
	}
	if r, e := opts.PublishGrant(req, ac); r != nil || !errors.Is(e, resumable.ErrForbidden) {
		if r != nil {
			r()
		}
		t.Fatal("revocation not observed", e)
	}
}
