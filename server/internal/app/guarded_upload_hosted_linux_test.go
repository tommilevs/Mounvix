//go:build linux

package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/resumable"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

// Shared hosted-only setup. It uses existing fixture restrictions, only a
// newly allocated regular image+loop and private namespace, never a caller
// supplied device. The guest/upload App is auth-only, not normal App.New.
// Real ext4 UUID, marker, mount and state device are checked separately from
// the TEST-ONLY synthetic writer fence used by the coordinator.
func newHostedRouteVolume(t *testing.T) (*App, string, volumeguard.Identity, func(bool)) {
	t.Helper()
	return newHostedRouteVolumeSized(t, 32<<20)
}

func newHostedRouteVolumeSized(t *testing.T, size int64) (*App, string, volumeguard.Identity, func(bool)) {
	t.Helper()
	requireHostedMountFixture(t)
	cfg, cfgPath, volume := guardedFixtureConfig(t)
	cfg.Roots[0].VolumeGuard.UUID = mountFixtureUUID(t)
	id := *cfg.Roots[0].VolumeGuard
	loop := newMountFixtureLoopSized(t, id.UUID, size)
	// Exercise the same no-udev path as the existing hosted DAV proof.
	if st, e := os.Stat("/dev/disk/by-uuid"); e == nil && st.IsDir() {
		mountFixture(t, []string{"--bind", t.TempDir()}, "/dev/disk/by-uuid")
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		t.Fatal(e)
	}
	unmount := mountFixture(t, []string{"-t", "ext4", "-o", "nodev,nosuid,noexec", "--source", loop}, volume)
	if e := os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(id.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	s, e := NewStore(cfg.DataDir)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() {
		if s.auditF != nil {
			_ = s.auditF.Close()
		}
	})
	for _, name := range []string{"owner", "other"} {
		if e = s.AddUser(name, "hosted-fixture-pass", "user"); e != nil {
			t.Fatal(e)
		}
		s.SetACL(name, map[string]string{"share": "rw"})
	}
	pin, e := volumeguard.Open(id)
	if e != nil {
		t.Fatal("actual enrolled ext4 rejected", e)
	}
	isolated := guardedStateIsolated(cfg, cfgPath, pin)
	closeErr := pin.Close()
	if !isolated || closeErr != nil {
		t.Fatal("state not on separate filesystem", closeErr)
	}
	return &App{cfg: cfg, cfgPath: cfgPath, store: s}, volume, id, unmount
}

type hostedLateACLBody struct {
	io.ReadCloser
	once       sync.Once
	beforeRead func()
}

func (b *hostedLateACLBody) Read(p []byte) (int, error) {
	b.once.Do(b.beforeRead)
	return b.ReadCloser.Read(p)
}

func TestGuardedRealMountResumable(t *testing.T) {
	a, volume, id, unmount := newHostedRouteVolume(t)
	ctx := context.Background()
	coordinator, _ := newRouteWriterFixture(t, id) // test-only external fence
	wrong, e := coordinator.Acquire(ctx, id, volumewriter.GuestUpload)
	if e != nil {
		t.Fatal(e)
	}
	defer wrong.Release()
	if h, e := a.newGuardedUploadRoute("share", uploadTestLimits(), 4096, 5*time.Second, 5*time.Second, wrong); h != nil || e == nil {
		t.Fatal("wrong feature claim accepted", e)
	}
	if _, e = os.Stat(filepath.Join(volume, resumable.StageName)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("wrong claim created private stage", e)
	}
	if e = wrong.Release(); e != nil {
		t.Fatal(e)
	}
	acquire := func() (*volumewriter.Lease, *appGuardedUploadRoute) {
		t.Helper()
		lease, e := coordinator.Acquire(ctx, id, volumewriter.ResumableUpload)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = lease.Release() })
		route, e := a.newGuardedUploadRoute("share", uploadTestLimits(), 4096, 5*time.Second, 5*time.Second, lease)
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { _ = route.Close() })
		if duplicate, e := a.newGuardedUploadRoute("share", uploadTestLimits(), 4096, 5*time.Second, 5*time.Second, lease); duplicate != nil || e == nil {
			t.Fatal("duplicate route accepted", e)
		}
		if e = lease.Release(); !errors.Is(e, volumewriter.ErrBusy) {
			t.Fatal("lease released before drain", e)
		}
		return lease, route
	}
	lease, route := acquire()
	owner := a.store.CreateBrowserSession("owner")
	other := a.store.CreateBrowserSession("other")
	var late atomic.Bool
	start := func(h *appGuardedUploadRoute) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Test-only body wrapper fires after the real route has authorized PATCH
			// and begun reading bytes, before it can admit final publication.
			if r.Method == http.MethodPatch && late.CompareAndSwap(true, false) {
				r.Body = &hostedLateACLBody{ReadCloser: r.Body, beforeRead: func() { a.store.SetACL("owner", map[string]string{"share": "r"}) }}
			}
			h.ServeHTTP(w, r)
		}))
		srv.Client().Timeout = 10 * time.Second
		t.Cleanup(srv.Close)
		return srv
	}
	srv := start(route)
	call := func(method, target, session, body string, headers map[string]string, want int) http.Header {
		t.Helper()
		req, e := http.NewRequest(method, srv.URL+target, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		req.AddCookie(&http.Cookie{Name: cookieName, Value: session})
		req.Header.Set("Tus-Resumable", resumable.TusVersion)
		req.Header.Set("X-CSRF-Token", sessionCSRFToken(session))
		req.Header.Set("Origin", srv.URL)
		req.Header.Set("Sec-Fetch-Site", "same-origin")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		res, e := srv.Client().Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer res.Body.Close()
		b, e := io.ReadAll(io.LimitReader(res.Body, 4096))
		if e != nil {
			t.Fatal(e)
		}
		if res.StatusCode != want {
			t.Fatalf("%s expected %d got %d: %s", method, want, res.StatusCode, b)
		}
		return res.Header
	}
	full := "abcdefgh"
	sum := sha256.Sum256([]byte(full))
	create := func(name string, want int) string {
		return call(http.MethodPost, "/api/v1/uploads/share", owner, "", map[string]string{"Upload-Length": "8", "Upload-Metadata": "filename " + base64.StdEncoding.EncodeToString([]byte(name)) + ",sha256 " + base64.StdEncoding.EncodeToString([]byte(hex.EncodeToString(sum[:])))}, want).Get("Location")
	}
	patch := func(loc, offset, body, checksum string, want int) http.Header {
		h := map[string]string{"Upload-Offset": offset, "Content-Type": "application/offset+octet-stream"}
		if checksum != "" {
			v := sha256.Sum256([]byte(checksum))
			h["Upload-Checksum"] = "sha256 " + base64.StdEncoding.EncodeToString(v[:])
		}
		return call(http.MethodPatch, loc, owner, body, h, want)
	}
	loc := create("ordinary.bin", 201)
	call(http.MethodHead, loc, other, "", nil, 404)
	patch(loc, "0", "abcd", "wrong", 460)
	if off := call(http.MethodHead, loc, owner, "", nil, 200).Get("Upload-Offset"); off != "0" {
		t.Fatal("checksum failure advanced offset", off)
	}
	patch(loc, "0", "abcd", "abcd", 204)
	if _, e = os.Stat(filepath.Join(volume, "ordinary.bin")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("partial file visible", e)
	}
	srv.Close()
	if e = route.Close(); e != nil {
		t.Fatal(e)
	}
	if e = lease.Release(); e != nil {
		t.Fatal(e)
	}
	// Actual guarded handler + durable stage reopened on the same enrolled ext4.
	lease, route = acquire()
	srv = start(route)
	if off := call(http.MethodHead, loc, owner, "", nil, 200).Get("Upload-Offset"); off != "4" {
		t.Fatal("resume lost offset", off)
	}
	late.Store(true)
	patch(loc, "4", "efgh", "efgh", 403)
	if late.Load() {
		t.Fatal("late ACL fixture did not fire")
	}
	if _, e = os.Stat(filepath.Join(volume, "ordinary.bin")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("revoked owner published", e)
	}
	head := call(http.MethodHead, loc, owner, "", nil, 503)
	if head.Get("Upload-Offset") != "8" || head.Get("Mounvix-Upload-State") != "publication-pending" {
		t.Fatal("fully staged upload not pending")
	}
	a.store.SetACL("owner", map[string]string{"share": "rw"})
	patch(loc, "8", "", "", 204)
	b, e := os.ReadFile(filepath.Join(volume, "ordinary.bin"))
	if e != nil || string(b) != full || sha256.Sum256(b) != sum {
		t.Fatal("actual file SHA mismatch", e)
	}
	create("ordinary.bin", 409)
	patch(loc, "8", "", "", 204) // exact idempotent final retry
	// Test-owned sentinel simulates a late competing leaf despite the synthetic fence.
	collision := create("collision.bin", 201)
	patch(collision, "0", "abcd", "abcd", 204)
	if e = os.WriteFile(filepath.Join(volume, "collision.bin"), []byte("sentinel"), 0600); e != nil {
		t.Fatal(e)
	}
	patch(collision, "4", "efgh", "efgh", 409)
	if b, e = os.ReadFile(filepath.Join(volume, "collision.bin")); e != nil || string(b) != "sentinel" {
		t.Fatal("late collision overwritten", e)
	}
	if b, e = os.ReadFile(filepath.Join(volume, "ordinary.bin")); e != nil || string(b) != full {
		t.Fatal("overwrite", e)
	}
	srv.Close()
	if e = route.Close(); e != nil {
		t.Fatal(e)
	}
	if e = lease.Release(); e != nil {
		t.Fatal(e)
	}
	unmount(false)
	t.Log("R3_HOSTED_REAL_EXT4_OK sha256 resume no-overwrite late ACL pending/retry feature fence lifecycle (synthetic external authority)")
}
