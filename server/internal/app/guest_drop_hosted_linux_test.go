//go:build linux

package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/guestdrop"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
)

func TestGuardedRealMountGuestDrop(t *testing.T) {
	requireHostedMountFixture(t)
	t.Run("reserve-negative-32MiB", func(t *testing.T) { runHostedGuestDrop(t, 32<<20, false) })
	t.Run("sufficient-space-128MiB", func(t *testing.T) { runHostedGuestDrop(t, 128<<20, true) })
}

func runHostedGuestDrop(t *testing.T, imageBytes int64, expectUpload bool) {
	t.Helper()
	a, volume, id, unmount := newHostedRouteVolumeSized(t, imageBytes)
	a.cfg.PublicScheme = "https"
	a.cfg.PublicBasePath = "/mounvix"
	a.store.SetACL("other", map[string]string{"share": "r"})
	if e := os.Mkdir(filepath.Join(volume, "drop"), 0700); e != nil {
		t.Fatal(e)
	}
	// Use the actual destination directory FD, same Bavail*Bsize as Manager.
	// The unchanged minimum production reserve is 64MiB, not 32MiB.
	dir, e := os.Open(filepath.Join(volume, "drop"))
	if e != nil {
		t.Fatal(e)
	}
	var fs syscall.Statfs_t
	e = syscall.Fstatfs(int(dir.Fd()), &fs)
	ce := dir.Close()
	if e != nil || ce != nil || fs.Bsize <= 0 || uint64(fs.Bavail) > ^uint64(0)/uint64(fs.Bsize) {
		t.Fatal("fixture capacity unknown", e, ce)
	}
	available := uint64(fs.Bavail) * uint64(fs.Bsize)
	const reserve uint64 = 64 << 20
	t.Logf("disposable guest image bytes=%d available=%d minimum reserve=%d", imageBytes, available, reserve)
	if expectUpload && available < reserve+16 {
		t.Fatal("positive fixture below unchanged guest reserve+maximum body")
	}
	if !expectUpload && available >= reserve {
		t.Fatal("negative fixture does not exercise reserve rejection")
	}
	srv := httptest.NewUnstartedServer(nil)
	defer srv.Close()
	ctx := context.Background()
	coordinator, authority := newRouteWriterFixture(t, id) // test-only external fence
	wrong, e := coordinator.Acquire(ctx, id, volumewriter.ResumableUpload)
	if e != nil {
		t.Fatal(e)
	}
	defer wrong.Release()
	opt := GuestDropRouteOptions{Enabled: true, Origin: "https://" + srv.Listener.Addr().String(), Lease: wrong, HTTP: guestdrop.HTTPOptions{IPLimit: 100, LinkLimit: 6, MaxBodyBytes: 16}}
	if route, e := a.NewGuestDropRoutes(opt); route != nil || e == nil {
		t.Fatal("wrong feature accepted", e)
	}
	if _, e = os.Stat(filepath.Join(a.cfg.DataDir, "guestdrop")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("wrong claim created private state", e)
	}
	if e = wrong.Release(); e != nil {
		t.Fatal(e)
	}
	lease, e := coordinator.Acquire(ctx, id, volumewriter.GuestUpload)
	if e != nil {
		t.Fatal(e)
	}
	defer lease.Release()
	opt.Lease = lease
	route, e := a.NewGuestDropRoutes(opt) // production Open verifies actual ext4 UUID/marker
	if e != nil {
		t.Fatal(e)
	}
	defer route.Close()
	if duplicate, e := a.NewGuestDropRoutes(opt); duplicate != nil || e == nil {
		t.Fatal("duplicate route accepted", e)
	}
	if e = lease.Release(); !errors.Is(e, volumewriter.ErrBusy) {
		t.Fatal("writer lease released before drain", e)
	}
	srv.Config.Handler = route
	srv.StartTLS()
	defer srv.Close()
	srv.Client().Timeout = 10 * time.Second
	owner := a.store.CreateBrowserSession("owner")
	other := a.store.CreateBrowserSession("other")
	call := func(method, path, body, cookie, csrf, origin, auth, filename string, want int) string {
		t.Helper()
		req, e := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: cookieName, Value: cookie})
		}
		if csrf != "" {
			req.Header.Set("X-CSRF-Token", csrf)
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if filename != "" {
			req.Header.Set("X-Drop-Filename", base64.RawURLEncoding.EncodeToString([]byte(filename)))
			req.Header.Set("Content-Type", "application/octet-stream")
		} else {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, e := srv.Client().Do(req)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		b, e := io.ReadAll(io.LimitReader(resp.Body, 65536))
		if e != nil {
			t.Fatal(e)
		}
		if resp.StatusCode != want {
			t.Fatalf("%s expected %d got %d", method, want, resp.StatusCode)
		}
		return string(b)
	}
	base := "/mounvix"
	create := base + guestdrop.CreatePath
	upload := base + guestdrop.UploadPath
	revoke := base + guestdrop.RevokePath
	control := "{\"root\":\"share\",\"directory\":\"drop\",\"ttl_seconds\":60,\"max_bytes\":100,\"max_files\":4}"
	call("POST", create, control, owner, "", opt.Origin, "", "", 403)
	call("POST", create, control, other, sessionCSRFToken(other), opt.Origin, "", "", 403)
	invite := func() (string, string) {
		t.Helper()
		b := call("POST", create, control, owner, sessionCSRFToken(owner), opt.Origin, "", "", 201)
		var rec struct{ ID, Token string }
		if e = json.Unmarshal([]byte(b), &rec); e != nil || rec.ID == "" || rec.Token == "" {
			t.Fatal("guest receipt unavailable")
		}
		return rec.ID, "Basic " + base64.StdEncoding.EncodeToString([]byte(rec.Token+":"))
	}
	inviteID, auth := invite()
	call("GET", base+"/guestdrop/list", "", "", "", "", auth, "", 404)
	call("GET", base+"/guestdrop/download", "", "", "", "", auth, "", 404)
	call("GET", upload, "", "", "", "", auth, "", 405)
	call("POST", upload, "abc", owner, "", opt.Origin, auth, "ordinary.bin", 403)
	if !expectUpload {
		// Valid invite and correct no-cookie guest request must still be denied
		// when actual destination capacity cannot maintain the minimum reserve.
		call("POST", upload, "abc", "", "", opt.Origin, auth, "ordinary.bin", 403)
		items, e := os.ReadDir(filepath.Join(volume, "drop"))
		if e != nil || len(items) != 0 {
			t.Fatal("reserve denial published a file", e)
		}
		call("POST", revoke, "{\"id\":\""+inviteID+"\"}", owner, sessionCSRFToken(owner), opt.Origin, "", "", 204)
		srv.Close()
		if e = route.Close(); e != nil {
			t.Fatal(e)
		}
		if e = lease.Release(); e != nil {
			t.Fatal(e)
		}
		unmount(false)
		t.Log("R4_HOSTED_REAL_EXT4_RESERVE_DENIED_OK unchanged 64MiB reserve")
		return
	}
	call("POST", upload, "abc", "", "", opt.Origin, auth, "ordinary.bin", 201)
	call("POST", upload, "overwrite", "", "", opt.Origin, auth, "ordinary.bin", 403)
	a.store.SetACL("owner", map[string]string{"share": "r"})
	call("POST", upload, "abc", "", "", opt.Origin, auth, "denied.bin", 403)
	a.store.SetACL("owner", map[string]string{"share": "rw"})
	call("POST", revoke, "{\"id\":\""+inviteID+"\"}", other, sessionCSRFToken(other), opt.Origin, "", "", 403)
	call("POST", revoke, "{\"id\":\""+inviteID+"\"}", owner, sessionCSRFToken(owner), opt.Origin, "", "", 204)
	call("POST", upload, "abc", "", "", opt.Origin, auth, "revoked.bin", 403)
	_, nextAuth := invite()
	authority.valid.Store(false)
	call("POST", upload, "abc", "", "", opt.Origin, nextAuth, "fenced.bin", 403)
	authority.valid.Store(true) // lifetime revocation remains sticky; no reacquire
	call("POST", upload, "abc", "", "", opt.Origin, nextAuth, "resurrected.bin", 403)
	items, e := os.ReadDir(filepath.Join(volume, "drop"))
	if e != nil || len(items) != 1 || items[0].Name() != "ordinary.bin" {
		t.Fatal("unexpected guest files", e)
	}
	b, e := os.ReadFile(filepath.Join(volume, "drop", "ordinary.bin"))
	if e != nil || string(b) != "abc" {
		t.Fatal("guest collision altered published bytes", e)
	}
	srv.Close()
	if e = route.Close(); e != nil {
		t.Fatal(e)
	}
	if e = lease.Release(); e != nil {
		t.Fatal(e)
	}
	unmount(false)
	t.Log("R4_HOSTED_REAL_EXT4_OK upload-only no read/collision/revoke/ACL/fence resurrection (synthetic external authority)")
}
