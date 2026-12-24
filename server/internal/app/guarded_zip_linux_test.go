//go:build linux

package app

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type zipPinnedFixture struct {
	a            *App
	dir, session string
	id           volumeguard.Identity
}

func newZIPPinFixture(t *testing.T) *zipPinnedFixture {
	t.Helper()
	dir, e := os.MkdirTemp("/dev/shm", "mounvix-zip-fixture-")
	if e != nil {
		t.Skip("separate unprivileged tmpfs fixture unavailable")
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	cfg, p, _ := guardedFixtureConfig(t)
	cfg.GuardedZIPEnabled = true
	root := &cfg.Roots[0]
	root.Path = dir
	root.VolumeGuard.MountPoint = dir
	if e = os.Mkdir(filepath.Join(dir, "docs"), 0700); e != nil {
		t.Fatal(e)
	}
	for path, b := range map[string][]byte{volumeguard.MarkerName: []byte(root.VolumeGuard.Marker), "docs/a.txt": []byte("fixture text\n"), "b.bin": {0, 1, 2, 255}, "big.bin": bytes.Repeat([]byte{7}, 2<<20)} {
		if e = os.WriteFile(filepath.Join(dir, path), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e = os.Symlink("b.bin", filepath.Join(dir, "link.bin")); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(filepath.Join(dir, volumeguard.MarkerName), filepath.Join(dir, "alias.txt")); e != nil {
		t.Fatal(e)
	}
	seedTestAdmin(t, cfg.DataDir)
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close() })
	if e = a.store.AddUser("zip-reader", "fixture-only-password", "user"); e != nil {
		t.Fatal(e)
	}
	a.store.SetACL("zip-reader", map[string]string{"share": "r"})
	return &zipPinnedFixture{a: a, dir: dir, session: a.store.CreateSession("zip-reader"), id: *root.VolumeGuard}
}
func pinZIPFixture(dir string, id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
	f, e := os.Open(dir)
	if e != nil {
		return nil, e
	}
	p, e := volumeguard.PinDirectory(f, id.Marker)
	if e != nil {
		f.Close()
	}
	return p, e
}
func (f *zipPinnedFixture) open(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
	return pinZIPFixture(f.dir, id)
}
func (f *zipPinnedFixture) req(paths ...string) *http.Request {
	b, _ := json.Marshal(map[string]any{"root": "share", "paths": paths})
	return zipFixtureRequest(string(b), f.session)
}
func zipAbort(a *App, w *zipFixtureResponse, r *http.Request, open func(volumeguard.Identity) (*volumeguard.PinnedRoot, error)) (aborted bool) {
	defer func() {
		v := recover()
		if v != nil && v != http.ErrAbortHandler {
			panic(v)
		}
		aborted = v == http.ErrAbortHandler
	}()
	a.serveGuardedZIP(w, r, open)
	return
}
func assertIncompleteZIP(t *testing.T, w *zipFixtureResponse, aborted bool, requireInvalid bool) {
	t.Helper()
	if !aborted || w.Result().Trailer.Get(guardedZIPTrailer) == "complete" {
		t.Fatal("partial ZIP falsely completed")
	}
	b := w.Body.Bytes()
	if strings.Contains(string(b), "archive unavailable") || strings.Contains(string(b), "forbidden") {
		t.Fatal("error document appended to streamed bytes")
	}
	if requireInvalid {
		if _, e := zip.NewReader(bytes.NewReader(b), int64(len(b))); e == nil {
			t.Fatal("failed archive finalized")
		}
	}
}
func TestGuardedZIPPinnedReadbackAndSelection(t *testing.T) {
	f := newZIPPinFixture(t)
	startedAt := time.Now()
	w := newZipFixtureResponse()
	if zipAbort(f.a, w, f.req("docs/a.txt", "b.bin"), f.open) {
		t.Fatal("valid archive aborted")
	}
	if w.Code != 200 || w.Header().Get("Content-Type") != "application/zip" || w.Result().Trailer.Get(guardedZIPTrailer) != "complete" || w.readDeadline.IsZero() || w.writeDeadline.IsZero() {
		t.Fatal("missing ZIP response/deadlines/trailer")
	}
	if w.readDeadline.Before(startedAt) || w.readDeadline.After(startedAt.Add(guardedZIPBodyDeadline+time.Second)) || w.writeDeadline.After(startedAt.Add(guardedZIPRequestLimit+time.Second)) || w.writeDeadline.After(time.Now().Add(guardedZIPWriteIdle+time.Second)) {
		t.Fatal("request/write deadline not bounded")
	}
	archive, e := zip.NewReader(bytes.NewReader(w.Body.Bytes()), int64(w.Body.Len()))
	if e != nil {
		t.Fatal(e)
	}
	want := map[string][32]byte{"docs/a.txt": sha256.Sum256([]byte("fixture text\n")), "b.bin": sha256.Sum256([]byte{0, 1, 2, 255})}
	if len(archive.File) != len(want) {
		t.Fatal("implicit directory entries/extra files")
	}
	for _, file := range archive.File {
		if file.Method != zip.Store {
			t.Fatal("ZIP not STORE")
		}
		r, e := file.Open()
		if e != nil {
			t.Fatal(e)
		}
		b, e := io.ReadAll(r)
		r.Close()
		if hash, ok := want[file.Name]; e != nil || !ok || sha256.Sum256(b) != hash {
			t.Fatal("hashed readback differs")
		}
	}
	for _, tc := range []struct {
		name   string
		status int
	}{{"docs", 403}, {"link.bin", 400}, {"alias.txt", 403}, {volumeguard.MarkerName, 403}, {"missing.txt", 503}} {
		w = newZipFixtureResponse()
		if zipAbort(f.a, w, f.req(tc.name), f.open) || w.Code != tc.status || strings.Contains(w.Body.String(), f.id.Marker) || strings.Contains(w.Body.String(), f.dir) {
			t.Fatalf("selection %s status=%d", tc.name, w.Code)
		}
	}
	// Real endpoint refuses this non-ext4 test mount, never falls back to path.
	w = newZipFixtureResponse()
	f.a.ServeHTTP(w, f.req("b.bin"))
	if w.Code != 503 || strings.Contains(w.Body.String(), f.dir) {
		t.Fatal("production guard accepted fixture")
	}
	guardedZIPGate.Lock()
	w = newZipFixtureResponse()
	f.a.serveGuardedZIP(w, f.req("b.bin"), f.open)
	guardedZIPGate.Unlock()
	if w.Code != 429 {
		t.Fatal("parallel archive admission not bounded")
	}
}
func TestGuardedZIPRevocationCancellationAndBackpressure(t *testing.T) {
	f := newZIPPinFixture(t)
	w := newZipFixtureResponse()
	w.onWrite = func() { f.a.store.SetACL("zip-reader", map[string]string{}) }
	aborted := zipAbort(f.a, w, f.req("big.bin"), f.open)
	assertIncompleteZIP(t, w, aborted, true)
	f.a.store.SetACL("zip-reader", map[string]string{"share": "r"})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w = newZipFixtureResponse()
	w.onWrite = cancel
	aborted = zipAbort(f.a, w, f.req("big.bin").WithContext(ctx), f.open)
	assertIncompleteZIP(t, w, aborted, true)
	w = newZipFixtureResponse()
	w.writeErr = os.ErrDeadlineExceeded
	aborted = zipAbort(f.a, w, f.req("big.bin"), f.open)
	assertIncompleteZIP(t, w, aborted, true)
	if w.writeDeadline.IsZero() {
		t.Fatal("slow client write had no deadline")
	}
}
func TestGuardedZIPMountChangeAndMetadataBeforeAfterCentralDirectory(t *testing.T) {
	f := newZIPPinFixture(t)
	other := t.TempDir()
	if e := os.WriteFile(filepath.Join(other, volumeguard.MarkerName), []byte(f.id.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(other, "big.bin"), bytes.Repeat([]byte{7}, 2<<20), 0600); e != nil {
		t.Fatal(e)
	}
	for _, at := range []int{2, 3} {
		calls := 0
		replaced := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
			calls++
			if calls == at {
				return pinZIPFixture(other, id)
			}
			return f.open(id)
		}
		w := newZipFixtureResponse()
		aborted := zipAbort(f.a, w, f.req("big.bin"), replaced)
		// Before central directory: physically invalid archive. After central
		// directory: a parser could see valid bytes, but transport is aborted and
		// completion trailer is absent; must never claim success.
		assertIncompleteZIP(t, w, aborted, at == 2)
		if calls != at {
			t.Fatalf("guard final call %d want %d", calls, at)
		}
	}
	path := filepath.Join(f.dir, "big.bin")
	info, e := os.Stat(path)
	if e != nil {
		t.Fatal(e)
	}
	w := newZipFixtureResponse()
	w.onWrite = func() {
		file, e := os.OpenFile(path, os.O_WRONLY, 0)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = file.WriteAt([]byte{9}, 0); e != nil {
			t.Fatal(e)
		}
		file.Close()
		if e := os.Chtimes(path, info.ModTime(), info.ModTime()); e != nil {
			t.Fatal(e)
		}
	}
	aborted := zipAbort(f.a, w, f.req("big.bin"), f.open)
	assertIncompleteZIP(t, w, aborted, true)
}

// Verify actual net/http transport behavior on a synthetic loopback listener;
// no external service or real guarded mount is contacted.
func TestGuardedZIPHTTPTransportTrailerAndAbort(t *testing.T) {
	f := newZIPPinFixture(t)
	other := t.TempDir()
	if e := os.WriteFile(filepath.Join(other, volumeguard.MarkerName), []byte(f.id.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(other, "big.bin"), bytes.Repeat([]byte{7}, 2<<20), 0600); e != nil {
		t.Fatal(e)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls := 0
		opener := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
			calls++
			if r.Header.Get("X-Fixture-Abort") == "1" && calls == 3 {
				return pinZIPFixture(other, id)
			}
			return f.open(id)
		}
		f.a.observeHTTP(w, r, func(w http.ResponseWriter, r *http.Request) { f.a.serveGuardedZIP(w, r, opener) })
	}))
	defer srv.Close()
	client := srv.Client()
	client.Timeout = 10 * time.Second
	send := func(name string, abort bool) (*http.Response, error) {
		b, _ := json.Marshal(map[string]any{"root": "share", "paths": []string{name}})
		r, e := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/archive/zip", bytes.NewReader(b))
		if e != nil {
			return nil, e
		}
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(&http.Cookie{Name: cookieName, Value: f.session})
		if abort {
			r.Header.Set("X-Fixture-Abort", "1")
		}
		return client.Do(r)
	}
	res, e := send("b.bin", false)
	if e != nil {
		t.Fatal(e)
	}
	b, e := io.ReadAll(res.Body)
	res.Body.Close()
	if e != nil || res.StatusCode != 200 || res.Trailer.Get(guardedZIPTrailer) != "complete" {
		t.Fatalf("clean transport status=%d err=%v trailer=%q", res.StatusCode, e, res.Trailer.Get(guardedZIPTrailer))
	}
	if _, e = zip.NewReader(bytes.NewReader(b), int64(len(b))); e != nil {
		t.Fatal(e)
	}
	res, e = send("big.bin", true)
	if e == nil {
		_, e = io.ReadAll(res.Body)
		res.Body.Close()
		if res.Trailer.Get(guardedZIPTrailer) == "complete" {
			t.Fatal("failed transport certified success")
		}
		if e == nil {
			t.Fatal("post-central source failure ended as clean transport")
		}
	}
}
