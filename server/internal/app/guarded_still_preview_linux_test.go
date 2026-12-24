//go:build linux

package app

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/jpeg"
	"image/png"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

func stillFixturePNG(t *testing.T) []byte {
	t.Helper()
	var b bytes.Buffer
	if e := png.Encode(&b, image.NewRGBA(image.Rect(0, 0, 2, 2))); e != nil {
		t.Fatal(e)
	}
	return b.Bytes()
}
func stillFixtureApp(t *testing.T) (*App, Root, string, guardedStillOpen, string) {
	t.Helper()
	cfg, p, volume := guardedFixtureConfig(t)
	seedTestAdmin(t, cfg.DataDir)
	if e := os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(cfg.Roots[0].VolumeGuard.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { a.Close() })
	if e := a.store.AddUser("still-viewer", "fixture-only-password", "user"); e != nil {
		t.Fatal(e)
	}
	a.store.SetACL("still-viewer", map[string]string{"share": "r"})
	session := a.store.CreateSession("still-viewer")
	open := func(root Root) (*volumeguard.PinnedRoot, error) {
		// Synthetic descriptor only; production never uses this fixture open and
		// actual mount admission is separately exercised by guarded fallback tests.
		f, e := os.Open(volume)
		if e != nil {
			return nil, e
		}
		pinned, e := volumeguard.PinDirectory(f, root.VolumeGuard.Marker)
		if e != nil {
			f.Close()
		}
		return pinned, e
	}
	return a, cfg.Roots[0], volume, open, session
}
func stillReq(method, rel, session string) *http.Request {
	r := httptest.NewRequest(method, "http://example.test/api/v1/thumbs?root=share&path="+rel, nil)
	if session != "" {
		r.AddCookie(&http.Cookie{Name: cookieName, Value: session})
	}
	return r
}

func TestGuardedStillPreviewBoundedOriginalAndACL(t *testing.T) {
	a, root, volume, open, session := stillFixtureApp(t)
	pngBytes := stillFixturePNG(t)
	var j bytes.Buffer
	if e := jpeg.Encode(&j, image.NewRGBA(image.Rect(0, 0, 2, 2)), nil); e != nil {
		t.Fatal(e)
	}
	webpBytes, e := base64.StdEncoding.DecodeString("UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA")
	if e != nil {
		t.Fatal(e)
	}
	fixtures := []struct {
		name, ct string
		data     []byte
	}{{"valid.png", "image/png", pngBytes}, {"valid.jpg", "image/jpeg", j.Bytes()}, {"valid.webp", "image/webp", webpBytes}}
	for _, fx := range fixtures {
		if !validStillImage(fx.data, fx.ct) {
			t.Fatalf("invalid synthetic fixture %s", fx.name)
		}
		if e := os.WriteFile(filepath.Join(volume, fx.name), fx.data, 0600); e != nil {
			t.Fatal(e)
		}
		for _, method := range []string{"GET", "HEAD"} {
			w := httptest.NewRecorder()
			a.serveGuardedStillPreview(w, stillReq(method, fx.name, session), root, open)
			if w.Code != 200 || w.Header().Get("Content-Type") != fx.ct || w.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatalf("%s %s => %d", method, fx.name, w.Code)
			}
			if method == "GET" && !bytes.Equal(w.Body.Bytes(), fx.data) || method == "HEAD" && w.Body.Len() != 0 {
				t.Fatal("not bounded original")
			}
		}
	}
	if _, e := os.Stat(filepath.Join(a.configSnapshot().DataDir, "cache", "thumbs")); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("guarded preview wrote cache")
	}
	// Revocation between the content read and final re-open must deny.
	calls := 0
	revoke := func(root Root) (*volumeguard.PinnedRoot, error) {
		calls++
		if calls == 2 {
			a.store.SetACL("still-viewer", map[string]string{})
		}
		return open(root)
	}
	w := httptest.NewRecorder()
	a.serveGuardedStillPreview(w, stillReq("GET", "valid.png", session), root, revoke)
	if w.Code != 403 || bytes.Equal(w.Body.Bytes(), pngBytes) {
		t.Fatal("revoked ACL still served")
	}
}
func TestGuardedStillPreviewUnsafeTypesChangesAndNoFallback(t *testing.T) {
	a, root, volume, open, session := stillFixtureApp(t)
	b := stillFixturePNG(t)
	if e := os.WriteFile(filepath.Join(volume, "valid.png"), b, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(volume, "fake.png"), []byte("<svg onload='x'>"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(volume, "active.svg"), []byte("<svg/>"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(volume, "video.mp4"), []byte("synthetic"), 0600); e != nil {
		t.Fatal(e)
	}
	// Synthetically insert valid animation-control chunk (no decompression).
	chunk := make([]byte, 20)
	binary.BigEndian.PutUint32(chunk[:4], 8)
	copy(chunk[4:8], "acTL")
	binary.BigEndian.PutUint32(chunk[8:12], 2)
	binary.BigEndian.PutUint32(chunk[16:20], crc32.ChecksumIEEE(chunk[4:16]))
	animated := append(append(append([]byte(nil), b[:33]...), chunk...), b[33:]...)
	if e := os.WriteFile(filepath.Join(volume, "animated.png"), animated, 0600); e != nil {
		t.Fatal(e)
	}
	large, e := os.Create(filepath.Join(volume, "large.png"))
	if e != nil {
		t.Fatal(e)
	}
	if e := large.Truncate(guardedStillMaxBytes + 1); e != nil {
		t.Fatal(e)
	}
	large.Close()
	if e := os.Symlink(filepath.Join(volume, "valid.png"), filepath.Join(volume, "alias.png")); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		name string
		code int
	}{{"fake.png", 415}, {"active.svg", 415}, {"video.mp4", 415}, {"animated.png", 415}, {"large.png", 413}, {"alias.png", 403}, {"../valid.png", 403}, {volumeguard.MarkerName, 403}} {
		w := httptest.NewRecorder()
		a.serveGuardedStillPreview(w, stillReq("GET", tc.name, session), root, open)
		if w.Code != tc.code {
			t.Fatalf("%s: %d want %d", tc.name, w.Code, tc.code)
		}
	}
	// Mutation after bounded read, before publication, preserving size+mtime.
	name := filepath.Join(volume, "valid.png")
	old, e := os.Stat(name)
	if e != nil {
		t.Fatal(e)
	}
	calls := 0
	change := func(root Root) (*volumeguard.PinnedRoot, error) {
		calls++
		if calls == 2 {
			if e := os.WriteFile(name, b, 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Chtimes(name, old.ModTime(), old.ModTime()); e != nil {
				t.Fatal(e)
			}
		}
		return open(root)
	}
	w := httptest.NewRecorder()
	a.serveGuardedStillPreview(w, stillReq("GET", "valid.png", session), root, change)
	if w.Code != 503 || bytes.Equal(w.Body.Bytes(), b) {
		t.Fatal("changed ctime served")
	}
	// Production route must never see the same ambient fallback even though
	// a fixture file and copied marker exist there.
	w = httptest.NewRecorder()
	a.ServeHTTP(w, stillReq("GET", "valid.png", session))
	if w.Code != 503 || bytes.Equal(w.Body.Bytes(), b) {
		t.Fatal("ambient fallback previewed")
	}
}
func TestGuardedStillGalleryBoundedPrivateAndBusy(t *testing.T) {
	a, root, volume, open, session := stillFixtureApp(t)
	b := stillFixturePNG(t)
	if e := os.WriteFile(filepath.Join(volume, ".ordinary.png"), b, 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(volume, "movie.mp4"), []byte("x"), 0600); e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{".mounvix-upload-staging", ".mounvix-trash", ".mounvix-peer-staging"} {
		if e := os.Mkdir(filepath.Join(volume, name), 0700); e != nil {
			t.Fatal(e)
		}
	}
	entries, e := a.guardedStillEntries(stillReq("GET", "", session), root, "", open)
	if e != nil || len(entries) != 1 || entries[0].Name != ".ordinary.png" || entries[0].FileURL != entries[0].ThumbURL {
		t.Fatalf("gallery %+v %v", entries, e)
	}
	for i := 0; i < guardedMediaTileLimit; i++ {
		if e := os.WriteFile(filepath.Join(volume, strings.Repeat("x", i+1)+".png"), b, 0600); e != nil {
			t.Fatal(e)
		}
	}
	entries, e = a.guardedStillEntries(stillReq("GET", "", session), root, "", open)
	if !errors.Is(e, errGuardedStillLimit) || len(entries) != 0 {
		t.Fatal("partial over-limit gallery")
	}
	guardedStillSlots <- struct{}{}
	guardedStillSlots <- struct{}{}
	defer func() { <-guardedStillSlots; <-guardedStillSlots }()
	called := false
	w := httptest.NewRecorder()
	a.serveGuardedStillPreview(w, stillReq("GET", ".ordinary.png", session), root, func(root Root) (*volumeguard.PinnedRoot, error) { called = true; return open(root) })
	if w.Code != 429 || called {
		t.Fatal("busy preview admitted I/O")
	}
}
