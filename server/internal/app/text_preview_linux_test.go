//go:build linux

package app

import (
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/sys/unix"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTextPreviewPinnedACLAndInertType(t *testing.T) {
	dir, e := os.MkdirTemp("/dev/shm", "mounvix-text-preview-fixture-")
	if e != nil {
		t.Skip("separate unprivileged tmpfs fixture unavailable")
	}
	defer os.RemoveAll(dir)
	cfg, p, _ := guardedFixtureConfig(t)
	root := &cfg.Roots[0]
	root.Path = dir
	root.VolumeGuard.MountPoint = dir
	text := "# test\n<script>alert(1)</script>\n![image](https://example.invalid/x)\n"
	for name, value := range map[string]string{volumeguard.MarkerName: root.VolumeGuard.Marker, "safe.md": text, "code.go": "package fixture\n", "unsafe.html": "<script>bad</script>", "unsafe.svg": "<svg/>", "unsafe.pdf": "%PDF-1.4", "binary.txt": "a\x00b", "large.txt": strings.Repeat("x", textPreviewMaxBytes+1), "exact.txt": strings.Repeat("x", textPreviewMaxBytes)} {
		if e = os.WriteFile(filepath.Join(dir, name), []byte(value), 0600); e != nil {
			t.Fatal(e)
		}
	}
	if e = os.Symlink("safe.md", filepath.Join(dir, "link.txt")); e != nil {
		t.Fatal(e)
	}
	if e = os.Link(filepath.Join(dir, volumeguard.MarkerName), filepath.Join(dir, "marker.txt")); e != nil {
		t.Fatal(e)
	}
	if e = unix.Mkfifo(filepath.Join(dir, "pipe.txt"), 0600); e != nil {
		t.Fatal(e)
	}
	seedTestAdmin(t, cfg.DataDir)
	a, e := newAdmittedGuardedFixtureApp(t, cfg, p)
	if e != nil {
		t.Fatal(e)
	}
	defer a.Close()
	if e = a.store.AddUser("preview-reader", "fixture-only-password", "user"); e != nil {
		t.Fatal(e)
	}
	a.store.SetACL("preview-reader", map[string]string{"share": "r"})
	session := a.store.CreateSession("preview-reader")
	opened := 0
	opener := func(_ volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		opened++
		f, e := os.Open(dir)
		if e != nil {
			return nil, e
		}
		pin, e := volumeguard.PinDirectory(f, root.VolumeGuard.Marker)
		if e != nil {
			f.Close()
		}
		return pin, e
	}
	call := func(file string, auth string, open func(volumeguard.Identity) (*volumeguard.PinnedRoot, error)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/api/v1/preview/text?root=share&path="+url.QueryEscape(file), nil)
		if auth != "" {
			r.AddCookie(&http.Cookie{Name: cookieName, Value: auth})
		}
		w := httptest.NewRecorder()
		a.serveTextPreview(w, r, open)
		return w
	}
	if w := call("safe.md", "", opener); w.Code != 401 || opened != 0 {
		t.Fatal("unauthorized pin")
	}
	w := call("safe.md", session, opener)
	if w.Code != 200 || w.Body.String() != text || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" || w.Header().Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(w.Header().Get("Content-Security-Policy"), "sandbox") {
		t.Fatalf("plain inert Markdown status %d", w.Code)
	}
	if w = call("exact.txt", session, opener); w.Code != 200 || w.Body.Len() != textPreviewMaxBytes {
		t.Fatal("exact cap not served")
	}
	for _, tc := range []struct {
		name   string
		status int
	}{{"unsafe.html", 415}, {"unsafe.svg", 415}, {"unsafe.pdf", 415}, {"binary.txt", 415}, {"large.txt", 413}, {"link.txt", 403}, {"marker.txt", 403}, {"pipe.txt", 403}, {"../safe.md", 400}, {"missing.txt", 404}} {
		w = call(tc.name, session, opener)
		if w.Code != tc.status || strings.Contains(w.Body.String(), text) || strings.Contains(w.Body.String(), root.VolumeGuard.Marker) {
			t.Fatalf("%s status=%d wanted %d", tc.name, w.Code, tc.status)
		}
	}
	textPreviewGate.Lock()
	w = call("safe.md", session, opener)
	textPreviewGate.Unlock()
	if w.Code != 429 {
		t.Fatal("second preview admission not bounded")
	}
	revoked := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		pin, e := opener(id)
		a.store.SetACL("preview-reader", map[string]string{})
		return pin, e
	}
	w = call("safe.md", session, revoked)
	if w.Code != 403 || strings.Contains(w.Body.String(), text) {
		t.Fatal("late ACL revocation leaked content")
	}
	// Real route uses the actual ext4 UUID verifier, not the test pin opener.
	// A tmpfs fixture must never be accepted by production volume validation.
	a.store.SetACL("preview-reader", map[string]string{"share": "r"})

	// A late configured-root change must fail even when the freshly opened
	// descriptor still names the previous legitimate mount/file.
	originalRoot := a.cfg.Roots[0]
	rootOpens := 0
	changedRoot := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		rootOpens++
		pin, e := opener(id)
		if rootOpens == 2 {
			replacement := originalRoot
			identity := *originalRoot.VolumeGuard
			identity.UUID = "12345678-1234-1234-1234-123456789abd"
			replacement.VolumeGuard = &identity
			a.cfgMu.Lock()
			a.cfg.Roots = []Root{replacement}
			a.cfgMu.Unlock()
		}
		return pin, e
	}
	w = call("safe.md", session, changedRoot)
	a.cfgMu.Lock()
	a.cfg.Roots = []Root{originalRoot}
	a.cfgMu.Unlock()
	if w.Code != 503 || strings.Contains(w.Body.String(), text) {
		t.Fatal("late guarded config change leaked")
	}
	// Distinct existing filesystem/mount descriptor (no mount operation).
	other := t.TempDir()
	if e := os.WriteFile(filepath.Join(other, volumeguard.MarkerName), []byte(root.VolumeGuard.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(other, "safe.md"), []byte(text), 0600); e != nil {
		t.Fatal(e)
	}
	mountOpens := 0
	replacedMount := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		mountOpens++
		if mountOpens != 2 {
			return opener(id)
		}
		f, e := os.Open(other)
		if e != nil {
			return nil, e
		}
		pin, e := volumeguard.PinDirectory(f, id.Marker)
		if e != nil {
			f.Close()
		}
		return pin, e
	}
	w = call("safe.md", session, replacedMount)
	if w.Code != 503 || strings.Contains(w.Body.String(), text) {
		t.Fatal("replacement mount accepted")
	}
	// Change the same inode, restore mtime and size at the final guard check.
	// ctime must catch the mutation and prevent delivery of already read bytes.
	file := filepath.Join(dir, "safe.md")
	original, e := os.Stat(file)
	if e != nil {
		t.Fatal(e)
	}
	opens := 0
	changed := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		opens++
		if opens == 2 {
			if e := os.WriteFile(file, []byte(strings.Repeat("Z", len(text))), 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.Chtimes(file, original.ModTime(), original.ModTime()); e != nil {
				t.Fatal(e)
			}
		}
		return opener(id)
	}
	w = call("safe.md", session, changed)
	if w.Code != 409 || strings.Contains(w.Body.String(), text) {
		t.Fatal("same-size mtime-restored mutation leaked")
	}
	r := httptest.NewRequest(http.MethodGet, "/api/v1/preview/text?root=share&path=safe.md", nil)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: session})
	w = httptest.NewRecorder()
	a.ServeHTTP(w, r)
	if w.Code != 503 || strings.Contains(w.Body.String(), text) {
		t.Fatal("fixture accepted by production guard")
	}
}
