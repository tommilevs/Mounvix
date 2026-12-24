//go:build linux

package app

import (
	"encoding/json"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGuardedRenamePreview(t *testing.T) {
	f := newZIPPinFixture(t)
	req := func(body, session string) *http.Request {
		r := zipFixtureRequest(body, session)
		r.URL.Path = "/api/v1/rename/preview"
		return r
	}
	body := `{"root":"share","paths":["docs","b.bin"],"operation":"prefix","text":"x-"}`
	call := func(b, s string, open func(volumeguard.Identity) (*volumeguard.PinnedRoot, error)) *zipFixtureResponse {
		w := newZipFixtureResponse()
		f.a.serveGuardedRenamePreview(w, req(b, s), open)
		return w
	}
	if w := call(body, f.session, f.open); w.Code != 404 {
		t.Fatal("enabled by default", w.Code)
	}
	f.a.cfgMu.Lock()
	f.a.cfg.GuardedRenamePreviewEnabled = true
	f.a.cfgMu.Unlock()
	if w := call(body, "", f.open); w.Code != 401 {
		t.Fatal("anonymous", w.Code)
	}
	ok := call(body, f.session, f.open)
	if ok.Code != 200 || ok.Header().Get("Content-Type") != "application/json" || strings.Contains(ok.Body.String(), f.dir) {
		t.Fatal("unexpected response", ok.Code, ok.Body.String())
	}
	var report renamePreviewResponse
	if e := json.Unmarshal(ok.Body.Bytes(), &report); e != nil || !report.DryRun || len(report.Items) != 2 || report.Items[0].Destination != "x-docs" || !report.Items[0].Directory || report.Items[1].Directory {
		t.Fatal("wrong preview", report, e)
	}
	if _, e := os.Stat(filepath.Join(f.dir, "docs", "a.txt")); e != nil {
		t.Fatal(e)
	}
	if _, e := os.Stat(filepath.Join(f.dir, "x-docs")); !os.IsNotExist(e) {
		t.Fatal("preview mutated file tree")
	}
	if e := os.WriteFile(filepath.Join(f.dir, "x-b.bin"), []byte("existing"), 0600); e != nil {
		t.Fatal(e)
	}
	if w := call(body, f.session, f.open); w.Code != 409 || strings.Contains(w.Body.String(), "b.bin") {
		t.Fatal("collision leaked or accepted", w.Code, w.Body.String())
	}
	if e := os.Remove(filepath.Join(f.dir, "x-b.bin")); e != nil {
		t.Fatal(e)
	}
	for _, b := range []string{
		`{"root":"share","paths":["../b.bin"],"operation":"prefix","text":"x"}`,
		`{"root":"share","paths":["b.bin","b.bin"],"operation":"prefix","text":"x"}`,
		`{"root":"share","paths":["b.bin"],"operation":"prefix","text":"x","text":"y"}`,
		`{"root":"share","paths":["b.bin"],"operation":"replace","text":"x"}`,
	} {
		w := call(b, f.session, f.open)
		if w.Code != 400 && w.Code != 409 {
			t.Fatalf("bad preview accepted %d", w.Code)
		}
	}
	for _, name := range []string{"link.bin", "alias.txt", "missing"} {
		b, _ := json.Marshal(map[string]any{"root": "share", "paths": []string{name}, "operation": "prefix", "text": "x"})
		if w := call(string(b), f.session, f.open); w.Code != 503 || strings.Contains(w.Body.String(), name) {
			t.Fatal("unsafe source disclosed", w.Code)
		}
	}
	renamePreviewGate.Lock()
	w := call(body, f.session, f.open)
	renamePreviewGate.Unlock()
	if w.Code != 429 {
		t.Fatal("busy gate", w.Code)
	}
	calls := 0
	revoke := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		calls++
		if calls == 2 {
			f.a.store.SetACL("zip-reader", map[string]string{})
		}
		return f.open(id)
	}
	if w := call(body, f.session, revoke); w.Code != 403 || strings.Contains(w.Body.String(), "docs") {
		t.Fatal("late revoke", w.Code, w.Body.String())
	}
	f.a.store.SetACL("zip-reader", map[string]string{"share": "r"})
	calls = 0
	change := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		calls++
		if calls == 2 {
			if e := os.WriteFile(filepath.Join(f.dir, "b.bin"), []byte("changed"), 0600); e != nil {
				t.Fatal(e)
			}
		}
		return f.open(id)
	}
	if w := call(body, f.session, change); w.Code != 503 {
		t.Fatal("late source change", w.Code, w.Body.String())
	}

	// Distinct backing mount even with a valid marker cannot substitute.
	calls = 0
	other := t.TempDir()
	if e := os.WriteFile(filepath.Join(other, volumeguard.MarkerName), []byte(f.id.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	replace := func(id volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		calls++
		if calls == 2 {
			return pinZIPFixture(other, id)
		}
		return f.open(id)
	}
	if w := call(body, f.session, replace); w.Code != 503 || strings.Contains(w.Body.String(), "docs") {
		t.Fatal("replacement mount accepted", w.Code)
	}
	// Verify route is installed, but actual fixture is not a production ext4 guard.
	w = newZipFixtureResponse()
	f.a.ServeHTTP(w, req(body, f.session))
	if w.Code != 503 {
		t.Fatal("real route accepted synthetic mount", w.Code)
	}
}
