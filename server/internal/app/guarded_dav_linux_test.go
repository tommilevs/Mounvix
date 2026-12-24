package app

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"github.com/tommilevs/Mounvix/server/internal/volumewriter"
	"golang.org/x/net/webdav"
)

func TestGuardedWebDAVAnchorsOperationsAndProtectsMarker(t *testing.T) {
	parent := t.TempDir()
	original := filepath.Join(parent, "mounted")
	if err := os.Mkdir(original, 0700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(original, volumeguard.MarkerName)
	if err := os.WriteFile(marker, []byte("test-marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(marker, filepath.Join(original, "alias")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(volumeguard.MarkerName, filepath.Join(original, "symlink")); err != nil {
		t.Fatal(err)
	}
	dirPin, err := os.Open(original)
	if err != nil {
		t.Fatal(err)
	}
	root, err := volumeguard.PinDirectory(dirPin, "test-marker")
	if err != nil {
		dirPin.Close()
		t.Fatal(err)
	}
	defer root.Close()
	fs, err := newGuardedWebDAVFS(root)
	if err != nil {
		t.Fatal(err)
	}
	// This direct primitive test deliberately uses a typed test-only claim.
	// Production App does not configure this gate for ordinary DAV.
	identity := volumeguard.Identity{MountPoint: original, UUID: "12345678-1234-1234-1234-123456789abc", Marker: "test-marker"}
	lease := &fixtureDAVLease{identity: identity}
	claim, err := lease.ClaimFeature(identity, volumewriter.DAV)
	if err != nil {
		t.Fatal(err)
	}
	defer claim.CloseAfterDrain(nil)
	fs.writeCheck = func(context.Context) error { return claim.VerifyFeature(identity, volumewriter.DAV) }
	// Model mount path replacement: the verified directory stays pinned.
	detached := filepath.Join(parent, "detached")
	if err = os.Rename(original, detached); err != nil {
		t.Fatal(err)
	}
	if err = os.Mkdir(original, 0700); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(&webdav.Handler{Prefix: "/dav", FileSystem: fs, LockSystem: webdav.NewMemLS()})
	defer server.Close()
	request := func(method, name, body string, headers map[string]string) (int, string) {
		t.Helper()
		req, err := http.NewRequest(method, server.URL+"/dav/"+name, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		for key, val := range headers {
			req.Header.Set(key, val)
		}
		resp, err := server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(b)
	}
	if s, _ := request("MKCOL", "docs", "", nil); s != 201 {
		t.Fatalf("MKCOL=%d", s)
	}
	if s, _ := request("PUT", "docs/a.bin", "one", nil); s != 201 {
		t.Fatalf("PUT=%d", s)
	}
	if s, b := request("GET", "docs/a.bin", "", nil); s != 200 || b != "one" {
		t.Fatalf("GET=%d", s)
	}
	if s, _ := request("PUT", "docs/a.bin", "two", nil); s != 204 && s != 201 {
		t.Fatalf("replace=%d", s)
	}
	if s, _ := request("MOVE", "docs/a.bin", "", map[string]string{"Destination": server.URL + "/dav/docs/b.bin"}); s != 201 {
		t.Fatalf("MOVE=%d", s)
	}
	for _, name := range []string{volumeguard.MarkerName, "alias", "symlink"} {
		for _, method := range []string{"GET", "PUT", "DELETE"} {
			if s, _ := request(method, name, "bad", nil); s >= 200 && s < 300 {
				t.Fatalf("reserved path %s %s succeeded: %d", method, name, s)
			}
		}
	}
	if s, _ := request("DELETE", "docs", "", nil); s >= 200 && s < 300 {
		t.Fatal("recursive delete accepted")
	}
	if s, _ := request("DELETE", "docs/b.bin", "", nil); s != 204 {
		t.Fatalf("DELETE=%d", s)
	}
	if s, _ := request("DELETE", "docs", "", nil); s != 204 {
		t.Fatalf("empty dir DELETE=%d", s)
	}
	if s, _ := request("DELETE", "", "", nil); s >= 200 && s < 300 {
		t.Fatal("root DELETE accepted")
	}
	dir, err := fs.OpenFile(context.Background(), "/", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	items, err := dir.Readdir(0)
	dir.Close()
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Errorf("reserved aliases exposed: %d", len(items))
	}
	if got, err := os.ReadFile(filepath.Join(detached, volumeguard.MarkerName)); err != nil || string(got) != "test-marker" {
		t.Fatal("marker modified")
	}
	entries, err := os.ReadDir(original)
	if err != nil || len(entries) != 0 {
		t.Fatal("fallback mount path modified")
	}
}

func TestGuardedDAVRejectsRecursiveMethods(t *testing.T) {
	for _, tc := range []struct {
		method string
		depths []string
		want   bool
	}{
		{"PROPFIND", nil, false}, {"PROPFIND", []string{"infinity"}, false},
		{"PROPFIND", []string{"0"}, true}, {"PROPFIND", []string{"1"}, true},
		{"PROPFIND", []string{"0", "1"}, false}, {"COPY", []string{"0"}, false},
		{"MOVE", nil, true}, {"PUT", nil, true},
	} {
		r := httptest.NewRequest(tc.method, "/dav/test", nil)
		for _, d := range tc.depths {
			r.Header.Add("Depth", d)
		}
		if got := guardedDAVMethodAllowed(r); got != tc.want {
			t.Fatalf("%s %v=%v", tc.method, tc.depths, got)
		}
	}
}
func TestGuardedDAVDirectoryLimit(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, volumeguard.MarkerName), []byte("marker"), 0600); err != nil {
		t.Fatal(err)
	}
	rootFile, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, err := volumeguard.PinDirectory(rootFile, "marker")
	if err != nil {
		rootFile.Close()
		t.Fatal(err)
	}
	defer root.Close()
	fs, err := newGuardedWebDAVFS(root)
	if err != nil {
		t.Fatal(err)
	}
	f, err := fs.OpenFile(context.Background(), "/", os.O_RDONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err = f.Readdir(maxGuardedDirEntries + 1); err != errGuardedDirLimit {
		t.Fatalf("unbounded positive request accepted: %v", err)
	}
	// Simulate a listing already having consumed the exact maximum (the
	// real batch scan reads at most 64 names; marker alone triggers overflow).
	gf := f.(*guardedWebDAVFile)
	gf.scanned = maxGuardedDirEntries
	if _, err = f.Readdir(0); err != errGuardedDirLimit {
		t.Fatalf("unbounded listing accepted: %v", err)
	}
}

func TestGuardedPropfindBufferedVisibleListing(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, volumeguard.MarkerName), []byte("marker"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "visible.txt"), []byte("data"), 0600); err != nil {
		t.Fatal(err)
	}
	rootFile, err := os.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	root, err := volumeguard.PinDirectory(rootFile, "marker")
	if err != nil {
		rootFile.Close()
		t.Fatal(err)
	}
	defer root.Close()
	fs, err := newGuardedWebDAVFS(root)
	if err != nil {
		t.Fatal(err)
	}
	h := &webdav.Handler{Prefix: "/dav", FileSystem: fs, LockSystem: webdav.NewMemLS()}
	req := httptest.NewRequest("PROPFIND", "/dav/", nil)
	req.Header.Set("Depth", "1")
	rr := httptest.NewRecorder()
	serveGuardedPropfind(rr, req, h, fs)
	if rr.Code != http.StatusMultiStatus || !strings.Contains(rr.Body.String(), "visible.txt") || strings.Contains(rr.Body.String(), volumeguard.MarkerName) {
		t.Fatalf("guarded buffered PROPFIND=%d %s", rr.Code, rr.Body.String())
	}
}
