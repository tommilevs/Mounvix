package app

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

func guardedFixtureConfig(t *testing.T) (Config, string, string) {
	t.Helper()
	dir := t.TempDir()
	volume := filepath.Join(dir, "mount")
	if err := os.Mkdir(volume, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.DataDir = filepath.Join(dir, "data")
	cfg.Feeds.Enabled = false
	cfg.RcloneSourceRoot = ""
	cfg.Roots = []Root{{Name: "share", Path: volume, VolumeGuard: &volumeguard.Identity{MountPoint: volume, UUID: "12345678-1234-1234-1234-123456789abc", Marker: "0123456789abcdef0123456789abcdef"}}}
	return cfg, filepath.Join(cfg.DataDir, "config.json"), volume
}
func TestGuardedConfigRejectsAmbientAliasesAndStateOverlap(t *testing.T) {
	cfg, p, volume := guardedFixtureConfig(t)
	if err := validateVolumeGuardConfig(cfg, p); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Roots = append(c.Roots, Root{Name: "alias", Path: volume}) },
		func(c *Config) { c.DataDir = filepath.Join(volume, "appdata") },
		func(c *Config) { c.Feeds.Enabled = true },
		func(c *Config) { c.RcloneSourceRoot = volume },
		func(c *Config) { c.Roots[0].Path = filepath.Dir(volume) },
	} {
		copyCfg := cfg
		copyCfg.Roots = append([]Root(nil), cfg.Roots...)
		change(&copyCfg)
		if err := validateVolumeGuardConfig(copyCfg, p); err == nil {
			t.Fatal("unsafe config accepted")
		}
	}
}
func TestGuardedRootUnmountedHTTPReturnsUnavailableWithoutMutation(t *testing.T) {
	cfg, p, volume := guardedFixtureConfig(t)
	seedTestAdmin(t, cfg.DataDir)
	if err := os.WriteFile(filepath.Join(volume, "keep.txt"), []byte("preserve"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(cfg.Roots[0].VolumeGuard.Marker), 0600); err != nil {
		t.Fatal(err)
	}
	a, err := newAdmittedGuardedFixtureApp(t, cfg, p)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	srv := httptest.NewServer(a)
	defer srv.Close()
	client := feedLoginClient(t, srv, "admin", testAdminPassword)
	for _, tc := range []struct {
		method, path, body string
		basic              bool
	}{
		{"PROPFIND", "/dav/share/", "", true},
		{"GET", "/dav/share/keep.txt", "", true},
		{"PUT", "/dav/share/new.txt", "bad", true},
		{"DELETE", "/dav/share/keep.txt", "", true},
		{"MKCOL", "/dav/share/newdir", "", true},
		{"GET", "/api/v1/file?root=share&path=keep.txt", "", false},
		{"GET", "/api/v1/thumbs?root=share&path=keep.txt", "", false},
		{"GET", "/api/v1/media/capabilities?root=share&path=keep.txt", "", true},
		{"GET", "/media?root=share", "", false},
		{"GET", "/api/v1/feeds", "", false},
		{"POST", "/api/v1/shares", `{"root":"share","path":"keep.txt","hours":1}`, false},
		{"POST", "/api/v1/ai/describe", `{"root":"share","path":"keep.txt","prompt":"test"}`, false},
	} {
		req, err := http.NewRequest(tc.method, srv.URL+tc.path, strings.NewReader(tc.body))
		if err != nil {
			t.Fatal(err)
		}
		if tc.method == "POST" {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Origin", srv.URL)
		}
		if tc.basic {
			req.SetBasicAuth("admin", testAdminPassword)
		}
		res, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if res.StatusCode != http.StatusServiceUnavailable {
			t.Fatalf("%s %s=%d %s", tc.method, tc.path, res.StatusCode, body)
		}
	}
	got, err := os.ReadFile(filepath.Join(volume, "keep.txt"))
	if err != nil || string(got) != "preserve" {
		t.Fatal("fallback contents changed")
	}
	entries, err := os.ReadDir(volume)
	if err != nil || len(entries) != 2 {
		t.Fatal("fallback volume changed")
	}
}

func TestGuardedStateSameFilesystemAliasDenied(t *testing.T) {
	cfg, p, volume := guardedFixtureConfig(t)
	if err := os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(cfg.Roots[0].VolumeGuard.Marker), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cfg.DataDir, 0700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.Open(volume)
	if err != nil {
		t.Fatal(err)
	}
	pinned, err := volumeguard.PinDirectory(dir, cfg.Roots[0].VolumeGuard.Marker)
	if err != nil {
		dir.Close()
		t.Fatal(err)
	}
	defer pinned.Close()
	if guardedStateIsolated(cfg, p, pinned) {
		t.Fatal("lexically separate state on same filesystem accepted")
	}
}
