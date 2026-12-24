//go:build linux

package app

import (
	"errors"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"os"
	"path/filepath"
	"testing"
)

// Test-only seam: model an already-admitted guarded app to test request-time
// behavior including a subsequently absent mount. This is NOT a successful
// production startup preflight or a real lifetime startup authority.
func newAdmittedGuardedFixtureApp(t *testing.T, cfg Config, p string) (*App, error) {
	t.Helper()
	if !guardedRootsPresent(cfg.Roots) {
		t.Fatal("fixture is not guarded")
	}
	return newAppAfterStartupAdmission(cfg, p)
}

func TestGuardedStartupOfflineNeverWritesState(t *testing.T) {
	cfg, _, volume := guardedFixtureConfig(t)
	p := filepath.Join(t.TempDir(), "existing.json")
	if e := SaveConfig(p, cfg); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(volume, volumeguard.MarkerName), []byte(cfg.Roots[0].VolumeGuard.Marker), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.WriteFile(filepath.Join(volume, "keep"), []byte("preserve"), 0600); e != nil {
		t.Fatal(e)
	}
	loaded, actual, e := LoadExistingGuardedConfig(p)
	if e != nil || actual != p || !guardedRootsPresent(loaded.Roots) {
		t.Fatalf("existing guarded config failed %v", e)
	}
	if a, e := New(loaded, p); !errors.Is(e, ErrGuardedStartupPhysicalUnavailable) {
		if a != nil {
			a.Close()
		}
		t.Fatalf("offline guarded startup not denied %v", e)
	}
	if _, e := os.Stat(cfg.DataDir); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("failed startup created app state")
	}
	b, _ := os.ReadFile(filepath.Join(volume, "keep"))
	if string(b) != "preserve" {
		t.Fatal("offline fallback changed")
	}
	names, _ := os.ReadDir(volume)
	if len(names) != 2 {
		t.Fatal("offline fallback gained state")
	}
	missing := filepath.Join(t.TempDir(), "missing", "config.json")
	if _, _, e := LoadExistingGuardedConfig(missing); e == nil {
		t.Fatal("missing guarded config accepted")
	}
	if _, e := os.Stat(filepath.Dir(missing)); !errors.Is(e, os.ErrNotExist) {
		t.Fatal("guarded loader bootstrapped missing configuration")
	}
}

func TestGuardedExistingConfigRejectsUnguardedAndOverLimit(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.json")
	if e := SaveConfig(p, DefaultConfig()); e != nil {
		t.Fatal(e)
	}
	if _, _, e := LoadExistingGuardedConfig(p); e == nil {
		t.Fatal("ambient default admitted by guarded loader")
	}
	f, e := os.Create(p)
	if e != nil {
		t.Fatal(e)
	}
	if e := f.Truncate(maxGuardedConfigBytes + 1); e != nil {
		t.Fatal(e)
	}
	f.Close()
	if _, _, e := LoadExistingGuardedConfig(p); e == nil {
		t.Fatal("oversized config accepted")
	}
}
