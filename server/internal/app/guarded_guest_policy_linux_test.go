//go:build linux

package app

import (
	"context"
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/guestdrop"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

func TestGuardedGuestPolicyFixture(t *testing.T) {
	ctx := context.Background()
	mount := t.TempDir()
	state, e := os.MkdirTemp("/dev/shm", "mounvix-guest-fixture-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(state)
	marker := strings.Repeat("a", 32)
	id := volumeguard.Identity{MountPoint: mount, UUID: "11111111-2222-3333-4444-555555555555", Marker: marker}
	if e = os.WriteFile(filepath.Join(mount, volumeguard.MarkerName), []byte(marker), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(mount, "drop"), 0700); e != nil {
		t.Fatal(e)
	}
	a := &App{cfg: Config{DataDir: state, PluginDir: filepath.Join(state, "plugins"), Roots: []Root{{Name: "share", Path: mount, VolumeGuard: &id}}}, cfgPath: filepath.Join(state, "config.json"), store: &Store{users: []*User{{Name: "owner", Role: "user", ACL: map[string]string{"share": "rw"}}}}}
	p := a.newGuardedGuestPolicy()
	// The production open function does not trust this plain directory.
	target := guestdrop.Target{Root: "share", Directory: "drop", Creator: "owner"}
	if _, e = p.BindTarget(ctx, target); e == nil {
		t.Fatal("unmounted fixture accepted by production")
	}
	p.open = func(got volumeguard.Identity) (*volumeguard.PinnedRoot, error) {
		if got != id {
			return nil, volumeguard.ErrUnavailable
		}
		d, e := os.Open(mount)
		if e != nil {
			return nil, e
		}
		pin, e := volumeguard.PinDirectory(d, marker)
		if e != nil {
			d.Close()
		}
		return pin, e
	}
	// This synthetic descriptor fixture has no privileged block/UUID mount.
	// Actual production validation above is intentionally fail-closed.
	bound, e := p.BindTarget(ctx, target)
	if e != nil || bound.VolumeBinding == "" {
		t.Fatalf("binding: %v", e)
	}
	if _, e = p.OpenDrop(ctx, target); e == nil {
		t.Fatal("unbound legacy grant accepted")
	}
	d, e := p.OpenDrop(ctx, bound)
	if e != nil {
		t.Fatal(e)
	}
	defer d.Close()
	n := 0
	publish := func() error {
		if a.store.mu.TryLock() {
			a.store.mu.Unlock()
			t.Fatal("ACL lock not held")
		}
		if a.cfgMu.TryLock() {
			a.cfgMu.Unlock()
			t.Fatal("config lock not held")
		}
		n++
		return nil
	}
	if e = p.WithWriteGrant(ctx, bound, d, publish); e != nil || n != 1 {
		t.Fatalf("grant: %v %d", e, n)
	}
	a.store.mu.Lock()
	a.store.users[0].ACL["share"] = "r"
	a.store.mu.Unlock()
	if e = p.WithWriteGrant(ctx, bound, d, publish); e == nil || n != 1 {
		t.Fatal("revoked ACL granted")
	}
	a.store.mu.Lock()
	a.store.users[0].ACL["share"] = "rw"
	a.store.users[0].Disabled = true
	a.store.mu.Unlock()
	if _, e = p.OpenDrop(ctx, bound); e == nil {
		t.Fatal("disabled owner granted")
	}
	a.store.mu.Lock()
	a.store.users[0].Disabled = false
	a.store.mu.Unlock()
	a.cfgMu.Lock()
	a.cfg.Roots[0].ReadOnly = true
	a.cfgMu.Unlock()
	if e = p.WithWriteGrant(ctx, bound, d, publish); e == nil || n != 1 {
		t.Fatal("readonly granted")
	}
	a.cfgMu.Lock()
	a.cfg.Roots[0].ReadOnly = false
	a.cfgMu.Unlock()
	// Even same-volume directory replacement / symlink never retargets a link.
	if e = os.Rename(filepath.Join(mount, "drop"), filepath.Join(mount, "old")); e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(filepath.Join(mount, "drop"), 0700); e != nil {
		t.Fatal(e)
	}
	if e = p.WithWriteGrant(ctx, bound, d, publish); e == nil || n != 1 {
		t.Fatal("replaced directory committed")
	}
	if _, e = p.OpenDrop(ctx, bound); e == nil {
		t.Fatal("persisted link retargeted")
	}
	if e = os.Remove(filepath.Join(mount, "drop")); e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("old", filepath.Join(mount, "drop")); e != nil {
		t.Fatal(e)
	}
	if _, e = p.BindTarget(ctx, target); e == nil {
		t.Fatal("symlink accepted")
	}
	if e = os.Remove(filepath.Join(mount, "drop")); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(filepath.Join(mount, "old"), filepath.Join(mount, "drop")); e != nil {
		t.Fatal(e)
	}
	// Actual guest core: bind automatically, reserve on pinned volume, no replace.
	m, e := guestdrop.New(filepath.Join(state, "guest"), guestdrop.Options{}, p)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	c, e := m.Create(ctx, target, time.Minute, "", guestdrop.Limits{Bytes: 100, Files: 4})
	if e != nil {
		t.Fatal(e)
	}
	receipt, e := m.Upload(ctx, c.Token, "", "a.txt", 3, strings.NewReader("abc"))
	if e != nil || !receipt.Published {
		t.Fatalf("upload %v", e)
	}
	_, e = m.Upload(ctx, c.Token, "", "a.txt", 3, strings.NewReader("bad"))
	if !errors.Is(e, guestdrop.ErrCollision) {
		t.Fatalf("collision %v", e)
	}
	data, e := os.ReadFile(filepath.Join(mount, "drop", "a.txt"))
	if e != nil || string(data) != "abc" {
		t.Fatal("overwrite")
	}
	// Actual FD statfs reserve refusal must happen before any body read.
	var fs unix.Statfs_t
	if e = unix.Statfs(mount, &fs); e != nil {
		t.Fatal(e)
	}
	free := uint64(fs.Bavail) * uint64(fs.Bsize)
	if free < (uint64(16) << 40) {
		limited, e := guestdrop.New(filepath.Join(state, "reserve"), guestdrop.Options{ReserveBytes: uint64(16) << 40}, p)
		if e != nil {
			t.Fatal(e)
		}
		defer limited.Close()
		link, e := limited.Create(ctx, target, time.Minute, "", guestdrop.Limits{Bytes: 100, Files: 2})
		if e != nil {
			t.Fatal(e)
		}
		body := strings.NewReader("abc")
		if _, e = limited.Upload(ctx, link.Token, "", "reserve.txt", 3, body); !errors.Is(e, guestdrop.ErrSpace) || body.Len() != 3 {
			t.Fatalf("actual reserve gate %v %d", e, body.Len())
		}
		if _, e = os.Stat(filepath.Join(mount, "drop", "reserve.txt")); !errors.Is(e, os.ErrNotExist) {
			t.Fatal("reserve refusal published")
		}
	} else {
		t.Log("actual free exceeds hard fixture cap")
	}
	if e = os.Remove(filepath.Join(mount, volumeguard.MarkerName)); e != nil {
		t.Fatal(e)
	}
	if e = p.WithWriteGrant(ctx, bound, d, publish); e == nil || n != 1 {
		t.Fatal("missing marker granted")
	}
	if _, e = m.Upload(ctx, c.Token, "", "b.txt", 3, strings.NewReader("abc")); e == nil {
		t.Fatal("upload without marker")
	}
}
