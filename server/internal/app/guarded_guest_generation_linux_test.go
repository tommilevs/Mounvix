//go:build linux

package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/tommilevs/Mounvix/server/internal/guestdrop"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// Emulates previous persisted inode-only target; the old grant is actually
// stored and reopened, not just compared as strings.
type legacyGuestFixture struct{ path string }

func (p legacyGuestFixture) OpenDrop(context.Context, guestdrop.Target) (*os.Root, error) {
	return os.OpenRoot(p.path)
}
func (p legacyGuestFixture) WithWriteGrant(context.Context, guestdrop.Target, *os.Root, func() error) error {
	return guestdrop.ErrUnavailable
}
func TestGuestDirectoryGenerationRevokesStaleFixture(t *testing.T) {
	ctx := context.Background()
	mount := t.TempDir()
	state, e := os.MkdirTemp("/dev/shm", "mounvix-generation-guest-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(state)
	marker := strings.Repeat("a", 32)
	id := volumeguard.Identity{MountPoint: mount, UUID: "11111111-2222-3333-4444-555555555555", Marker: marker}
	if e = os.WriteFile(filepath.Join(mount, volumeguard.MarkerName), []byte(marker), 0600); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(mount, "drop")
	if e = os.Mkdir(path, 0700); e != nil {
		t.Fatal(e)
	}
	a := &App{cfg: Config{DataDir: state, PluginDir: filepath.Join(state, "plugins"), Roots: []Root{{Name: "share", Path: mount, VolumeGuard: &id}}}, cfgPath: filepath.Join(state, "config.json"), store: &Store{users: []*User{{Name: "owner", Role: "user", ACL: map[string]string{"share": "rw"}}}}}
	p := a.newGuardedGuestPolicy()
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
	target := guestdrop.Target{Root: "share", Directory: "drop", Creator: "owner"}
	stamp := func() volumeguard.DirectoryStamp {
		t.Helper()
		pin, e := p.open(id)
		if e != nil {
			t.Fatal(e)
		}
		defer pin.Close()
		root, e := pin.OpenDirectoryRoot("drop")
		if e != nil {
			t.Fatal(e)
		}
		defer root.Close()
		s, e := pin.VerifyDirectoryStamp("drop", root)
		if e != nil {
			t.Fatal(e)
		}
		return s
	}
	initial := stamp()
	// Exact old hash format (no version or generation).
	raw, _ := json.Marshal(struct {
		Identity                 volumeguard.Identity
		Root, Directory, Creator string
		Inode                    uint64
	}{id, target.Root, target.Directory, target.Creator, initial.Inode})
	sum := sha256.Sum256(raw)
	legacy := target
	legacy.VolumeBinding = hex.EncodeToString(sum[:])
	if guestBinding(id, target, initial) == legacy.VolumeBinding {
		t.Fatal("legacy digest unchanged")
	}
	changed := initial
	changed.Generation ^= 1
	if guestBinding(id, target, initial) == guestBinding(id, target, changed) {
		t.Fatal("same inode changed generation not bound")
	}
	dir := filepath.Join(state, "guest")
	old, e := guestdrop.New(dir, guestdrop.Options{}, legacyGuestFixture{path})
	if e != nil {
		t.Fatal(e)
	}
	stale, e := old.Create(ctx, legacy, time.Minute, "", guestdrop.Limits{Bytes: 100, Files: 2})
	if e != nil {
		old.Close()
		t.Fatal(e)
	}
	if e = old.Close(); e != nil {
		t.Fatal(e)
	}
	m, e := guestdrop.New(dir, guestdrop.Options{}, p)
	if e != nil {
		t.Fatal(e)
	}
	defer m.Close()
	body := strings.NewReader("abc")
	if _, e = m.Upload(ctx, stale.Token, "", "legacy.txt", 3, body); e == nil || body.Len() != 3 {
		t.Fatal("legacy persisted grant read or published bytes")
	}
	link, e := m.Create(ctx, target, time.Minute, "", guestdrop.Limits{Bytes: 100, Files: 4})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = m.Upload(ctx, link.Token, "", "first.txt", 3, strings.NewReader("abc")); e != nil {
		t.Fatalf("ordinary first upload %v", e)
	}
	if _, e = m.Upload(ctx, link.Token, "", "second.txt", 3, strings.NewReader("abc")); e != nil {
		t.Fatalf("ordinary child update invalidated grant %v", e)
	}
	if stamp() != initial {
		t.Fatal("ordinary publication changed generation")
	}
	if e = os.Remove(filepath.Join(path, "first.txt")); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(filepath.Join(path, "second.txt")); e != nil {
		t.Fatal(e)
	}
	if e = os.Remove(path); e != nil {
		t.Fatal(e)
	}
	observed := false
	for i := 0; i < 128; i++ {
		if e = os.Mkdir(path, 0700); e != nil {
			t.Fatal(e)
		}
		next := stamp()
		if next.Inode == initial.Inode {
			if next.Generation == initial.Generation {
				t.Fatal("generation reused")
			}
			observed = true
			t.Logf("actual same-inode recreation on attempt %d", i+1)
			break
		}
		if e = os.Remove(path); e != nil {
			t.Fatal(e)
		}
	}
	if !observed {
		t.Skip("allocator did not reuse inode in bounded fixture; deterministic generation comparison already verified")
	}
	// Restart with durable persisted old link, same root/name/inode but different
	// generation; deny before body reads. No old grant is silently re-bound.
	if e = m.Close(); e != nil {
		t.Fatal(e)
	}
	fresh, e := guestdrop.New(dir, guestdrop.Options{}, p)
	if e != nil {
		t.Fatal(e)
	}
	defer fresh.Close()
	body = strings.NewReader("abc")
	if _, e = fresh.Upload(ctx, link.Token, "", "stale.txt", 3, body); e == nil || body.Len() != 3 {
		t.Fatal("recreated inode accepted stale grant")
	}
	if _, e = os.Stat(filepath.Join(path, "stale.txt")); !os.IsNotExist(e) {
		t.Fatal("stale upload published")
	}
	replacement, e := fresh.Create(ctx, target, time.Minute, "", guestdrop.Limits{Bytes: 100, Files: 2})
	if e != nil {
		t.Fatal(e)
	}
	if _, e = fresh.Upload(ctx, replacement.Token, "", "new.txt", 3, strings.NewReader("abc")); e != nil {
		t.Fatal("new explicit grant denied")
	}
}
