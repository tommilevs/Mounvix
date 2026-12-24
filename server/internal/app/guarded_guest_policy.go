package app

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"

	"github.com/tommilevs/Mounvix/server/internal/guestdrop"
	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
)

// guardedGuestPolicy is intentionally not registered in production. It is the
// owner ACL + configured mount identity adapter for the upload-only manager.
// Lock order is config RLock -> Store.mu -> manager commit lock. All ACL and
// config changes must use the existing respective locks. Never reenter App or
// Manager from the synchronous publication callback.
type guardedGuestPolicy struct {
	app   *App
	open  func(volumeguard.Identity) (*volumeguard.PinnedRoot, error)
	lease func(volumeguard.Identity) error
}

func (a *App) newGuardedGuestPolicy() *guardedGuestPolicy {
	return &guardedGuestPolicy{app: a, open: volumeguard.Open}
}

func (p *guardedGuestPolicy) withTarget(ctx context.Context, t guestdrop.Target, fn func(volumeguard.Identity, *volumeguard.PinnedRoot) error) error {
	if p == nil || p.app == nil || p.app.store == nil || p.open == nil || ctx.Err() != nil {
		return guestdrop.ErrUnavailable
	}
	a := p.app
	// Reject any hidden/malformed/traversal component even if called outside
	// Manager; reserved private storage and marker names cannot be selected.
	if _, e := guardedShareRelative(t.Directory); e != nil || t.Directory == "" {
		return guestdrop.ErrUnavailable
	}
	for _, part := range splitGuestPath(t.Directory) {
		if len(part) > 0 && part[0] == '.' && part != "." {
			return guestdrop.ErrUnavailable
		}
	}
	a.cfgMu.RLock()
	defer a.cfgMu.RUnlock()
	if p.lease != nil && len(a.cfg.Roots) != 1 {
		return guestdrop.ErrUnavailable
	}
	a.store.mu.Lock()
	defer a.store.mu.Unlock()
	var root *Root
	for i := range a.cfg.Roots {
		r := &a.cfg.Roots[i]
		if r.Name == t.Root {
			if root != nil {
				return guestdrop.ErrUnavailable
			}
			root = r
		}
	}
	if root == nil || root.ReadOnly || root.VolumeGuard == nil || root.VolumeGuard.Validate() != nil || root.Path != root.VolumeGuard.MountPoint {
		return guestdrop.ErrUnavailable
	}
	var owner *User
	for _, u := range a.store.users {
		if u != nil && u.Name == t.Creator {
			if owner != nil {
				return guestdrop.ErrUnavailable
			}
			owner = u
		}
	}
	if owner == nil || owner.Disabled || a.userPerm(owner, root.Name) != "rw" {
		return guestdrop.ErrUnavailable
	}
	identity := *root.VolumeGuard
	if p.lease != nil && p.lease(identity) != nil {
		return guestdrop.ErrUnavailable
	}
	pinned, e := p.open(identity)
	if e != nil || pinned == nil {
		return guestdrop.ErrUnavailable
	}
	defer pinned.Close()
	if !guardedStateIsolated(a.cfg, a.cfgPath, pinned) || ctx.Err() != nil {
		return guestdrop.ErrUnavailable
	}
	return fn(identity, pinned)
}
func splitGuestPath(s string) []string {
	var out []string
	start := 0
	for i := range s {
		if s[i] == '/' {
			out = append(out, s[start:i])
			start = i + 1
		}
	}
	return append(out, s[start:])
}

// Bind stores only a digest of configured UUID/marker/mount point, selected
// target, directory inode and generation, not raw marker or mount details in guest state.
// All legacy inode-only/unbound grants and changed/replaced targets are denied,
// including after restart. Normal reattachment of the identical volume and
// inode is allowed for NEW requests; an in-flight remount is never accepted.
func guestBinding(id volumeguard.Identity, t guestdrop.Target, stamp volumeguard.DirectoryStamp) string {
	data, _ := json.Marshal(struct {
		Identity                 volumeguard.Identity
		Root, Directory, Creator string
		Version                  string
		Stamp                    volumeguard.DirectoryStamp
	}{id, t.Root, t.Directory, t.Creator, "mounvix-guest-directory-generation-v2", stamp})
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
func (p *guardedGuestPolicy) BindTarget(ctx context.Context, t guestdrop.Target) (guestdrop.Target, error) {
	if t.VolumeBinding != "" {
		return guestdrop.Target{}, guestdrop.ErrUnavailable
	}
	var out guestdrop.Target
	e := p.withTarget(ctx, t, func(id volumeguard.Identity, pin *volumeguard.PinnedRoot) error {
		dir, e := pin.OpenDirectoryRoot(t.Directory)
		if e != nil {
			return guestdrop.ErrUnavailable
		}
		defer dir.Close()
		ino, e := pin.VerifyDirectoryStamp(t.Directory, dir)
		if e != nil {
			return guestdrop.ErrUnavailable
		}
		out = t
		out.VolumeBinding = guestBinding(id, t, ino)
		return nil
	})
	return out, e
}
func (p *guardedGuestPolicy) OpenDrop(ctx context.Context, t guestdrop.Target) (*os.Root, error) {
	if t.VolumeBinding == "" {
		return nil, guestdrop.ErrUnavailable
	}
	var dir *os.Root
	e := p.withTarget(ctx, t, func(id volumeguard.Identity, pin *volumeguard.PinnedRoot) error {
		d, e := pin.OpenDirectoryRoot(t.Directory)
		if e != nil {
			return guestdrop.ErrUnavailable
		}
		ino, e := pin.VerifyDirectoryStamp(t.Directory, d)
		if e != nil || guestBinding(id, t, ino) != t.VolumeBinding {
			d.Close()
			return guestdrop.ErrUnavailable
		}
		dir = d
		return nil
	})
	if e != nil && dir != nil {
		dir.Close()
		dir = nil
	}
	return dir, e
}
func (p *guardedGuestPolicy) WithWriteGrant(ctx context.Context, t guestdrop.Target, root *os.Root, publish func() error) error {
	if t.VolumeBinding == "" || root == nil || publish == nil {
		return guestdrop.ErrUnavailable
	}
	// Current identity is reopened before publication. This compares current
	// mount ID and exact directory inode to the descriptor used for reservation,
	// staging and final publication by Manager, never an ambient path fallback.
	return p.withTarget(ctx, t, func(id volumeguard.Identity, pin *volumeguard.PinnedRoot) error {
		ino, e := pin.VerifyDirectoryStamp(t.Directory, root)
		if e != nil || guestBinding(id, t, ino) != t.VolumeBinding || ctx.Err() != nil {
			return guestdrop.ErrUnavailable
		}
		// Manager checks actual FD statfs reserve before reservation and again
		// inside this ACL-locked callback immediately preceding no-replace linkat.
		if p.lease != nil && p.lease(id) != nil {
			return guestdrop.ErrUnavailable
		}
		if e = publish(); e != nil {
			return e
		}
		// External unmount can race any userspace check, but cannot redirect the
		// held fd. If identity changes after linkat, report uncertain publication,
		// never remove/refund or retry an already published object.
		if p.lease != nil && p.lease(id) != nil {
			return guestdrop.ErrCommitUncertain
		}
		fresh, e := p.open(id)
		if e != nil || fresh == nil {
			return guestdrop.ErrCommitUncertain
		}
		defer fresh.Close()
		ino, e = fresh.VerifyDirectoryStamp(t.Directory, root)
		if e != nil || guestBinding(id, t, ino) != t.VolumeBinding {
			return guestdrop.ErrCommitUncertain
		}
		return nil
	})
}
