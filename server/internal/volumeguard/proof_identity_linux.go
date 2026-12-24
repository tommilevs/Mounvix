//go:build linux

package volumeguard

import (
	"os"
	"strconv"
	"syscall"
)

// VerifiedMountInstance identifies the exact pinned mount, not merely its
// filesystem/inode. A detached descriptor keeps its old mount ID; callers
// compare to a freshly opened configured volume before certifying evidence.
func (p *PinnedRoot) VerifiedMountInstance() (uint64, error) {
	if p == nil || p.VerifyMarker() != nil {
		return 0, ErrUnavailable
	}
	st, e := p.dir.Stat()
	if e != nil || !p.sameMount(p.dir, st) || p.mountID == 0 {
		return 0, ErrUnavailable
	}
	return p.mountID, nil
}

// VerifyCurrentMount checks that the held verified instance is still at the
// exact configured mountpoint. It cannot redirect a held descriptor.
func (p *PinnedRoot) VerifyCurrentMount(id Identity) error {
	if !id.valid() || p == nil || p.markerValue != id.Marker {
		return ErrUnavailable
	}
	pinned, e := p.VerifiedMountInstance()
	if e != nil {
		return ErrUnavailable
	}
	m, e := currentMount(id.MountPoint)
	if e != nil || m.id != strconv.FormatUint(pinned, 10) {
		return ErrUnavailable
	}
	return nil
}

// SameProofMetadata includes kernel change time, not just user-restorable
// mtime and size. Unsupported inode metadata fails closed.
func SameProofMetadata(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Mode() != b.Mode() || a.Size() != b.Size() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Ctim.Sec == y.Ctim.Sec && x.Ctim.Nsec == y.Ctim.Nsec
}
