//go:build linux

package volumeguard

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
)

const peerStageName = ".mounvix-peer-staging"

// OpenPeerStagingRoot is a dedicated trusted-policy-only exception for the
// preprovisioned private peer transfer directory. Normal paths must already
// deny this reserved entry; otherwise it fails closed. Never creates or
// adopts a directory, follows a symlink, or crosses mount boundaries.
func (p *PinnedRoot) OpenPeerStagingRoot() (*os.Root, error) {
	f, e := p.peerStage()
	if e != nil {
		return nil, e
	}
	defer f.Close()
	r, e := os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	runtime.KeepAlive(f)
	if e != nil {
		return nil, ErrUnavailable
	}
	if _, e = p.VerifyPeerStagingRoot(r); e != nil {
		r.Close()
		return nil, ErrUnavailable
	}
	return r, nil
}
func (p *PinnedRoot) peerStage() (*os.File, error) {
	if safeLeaf(peerStageName) || p.VerifyMarker() != nil {
		return nil, ErrUnavailable
	}
	f, e := openPathAt(p.dir, peerStageName)
	if e != nil {
		return nil, ErrUnavailable
	}
	if _, e = p.privatePeerDirectory(f); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}
func (p *PinnedRoot) privatePeerDirectory(f *os.File) (os.FileInfo, error) {
	info, e := p.acceptable(f)
	if e != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		return nil, ErrUnavailable
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Ino == 0 {
		return nil, ErrUnavailable
	}
	return info, nil
}
func (p *PinnedRoot) VerifyPeerStagingRoot(r *os.Root) (uint64, error) {
	if r == nil {
		return 0, ErrUnavailable
	}
	current, e := p.peerStage()
	if e != nil {
		return 0, e
	}
	defer current.Close()
	pinned, e := r.Open(".")
	if e != nil {
		return 0, ErrUnavailable
	}
	defer pinned.Close()
	ci, e := p.privatePeerDirectory(current)
	if e != nil {
		return 0, e
	}
	pi, e := p.privatePeerDirectory(pinned)
	if e != nil || !os.SameFile(ci, pi) || p.VerifyMarker() != nil {
		return 0, ErrUnavailable
	}
	return uint64(pi.Sys().(*syscall.Stat_t).Ino), nil
}
