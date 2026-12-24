//go:build linux

package volumeguard

import (
	"fmt"
	"os"
	"runtime"
)

// OpenArchiveRoot creates an os.Root from the exact already-verified volume
// descriptor. Neither the source mount pathname nor caller-provided names
// are reopened; verify the returned root's inode and mount ID.
func (p *PinnedRoot) OpenArchiveRoot() (*os.Root, error) {
	if p == nil || p.VerifyMarker() != nil {
		return nil, ErrUnavailable
	}
	dir, e := p.OpenFile(".", os.O_RDONLY, 0)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer dir.Close()
	before, e := dir.Stat()
	if e != nil || !before.IsDir() || !p.sameMount(dir, before) {
		return nil, ErrUnavailable
	}
	root, e := os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", dir.Fd()))
	runtime.KeepAlive(dir)
	if e != nil {
		return nil, ErrUnavailable
	}
	probe, e := root.Open(".")
	if e != nil {
		root.Close()
		return nil, ErrUnavailable
	}
	defer probe.Close()
	after, e := probe.Stat()
	if e != nil || !after.IsDir() || !os.SameFile(before, after) || !p.sameMount(probe, after) || p.VerifyMarker() != nil {
		root.Close()
		return nil, ErrUnavailable
	}
	return root, nil
}
