//go:build linux

package volumeguard

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
)

// OpenDirectoryRoot pins one guarded existing directory, without following
// symlinks or crossing mounts. It derives os.Root from the kernel descriptor,
// never the ambient mount or directory pathname. This is for consumers which
// operate on "." and then use descriptor-relative single-leaf primitives;
// it is not approval for arbitrary traversal via os.Root.
func (p *PinnedRoot) OpenDirectoryRoot(name string) (*os.Root, error) {
	f, e := p.OpenFile(name, os.O_RDONLY, 0)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer f.Close()
	info, e := f.Stat()
	if e != nil || !info.IsDir() || !p.sameMount(f, info) {
		return nil, ErrUnavailable
	}
	root, e := os.OpenRoot(fmt.Sprintf("/proc/self/fd/%d", f.Fd()))
	runtime.KeepAlive(f)
	if e != nil {
		return nil, ErrUnavailable
	}
	if _, e = p.VerifyDirectoryRoot(name, root); e != nil {
		root.Close()
		return nil, ErrUnavailable
	}
	return root, nil
}

// VerifyDirectoryRoot checks current nofollow directory and exact mount ID,
// dev/inode against an already owned root, returning its inode for the durable
// configured-volume/directory binding. It must be invoked on a freshly Open'ed
// PinnedRoot by publication policy; a detached mount's own marker alone cannot
// prove that it is still mounted at the configured path.
func (p *PinnedRoot) VerifyDirectoryRoot(name string, root *os.Root) (uint64, error) {
	if root == nil {
		return 0, ErrUnavailable
	}
	current, e := p.OpenFile(name, os.O_RDONLY, 0)
	if e != nil {
		return 0, ErrUnavailable
	}
	defer current.Close()
	pinned, e := root.Open(".")
	if e != nil {
		return 0, ErrUnavailable
	}
	defer pinned.Close()
	ci, e := current.Stat()
	if e != nil {
		return 0, ErrUnavailable
	}
	pi, e := pinned.Stat()
	if e != nil || !ci.IsDir() || !pi.IsDir() || !p.sameMount(current, ci) || !p.sameMount(pinned, pi) || !os.SameFile(ci, pi) || p.VerifyMarker() != nil {
		return 0, ErrUnavailable
	}
	st, ok := pi.Sys().(*syscall.Stat_t)
	if !ok || st.Ino == 0 {
		return 0, ErrUnavailable
	}
	return uint64(st.Ino), nil
}
