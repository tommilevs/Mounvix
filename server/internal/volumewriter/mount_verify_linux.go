//go:build linux

package volumewriter

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/sys/unix"
)

func privateOwner(st os.FileInfo, dir bool) bool {
	if st == nil {
		return false
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok || raw.Uid != uint32(os.Geteuid()) || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	if dir {
		return st.IsDir() && st.Mode().Perm() == 0700
	}
	return st.Mode().IsRegular() && st.Mode().Perm() == 0600 && raw.Nlink == 1
}
func durableLocalFS(v uint64) bool {
	switch uint32(v) {
	case 0xef53, 0x58465342, 0x9123683e, 0xf2f52010: // ext, XFS, BTRFS, F2FS
		return true
	}
	return false
}
func boundedRead(path string, max int) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, ErrUnavailable
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, int64(max+1)))
	if e != nil || len(b) > max {
		return nil, ErrUnavailable
	}
	return b, nil
}
func parseWriterMountID(b []byte) (uint64, error) {
	if len(b) == 0 || len(b) > 4096 {
		return 0, ErrUnavailable
	}
	var id uint64
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "mnt_id:") {
			continue
		}
		if id != 0 {
			return 0, ErrUnavailable
		}
		x := strings.TrimSpace(strings.TrimPrefix(line, "mnt_id:"))
		n, e := strconv.ParseUint(x, 10, 64)
		if e != nil || n == 0 || strconv.FormatUint(n, 10) != x {
			return 0, ErrUnavailable
		}
		id = n
	}
	if id == 0 {
		return 0, ErrUnavailable
	}
	return id, nil
}
func mountInstanceFromFD(f *os.File) (MountInstance, error) {
	if f == nil {
		return MountInstance{}, ErrUnavailable
	}
	st, e := f.Stat()
	if e != nil || !st.IsDir() {
		return MountInstance{}, ErrUnavailable
	}
	raw, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return MountInstance{}, ErrUnavailable
	}
	b, e := boundedRead(fmt.Sprintf("/proc/self/fdinfo/%d", f.Fd()), 4096)
	if e != nil {
		return MountInstance{}, e
	}
	mid, e := parseWriterMountID(b)
	if e != nil {
		return MountInstance{}, e
	}
	ns, e := os.Stat("/proc/self/ns/mnt")
	if e != nil {
		return MountInstance{}, ErrUnavailable
	}
	nr, ok := ns.Sys().(*syscall.Stat_t)
	if !ok {
		return MountInstance{}, ErrUnavailable
	}
	boot, e := boundedRead("/proc/sys/kernel/random/boot_id", 64)
	if e != nil {
		return MountInstance{}, e
	}
	m := MountInstance{BootID: strings.TrimSuffix(string(boot), "\n"), NamespaceID: uint64(nr.Ino), MountID: mid, Major: unix.Major(uint64(raw.Dev)), Minor: unix.Minor(uint64(raw.Dev))}
	if !m.valid() {
		return MountInstance{}, ErrUnavailable
	}
	return m, nil
}

type realMountPin struct {
	root      *volumeguard.PinnedRoot
	directory *os.File
	identity  volumeguard.Identity
	instance  MountInstance
}

// Actual identity proof uses volumeguard.Open: exact ext4 mount, raw block
// UUID, pinned marker and namespace-aware mountinfo validation. The extra
// pinned root fd exposes the kernel mount ID/device, not a path inference.
// The off-volume state directory is checked by filesystem device identity.
func openRealMount(id volumeguard.Identity, off os.FileInfo) (mountPin, error) {
	root, e := volumeguard.Open(id)
	if e != nil {
		return nil, ErrUnavailable
	}
	if off == nil || root.SharesFilesystem(off) {
		root.Close()
		return nil, ErrUnavailable
	}
	dir, e := root.OpenFile(".", os.O_RDONLY, 0)
	if e != nil {
		root.Close()
		return nil, ErrUnavailable
	}
	instance, e := mountInstanceFromFD(dir)
	if e != nil || root.VerifyMarker() != nil {
		dir.Close()
		root.Close()
		return nil, ErrUnavailable
	}
	return &realMountPin{root, dir, id, instance}, nil
}
func (p *realMountPin) Instance() MountInstance { return p.instance }
func (p *realMountPin) Verify(id volumeguard.Identity, off os.FileInfo) error {
	if p == nil || p.root == nil || p.directory == nil || id != p.identity || off == nil || p.root.SharesFilesystem(off) || p.root.VerifyMarker() != nil {
		return ErrUnavailable
	}
	original, e := mountInstanceFromFD(p.directory)
	if e != nil || original != p.instance {
		return ErrUnavailable
	}
	fresh, e := openRealMount(id, off)
	if e != nil {
		return ErrUnavailable
	}
	defer fresh.Close()
	if fresh.Instance() != p.instance {
		return ErrUnavailable
	}
	return nil
}
func (p *realMountPin) Close() error {
	if p == nil {
		return nil
	}
	if p.directory != nil {
		_ = p.directory.Close()
		p.directory = nil
	}
	if p.root != nil {
		e := p.root.Close()
		p.root = nil
		return e
	}
	return nil
}
