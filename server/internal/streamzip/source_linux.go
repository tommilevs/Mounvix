//go:build linux

package streamzip

import (
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"syscall"
)

const platformSupported = true

// O_PATH exists on supported Linux kernels since 2.6.39. Go's syscall
// constant is missing on some architectures; Linux UAPI uses 0x200000
// for the release architectures. This metadata-only descriptor does not
// activate a device or block on a FIFO, even if a pathname races.
const linuxOPath = 0x200000

func identity(f *os.File, info fs.FileInfo) (sourceIdentity, error) {
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return sourceIdentity{}, ErrUnsupported
	}
	fdinfo, err := os.Open("/proc/self/fdinfo/" + strconv.FormatUint(uint64(f.Fd()), 10))
	if err != nil {
		return sourceIdentity{}, ErrUnsupported
	}
	defer fdinfo.Close()
	b, err := io.ReadAll(io.LimitReader(fdinfo, 4097))
	if err != nil || len(b) > 4096 {
		return sourceIdentity{}, ErrUnsupported
	}
	var mount uint64
	found := false
	for _, line := range strings.Split(string(b), "\n") {
		key, value, ok := strings.Cut(line, ":")
		if !ok || key != "mnt_id" {
			continue
		}
		if found {
			return sourceIdentity{}, ErrUnsupported
		}
		mount, err = strconv.ParseUint(strings.TrimSpace(value), 10, 64)
		if err != nil || mount == 0 {
			return sourceIdentity{}, ErrUnsupported
		}
		found = true
	}
	// No fallback to device-only checks: same-device bind mounts can escape
	// a root. Older kernels without mnt_id must fail closed.
	if !found {
		return sourceIdentity{}, ErrUnsupported
	}
	return sourceIdentity{device: uint64(st.Dev), mount: mount}, nil
}

// openChild anchors lookup to a pinned parent descriptor. O_PATH,
// O_NOFOLLOW returns a metadata descriptor for the final object itself,
// even if it is a link or special file. Validate type, mount and ACL before
// reopening exactly this inode via procfs (never the ambient pathname).
func openChild(parent *os.File, part, relative string, want sourceIdentity, authorize Authorize) (*os.File, fs.FileInfo, error) {
	if !safePart(part) {
		return nil, nil, ErrUnsafe
	}
	fd, err := syscall.Openat(int(parent.Fd()), part, linuxOPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, nil, ErrSource
	}
	pinned := os.NewFile(uintptr(fd), "archive metadata")
	if pinned == nil {
		syscall.Close(fd)
		return nil, nil, ErrSource
	}
	defer pinned.Close()
	before, err := pinned.Stat()
	if err != nil {
		return nil, nil, ErrSource
	}
	if !before.IsDir() && !before.Mode().IsRegular() {
		return nil, nil, ErrUnsafe
	}
	id, err := identity(pinned, before)
	if err != nil {
		return nil, nil, err
	}
	if id != want {
		return nil, nil, ErrUnsafe
	}
	if err = authorize(relative, before); err != nil {
		return nil, nil, err
	}
	flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NONBLOCK
	if before.IsDir() {
		flags |= syscall.O_DIRECTORY
	}
	realfd, err := syscall.Open("/proc/self/fd/"+strconv.Itoa(fd), flags, 0)
	if err != nil {
		return nil, nil, ErrSource
	}
	f := os.NewFile(uintptr(realfd), "archive source")
	if f == nil {
		syscall.Close(realfd)
		return nil, nil, ErrSource
	}
	info, err := f.Stat()
	if err != nil || !os.SameFile(before, info) || (!info.IsDir() && !info.Mode().IsRegular()) {
		f.Close()
		return nil, nil, ErrUnsafe
	}
	id, err = identity(f, info)
	if err != nil || id != want {
		f.Close()
		if err != nil {
			return nil, nil, err
		}
		return nil, nil, ErrUnsafe
	}
	return f, info, nil
}
