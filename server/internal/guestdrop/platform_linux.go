//go:build linux

package guestdrop

import (
	"errors"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"unsafe"
)

func lockState(root *os.Root) (*os.File, error) {
	f, e := root.OpenFile(".lock", os.O_RDWR|os.O_CREATE, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, e
	}
	return f, nil
}

// Use an unnamed inode on the exact pinned local filesystem. Linux O_TMPFILE
// on ext4 avoids visible partial files, symlink/name swaps and crash leftovers.
// Unsupported filesystems/kernels fail closed; no named or ambient fallback.
func anonymousFile(dir *os.File) (*os.File, error) {
	const oTmpfile = 0x400000 // __O_TMPFILE, combined with architecture O_DIRECTORY
	fd, e := syscall.Openat(int(dir.Fd()), ".", syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_DIRECTORY|oTmpfile, 0600)
	if e != nil {
		return nil, e
	}
	return os.NewFile(uintptr(fd), "anonymous-drop-stage"), nil
}

// Linux linkat follows only the procfs reference to the already-open inode.
// The target leaf is relative to the pinned directory fd. Link is atomic and
// fails on every existing destination (including dangling symlinks). It does
// not require CAP_DAC_READ_SEARCH; procfs must be available.
func publishFile(f, dir *os.File, leaf string) error {
	old, e := syscall.BytePtrFromString("/proc/self/fd/" + strconv.FormatUint(uint64(f.Fd()), 10))
	if e != nil {
		return ErrUnavailable
	}
	dest, e := syscall.BytePtrFromString(leaf)
	if e != nil {
		return ErrInvalid
	}
	atFDCWD := -100
	const atSymlinkFollow = 0x400
	_, _, errno := syscall.Syscall6(syscall.SYS_LINKAT, uintptr(atFDCWD), uintptr(unsafe.Pointer(old)), dir.Fd(), uintptr(unsafe.Pointer(dest)), atSymlinkFollow, 0)
	runtime.KeepAlive(f)
	runtime.KeepAlive(dir)
	if errno == 0 {
		return nil
	}
	if errors.Is(errno, syscall.EEXIST) {
		return ErrCollision
	}
	return ErrUnavailable
}

func freeBytes(dir *os.File) (uint64, error) {
	var s syscall.Statfs_t
	if e := syscall.Fstatfs(int(dir.Fd()), &s); e != nil {
		return 0, e
	}
	if s.Bsize <= 0 {
		return 0, ErrSpace
	}
	b, size := uint64(s.Bavail), uint64(s.Bsize)
	if b > ^uint64(0)/size {
		return ^uint64(0), nil
	}
	return b * size, nil
}
