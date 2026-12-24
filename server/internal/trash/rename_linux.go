//go:build linux && (amd64 || arm64)

package trash

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func platformSupported() bool { return true }
func readFlags() int          { return os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW }

func getIdentity(info os.FileInfo) (identity, error) {
	if info == nil {
		return identity{}, ErrUnavailable
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return identity{}, ErrUnavailable
	}
	return identity{Dev: uint64(st.Dev), Ino: uint64(st.Ino), Links: uint64(st.Nlink), UID: st.Uid, GID: st.Gid}, nil
}

// Linux UAPI renameat2 numbers: x86 syscall_64.tbl (316), asm-generic
// unistd.h / Go arm64 SYS_RENAMEAT2 (276). Deliberately fail closed on other
// architectures. No fallback to replacing rename, hardlink or copy.
// https://github.com/torvalds/linux/blob/master/arch/x86/entry/syscalls/syscall_64.tbl
// https://github.com/torvalds/linux/blob/master/include/uapi/asm-generic/unistd.h
func renameNoReplace(from *os.File, old string, to *os.File, new string) error {
	p, e := syscall.BytePtrFromString(old)
	if e != nil {
		return ErrInvalid
	}
	q, e := syscall.BytePtrFromString(new)
	if e != nil {
		return ErrInvalid
	}
	var nr uintptr
	switch runtime.GOARCH {
	case "amd64":
		nr = 316
	case "arm64":
		nr = 276
	default:
		return ErrUnavailable
	}
	const renameNoreplace = 1
	_, _, errno := syscall.Syscall6(nr, from.Fd(), uintptr(unsafe.Pointer(p)), to.Fd(), uintptr(unsafe.Pointer(q)), renameNoreplace, 0)
	runtime.KeepAlive(from)
	runtime.KeepAlive(to)
	runtime.KeepAlive(p)
	runtime.KeepAlive(q)
	if errno == 0 {
		return nil
	}
	if errors.Is(errno, syscall.EEXIST) || errors.Is(errno, syscall.ENOTEMPTY) {
		return ErrCollision
	}
	if errors.Is(errno, syscall.ENOSYS) || errors.Is(errno, syscall.EINVAL) || errors.Is(errno, syscall.EOPNOTSUPP) || errors.Is(errno, syscall.EXDEV) {
		return ErrUnavailable
	}
	if errors.Is(errno, syscall.ENOENT) {
		return ErrNotFound
	}
	return ErrUnavailable
}
