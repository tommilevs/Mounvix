//go:build linux && (amd64 || arm64)

package peertransfer

import (
	"errors"
	"os"
	"runtime"
	"syscall"
	"unsafe"
)

func verifyDirectories(stage, final *os.File) error {
	a, e := stage.Stat()
	if e != nil {
		return ErrUnavailable
	}
	b, e := final.Stat()
	if e != nil {
		return ErrUnavailable
	}
	if !a.IsDir() || !b.IsDir() || a.Mode().Perm() != 0700 || os.SameFile(a, b) {
		return ErrUnavailable
	}
	sa, oka := a.Sys().(*syscall.Stat_t)
	sb, okb := b.Sys().(*syscall.Stat_t)
	if !oka || !okb || sa.Dev != sb.Dev || sa.Uid != uint32(os.Geteuid()) {
		return ErrUnavailable
	}
	return nil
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

// RENAME_NOREPLACE is the Linux atomic non-overwrite primitive for directory
// publication. No check-then-Rename, copy, link symlink or ambient fallback.
func renameNoReplace(stage *os.File, stageName string, final *os.File, name string) error {
	from, e := syscall.BytePtrFromString(stageName)
	if e != nil {
		return ErrInvalid
	}
	to, e := syscall.BytePtrFromString(name)
	if e != nil {
		return ErrInvalid
	}
	const renameNoreplace = 1
	_, _, errno := syscall.Syscall6(sysRenameat2, stage.Fd(), uintptr(unsafe.Pointer(from)), final.Fd(), uintptr(unsafe.Pointer(to)), renameNoreplace, 0)
	runtime.KeepAlive(stage)
	runtime.KeepAlive(final)
	if errno == 0 {
		return nil
	}
	if errors.Is(errno, syscall.EEXIST) || errors.Is(errno, syscall.ENOTEMPTY) {
		return ErrCollision
	}
	return ErrUnavailable
}
