//go:build linux && (amd64 || arm64)

package fileversions

import (
	"os"
	"syscall"
)

func fileStamp(info os.FileInfo) (objectStamp, error) {
	if info == nil || !info.Mode().IsRegular() {
		return objectStamp{}, ErrUnavailable
	}
	x, ok := info.Sys().(*syscall.Stat_t)
	if !ok || x.Ino == 0 || info.Size() < 0 {
		return objectStamp{}, ErrUnavailable
	}
	return objectStamp{Inode: uint64(x.Ino), Links: uint64(x.Nlink), UID: x.Uid, GID: x.Gid, Mode: uint32(info.Mode().Perm()), Size: info.Size(), MtimeNS: info.ModTime().UnixNano(), CtimeNS: x.Ctim.Sec*1e9 + x.Ctim.Nsec}, nil
}
