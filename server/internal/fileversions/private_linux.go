//go:build linux

package fileversions

import (
	"golang.org/x/sys/unix"
	"os"
	"syscall"
)

func privateState(st os.FileInfo, dir bool) bool {
	if st == nil || st.Mode().Perm()&0077 != 0 {
		return false
	}
	x, ok := st.Sys().(*syscall.Stat_t)
	if !ok || x.Uid != uint32(os.Geteuid()) {
		return false
	}
	if dir {
		return st.IsDir()
	}
	return st.Mode().IsRegular() && x.Nlink == 1
}
func lockDirectory(f *os.File) error { return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB) }
