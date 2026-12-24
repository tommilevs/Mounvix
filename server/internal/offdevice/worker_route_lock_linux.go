//go:build linux

package offdevice

import (
	"os"
	"syscall"
)

const workerRouteLock = ".offdevice-route.lock"

func lockWorkerRoute(root *os.Root) (*os.File, error) {
	d, e := root.Open(".")
	if e != nil {
		return nil, ErrUnavailable
	}
	defer d.Close()
	before, e := d.Stat()
	if e != nil || !before.IsDir() || before.Mode().Perm()&0077 != 0 {
		return nil, ErrUnavailable
	}
	ds, ok := before.Sys().(*syscall.Stat_t)
	if !ok || ds.Uid != uint32(os.Geteuid()) {
		return nil, ErrUnavailable
	}
	fd, e := syscall.Openat(int(d.Fd()), workerRouteLock, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if e != nil {
		return nil, ErrUnavailable
	}
	f := os.NewFile(uintptr(fd), workerRouteLock)
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		f.Close()
		return nil, ErrUnavailable
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Dev != ds.Dev || st.Uid != ds.Uid || st.Nlink != 1 {
		f.Close()
		return nil, ErrUnavailable
	}
	if e = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, ErrBusy
	}
	current, e := root.Lstat(workerRouteLock)
	if e != nil || !os.SameFile(fi, current) {
		f.Close()
		return nil, ErrUnavailable
	}
	return f, nil
}
