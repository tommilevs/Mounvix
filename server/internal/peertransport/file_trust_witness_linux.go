//go:build linux

package peertransport

import (
	"os"
	"syscall"
)

func witnessRootID(root *os.Root) (WitnessRootIdentity, error) {
	if root == nil {
		return WitnessRootIdentity{}, ErrDurableTrustUncertain
	}
	f, e := root.Stat(".")
	if e != nil || !f.IsDir() || f.Mode().Perm() != 0700 {
		return WitnessRootIdentity{}, ErrDurableTrustUncertain
	}
	st, ok := f.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != uint32(os.Geteuid()) || st.Ino == 0 {
		return WitnessRootIdentity{}, ErrDurableTrustUncertain
	}
	return WitnessRootIdentity{uint64(st.Dev), uint64(st.Ino)}, nil
}
func openFileWitness(root *os.Root, name string, create bool) (*os.File, error) {
	if name != witnessStateName && name != witnessPendingName {
		return nil, ErrDurableTrustUncertain
	}
	d, e := root.Open(".")
	if e != nil {
		return nil, ErrDurableTrustUncertain
	}
	defer d.Close()
	before, e := d.Stat()
	if e != nil || !before.IsDir() || before.Mode().Perm() != 0700 {
		return nil, ErrDurableTrustUncertain
	}
	ds, ok := before.Sys().(*syscall.Stat_t)
	if !ok || ds.Uid != uint32(os.Geteuid()) {
		return nil, ErrDurableTrustUncertain
	}
	flags := syscall.O_RDONLY | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	if create {
		flags = syscall.O_RDWR | syscall.O_CREAT | syscall.O_EXCL | syscall.O_CLOEXEC | syscall.O_NOFOLLOW | syscall.O_NONBLOCK
	}
	fd, e := syscall.Openat(int(d.Fd()), name, flags, 0600)
	if e != nil {
		return nil, ErrDurableTrustUncertain
	}
	f := os.NewFile(uintptr(fd), name)
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
		f.Close()
		return nil, ErrDurableTrustUncertain
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Dev != ds.Dev || st.Uid != ds.Uid || st.Nlink != 1 {
		f.Close()
		return nil, ErrDurableTrustUncertain
	}
	current, e := root.Lstat(name)
	if e != nil || !os.SameFile(fi, current) {
		f.Close()
		return nil, ErrDurableTrustUncertain
	}
	return f, nil
}
