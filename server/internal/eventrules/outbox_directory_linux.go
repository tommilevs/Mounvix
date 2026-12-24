//go:build linux

package eventrules

import (
	"os"
	"path/filepath"
	"syscall"
)

// VerifyLocalDirectory is a read-only identity check of the actual pinned
// private outbox directory against an explicitly configured local directory.
// It returns filesystem metadata only, never the checkpoint or a path. All
// later writes remain descriptor-relative even if the pathname is replaced.
func (o *Outbox) VerifyLocalDirectory(path string) (os.FileInfo, error) {
	if o == nil || !o.mu.TryLock() {
		return nil, ErrOutboxBusy
	}
	defer o.mu.Unlock()
	if o.closed || o.dir == nil || o.lock == nil || !privateFile(o.dir, true) || !privateFile(o.lock, false) {
		return nil, ErrOutboxClosed
	}
	abs, e := filepath.Abs(path)
	if e != nil || path == "" || abs != path {
		return nil, ErrInvalidState
	}
	actual, e := filepath.EvalSymlinks(path)
	if e != nil || actual != path {
		return nil, ErrInvalidState
	}
	fd, e := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if e != nil {
		return nil, ErrInvalidState
	}
	f := os.NewFile(uintptr(fd), "automation-expected-directory")
	defer f.Close()
	if !privateFile(f, true) {
		return nil, ErrInvalidState
	}
	want, e := f.Stat()
	if e != nil {
		return nil, ErrInvalidState
	}
	got, e := o.dir.Stat()
	if e != nil || !os.SameFile(want, got) {
		return nil, ErrInvalidState
	}
	// Replacement of the visible lock must never imply another writer is excluded.
	current, e := fdOpen(o.dir, "checkpoint.lock", syscall.O_RDONLY|syscall.O_NONBLOCK)
	if e != nil {
		return nil, ErrInvalidState
	}
	defer current.Close()
	li, e := current.Stat()
	if e != nil {
		return nil, ErrInvalidState
	}
	old, e := o.lock.Stat()
	if e != nil || !os.SameFile(li, old) {
		return nil, ErrInvalidState
	}
	var fs syscall.Statfs_t
	if syscall.Fstatfs(int(o.dir.Fd()), &fs) != nil {
		return nil, ErrInvalidState
	}
	switch uint32(fs.Type) {
	case 0xef53, 0x58465342, 0x9123683e, 0xf2f52010, 0x24051905:
	default:
		return nil, ErrInvalidState // not a verified local persistent FS
	}
	return got, nil
}
