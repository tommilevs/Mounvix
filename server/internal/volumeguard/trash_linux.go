//go:build linux

package volumeguard

import (
	"errors"
	"golang.org/x/sys/unix"
	"os"
	"path"
	"strconv"
	"strings"
	"syscall"
)

const trashStage = ".mounvix-trash"

// TrashRoot is a narrow private capability. The stage directory is anchored
// independently and private names are rejected by normal volume traversal.
// Public file operations are read-only; the trash store uses checked directory
// FDs and renameat2(RENAME_NOREPLACE) for its only user-file mutation.
var ErrTrashStageCleanupUncertain = errors.New("trash stage cleanup uncertain")

func trashInitClose(e, cleanup error) error {
	if cleanup != nil {
		return errors.Join(e, ErrTrashStageCleanupUncertain)
	}
	return e
}
func trashPrivateEntryOK(info os.FileInfo, leaf string) bool {
	if info == nil {
		return false
	}
	if leaf == "payload" {
		return info.Mode().IsRegular()
	}
	if info.Mode().Perm()&0077 != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint32(os.Geteuid()) != st.Uid {
		return false
	}
	return info.IsDir() || info.Mode().IsRegular() && st.Nlink == 1
}

type TrashRoot struct {
	volume    *PinnedRoot
	stage     *os.File
	stageInfo os.FileInfo
	verify    func() error
}

// VerifyTrashAttached verifies the original mount instance still occupies the
// exact enrolled mountpoint. Production must establish the UUID first by Open;
// never use a fixture PinDirectory or ambient os.Root as identity proof.
func (p *PinnedRoot) VerifyTrashAttached(id Identity) error {
	if !id.valid() || p.VerifyMarker() != nil || id.Marker != p.markerValue {
		return ErrUnavailable
	}
	m, e := currentMount(id.MountPoint)
	if e != nil || m.id != strconv.FormatUint(p.mountID, 10) {
		return ErrUnavailable
	}
	return nil
}
func OpenTrashRoot(p *PinnedRoot, verify func() error) (*TrashRoot, error) {
	if p == nil || verify == nil || verify() != nil || p.VerifyMarker() != nil {
		return nil, ErrUnavailable
	}
	e := unix.Mkdirat(int(p.dir.Fd()), trashStage, 0700)
	if e != nil && !errors.Is(e, os.ErrExist) {
		return nil, e
	}
	created := e == nil
	f, e := openPathAt(p.dir, trashStage)
	if e != nil {
		return nil, ErrUnavailable
	}
	st, e := p.acceptable(f)
	if e != nil || !st.IsDir() || !trashPrivateEntryOK(st, ".") {
		return nil, trashInitClose(ErrUnavailable, f.Close())
	}
	u := &TrashRoot{p, f, st, verify}
	if e = u.Verify(); e != nil {
		return nil, trashInitClose(e, u.Close())
	}
	if created {
		d, e := reopenDescriptor(p.dir, os.O_RDONLY, 0)
		if e != nil {
			return nil, trashInitClose(e, u.Close())
		}
		e = d.Sync()
		if ce := d.Close(); ce != nil {
			e = errors.Join(e, ErrTrashStageCleanupUncertain)
		}
		if e != nil {
			return nil, trashInitClose(e, u.Close())
		}
	}
	return u, nil
}
func (u *TrashRoot) Close() error {
	if u == nil || u.stage == nil {
		return nil
	}
	e := u.stage.Close()
	u.stage = nil
	return e
}
func (u *TrashRoot) Verify() error {
	if u == nil || u.stage == nil || u.volume.VerifyMarker() != nil {
		return ErrUnavailable
	}
	if e := u.verify(); e != nil {
		return ErrUnavailable
	}
	st, e := u.volume.acceptable(u.stage)
	if e != nil || !st.IsDir() || !trashPrivateEntryOK(st, ".") || !os.SameFile(st, u.stageInfo) {
		return ErrUnavailable
	}
	f, e := openPathAt(u.volume.dir, trashStage)
	if e != nil {
		return ErrUnavailable
	}
	defer f.Close()
	now, e := u.volume.acceptable(f)
	if e != nil || !os.SameFile(now, st) {
		return ErrUnavailable
	}
	return nil
}
func (u *TrashRoot) FreeAtLeast(bytes uint64) error {
	if e := u.Verify(); e != nil {
		return e
	}
	var fs unix.Statfs_t
	if e := unix.Fstatfs(int(u.stage.Fd()), &fs); e != nil || fs.Bsize <= 0 {
		return ErrUnavailable
	}
	b := uint64(fs.Bsize)
	n := bytes / b
	if bytes%b != 0 {
		n++
	}
	if fs.Bavail < n {
		return os.ErrPermission
	}
	return nil
}
func trashID(s string) bool {
	if len(s) != 32 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
func trashParts(name string) ([]string, error) {
	if path.Clean(name) != name || strings.ContainsAny(name, "\\\x00") {
		return nil, os.ErrPermission
	}
	v := strings.Split(name, "/")
	if v[0] != trashStage || len(v) > 3 {
		return nil, os.ErrPermission
	}
	if len(v) > 1 && !trashID(v[1]) {
		return nil, os.ErrPermission
	}
	if len(v) > 2 && v[2] != "record.json" && v[2] != "record.next" && v[2] != "payload" {
		return nil, os.ErrPermission
	}
	return v, nil
}
func trashPublicLeaf(name string) bool {
	return safeLeaf(name) && !strings.HasPrefix(name, ".mounvix-") && len(name) <= 255
}
func (u *TrashRoot) parent(name string) (*os.File, string, error) {
	v, e := trashParts(name)
	if e != nil {
		return nil, "", e
	}
	if e = u.Verify(); e != nil {
		return nil, "", e
	}
	p, e := openPathAt(u.stage, ".")
	if e != nil {
		return nil, "", e
	}
	if len(v) == 1 {
		return p, ".", nil
	}
	if len(v) == 2 {
		return p, v[1], nil
	}
	d, st, e := u.volume.inspect(p, v[1])
	p.Close()
	if e != nil {
		return nil, "", e
	}
	if !st.IsDir() || !trashPrivateEntryOK(st, ".") {
		d.Close()
		return nil, "", ErrUnavailable
	}
	return d, v[2], nil
}
func (u *TrashRoot) Lstat(name string) (os.FileInfo, error) {
	if name == MarkerName || name == "." || trashPublicLeaf(name) {
		if e := u.Verify(); e != nil {
			return nil, e
		}
	}
	if name == MarkerName {
		return u.volume.marker.Stat()
	} // exact marker, no contents or writes
	if name == "." || trashPublicLeaf(name) {
		return u.volume.Stat(name)
	}
	p, l, e := u.parent(name)
	if e != nil {
		return nil, e
	}
	defer p.Close()
	f, st, e := u.volume.inspect(p, l)
	if e != nil {
		return nil, e
	}
	f.Close()
	if !trashPrivateEntryOK(st, l) {
		return nil, ErrUnavailable
	}
	return st, nil
}
func (u *TrashRoot) Stat(name string) (os.FileInfo, error) { return u.Lstat(name) }
func (u *TrashRoot) Open(name string) (*os.File, error)    { return u.OpenFile(name, os.O_RDONLY, 0) }
func (u *TrashRoot) OpenFile(name string, flags int, perm os.FileMode) (*os.File, error) {
	// R8 passes NOFOLLOW for the original file. The volume guard has already
	// pinned and verified the source inode; do not apply NOFOLLOW to kernel
	// /proc/self/fd descriptor symlinks.
	readOnly := flags&^(unix.O_NOFOLLOW|unix.O_NONBLOCK) == os.O_RDONLY
	if name == "." || trashPublicLeaf(name) {
		if e := u.Verify(); e != nil {
			return nil, e
		}
		if !readOnly {
			return nil, os.ErrPermission
		}
		return u.volume.OpenFile(name, os.O_RDONLY, 0)
	}
	p, l, e := u.parent(name)
	if e != nil {
		return nil, e
	}
	defer p.Close()
	if readOnly {
		pin, info, e := u.volume.inspect(p, l)
		if e != nil {
			return nil, e
		}
		defer pin.Close()
		if !trashPrivateEntryOK(info, l) {
			return nil, ErrUnavailable
		}
		f, e := reopenDescriptor(pin, os.O_RDONLY, 0)
		if e != nil {
			return nil, e
		}
		st, e := u.volume.acceptable(f)
		if e != nil || !os.SameFile(info, st) {
			f.Close()
			return nil, ErrUnavailable
		}
		return f, nil
	}
	// No write into payload or existing file; only exclusive 0600 record.next.
	if l != "record.next" || flags != (os.O_CREATE|os.O_EXCL|os.O_WRONLY) || perm.Perm() != 0600 {
		return nil, os.ErrPermission
	}
	fd, e := unix.Openat(int(p.Fd()), l, flags|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), l)
	st, e := u.volume.acceptable(f)
	if e != nil || !st.Mode().IsRegular() || !trashPrivateEntryOK(st, l) {
		f.Close()
		return nil, ErrUnavailable
	}
	return f, nil
}
func (u *TrashRoot) Mkdir(name string, perm os.FileMode) error {
	if name == trashStage {
		if e := u.Verify(); e != nil {
			return e
		}
		return os.ErrExist
	}
	v, e := trashParts(name)
	if e != nil || len(v) != 2 || perm.Perm() != 0700 {
		return os.ErrPermission
	}
	p, l, e := u.parent(name)
	if e != nil {
		return e
	}
	defer p.Close()
	return unix.Mkdirat(int(p.Fd()), l, 0700)
}
func (u *TrashRoot) Remove(name string) error {
	v, e := trashParts(name)
	if e != nil || len(v) != 3 || v[2] != "record.next" {
		return os.ErrPermission
	}
	p, l, e := u.parent(name)
	if e != nil {
		return e
	}
	defer p.Close()
	f, st, e := u.volume.inspect(p, l)
	if e != nil {
		return e
	}
	defer f.Close()
	if !st.Mode().IsRegular() || !trashPrivateEntryOK(st, l) {
		return ErrUnavailable
	}
	return unix.Unlinkat(int(p.Fd()), l, 0)
}
func (u *TrashRoot) Rename(oldName, newName string) error {
	a, e := trashParts(oldName)
	if e != nil || len(a) != 3 || a[2] != "record.next" {
		return os.ErrPermission
	}
	b, e := trashParts(newName)
	if e != nil || len(b) != 3 || b[1] != a[1] || b[2] != "record.json" {
		return os.ErrPermission
	}
	p, l, e := u.parent(oldName)
	if e != nil {
		return e
	}
	defer p.Close()
	f, st, e := u.volume.inspect(p, l)
	if e != nil {
		return e
	}
	defer f.Close()
	if !st.Mode().IsRegular() || !trashPrivateEntryOK(st, l) {
		return ErrUnavailable
	}
	q, info, e := u.volume.inspect(p, b[2])
	if e == nil {
		q.Close()
		if !info.Mode().IsRegular() || !trashPrivateEntryOK(info, b[2]) {
			return ErrUnavailable
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return unix.Renameat(int(p.Fd()), l, int(p.Fd()), b[2])
}
