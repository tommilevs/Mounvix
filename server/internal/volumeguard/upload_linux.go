//go:build linux

package volumeguard

import (
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
	"syscall"
)

// UploadRoot is a narrow private capability. The stage directory is pinned
// separately, hidden from normal PinnedRoot public traversal, and verified
// on every operation. Only private upload metadata/data can be modified;
// the sole public mutation is a no-replace link of the verified data inode.
// Caller owns the volume and must close UploadRoot before closing it.
var ErrUploadStageCleanupUncertain = errors.New("upload stage cleanup uncertain")

func uploadInitClose(e error, closeErr error) error {
	if closeErr != nil {
		return errors.Join(e, ErrUploadStageCleanupUncertain)
	}
	return e
}

type UploadRoot struct {
	volume    *PinnedRoot
	stage     *os.File
	stageInfo os.FileInfo
	verify    func() error
}

// VerifyAttached compares the live exact mountpoint to the pinned descriptor.
// An unmounted/replaced volume never silently writes into the fallback root.
// Data operations themselves always use descriptors, not this ambient path.
func (p *PinnedRoot) VerifyAttached(id Identity) error {
	if !id.valid() || p.VerifyMarker() != nil || id.Marker != p.markerValue {
		return ErrUnavailable
	}
	m, e := currentMount(id.MountPoint)
	if e != nil || m.id != strconv.FormatUint(p.mountID, 10) {
		return ErrUnavailable
	}
	return nil
}

// OpenUploadRoot requires a live verified mount policy. Production callers
// must supply VerifyAttached for the exact identity returned by Open.
// Synthetic tests may instead use PinDirectory and VerifyMarker.
func OpenUploadRoot(p *PinnedRoot, verify func() error) (*UploadRoot, error) {
	if p == nil || verify == nil || verify() != nil || p.VerifyMarker() != nil {
		return nil, ErrUnavailable
	}
	// Exclusive mkdir; a pre-existing directory must pass the same checks.
	e := unix.Mkdirat(int(p.dir.Fd()), UploadStageName, 0700)
	if e != nil && !errors.Is(e, os.ErrExist) {
		return nil, e
	}
	made := e == nil
	f, e := openPathAt(p.dir, UploadStageName)
	if e != nil {
		return nil, ErrUnavailable
	}
	st, e := p.acceptable(f)
	if e != nil || !st.IsDir() || !stageEntryOK(st, ".") {
		return nil, uploadInitClose(ErrUnavailable, f.Close())
	}
	u := &UploadRoot{p, f, st, verify}
	if e = u.Verify(); e != nil {
		return nil, uploadInitClose(e, u.Close())
	}
	if made {
		d, e := reopenDescriptor(p.dir, os.O_RDONLY, 0)
		if e != nil {
			return nil, uploadInitClose(e, u.Close())
		}
		e = d.Sync()
		if ce := d.Close(); ce != nil {
			e = errors.Join(e, ErrUploadStageCleanupUncertain)
		}
		if e != nil {
			return nil, uploadInitClose(e, u.Close())
		}
	}
	return u, nil
}
func stageEntryOK(info os.FileInfo, leaf string) bool {
	if info == nil || info.Mode().Perm()&0077 != 0 {
		return false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok || uint32(os.Geteuid()) != st.Uid {
		return false
	}
	if info.IsDir() {
		return true
	}
	if !info.Mode().IsRegular() {
		return false
	}
	return st.Nlink == 1 || (leaf == "data" && st.Nlink == 2)
}
func stageLinks(info os.FileInfo) uint64 {
	if info == nil {
		return 0
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0
	}
	return uint64(st.Nlink)
}
func (u *UploadRoot) Close() error {
	if u == nil || u.stage == nil {
		return nil
	}
	e := u.stage.Close()
	u.stage = nil
	return e
}
func (u *UploadRoot) Verify() error {
	if u == nil || u.stage == nil || u.volume.VerifyMarker() != nil {
		return ErrUnavailable
	}
	if u.verify() != nil {
		return ErrUnavailable
	}
	st, e := u.volume.acceptable(u.stage)
	if e != nil || !st.IsDir() || !stageEntryOK(st, ".") || !os.SameFile(st, u.stageInfo) {
		return ErrUnavailable
	}
	now, e := openPathAt(u.volume.dir, UploadStageName)
	if e != nil {
		return ErrUnavailable
	}
	defer now.Close()
	n, e := u.volume.acceptable(now)
	if e != nil || !os.SameFile(st, n) {
		return ErrUnavailable
	}
	return nil
}

// FreeAtLeast measures the pinned volume, no ambient filesystem fallback.
// Reserve is checked by the store immediately before writes. Other writers
// must be excluded/admitted by the caller; statfs is not a reservation API.
func (u *UploadRoot) FreeAtLeast(bytes uint64) error {
	if e := u.Verify(); e != nil {
		return e
	}
	var fs unix.Statfs_t
	if e := unix.Fstatfs(int(u.stage.Fd()), &fs); e != nil || fs.Bsize <= 0 {
		return ErrUnavailable
	}
	block := uint64(fs.Bsize)
	want := bytes / block
	if bytes%block != 0 {
		want++
	}
	if fs.Bavail < want {
		return os.ErrPermission
	}
	return nil
}
func uploadDir(s string) bool {
	s = strings.TrimPrefix(s, ".new-")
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
func uploadParts(name string) ([]string, error) {
	if path.Clean(name) != name || strings.ContainsAny(name, "\\\x00") {
		return nil, os.ErrPermission
	}
	parts := strings.Split(name, "/")
	if parts[0] != UploadStageName || len(parts) > 3 {
		return nil, os.ErrPermission
	}
	if len(parts) > 1 && !uploadDir(parts[1]) {
		return nil, os.ErrPermission
	}
	if len(parts) > 2 && parts[2] != "data" && parts[2] != "meta.json" && parts[2] != "meta.next" {
		return nil, os.ErrPermission
	}
	return parts, nil
}
func publicLeaf(name string) bool {
	return safeLeaf(name) && !strings.HasPrefix(name, ".mounvix-") && len(name) <= 255
}
func (u *UploadRoot) privateParent(name string) (*os.File, string, error) {
	parts, e := uploadParts(name)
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
	if len(parts) == 1 {
		return p, ".", nil
	}
	if len(parts) == 2 {
		return p, parts[1], nil
	}
	d, st, e := u.volume.inspect(p, parts[1])
	p.Close()
	if e != nil {
		return nil, "", e
	}
	if !st.IsDir() || !stageEntryOK(st, ".") {
		d.Close()
		return nil, "", ErrUnavailable
	}
	return d, parts[2], nil
}
func (u *UploadRoot) Lstat(name string) (os.FileInfo, error) {
	if publicLeaf(name) || name == "." {
		if e := u.Verify(); e != nil {
			return nil, e
		}
		return u.volume.Stat(name)
	}
	p, l, e := u.privateParent(name)
	if e != nil {
		return nil, e
	}
	defer p.Close()
	f, st, e := u.volume.inspect(p, l)
	if e != nil {
		return nil, e
	}
	f.Close()
	if !stageEntryOK(st, l) {
		return nil, ErrUnavailable
	}
	return st, nil
}
func (u *UploadRoot) Open(name string) (*os.File, error) {
	if name == "." {
		if e := u.Verify(); e != nil {
			return nil, e
		}
		return u.volume.OpenFile(".", os.O_RDONLY, 0)
	}
	return u.OpenFile(name, os.O_RDONLY, 0)
}
func (u *UploadRoot) OpenFile(name string, flags int, perm os.FileMode) (*os.File, error) {
	p, l, e := u.privateParent(name)
	if e != nil {
		return nil, e
	}
	defer p.Close()
	if l == "." && flags != os.O_RDONLY {
		return nil, os.ErrPermission
	}
	if flags&os.O_CREATE != 0 && perm.Perm()&0077 != 0 {
		return nil, os.ErrPermission
	}
	if f, st, err := u.volume.inspect(p, l); err == nil {
		f.Close()
		if !stageEntryOK(st, l) || (flags&(os.O_WRONLY|os.O_RDWR|os.O_TRUNC) != 0 && st.Mode().IsRegular() && stageLinks(st) != 1) {
			return nil, ErrUnavailable
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	f, e := u.volume.openFileAt(p, l, flags, perm)
	if e != nil {
		return nil, e
	}
	st, e := u.volume.acceptable(f)
	if e != nil || !stageEntryOK(st, l) {
		f.Close()
		return nil, ErrUnavailable
	}
	return f, nil
}
func (u *UploadRoot) Mkdir(name string, perm os.FileMode) error {
	if name == UploadStageName {
		if e := u.Verify(); e != nil {
			return e
		}
		return os.ErrExist
	}
	parts, e := uploadParts(name)
	if e != nil || len(parts) != 2 || perm.Perm()&0077 != 0 {
		return os.ErrPermission
	}
	p, l, e := u.privateParent(name)
	if e != nil {
		return e
	}
	defer p.Close()
	return unix.Mkdirat(int(p.Fd()), l, uint32(perm.Perm()))
}
func (u *UploadRoot) Remove(name string) error {
	parts, e := uploadParts(name)
	if e != nil || len(parts) < 2 {
		return os.ErrPermission
	}
	p, l, e := u.privateParent(name)
	if e != nil {
		return e
	}
	defer p.Close()
	f, st, e := u.volume.inspect(p, l)
	if e != nil {
		return e
	}
	defer f.Close()
	if !stageEntryOK(st, l) {
		return ErrUnavailable
	}
	flags := 0
	if st.IsDir() {
		flags = unix.AT_REMOVEDIR
	}
	return unix.Unlinkat(int(p.Fd()), l, flags)
}
func (u *UploadRoot) Rename(oldName, newName string) error {
	a, e := uploadParts(oldName)
	if e != nil || len(a) < 2 {
		return os.ErrPermission
	}
	b, e := uploadParts(newName)
	if e != nil || len(b) != len(a) {
		return os.ErrPermission
	}
	if len(a) == 3 && (a[1] != b[1] || a[2] != "meta.next" || b[2] != "meta.json") {
		return os.ErrPermission
	}
	p, l, e := u.privateParent(oldName)
	if e != nil {
		return e
	}
	defer p.Close()
	q, m, e := u.privateParent(newName)
	if e != nil {
		return e
	}
	defer q.Close()
	f, st, e := u.volume.inspect(p, l)
	if e != nil {
		return e
	}
	defer f.Close()
	if !stageEntryOK(st, l) {
		return ErrUnavailable
	}
	if len(a) == 2 {
		return unix.Renameat2(int(p.Fd()), l, int(q.Fd()), m, unix.RENAME_NOREPLACE)
	}
	g, ds, e := u.volume.inspect(q, m)
	if e == nil {
		g.Close()
		if !ds.Mode().IsRegular() || !stageEntryOK(ds, m) {
			return ErrUnavailable
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	return unix.Renameat(int(p.Fd()), l, int(q.Fd()), m)
}

// Link is deliberately not available for a generic pathname. The store calls
// LinkVerified with its exact already-hashed descriptor.
func (u *UploadRoot) Link(oldName, newName string) error { return os.ErrPermission }
func (u *UploadRoot) LinkVerified(oldName, newName string, f *os.File) error {
	parts, e := uploadParts(oldName)
	if e != nil || len(parts) != 3 || parts[2] != "data" || !publicLeaf(newName) || f == nil {
		return os.ErrPermission
	}
	p, l, e := u.privateParent(oldName)
	if e != nil {
		return e
	}
	defer p.Close()
	pin, st, e := u.volume.inspect(p, l)
	if e != nil {
		return e
	}
	defer pin.Close()
	info, e := u.volume.acceptable(f)
	if e != nil || !info.Mode().IsRegular() || !os.SameFile(st, info) || !stageEntryOK(st, l) {
		return ErrUnavailable
	}
	if e = u.Verify(); e != nil {
		return e
	}
	if stageLinks(st) != 1 {
		// A previously linked exact leaf can only be reconciled, never linked
		// to a second independent name. The store separately validates intent.
		if stageLinks(st) == 2 {
			if dest, e := u.volume.Stat(newName); e == nil && os.SameFile(st, dest) {
				return os.ErrExist
			}
		}
		return ErrUnavailable
	}
	// Kernel resolves the exact already-open source descriptor. The target is a
	// single leaf under the verified volume FD; linkat never replaces a leaf.
	e = unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", f.Fd()), int(u.volume.dir.Fd()), newName, unix.AT_SYMLINK_FOLLOW)
	runtime.KeepAlive(f)
	return e
}

// ValidateDataLink rejects unexpected pre-existing hardlinks. Stage metadata
// is owner-private and single-link; data may have exactly two names only
// after a durable full-file publication intent and only the recorded leaf.
func (u *UploadRoot) ValidateDataLink(name, dest, intent string, full, published bool) error {
	p, l, e := u.privateParent(name)
	if e != nil || l != "data" || !publicLeaf(dest) {
		if p != nil {
			p.Close()
		}
		return ErrUnavailable
	}
	defer p.Close()
	f, st, e := u.volume.inspect(p, l)
	if e != nil {
		return e
	}
	defer f.Close()
	if !stageEntryOK(st, l) {
		return ErrUnavailable
	}
	if stageLinks(st) == 1 && !published {
		return nil
	}
	if stageLinks(st) != 2 || !full || len(intent) != 64 {
		return ErrUnavailable
	}
	for _, c := range intent {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return ErrUnavailable
		}
	}
	now, e := u.volume.Stat(dest)
	if e != nil || !os.SameFile(st, now) {
		return ErrUnavailable
	}
	return nil
}
