//go:build linux && (amd64 || arm64)

package volumeguard

import (
	"errors"
	"io"
	"os"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var ErrVersionObjectsCleanupUncertain = errors.New("version object stage cleanup uncertain")

func versionCloseError(e, ce error) error {
	if ce != nil {
		return errors.Join(e, ErrVersionObjectsCleanupUncertain)
	}
	return e
}

// VersionObjectRoot is a narrow verified private destination capability.
// It does not expose addressing outside the fixed stage, or any Remove/
// replacing rename / mutable published-blob operation.
type VersionObjectRoot struct {
	volume    *PinnedRoot
	stage     *os.File
	stageInfo os.FileInfo
	verify    func() error
}

func versionPrivate(st os.FileInfo, dir, sealed bool) bool {
	if st == nil {
		return false
	}
	x, ok := st.Sys().(*syscall.Stat_t)
	if !ok || x.Uid != uint32(os.Geteuid()) {
		return false
	}
	if dir {
		return st.IsDir() && st.Mode().Perm() == 0700
	}
	if !st.Mode().IsRegular() || x.Nlink != 1 {
		return false
	}
	if sealed {
		return st.Mode().Perm() == 0400
	}
	return st.Mode().Perm() == 0400 || st.Mode().Perm() == 0600
}
func versionID(s string) bool {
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
func versionEntry(s string) bool {
	return versionID(s) || strings.HasPrefix(s, ".new-") && versionID(strings.TrimPrefix(s, ".new-"))
}
func versionFile(s string) bool { return s == "blob" || s == "receipt.json" }

// OpenVersionObjects requires an already verified destination and current
// trusted independent-storage authority. Production caller must use Open
// for the destination UUID. Never expose this stage via other adapters.
func OpenVersionObjects(p *PinnedRoot, verify func() error) (*VersionObjectRoot, error) {
	return openVersionObjects(p, verify, true)
}

// OpenExistingVersionObjects never initializes missing source storage.
func OpenExistingVersionObjects(p *PinnedRoot, verify func() error) (*VersionObjectRoot, error) {
	return openVersionObjects(p, verify, false)
}
func openVersionObjects(p *PinnedRoot, verify func() error, initialize bool) (*VersionObjectRoot, error) {
	if p == nil || verify == nil || verify() != nil || p.VerifyMarker() != nil {
		return nil, ErrUnavailable
	}
	created := false
	if initialize {
		e := unix.Mkdirat(int(p.dir.Fd()), VersionObjectsName, 0700)
		if e != nil && !errors.Is(e, os.ErrExist) {
			return nil, e
		}
		created = e == nil
	}
	f, e := openPathAt(p.dir, VersionObjectsName)
	if e != nil {
		return nil, ErrUnavailable
	}
	st, e := p.acceptable(f)
	if e != nil || !versionPrivate(st, true, false) {
		return nil, versionCloseError(ErrUnavailable, f.Close())
	}
	v := &VersionObjectRoot{p, f, st, verify}
	if e = v.Verify(); e != nil {
		return nil, versionCloseError(e, v.Close())
	}
	if created {
		d, e := reopenDescriptor(p.dir, os.O_RDONLY, 0)
		if e != nil {
			return nil, versionCloseError(e, v.Close())
		}
		e = versionCloseError(d.Sync(), d.Close())
		if e != nil {
			return nil, versionCloseError(e, v.Close())
		}
	}
	return v, nil
}
func (v *VersionObjectRoot) Close() error {
	if v == nil || v.stage == nil {
		return nil
	}
	e := v.stage.Close()
	v.stage = nil
	return e
}
func (v *VersionObjectRoot) Verify() error {
	if v == nil || v.stage == nil || v.verify() != nil || v.volume.VerifyMarker() != nil {
		return ErrUnavailable
	}
	st, e := v.volume.acceptable(v.stage)
	if e != nil || !versionPrivate(st, true, false) || !os.SameFile(st, v.stageInfo) {
		return ErrUnavailable
	}
	f, e := openPathAt(v.volume.dir, VersionObjectsName)
	if e != nil {
		return ErrUnavailable
	}
	current, e := v.volume.acceptable(f)
	ce := f.Close()
	if e != nil || ce != nil || !os.SameFile(st, current) {
		return ErrUnavailable
	}
	return nil
}
func (v *VersionObjectRoot) FreeAtLeast(bytes uint64) error {
	if e := v.Verify(); e != nil {
		return e
	}
	var fs unix.Statfs_t
	if e := unix.Fstatfs(int(v.stage.Fd()), &fs); e != nil || fs.Bsize <= 0 {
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
func (v *VersionObjectRoot) entry(name string) (*os.File, os.FileInfo, error) {
	if !versionEntry(name) {
		return nil, nil, os.ErrPermission
	}
	if e := v.Verify(); e != nil {
		return nil, nil, e
	}
	f, st, e := v.volume.inspect(v.stage, name)
	if e != nil {
		return nil, nil, e
	}
	if !versionPrivate(st, true, false) {
		f.Close()
		return nil, nil, ErrUnavailable
	}
	return f, st, nil
}
func (v *VersionObjectRoot) StatEntry(name string) (os.FileInfo, error) {
	f, st, e := v.entry(name)
	if e != nil {
		return nil, e
	}
	if e = f.Close(); e != nil {
		return nil, ErrUnavailable
	}
	return st, nil
}
func (v *VersionObjectRoot) Entries(limit int) ([]os.DirEntry, error) {
	if limit <= 0 || limit > 257 {
		return nil, os.ErrPermission
	}
	if e := v.Verify(); e != nil {
		return nil, e
	}
	d, e := reopenDescriptor(v.stage, os.O_RDONLY, 0)
	if e != nil {
		return nil, e
	}
	items, e := d.ReadDir(limit)
	ce := d.Close()
	if ce != nil || e != nil && !errors.Is(e, io.EOF) {
		return nil, ErrUnavailable
	}
	return items, nil
}
func (v *VersionObjectRoot) SyncStage() error {
	if e := v.Verify(); e != nil {
		return e
	}
	d, e := reopenDescriptor(v.stage, os.O_RDONLY, 0)
	if e != nil {
		return e
	}
	return versionCloseError(d.Sync(), d.Close())
}
func (v *VersionObjectRoot) CreateScratch(id string) error {
	if !versionID(id) {
		return os.ErrPermission
	}
	if e := v.Verify(); e != nil {
		return e
	}
	if e := unix.Mkdirat(int(v.stage.Fd()), ".new-"+id, 0700); e != nil {
		return e
	}
	return v.SyncStage()
}
func (v *VersionObjectRoot) CreateScratchFile(id, leaf string) (*os.File, error) {
	if !versionID(id) || !versionFile(leaf) {
		return nil, os.ErrPermission
	}
	p, _, e := v.entry(".new-" + id)
	if e != nil {
		return nil, e
	}
	defer p.Close()
	fd, e := unix.Openat(int(p.Fd()), leaf, os.O_CREATE|os.O_EXCL|os.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if e != nil {
		return nil, e
	}
	f := os.NewFile(uintptr(fd), leaf)
	st, e := v.volume.acceptable(f)
	if e != nil || !versionPrivate(st, false, false) {
		return nil, versionCloseError(ErrUnavailable, f.Close())
	}
	return f, nil
}

// OpenSealed accepts read-only exact files in a completed or scratch entry.
// Existing blobs can never be opened for writes through this API.
func (v *VersionObjectRoot) OpenSealed(name, leaf string) (*os.File, error) {
	if !versionFile(leaf) {
		return nil, os.ErrPermission
	}
	d, _, e := v.entry(name)
	if e != nil {
		return nil, e
	}
	defer d.Close()
	pin, st, e := v.volume.inspect(d, leaf)
	if e != nil {
		return nil, e
	}
	defer pin.Close()
	if !versionPrivate(st, false, true) {
		return nil, ErrUnavailable
	}
	f, e := reopenDescriptor(pin, os.O_RDONLY, 0)
	if e != nil {
		return nil, e
	}
	after, e := v.volume.acceptable(f)
	if e != nil || !os.SameFile(st, after) || !versionPrivate(after, false, true) {
		return nil, versionCloseError(ErrUnavailable, f.Close())
	}
	return f, nil
}

// CheckComplete verifies the exact two sealed private files, no hidden extra
// object. It does not attest bytes; the version provider checks SHA256.
func (v *VersionObjectRoot) CheckComplete(name string) error {
	p, _, e := v.entry(name)
	if e != nil {
		return e
	}
	defer p.Close()
	d, e := reopenDescriptor(p, os.O_RDONLY, 0)
	if e != nil {
		return e
	}
	items, e := d.ReadDir(3)
	ce := d.Close()
	if ce != nil || e != nil && !errors.Is(e, io.EOF) || len(items) != 2 {
		return ErrUnavailable
	}
	seen := map[string]bool{}
	for _, it := range items {
		if !versionFile(it.Name()) || seen[it.Name()] {
			return ErrUnavailable
		}
		seen[it.Name()] = true
		f, st, e := v.volume.inspect(p, it.Name())
		if e != nil {
			return e
		}
		ce = f.Close()
		if ce != nil || !versionPrivate(st, false, true) {
			return ErrUnavailable
		}
	}
	return nil
}
func (v *VersionObjectRoot) Publish(id string) error {
	if !versionID(id) {
		return os.ErrPermission
	}
	scratch := ".new-" + id
	if e := v.CheckComplete(scratch); e != nil {
		return e
	}
	p, info, e := v.entry(scratch)
	if e != nil {
		return e
	}
	defer p.Close()
	d, e := reopenDescriptor(p, os.O_RDONLY, 0)
	if e != nil {
		return e
	}
	e = versionCloseError(d.Sync(), d.Close())
	if e != nil {
		return e
	}
	if e = v.Verify(); e != nil {
		return e
	}
	// Revalidate scratch entry identity at publication. External exclusive
	// writer proof is mandatory; renameat2 never overwrites an existing entry.
	current, st, e := v.volume.inspect(v.stage, scratch)
	if e != nil {
		return e
	}
	ce := current.Close()
	if ce != nil || !os.SameFile(info, st) {
		return ErrUnavailable
	}
	if e = unix.Renameat2(int(v.stage.Fd()), scratch, int(v.stage.Fd()), id, unix.RENAME_NOREPLACE); e != nil {
		return e
	}
	return v.SyncStage()
}
