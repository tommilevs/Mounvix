//go:build linux && (amd64 || arm64)

package volumeguard

import (
	"errors"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"syscall"
)

// PublishRestore moves only an exact already-hashed staged descriptor into a
// public absent leaf. No overwrite, copy fallback, or user payload deletion.
// Requires a separate exclusive restore authority with current mutation grant.
func restorePrepared(st os.FileInfo, mode os.FileMode, mtimeNS int64) bool {
	if st == nil || !st.Mode().IsRegular() || mode != mode.Perm() || mode&0400 == 0 || st.Mode().Perm() != mode || st.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 || st.ModTime().UnixNano() != mtimeNS {
		return false
	}
	x, ok := st.Sys().(*syscall.Stat_t)
	return ok && x.Uid == uint32(os.Geteuid()) && x.Nlink == 1
}
func sameRestorePrepared(a, b os.FileInfo) bool {
	if a == nil || b == nil || !os.SameFile(a, b) || a.Size() != b.Size() || a.Mode() != b.Mode() || !a.ModTime().Equal(b.ModTime()) {
		return false
	}
	x, ok := a.Sys().(*syscall.Stat_t)
	y, ok2 := b.Sys().(*syscall.Stat_t)
	return ok && ok2 && x.Uid == y.Uid && x.Gid == y.Gid && x.Nlink == y.Nlink && x.Ctim == y.Ctim
}
func (v *VersionObjectRoot) PublishRestore(id, target string, expected *os.File, mode os.FileMode, mtimeNS int64) (err error) {
	if !versionID(id) || expected == nil {
		return os.ErrPermission
	}
	scratch := ".new-" + id
	d, _, e := v.entry(scratch)
	if e != nil {
		return e
	}
	defer func() { err = versionCloseError(err, d.Close()) }()
	// Unlike immutable source objects, the privately staged restore blob may
	// now carry approved ordinary permissions. Receipt remains sealed 0400.
	sd, e := reopenDescriptor(d, os.O_RDONLY, 0)
	if e != nil {
		return e
	}
	items, e := sd.ReadDir(3)
	ce := sd.Close()
	if ce != nil || e != nil && !errors.Is(e, io.EOF) || len(items) != 2 {
		return ErrUnavailable
	}
	seen := map[string]bool{}
	for _, it := range items {
		if !versionFile(it.Name()) || seen[it.Name()] {
			return ErrUnavailable
		}
		seen[it.Name()] = true
	}
	rec, ri, e := v.volume.inspect(d, "receipt.json")
	if e != nil {
		return e
	}
	if ce = rec.Close(); ce != nil || !versionPrivate(ri, false, true) {
		return ErrUnavailable
	}
	p, leaf, e := v.volume.parent(target)
	if e != nil {
		return e
	}
	defer func() { err = versionCloseError(err, p.Close()) }()
	if leaf == "." {
		return os.ErrPermission
	}
	dst, _, e := v.volume.inspect(p, leaf)
	if e == nil {
		return versionCloseError(os.ErrExist, dst.Close())
	}
	if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	pin, st, e := v.volume.inspect(d, "blob")
	if e != nil {
		return e
	}
	defer func() { err = versionCloseError(err, pin.Close()) }()
	want, e := expected.Stat()
	if e != nil || !sameRestorePrepared(st, want) || !restorePrepared(st, mode, mtimeNS) {
		return ErrUnavailable
	}
	// Persist the prepublication intent, directory and staged object.
	sd, e = reopenDescriptor(d, os.O_RDONLY, 0)
	if e != nil {
		return e
	}
	if e = versionCloseError(sd.Sync(), sd.Close()); e != nil {
		return e
	}
	if e = v.Verify(); e != nil {
		return e
	}
	// Revalidate the privately named object against the exact descriptor after
	// the last external fence check. No symlink fallback.
	now, ns, e := v.volume.inspect(d, "blob")
	if e != nil {
		return e
	}
	if ce := now.Close(); ce != nil || !sameRestorePrepared(ns, want) || !restorePrepared(ns, mode, mtimeNS) {
		return ErrUnavailable
	}
	if e = unix.Renameat2(int(d.Fd()), "blob", int(p.Fd()), leaf, unix.RENAME_NOREPLACE); e != nil {
		return e
	}
	// Both namespace changes must be durable before receipt completion.
	for _, q := range []*os.File{d, p} {
		x, e := reopenDescriptor(q, os.O_RDONLY, 0)
		if e != nil {
			return e
		}
		if e = versionCloseError(x.Sync(), x.Close()); e != nil {
			return e
		}
	}
	return v.Verify()
}

// CheckRestoreReceipt accepts only a private receipt-only entry. A pending
// directory is checked here only for completion after actual public readback.
func (v *VersionObjectRoot) CheckRestoreReceipt(name string) (err error) {
	d, _, e := v.entry(name)
	if e != nil {
		return e
	}
	defer func() { err = versionCloseError(err, d.Close()) }()
	r, e := reopenDescriptor(d, os.O_RDONLY, 0)
	if e != nil {
		return e
	}
	items, e := r.ReadDir(2)
	ce := r.Close()
	if ce != nil || e != nil && !errors.Is(e, io.EOF) || len(items) != 1 || items[0].Name() != "receipt.json" {
		return ErrUnavailable
	}
	f, st, e := v.volume.inspect(d, "receipt.json")
	if e != nil {
		return e
	}
	if ce = f.Close(); ce != nil || !versionPrivate(st, false, true) {
		return ErrUnavailable
	}
	return nil
}

// CompleteRestore publishes only the durable receipt after caller has verified
// actual target readback; pending intent is never discarded automatically.
func (v *VersionObjectRoot) CompleteRestore(id string) error {
	if !versionID(id) {
		return os.ErrPermission
	}
	name := ".new-" + id
	if e := v.CheckRestoreReceipt(name); e != nil {
		return e
	}
	d, info, e := v.entry(name)
	if e != nil {
		return e
	}
	x, e := reopenDescriptor(d, os.O_RDONLY, 0)
	ce := d.Close()
	if e != nil || ce != nil {
		return versionCloseError(e, ce)
	}
	if e = versionCloseError(x.Sync(), x.Close()); e != nil {
		return e
	}
	if e = v.Verify(); e != nil {
		return e
	}
	current, st, e := v.volume.inspect(v.stage, name)
	if e != nil {
		return e
	}
	if ce = current.Close(); ce != nil || !os.SameFile(info, st) {
		return ErrUnavailable
	}
	if e = unix.Renameat2(int(v.stage.Fd()), name, int(v.stage.Fd()), id, unix.RENAME_NOREPLACE); e != nil {
		return e
	}
	return v.SyncStage()
}
