package volumeguard

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"runtime"
	"strings"

	"golang.org/x/sys/unix"
)

// PinDirectory adopts an already-open directory on success, validates the
// mount ID and pins the exact marker inode. It deliberately does not establish
// block UUID identity; production callers must use Open(Identity).
// The caller remains responsible for dir.Close if this method fails.
func PinDirectory(dir *os.File, expected string) (*PinnedRoot, error) {
	if dir == nil || len(expected) == 0 || len(expected) > 64 {
		return nil, ErrUnavailable
	}
	base, err := dir.Stat()
	if err != nil || !base.IsDir() {
		return nil, ErrUnavailable
	}
	mid, err := fdMountID(dir)
	if err != nil {
		return nil, ErrUnavailable
	}
	// O_PATH|NOFOLLOW obtains a nonblocking handle without opening devices or
	// following a symlink, including for the marker.
	markerPin, err := openPathAt(dir, MarkerName)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer markerPin.Close()
	info, err := markerPin.Stat()
	if err != nil || !info.Mode().IsRegular() || !SameFilesystem(base, info) {
		return nil, ErrUnavailable
	}
	markerMount, err := fdMountID(markerPin)
	if err != nil || markerMount != mid {
		return nil, ErrUnavailable
	}
	// Reopen the exact verified inode through the kernel descriptor link, not
	// through the directory pathname (which can now name a different file).
	marker, err := reopenDescriptor(markerPin, os.O_RDONLY, 0)
	if err != nil {
		return nil, ErrUnavailable
	}
	p := &PinnedRoot{dir: dir, marker: marker, base: base, markerInfo: info, mountID: mid, markerValue: expected}
	if p.VerifyMarker() != nil {
		marker.Close()
		return nil, ErrUnavailable
	}
	return p, nil
}

func openPathAt(parent *os.File, leaf string) (*os.File, error) {
	fd, err := unix.Openat(int(parent.Fd()), leaf, unix.O_PATH|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "openat", Path: leaf, Err: err}
	}
	return os.NewFile(uintptr(fd), leaf), nil
}

func reopenDescriptor(file *os.File, flags int, perm os.FileMode) (*os.File, error) {
	// /proc/self/fd/N is the kernel's descriptor symlink. It intentionally
	// follows that symlink, never a user-controlled path. Keep file alive.
	fd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", file.Fd()), flags|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_LARGEFILE, uint32(perm.Perm()))
	runtime.KeepAlive(file)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), file.Name()), nil
}

func (p *PinnedRoot) sameMount(f *os.File, info os.FileInfo) bool {
	if !SameFilesystem(p.base, info) {
		return false
	}
	id, err := fdMountID(f)
	return err == nil && id == p.mountID
}

func (p *PinnedRoot) VerifyMarker() error {
	if p == nil || p.dir == nil || p.marker == nil {
		return ErrUnavailable
	}
	info, err := p.marker.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 65 || !p.sameMount(p.marker, info) || !os.SameFile(p.markerInfo, info) {
		return ErrUnavailable
	}
	b, err := io.ReadAll(io.NewSectionReader(p.marker, 0, 66))
	if err != nil || len(b) > 65 || strings.TrimSuffix(string(b), "\n") != p.markerValue {
		return ErrUnavailable
	}
	current, err := openPathAt(p.dir, MarkerName)
	if err != nil {
		return ErrUnavailable
	}
	defer current.Close()
	now, err := current.Stat()
	if err != nil || !p.sameMount(current, now) || !os.SameFile(now, info) {
		return ErrUnavailable
	}
	return nil
}

func (p *PinnedRoot) acceptable(f *os.File) (os.FileInfo, error) {
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !p.sameMount(f, info) {
		return nil, ErrUnavailable
	}
	if (!info.Mode().IsRegular() && !info.IsDir()) || os.SameFile(info, p.markerInfo) {
		return nil, os.ErrPermission
	}
	return info, nil
}

func safeComponents(name string) ([]string, error) {
	rel := strings.TrimLeft(name, "/")
	if rel == "" || rel == "." {
		return nil, nil
	}
	if len(rel) > 4096 || strings.ContainsAny(rel, "\\\x00") || path.Clean(rel) != rel {
		return nil, os.ErrPermission
	}
	parts := strings.Split(rel, "/")
	if len(parts) > 128 {
		return nil, os.ErrPermission
	}
	for _, part := range parts {
		if !safeLeaf(part) {
			return nil, os.ErrPermission
		}
	}
	return parts, nil
}

func safeLeaf(leaf string) bool {
	return leaf != "" && leaf != "." && leaf != ".." && !ReservedRootEntry(leaf) && !strings.ContainsAny(leaf, "/\\\x00")
}

// Walk one no-follow descriptor at a time; each parent mount ID is checked.
// A later rename/unmount of a path cannot redirect the already-pinned parent.
func (p *PinnedRoot) parent(name string) (*os.File, string, error) {
	parts, err := safeComponents(name)
	if err != nil {
		return nil, "", err
	}
	if err = p.VerifyMarker(); err != nil {
		return nil, "", err
	}
	parent, err := openPathAt(p.dir, ".")
	if err != nil {
		return nil, "", err
	}
	info, err := p.acceptable(parent)
	if err != nil || !info.IsDir() {
		parent.Close()
		return nil, "", ErrUnavailable
	}
	if len(parts) == 0 {
		return parent, ".", nil
	}
	for _, part := range parts[:len(parts)-1] {
		next, err := openPathAt(parent, part)
		parent.Close()
		if err != nil {
			return nil, "", err
		}
		info, err := p.acceptable(next)
		if err != nil || !info.IsDir() {
			next.Close()
			if err != nil {
				return nil, "", err
			}
			return nil, "", os.ErrPermission
		}
		parent = next
	}
	return parent, parts[len(parts)-1], nil
}

func (p *PinnedRoot) inspect(parent *os.File, leaf string) (*os.File, os.FileInfo, error) {
	f, err := openPathAt(parent, leaf)
	if err != nil {
		return nil, nil, err
	}
	info, err := p.acceptable(f)
	if err != nil {
		f.Close()
		return nil, nil, err
	}
	return f, info, nil
}

func (p *PinnedRoot) Stat(name string) (os.FileInfo, error) {
	parent, leaf, err := p.parent(name)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	f, info, err := p.inspect(parent, leaf)
	if err != nil {
		return nil, err
	}
	f.Close()
	return info, nil
}

// StatChild is used with a previously opened directory. It never follows
// links or traverses a newly attached filesystem. The marker and aliases are
// permission errors; mount mismatches are unavailable, not hidden entries.
func (p *PinnedRoot) StatChild(parent *os.File, leaf string) (os.FileInfo, error) {
	if !safeLeaf(leaf) {
		return nil, os.ErrPermission
	}
	info, err := p.acceptable(parent)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return nil, os.ErrPermission
	}
	f, info, err := p.inspect(parent, leaf)
	if err != nil {
		return nil, err
	}
	f.Close()
	return info, nil
}

func (p *PinnedRoot) OpenFile(name string, flags int, perm os.FileMode) (*os.File, error) {
	parent, leaf, err := p.parent(name)
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	return p.openFileAt(parent, leaf, flags, perm)
}

func (p *PinnedRoot) openFileAt(parent *os.File, leaf string, flags int, perm os.FileMode) (*os.File, error) {
	if leaf == "." && flags&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0 {
		return nil, os.ErrPermission
	}
	pin, known, err := p.inspect(parent, leaf)
	var f *os.File
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) || flags&os.O_CREATE == 0 {
			return nil, err
		}
		// Exclusive creation avoids opening a replacement if the missing leaf
		// appeared after inspection. The parent descriptor is already checked.
		fd, err := unix.Openat(int(parent.Fd()), leaf, (flags&^os.O_TRUNC)|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_LARGEFILE, uint32(perm.Perm()))
		if err != nil {
			return nil, &os.PathError{Op: "openat", Path: leaf, Err: err}
		}
		f = os.NewFile(uintptr(fd), leaf)
	} else {
		defer pin.Close()
		if flags&os.O_CREATE != 0 && flags&os.O_EXCL != 0 {
			return nil, os.ErrExist
		}
		f, err = reopenDescriptor(pin, flags&^(os.O_CREATE|os.O_EXCL|os.O_TRUNC), perm)
		if err != nil {
			return nil, err
		}
	}
	info, err := p.acceptable(f)
	if err != nil || (known != nil && !os.SameFile(known, info)) {
		f.Close()
		if err != nil {
			return nil, err
		}
		return nil, ErrUnavailable
	}
	if flags&os.O_TRUNC != 0 {
		if !info.Mode().IsRegular() {
			f.Close()
			return nil, os.ErrPermission
		}
		if err = f.Truncate(0); err != nil {
			f.Close()
			return nil, err
		}
	}
	return f, nil
}

func (p *PinnedRoot) Mkdir(name string, perm os.FileMode) error {
	parent, leaf, err := p.parent(name)
	if err != nil {
		return err
	}
	defer parent.Close()
	if leaf == "." {
		return os.ErrExist
	}
	return unix.Mkdirat(int(parent.Fd()), leaf, uint32(perm.Perm()))
}

func (p *PinnedRoot) Remove(name string) error {
	parent, leaf, err := p.parent(name)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer parent.Close()
	if leaf == "." {
		return os.ErrPermission
	}
	f, info, err := p.inspect(parent, leaf)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	flags := 0
	if info.IsDir() {
		flags = unix.AT_REMOVEDIR
	}
	return unix.Unlinkat(int(parent.Fd()), leaf, flags)
}

func (p *PinnedRoot) Rename(oldName, newName string) error {
	oldParent, oldLeaf, err := p.parent(oldName)
	if err != nil {
		return err
	}
	defer oldParent.Close()
	newParent, newLeaf, err := p.parent(newName)
	if err != nil {
		return err
	}
	defer newParent.Close()
	if oldLeaf == "." || newLeaf == "." {
		return os.ErrPermission
	}
	old, _, err := p.inspect(oldParent, oldLeaf)
	if err != nil {
		return err
	}
	defer old.Close()
	dest, _, err := p.inspect(newParent, newLeaf)
	if err == nil {
		defer dest.Close()
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// renameat/unlinkat operate on leaf directory entries, not dereferenced
	// symlink targets. Both parent descriptors were checked independently.
	return unix.Renameat(int(oldParent.Fd()), oldLeaf, int(newParent.Fd()), newLeaf)
}
