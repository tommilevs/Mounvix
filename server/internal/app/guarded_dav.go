package app

import (
	"context"
	"errors"
	"os"
	"path"
	"strings"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/net/webdav"
)

// guardedWebDAVFS uses an already verified, directory-anchored root, never its
// ambient pathname. Reserved marker, symlinks and special files are not exposed.
// Recursive DELETE is intentionally unavailable until a bounded, guarded
// traversal is implemented. An empty directory can be removed normally.
type guardedWebDAVFS struct {
	root   *os.Root
	marker os.FileInfo
	base   os.FileInfo
}

var _ webdav.FileSystem = guardedWebDAVFS{}

func newGuardedWebDAVFS(root *os.Root) (guardedWebDAVFS, error) {
	if root == nil {
		return guardedWebDAVFS{}, volumeguard.ErrUnavailable
	}
	base, err := root.Stat(".")
	if err != nil || !base.IsDir() {
		return guardedWebDAVFS{}, volumeguard.ErrUnavailable
	}
	m, err := root.Lstat(volumeguard.MarkerName)
	if err != nil || !m.Mode().IsRegular() || !volumeguard.SameFilesystem(base, m) {
		return guardedWebDAVFS{}, volumeguard.ErrUnavailable
	}
	return guardedWebDAVFS{root: root, marker: m, base: base}, nil
}

func (fs guardedWebDAVFS) acceptable(info os.FileInfo) bool {
	return info != nil && (info.Mode().IsRegular() || info.IsDir()) &&
		!os.SameFile(info, fs.marker) && volumeguard.SameFilesystem(fs.base, info)
}

// resolve validates each existing component without following symlinks. The
// subsequent operation remains anchored, even if the mount path is replaced.
// This is not a guarantee against a malicious administrator concurrently
// changing kernel mounts; the volume guard rejects nested mounts at admission.
func (fs guardedWebDAVFS) resolve(name string, missingLeaf bool) (string, error) {
	rel := strings.TrimLeft(name, "/")
	if rel == "" || rel == "." {
		return ".", nil
	}
	if strings.ContainsAny(rel, "\\\x00") || path.Clean(rel) != rel {
		return "", os.ErrPermission
	}
	if len(rel) > 4096 {
		return "", os.ErrPermission
	}
	parts := strings.Split(rel, "/")
	if len(parts) > 128 {
		return "", os.ErrPermission
	}
	for i, part := range parts {
		if part == "" || part == "." || part == ".." || part == volumeguard.MarkerName {
			return "", os.ErrPermission
		}
		prefix := strings.Join(parts[:i+1], "/")
		info, err := fs.root.Lstat(prefix)
		if i == len(parts)-1 && missingLeaf && errors.Is(err, os.ErrNotExist) {
			return rel, nil
		}
		if err != nil {
			return "", err
		}
		if !fs.acceptable(info) || (i < len(parts)-1 && !info.IsDir()) {
			return "", os.ErrPermission
		}
	}
	return rel, nil
}
func (fs guardedWebDAVFS) Mkdir(_ context.Context, name string, perm os.FileMode) error {
	rel, err := fs.resolve(name, true)
	if err != nil {
		return err
	}
	if rel == "." {
		return os.ErrExist
	}
	return fs.root.Mkdir(rel, perm)
}
func (fs guardedWebDAVFS) Stat(_ context.Context, name string) (os.FileInfo, error) {
	rel, err := fs.resolve(name, false)
	if err != nil {
		return nil, err
	}
	info, err := fs.root.Lstat(rel)
	if err != nil {
		return nil, err
	}
	if !fs.acceptable(info) {
		return nil, os.ErrPermission
	}
	return info, nil
}
func (fs guardedWebDAVFS) OpenFile(_ context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	rel, err := fs.resolve(name, flag&os.O_CREATE != 0)
	if err != nil {
		return nil, err
	}
	if rel == "." && flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND) != 0 {
		return nil, os.ErrPermission
	}
	// Never truncate an unchecked inode: a hardlink/alias to the marker or a
	// different object may otherwise be modified before a post-open check.
	f, err := fs.root.OpenFile(rel, volumeguard.OpenFlags(flag&^os.O_TRUNC), perm)
	if err != nil {
		return nil, err
	}
	info, err := f.Stat()
	if err != nil || !fs.acceptable(info) {
		f.Close()
		return nil, os.ErrPermission
	}
	current, err := fs.root.Lstat(rel)
	if err != nil || !fs.acceptable(current) || !os.SameFile(info, current) {
		f.Close()
		return nil, os.ErrPermission
	}
	if flag&os.O_TRUNC != 0 {
		if !info.Mode().IsRegular() {
			f.Close()
			return nil, os.ErrPermission
		}
		if err = f.Truncate(0); err != nil {
			f.Close()
			return nil, err
		}
	}
	return guardedWebDAVFile{File: f, fs: fs}, nil
}
func (fs guardedWebDAVFS) RemoveAll(_ context.Context, name string) error {
	rel, err := fs.resolve(name, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if rel == "." {
		return os.ErrPermission
	}
	// Single entry or empty directory only; never recursively cross a volume.
	return fs.root.Remove(rel)
}
func (fs guardedWebDAVFS) Rename(_ context.Context, oldName, newName string) error {
	old, err := fs.resolve(oldName, false)
	if err != nil {
		return err
	}
	target, err := fs.resolve(newName, true)
	if err != nil {
		return err
	}
	if old == "." || target == "." {
		return os.ErrPermission
	}
	return fs.root.Rename(old, target)
}

type guardedWebDAVFile struct {
	*os.File
	fs guardedWebDAVFS
}

func (f guardedWebDAVFile) Readdir(count int) ([]os.FileInfo, error) {
	// Readdir batches may contain only excluded entries. Keep reading until
	// requested visible entries are returned or the underlying directory ends.
	if count <= 0 {
		all, err := f.File.Readdir(count)
		out := all[:0]
		for _, info := range all {
			if info.Name() != volumeguard.MarkerName && f.fs.acceptable(info) {
				out = append(out, info)
			}
		}
		return out, err
	}
	out := make([]os.FileInfo, 0, count)
	for len(out) < count {
		entries, err := f.File.Readdir(count - len(out))
		for _, info := range entries {
			if info.Name() != volumeguard.MarkerName && f.fs.acceptable(info) {
				out = append(out, info)
			}
		}
		if err != nil {
			return out, err
		}
		if len(entries) == 0 {
			break
		}
	}
	return out, nil
}
