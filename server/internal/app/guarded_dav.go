package app

import (
	"context"
	"errors"
	"io"
	"os"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/net/webdav"
)

// The mount guard verifies and pins the same marker and directory descriptors.
// All operations delegate to the Linux descriptor-based volume API.
type guardedWebDAVFS struct{ root *volumeguard.PinnedRoot }

var _ webdav.FileSystem = guardedWebDAVFS{}

func newGuardedWebDAVFS(root *volumeguard.PinnedRoot) (guardedWebDAVFS, error) {
	if root == nil || root.VerifyMarker() != nil {
		return guardedWebDAVFS{}, volumeguard.ErrUnavailable
	}
	return guardedWebDAVFS{root: root}, nil
}

func (fs guardedWebDAVFS) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fs.root.Mkdir(name, perm)
}
func (fs guardedWebDAVFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return fs.root.Stat(name)
}
func (fs guardedWebDAVFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f, err := fs.root.OpenFile(name, flag, perm)
	if err != nil {
		return nil, err
	}
	return &guardedWebDAVFile{File: f, fs: fs, ctx: ctx}, nil
}
func (fs guardedWebDAVFS) RemoveAll(ctx context.Context, name string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	// Deliberately only one file or empty directory, no recursive traversal.
	return fs.root.Remove(name)
}
func (fs guardedWebDAVFS) Rename(ctx context.Context, oldName, newName string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return fs.root.Rename(oldName, newName)
}

const maxGuardedDirEntries = 2048

var errGuardedDirLimit = errors.New("guarded directory listing exceeds bounded limit")

type guardedWebDAVFile struct {
	*os.File
	fs      guardedWebDAVFS
	ctx     context.Context
	scanned int
}

func (f *guardedWebDAVFile) Readdir(count int) ([]os.FileInfo, error) {
	if count > maxGuardedDirEntries {
		return nil, errGuardedDirLimit
	}
	if err := f.fs.root.VerifyMarker(); err != nil {
		return nil, err
	}
	out := make([]os.FileInfo, 0, 64)
	for count <= 0 || len(out) < count {
		if err := f.ctx.Err(); err != nil {
			return nil, err
		}
		// Read at most 64 names and one sentinel beyond the bounded total to
		// distinguish exact limit from truncation. Never return partial success.
		want := min(64, maxGuardedDirEntries+1-f.scanned)
		if count > 0 {
			want = min(want, count-len(out))
		}
		if want < 1 {
			return nil, errGuardedDirLimit
		}
		names, err := f.File.Readdirnames(want)
		for _, name := range names {
			f.scanned++
			if f.scanned > maxGuardedDirEntries {
				return nil, errGuardedDirLimit
			}
			info, statErr := f.fs.root.StatChild(f.File, name)
			if errors.Is(statErr, os.ErrPermission) || errors.Is(statErr, os.ErrNotExist) {
				continue
			}
			if statErr != nil {
				return nil, statErr
			}
			out = append(out, info)
		}
		if err != nil {
			if errors.Is(err, io.EOF) && count <= 0 {
				return out, nil
			}
			return out, err
		}
		if len(names) == 0 {
			if count <= 0 {
				return out, nil
			}
			return out, io.EOF
		}
	}
	return out, nil
}
