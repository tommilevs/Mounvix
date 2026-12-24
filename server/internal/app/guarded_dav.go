package app

import (
	"context"
	"errors"
	"io"
	"os"
	"sync/atomic"

	"github.com/tommilevs/Mounvix/server/internal/volumeguard"
	"golang.org/x/net/webdav"
)

// The mount guard verifies and pins the same marker and directory descriptors.
// All operations delegate to the Linux descriptor-based volume API.
type guardedWebDAVFS struct {
	root       *volumeguard.PinnedRoot
	state      *guardedListingState
	writeCheck func(context.Context) error
	closeError func(error)
}

type guardedListingState struct {
	failed, limited atomic.Bool
}

func (fs guardedWebDAVFS) recordListingError(err error) {
	if fs.state == nil || err == nil {
		return
	}
	if errors.Is(err, errGuardedDirLimit) {
		fs.state.limited.Store(true)
		return
	}
	// Expected hidden reserved entries, genuine missing entries, and EOF
	// are not incomplete/error listings. An I/O or mount error is.
	if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, os.ErrPermission) && !errors.Is(err, io.EOF) {
		fs.state.failed.Store(true)
	}
}

var _ webdav.FileSystem = guardedWebDAVFS{}

func newGuardedWebDAVFS(root *volumeguard.PinnedRoot) (guardedWebDAVFS, error) {
	if root == nil || root.VerifyMarker() != nil {
		return guardedWebDAVFS{}, volumeguard.ErrUnavailable
	}
	return guardedWebDAVFS{root: root, state: &guardedListingState{}}, nil
}

func (fs guardedWebDAVFS) checkWrite(ctx context.Context) error {
	if e := ctx.Err(); e != nil {
		return e
	}
	if fs.writeCheck == nil {
		return os.ErrPermission
	}
	return fs.writeCheck(ctx)
}
func (fs guardedWebDAVFS) Mkdir(ctx context.Context, name string, perm os.FileMode) error {
	if e := fs.checkWrite(ctx); e != nil {
		return e
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fs.root.Mkdir(name, perm)
}
func (fs guardedWebDAVFS) Stat(ctx context.Context, name string) (os.FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	info, err := fs.root.Stat(name)
	fs.recordListingError(err)
	return info, err
}
func (fs guardedWebDAVFS) OpenFile(ctx context.Context, name string, flag int, perm os.FileMode) (webdav.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	writable := flag&(os.O_WRONLY|os.O_RDWR|os.O_CREATE|os.O_TRUNC|os.O_APPEND|os.O_EXCL) != 0
	if writable {
		if e := fs.checkWrite(ctx); e != nil {
			return nil, e
		}
	}
	f, err := fs.root.OpenFile(name, flag, perm)
	fs.recordListingError(err)
	if err != nil {
		return nil, err
	}
	return &guardedWebDAVFile{file: f, fs: fs, ctx: ctx, writable: writable}, nil
}
func (fs guardedWebDAVFS) RemoveAll(ctx context.Context, name string) error {
	if e := fs.checkWrite(ctx); e != nil {
		return e
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Deliberately only one file or empty directory, no recursive traversal.
	return fs.root.Remove(name)
}
func (fs guardedWebDAVFS) Rename(ctx context.Context, oldName, newName string) error {
	if e := fs.checkWrite(ctx); e != nil {
		return e
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return fs.root.Rename(oldName, newName)
}

const maxGuardedDirEntries = 2048

var errGuardedDirLimit = errors.New("guarded directory listing exceeds bounded limit")

// Do NOT embed *os.File: promoted ReadFrom/WriteAt/Truncate could bypass
// the per-write admission check. The webdav.File methods are explicit.
type guardedWebDAVFile struct {
	file     *os.File
	writable bool
	fs       guardedWebDAVFS
	ctx      context.Context
	scanned  int
}

func (f *guardedWebDAVFile) Read(b []byte) (int, error) { return f.file.Read(b) }
func (f *guardedWebDAVFile) Seek(off int64, whence int) (int64, error) {
	return f.file.Seek(off, whence)
}
func (f *guardedWebDAVFile) Stat() (os.FileInfo, error) { return f.file.Stat() }
func (f *guardedWebDAVFile) Close() error {
	e := f.file.Close()
	if e != nil && f.fs.closeError != nil {
		f.fs.closeError(e)
	}
	return e
}
func (f *guardedWebDAVFile) Write(b []byte) (int, error) {
	if !f.writable {
		return 0, os.ErrPermission
	}
	if e := f.fs.checkWrite(f.ctx); e != nil {
		return 0, e
	}
	return f.file.Write(b)
}
func (f *guardedWebDAVFile) Readdir(count int) (infos []os.FileInfo, err error) {
	defer func() { f.fs.recordListingError(err) }()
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
		names, err := f.file.Readdirnames(want)
		for _, name := range names {
			f.scanned++
			if f.scanned > maxGuardedDirEntries {
				return nil, errGuardedDirLimit
			}
			info, statErr := f.fs.root.StatChild(f.file, name)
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
