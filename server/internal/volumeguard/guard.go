// Package volumeguard provides an opt-in, read-only identity check for local
// ext4 volumes. Open returns a pinned volume whose operations use verified
// directory descriptors rather than reopen an ambient pathname.
package volumeguard

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
)

const MarkerName = ".mounvix-volume-id"
const UploadStageName = ".mounvix-upload-staging"
const VersionObjectsName = ".mounvix-version-objects"

var ErrUnavailable = errors.New("configured storage volume unavailable")
var uuidPattern = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var markerPattern = regexp.MustCompile("^[0-9a-f]{32,64}$")

type Identity struct {
	MountPoint string `json:"mount_point"`
	UUID       string `json:"uuid"`
	Marker     string `json:"marker"`
}

func (id Identity) valid() bool {
	return filepath.IsAbs(id.MountPoint) && filepath.Clean(id.MountPoint) == id.MountPoint &&
		id.MountPoint != string(filepath.Separator) && uuidPattern.MatchString(id.UUID) && markerPattern.MatchString(id.Marker)
}

// Validate checks identity syntax without touching any device or directory.
func (id Identity) Validate() error {
	if !id.valid() {
		return ErrUnavailable
	}
	return nil
}

// Open never creates a directory, marker or mount. On systems without the
// required trustworthy UUID mapping or verified ext4 superblock, it fails closed.
func Open(id Identity) (*PinnedRoot, error) {
	if !id.valid() {
		return nil, ErrUnavailable
	}
	return openVolume(id)
}

// PinnedRoot owns the verified directory and marker descriptors. It is
// request-scoped: callers must close it after all returned files are closed.
// No operation uses the ambient mount path.
type PinnedRoot struct {
	dir, marker      *os.File
	base, markerInfo os.FileInfo
	mountID          uint64
	markerValue      string
}

func (p *PinnedRoot) Close() error {
	if p == nil {
		return nil
	}
	var errs []error
	if p.marker != nil {
		errs = append(errs, p.marker.Close())
		p.marker = nil
	}
	if p.dir != nil {
		errs = append(errs, p.dir.Close())
		p.dir = nil
	}
	return errors.Join(errs...)
}

// SharesFilesystem reports whether application state resides on the guarded
// filesystem, including through a bind mount alias. A matching device is
// conservatively rejected even when the path is lexically distinct.
func (p *PinnedRoot) SharesFilesystem(info os.FileInfo) bool {
	return p != nil && SameFilesystem(p.base, info)
}
