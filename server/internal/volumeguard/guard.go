// Package volumeguard provides an opt-in, read-only identity check for local
// ext4 volumes. A successful Open pins the verified directory; callers must
// operate through the returned os.Root rather than reopen the path.
package volumeguard

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
)

const MarkerName = ".mounvix-volume-id"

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
func Open(id Identity) (*os.Root, error) {
	if !id.valid() {
		return nil, ErrUnavailable
	}
	return openVolume(id)
}
