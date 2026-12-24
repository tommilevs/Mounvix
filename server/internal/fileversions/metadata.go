package fileversions

import (
	"os"
	"time"
)

// FileMetadata is server-observed historical ordinary file permissions and
// exact mtime only. Unknown is the zero value and is omitted from legacy JSON.
// It never attests owner/group, ACL, xattrs or special bits.
type FileMetadata struct {
	Known   bool
	Mode    uint32
	MtimeNS int64
}

func (m FileMetadata) valid() bool {
	if !m.Known {
		return m == FileMetadata{}
	}
	return m.Mode <= 0777
}

// Historical metadata is captured from the verified source descriptor only;
// reject unrepresentable timestamps rather than inventing a value.
func captureMetadata(info os.FileInfo, stamp objectStamp) (FileMetadata, error) {
	if info == nil || !info.Mode().IsRegular() || !info.ModTime().Equal(time.Unix(0, stamp.MtimeNS)) || stamp.Mode != uint32(info.Mode().Perm()) {
		return FileMetadata{}, ErrUnavailable
	}
	return FileMetadata{Known: true, Mode: stamp.Mode, MtimeNS: stamp.MtimeNS}, nil
}
func (m FileMetadata) matches(stamp objectStamp) bool {
	return m.valid() && (!m.Known || m.Mode == stamp.Mode && m.MtimeNS == stamp.MtimeNS)
}
