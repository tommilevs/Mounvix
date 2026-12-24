//go:build linux && (amd64 || arm64)

package fileversions

import (
	"golang.org/x/sys/unix"
	"os"
)

// Only a privately staged, already verified descriptor under the stable
// current restore grant reaches this function. Do not follow ambient paths.
// Old kernels/filesystems that cannot apply exact timestamp fail closed.
func applyVersionMetadata(f *os.File, m FileMetadata) error {
	if f == nil || !m.valid() || !m.Known || m.Mode&0400 == 0 {
		return ErrForbidden
	}
	ts := []unix.Timespec{{Nsec: unix.UTIME_OMIT}, unix.NsecToTimespec(m.MtimeNS)}
	if e := unix.UtimesNanoAt(int(f.Fd()), "", ts, unix.AT_EMPTY_PATH); e != nil {
		return ErrUnavailable
	}
	if e := f.Chmod(os.FileMode(m.Mode)); e != nil {
		return ErrUnavailable
	}
	return f.Sync()
}
