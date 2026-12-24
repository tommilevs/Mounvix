//go:build !linux

package backup

import (
	"errors"
	"os"
)

// Until a native stable file/version token is implemented, do not claim
// resumable integrity verification using only size and mtime.
func scrubFileStamp(*os.File) (ScrubStamp, error) {
	return ScrubStamp{}, errors.New("stable scrub file identity unavailable on this platform")
}
